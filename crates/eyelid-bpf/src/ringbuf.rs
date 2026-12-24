//! BPF ring buffer reader and record draining logic.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Header bit indicating record is being committed / busy (BPF_RINGBUF_BUSY_BIT).
const BPF_RINGBUF_BUSY_BIT: u32 = 1 << 31;
/// Header bit indicating record is discarded (BPF_RINGBUF_DISCARD_BIT).
const BPF_RINGBUF_DISCARD_BIT: u32 = 1 << 30;
/// Size of the BPF ring buffer record header in bytes.
const BPF_RINGBUF_HDR_SZ: u64 = 8;

pub(crate) struct RingBuf {
    pub(crate) consumer_ptr: *mut u8,
    pub(crate) producer_ptr: *const u8,
    pub(crate) consumer_len: usize,
    pub(crate) producer_len: usize,
    pub(crate) mask: u64,
}

unsafe impl Send for RingBuf {}

impl RingBuf {
    pub(crate) fn new(fd: std::os::fd::RawFd, size: usize) -> std::io::Result<RingBuf> {
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        if page_size == 0 {
            return Err(std::io::Error::last_os_error());
        }

        let consumer_len = page_size;
        let consumer_ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                consumer_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if consumer_ptr == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error());
        }

        let producer_len = page_size + 2 * size;
        let producer_ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                producer_len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                fd,
                page_size as libc::off_t,
            )
        };
        if producer_ptr == libc::MAP_FAILED {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::munmap(consumer_ptr, consumer_len);
            }
            return Err(err);
        }

        Ok(RingBuf {
            consumer_ptr: consumer_ptr as *mut u8,
            producer_ptr: producer_ptr as *const u8,
            consumer_len,
            producer_len,
            mask: (size - 1) as u64,
        })
    }

    pub(crate) fn drain<F: FnMut(&[u8])>(&mut self, mut f: F) -> usize {
        let page_size = self.consumer_len;
        let cons_atomic = unsafe { &*(self.consumer_ptr as *const AtomicU64) };
        let prod_atomic = unsafe { &*(self.producer_ptr as *const AtomicU64) };
        let data_ptr = unsafe { self.producer_ptr.add(page_size) };
        let data_len = (self.mask as usize + 1) * 2;
        let data = unsafe { std::slice::from_raw_parts(data_ptr, data_len) };
        drain_records(cons_atomic, prod_atomic, data, self.mask, &mut f)
    }
}

impl Drop for RingBuf {
    fn drop(&mut self) {
        if !self.consumer_ptr.is_null() && self.consumer_len > 0 {
            unsafe {
                libc::munmap(self.consumer_ptr as *mut libc::c_void, self.consumer_len);
            }
        }
        if !self.producer_ptr.is_null() && self.producer_len > 0 {
            unsafe {
                libc::munmap(self.producer_ptr as *mut libc::c_void, self.producer_len);
            }
        }
    }
}

pub(crate) fn drain_records(
    consumer_pos: &AtomicU64,
    producer_pos: &AtomicU64,
    data: &[u8],
    mask: u64,
    f: &mut dyn FnMut(&[u8]),
) -> usize {
    let mut cons = consumer_pos.load(Ordering::Acquire);
    let prod = producer_pos.load(Ordering::Acquire);
    let mut delivered = 0;

    while cons < prod {
        let off = (cons & mask) as usize;
        let hdr_ptr = unsafe { &*(data.as_ptr().add(off) as *const AtomicU32) };
        let hdr = hdr_ptr.load(Ordering::Acquire);

        if (hdr & BPF_RINGBUF_BUSY_BIT) != 0 {
            break;
        }

        let len = hdr & !(BPF_RINGBUF_BUSY_BIT | BPF_RINGBUF_DISCARD_BIT);
        if (hdr & BPF_RINGBUF_DISCARD_BIT) == 0 {
            let start = off + BPF_RINGBUF_HDR_SZ as usize;
            let end = start + len as usize;
            if end <= data.len() {
                f(&data[start..end]);
                delivered += 1;
            }
        }

        cons += (len as u64 + BPF_RINGBUF_HDR_SZ + 7) & !7;
        consumer_pos.store(cons, Ordering::Release);
    }

    delivered
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIZE: usize = 64;

    /// Backing store for a ring data area (`2 * SIZE` bytes, 8-aligned like a page mapping).
    struct Ring {
        words: Vec<u64>,
    }

    impl Ring {
        fn new() -> Self {
            Ring {
                words: vec![0; SIZE * 2 / 8],
            }
        }

        fn bytes(&self) -> &[u8] {
            unsafe { std::slice::from_raw_parts(self.words.as_ptr() as *const u8, SIZE * 2) }
        }

        fn bytes_mut(&mut self) -> &mut [u8] {
            unsafe { std::slice::from_raw_parts_mut(self.words.as_mut_ptr() as *mut u8, SIZE * 2) }
        }

        /// Writes a record (header + payload) at ring position `pos`; returns the next position.
        fn put(&mut self, pos: u64, hdr_flags: u32, payload: &[u8]) -> u64 {
            let off = (pos as usize) & (SIZE - 1);
            let hdr = payload.len() as u32 | hdr_flags;
            let b = self.bytes_mut();
            b[off..off + 4].copy_from_slice(&hdr.to_ne_bytes());
            b[off + 8..off + 8 + payload.len()].copy_from_slice(payload);
            pos + ((payload.len() as u64 + 8 + 7) & !7)
        }
    }

    fn drain(ring: &Ring, cons: u64, prod: u64) -> (Vec<Vec<u8>>, usize, u64) {
        let c = AtomicU64::new(cons);
        let p = AtomicU64::new(prod);
        let mut got = Vec::new();
        let n = drain_records(&c, &p, ring.bytes(), (SIZE - 1) as u64, &mut |r| {
            got.push(r.to_vec())
        });
        (got, n, c.load(Ordering::Relaxed))
    }

    #[test]
    fn drains_records_in_order_and_advances_consumer_by_aligned_size() {
        let mut ring = Ring::new();
        let p1 = ring.put(0, 0, b"abc"); // 8 + 3 -> 16
        let p2 = ring.put(p1, 0, b"0123456789"); // 8 + 10 -> 24
        assert_eq!((p1, p2), (16, 40));
        let (got, n, cons) = drain(&ring, 0, p2);
        assert_eq!(got, vec![b"abc".to_vec(), b"0123456789".to_vec()]);
        assert_eq!((n, cons), (2, 40));
    }

    #[test]
    fn nothing_pending_delivers_nothing() {
        let ring = Ring::new();
        assert_eq!(drain(&ring, 16, 16), (vec![], 0, 16));
        // Consumer ahead of producer is also treated as empty.
        assert_eq!(drain(&ring, 24, 16), (vec![], 0, 24));
    }

    #[test]
    fn busy_record_stops_draining_without_consuming_it() {
        let mut ring = Ring::new();
        let p1 = ring.put(0, 0, b"ok");
        let p2 = ring.put(p1, BPF_RINGBUF_BUSY_BIT, b"later");
        let p3 = ring.put(p2, 0, b"after");
        let (got, n, cons) = drain(&ring, 0, p3);
        assert_eq!(got, vec![b"ok".to_vec()]);
        assert_eq!((n, cons), (1, p1));
    }

    #[test]
    fn discarded_records_are_skipped_but_consumed() {
        let mut ring = Ring::new();
        let p1 = ring.put(0, BPF_RINGBUF_DISCARD_BIT, b"dropped!");
        let p2 = ring.put(p1, 0, b"kept");
        let (got, n, cons) = drain(&ring, 0, p2);
        assert_eq!(got, vec![b"kept".to_vec()]);
        assert_eq!((n, cons), (1, p2));
    }

    #[test]
    fn zero_length_record_is_delivered_and_takes_one_header() {
        let mut ring = Ring::new();
        let p = ring.put(0, 0, b"");
        assert_eq!(p, 8);
        let (got, n, cons) = drain(&ring, 0, p);
        assert_eq!((got, n, cons), (vec![Vec::new()], 1, 8));
    }

    #[test]
    fn positions_wrap_via_mask_and_double_mapped_tail_is_readable() {
        let mut ring = Ring::new();
        // Record starts at offset 56 (pos 120 & 63), payload spills into the mirrored region.
        let start = SIZE as u64 * 2 - 8;
        let end = ring.put(start, 0, b"wrapping-payload");
        // Mirror the spilled bytes into the head like the kernel's double mapping.
        let spill = (end & (SIZE as u64 - 1)) as usize;
        let tail: Vec<u8> = ring.bytes()[SIZE..SIZE + spill].to_vec();
        ring.bytes_mut()[..spill].copy_from_slice(&tail);
        let (got, n, cons) = drain(&ring, start, end);
        assert_eq!(got, vec![b"wrapping-payload".to_vec()]);
        assert_eq!((n, cons), (1, end));
    }

    #[test]
    fn record_overrunning_data_area_is_consumed_but_not_delivered() {
        let mut ring = Ring::new();
        // Claim a length that would run past the end of the data slice.
        let off = 56usize;
        ring.bytes_mut()[off..off + 4].copy_from_slice(&(SIZE as u32 * 2).to_ne_bytes());
        let (got, n, cons) = drain(&ring, off as u64, off as u64 + 8);
        assert!(got.is_empty());
        assert_eq!(n, 0);
        assert!(
            cons > off as u64 + 8,
            "consumer must still advance past the bad record"
        );
    }
}
