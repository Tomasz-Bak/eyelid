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
    use std::sync::atomic::Ordering;

    #[test]
    fn test_drain_delivers_records_and_advances_consumer() {
        let mut buf = vec![0u64; 16];
        let bytes: &mut [u8] = unsafe {
            std::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut u8, 128)
        };
        // Record A at offset 0: len 4
        bytes[0..4].copy_from_slice(&4u32.to_le_bytes());
        bytes[4..8].copy_from_slice(&0u32.to_le_bytes()); // pad
        bytes[8..12].copy_from_slice(&[1, 2, 3, 4]); // payload

        // Record C at offset 16: len 8
        bytes[16..20].copy_from_slice(&8u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&0u32.to_le_bytes()); // pad
        bytes[24..32].copy_from_slice(&[9u8; 8]); // payload

        let cons = AtomicU64::new(0);
        let prod = AtomicU64::new(32);
        let data: &[u8] = unsafe {
            std::slice::from_raw_parts(buf.as_ptr() as *const u8, 128)
        };
        let mut delivered = Vec::new();
        let n = drain_records(&cons, &prod, data, 63, &mut |rec| {
            delivered.push(rec.to_vec());
        });
        assert_eq!(n, 2);
        assert_eq!(delivered, vec![vec![1, 2, 3, 4], vec![9u8; 8]]);
        assert_eq!(cons.load(Ordering::SeqCst), 32);
    }

    #[test]
    fn test_drain_skips_discarded() {
        let mut buf = vec![0u64; 16];
        let bytes: &mut [u8] = unsafe {
            std::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut u8, 128)
        };
        // Record A at offset 0: len 4
        bytes[0..4].copy_from_slice(&4u32.to_le_bytes());
        bytes[4..8].copy_from_slice(&0u32.to_le_bytes());
        bytes[8..12].copy_from_slice(&[1, 2, 3, 4]);

        // Record B at offset 16: len 4 | (1 << 30) (DISCARD)
        let b_hdr = 4u32 | (1 << 30);
        bytes[16..20].copy_from_slice(&b_hdr.to_le_bytes());
        bytes[20..24].copy_from_slice(&0u32.to_le_bytes());
        bytes[24..28].copy_from_slice(&[5, 6, 7, 8]);

        // Record C at offset 32: len 4
        bytes[32..36].copy_from_slice(&4u32.to_le_bytes());
        bytes[36..40].copy_from_slice(&0u32.to_le_bytes());
        bytes[40..44].copy_from_slice(&[9, 10, 11, 12]);

        let cons = AtomicU64::new(0);
        let prod = AtomicU64::new(48);
        let data: &[u8] = unsafe {
            std::slice::from_raw_parts(buf.as_ptr() as *const u8, 128)
        };
        let mut delivered = Vec::new();
        let n = drain_records(&cons, &prod, data, 63, &mut |rec| {
            delivered.push(rec.to_vec());
        });
        assert_eq!(n, 2);
        assert_eq!(delivered, vec![vec![1, 2, 3, 4], vec![9, 10, 11, 12]]);
        assert_eq!(cons.load(Ordering::SeqCst), 48);
    }

    #[test]
    fn test_drain_stops_at_busy() {
        let mut buf = vec![0u64; 16];
        let bytes: &mut [u8] = unsafe {
            std::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut u8, 128)
        };
        // Record A at offset 0: len 8
        bytes[0..4].copy_from_slice(&8u32.to_le_bytes());
        bytes[4..8].copy_from_slice(&0u32.to_le_bytes());
        bytes[8..16].copy_from_slice(&[1u8; 8]);

        // Record B at offset 16: len 8 | (1 << 31) (BUSY)
        let b_hdr = 8u32 | (1 << 31);
        bytes[16..20].copy_from_slice(&b_hdr.to_le_bytes());
        bytes[20..24].copy_from_slice(&0u32.to_le_bytes());
        bytes[24..32].copy_from_slice(&[2u8; 8]);

        let cons = AtomicU64::new(0);
        let prod = AtomicU64::new(32);
        let data: &[u8] = unsafe {
            std::slice::from_raw_parts(buf.as_ptr() as *const u8, 128)
        };
        let mut delivered = Vec::new();
        let n = drain_records(&cons, &prod, data, 63, &mut |rec| {
            delivered.push(rec.to_vec());
        });
        assert_eq!(n, 1);
        assert_eq!(delivered, vec![vec![1u8; 8]]);
        assert_eq!(cons.load(Ordering::SeqCst), 16);
    }

    #[test]
    fn test_drain_skips_record_overrunning_buffer() {
        let mut buf = vec![0u64; 16];
        let bytes: &mut [u8] = unsafe {
            std::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut u8, 128)
        };
        // Record with length 130 in a 128-byte buffer -> start = 8, end = 138 > data.len() (128)
        bytes[0..4].copy_from_slice(&130u32.to_le_bytes());
        bytes[4..8].copy_from_slice(&0u32.to_le_bytes());

        let cons = AtomicU64::new(0);
        let prod = AtomicU64::new(144);
        let data: &[u8] = unsafe {
            std::slice::from_raw_parts(buf.as_ptr() as *const u8, 128)
        };
        let mut called = false;
        let n = drain_records(&cons, &prod, data, 63, &mut |_| {
            called = true;
        });
        assert_eq!(n, 0);
        assert!(!called);
        // (130 + 8 + 7) & !7 = 144
        assert_eq!(cons.load(Ordering::SeqCst), 144);
    }

    #[test]
    fn test_drain_rounds_consumer_to_8_bytes() {
        let mut buf = vec![0u64; 16];
        let bytes: &mut [u8] = unsafe {
            std::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut u8, 128)
        };
        // Record with 3-byte payload
        bytes[0..4].copy_from_slice(&3u32.to_le_bytes());
        bytes[4..8].copy_from_slice(&0u32.to_le_bytes());
        bytes[8..11].copy_from_slice(&[1, 2, 3]);

        let cons = AtomicU64::new(0);
        let prod = AtomicU64::new(16);
        let data: &[u8] = unsafe {
            std::slice::from_raw_parts(buf.as_ptr() as *const u8, 128)
        };
        let mut delivered = Vec::new();
        let n = drain_records(&cons, &prod, data, 63, &mut |rec| {
            delivered.push(rec.to_vec());
        });
        assert_eq!(n, 1);
        assert_eq!(delivered, vec![vec![1, 2, 3]]);
        // (3 + 8 + 7) & !7 = 16
        assert_eq!(cons.load(Ordering::SeqCst), 16);
    }
}
