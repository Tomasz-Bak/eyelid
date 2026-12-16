//! Frame encoder (plan section 5.2). Pure: produces the bytes of one frame per call.

use crate::body::{encode_payload, has_seal_trailer, Body};
use crate::chain::ChainState;
use crate::frame::{
    encode_header, encode_seal_trailer, Header, SealTrailer, HEADER_LEN, SEALED_TRAILER_LEN,
    SEAL_MAC_LEN, UNSEALED_TRAILER_LEN,
};
use crate::seal::SealKey;

/// Builds frames: `header ‖ payload ‖ link`, maintaining seq and the chain state.
pub struct FrameEncoder {
    /// Seq of the last frame written.
    seq: u64,
    /// Chain state after the last frame (its link).
    state: ChainState,
    key: Option<SealKey>,
    buf: Vec<u8>,
    started: bool,
}

impl FrameEncoder {
    /// An encoder that seals with `key` when given. The first body must be a `SegmentStart`.
    pub fn new(key: Option<SealKey>) -> Self {
        Self {
            seq: 0,
            state: ChainState::ZERO,
            key,
            buf: Vec::with_capacity(4096),
            started: false,
        }
    }

    /// Bytes of exactly one frame, valid until the next call. A `SegmentStart` resets seq to 0
    /// and sets the chain state to its prev link (zeros without one); `Heartbeat`, `Shutdown`
    /// and `SegmentEnd` get a seal trailer, sealed with the current key epoch when a key is set.
    pub fn encode(&mut self, body: &Body) -> &[u8] {
        let kind = body.kind();
        let seq = if let Body::SegmentStart(s) = body {
            self.started = true;
            self.state = ChainState(s.prev.as_ref().map_or([0; 16], |p| p.link));
            0
        } else {
            debug_assert!(self.started, "frame encoded before SegmentStart");
            self.seq.wrapping_add(1)
        };

        self.buf.clear();
        encode_header(
            &Header {
                kind,
                len: 0,
                ts: body.timestamp_ns(),
                seq,
            },
            &mut self.buf,
        );
        encode_payload(body, &mut self.buf);

        if has_seal_trailer(kind) {
            let plain = self.buf.len() - HEADER_LEN;
            match &self.key {
                Some(key) => {
                    let len = (plain + SEALED_TRAILER_LEN) as u32;
                    self.buf[4..8].copy_from_slice(&len.to_le_bytes());
                    let mut header = [0u8; HEADER_LEN];
                    header.copy_from_slice(&self.buf[..HEADER_LEN]);
                    // Epoch is part of the MACed range; the MAC itself is not.
                    encode_seal_trailer(
                        &SealTrailer::Sealed {
                            epoch: key.epoch(),
                            mac: [0; SEAL_MAC_LEN],
                        },
                        &mut self.buf,
                    );
                    let mac_at = self.buf.len() - SEAL_MAC_LEN;
                    let mac = key.mac(&self.state, &header, &self.buf[HEADER_LEN..mac_at]);
                    self.buf[mac_at..].copy_from_slice(&mac);
                }
                None => {
                    let len = (plain + UNSEALED_TRAILER_LEN) as u32;
                    self.buf[4..8].copy_from_slice(&len.to_le_bytes());
                    encode_seal_trailer(&SealTrailer::Unsealed, &mut self.buf);
                }
            }
        } else {
            let len = (self.buf.len() - HEADER_LEN) as u32;
            self.buf[4..8].copy_from_slice(&len.to_le_bytes());
        }

        let link = self
            .state
            .next(&self.buf[..HEADER_LEN], &self.buf[HEADER_LEN..]);
        self.buf.extend_from_slice(&link.0);
        self.state = link;
        self.seq = seq;
        &self.buf
    }

    /// Epoch of the sealing key, `None` without one.
    pub fn key_epoch(&self) -> Option<u64> {
        self.key.as_ref().map(SealKey::epoch)
    }

    /// Ratchets the key forward to `epoch` (no-op when not above the current one) and returns
    /// it; `None` without a key.
    pub fn ratchet_to(&mut self, epoch: u64) -> Option<&SealKey> {
        let key = self.key.as_mut()?;
        key.ratchet_to(epoch);
        Some(&*key)
    }

    /// Last link and last seq written, for the next segment's `prev`.
    pub fn state(&self) -> ([u8; 16], u64) {
        (self.state.0, self.seq)
    }
}
