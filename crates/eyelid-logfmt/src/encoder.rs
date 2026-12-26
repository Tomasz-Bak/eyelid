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
        if let Body::Alert(a) = body {
            debug_assert!(
                encoded_duplicate_key(a).is_none(),
                "alert rule '{}' emits duplicate detail key '{}'",
                a.rule,
                encoded_duplicate_key(a).unwrap_or_default()
            );
        }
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

/// The first detail key that repeats once the encoder has kept only the first
/// `ALERT_MAX_DETAILS` entries and cut each key to `ALERT_MAX_KEY` bytes.
fn encoded_duplicate_key(a: &eyelid_common::Alert) -> Option<&str> {
    let details = &a.details[..a.details.len().min(eyelid_common::alert::ALERT_MAX_DETAILS)];
    let key = |k: &'_ str| {
        let mut n = k.len().min(eyelid_common::alert::ALERT_MAX_KEY);
        while !k.is_char_boundary(n) {
            n -= 1;
        }
        n
    };
    details.iter().enumerate().find_map(|(i, (k, _))| {
        let k = &k[..key(k)];
        details[..i]
            .iter()
            .any(|(p, _)| &p[..key(p)] == k)
            .then_some(k)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use eyelid_common::alert::ALERT_MAX_KEY;
    use eyelid_common::{Alert, Severity};

    fn alert_of(keys: &[String]) -> Alert {
        Alert {
            timestamp_ns: 1,
            rule: "r".into(),
            severity: Severity::Low,
            pid: None,
            comm: None,
            summary: "s".into(),
            details: keys.iter().map(|k| (k.clone(), "v".into())).collect(),
        }
    }

    fn alert(keys: &[String]) -> Body {
        Body::Alert(alert_of(keys))
    }

    fn start() -> Body {
        Body::SegmentStart(crate::body::SegmentStart {
            timestamp_ns: 0,
            segment: 0,
            prev: None,
            prev_unreadable: false,
        })
    }

    #[test]
    fn distinct_keys_have_no_duplicate() {
        let long = "k".repeat(ALERT_MAX_KEY);
        let a = alert_of(&["a".into(), "a#2".into(), long]);
        assert_eq!(encoded_duplicate_key(&a), None);
    }

    #[test]
    fn duplicate_is_found_after_truncation() {
        let base = "k".repeat(ALERT_MAX_KEY);
        let a = alert_of(&[format!("{base}1"), format!("{base}2")]);
        assert_eq!(encoded_duplicate_key(&a), Some(base.as_str()));
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "duplicate detail key 'dup'")]
    fn repeated_key_panics() {
        let mut e = FrameEncoder::new(None);
        e.encode(&start());
        e.encode(&alert(&["dup".into(), "x".into(), "dup".into()]));
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "duplicate detail key")]
    fn keys_equal_after_truncation_panic() {
        let base = "k".repeat(ALERT_MAX_KEY);
        let mut e = FrameEncoder::new(None);
        e.encode(&start());
        e.encode(&alert(&[format!("{base}1"), format!("{base}2")]));
    }
}
