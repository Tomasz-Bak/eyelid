//! Always-on hash chain over frames (plan section 4.1). Pure bytes.

/// `derive_key` context of the chain hash.
pub const CHAIN_CONTEXT: &str = "eyelid-logfmt v1 chain";

/// Truncated BLAKE3 chain state; also the per-frame link stored on disk.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ChainState(pub [u8; 16]);

impl ChainState {
    /// The state before any frame (no `prev_link`).
    pub const ZERO: ChainState = ChainState([0; 16]);

    /// Link of the next frame: `derive_key(prev ‖ header ‖ payload)[..16]`.
    pub fn next(&self, header: &[u8], payload: &[u8]) -> ChainState {
        let mut h = blake3::Hasher::new_derive_key(CHAIN_CONTEXT);
        h.update(&self.0);
        h.update(header);
        h.update(payload);
        let out = h.finalize();
        let mut link = [0u8; 16];
        link.copy_from_slice(&out.as_bytes()[..16]);
        ChainState(link)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_is_deterministic_and_depends_on_every_input() {
        let a = ChainState::ZERO.next(b"hdr", b"payload");
        assert_eq!(a, ChainState::ZERO.next(b"hdr", b"payload"));
        assert_ne!(a, ChainState::ZERO);
        assert_ne!(a, ChainState::ZERO.next(b"hdR", b"payload"));
        assert_ne!(a, ChainState::ZERO.next(b"hdr", b"payloaD"));
        assert_ne!(a, ChainState([1; 16]).next(b"hdr", b"payload"));
    }

    #[test]
    fn golden_link_vector() {
        // Computed once from the v1 implementation (BLAKE3 derive_key over prev ‖ header ‖
        // payload, first 16 bytes); a change here breaks verification of every existing log.
        let got = ChainState([7; 16]).next(b"HEADER", b"BODY");
        let hex: String = got.0.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "149bc0db7a1f0ffe31d499c3cec7bd89");
    }
}
