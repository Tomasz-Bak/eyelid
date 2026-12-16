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
    fn matches_reference_derive_key() {
        let mut input = Vec::new();
        input.extend_from_slice(&[7u8; 16]);
        input.extend_from_slice(b"HEADER");
        input.extend_from_slice(b"BODY");
        let full = blake3::derive_key(CHAIN_CONTEXT, &input);
        let got = ChainState([7; 16]).next(b"HEADER", b"BODY");
        assert_eq!(&got.0[..], &full[..16]);
    }
}
