//! Telemetry processing, BLAKE3 executable hasher, and socket state tracking.
//!
//! This crate provides:
//! - [`Blake3Hasher`]: Inode-cached cryptographic executable binary hasher avoiding redundant disk reads.
//! - [`SocketTable`]: Thread-safe concurrent socket table tracking active sockets and implementing [`eyelid_dns::PidResolver`].
//! - [`DomainCache`]: Bounded IP-to-domain mapping cache populated from DNS responses.
//! - [`Whitelist`]: Cryptographic trusted binary whitelist for suppressing high-frequency trusted utilities.

pub mod hasher;
pub mod domain_cache;
pub mod encrypted_dns;
pub mod processor;
pub mod helper;
pub mod socket_table;
pub mod whitelist;

#[cfg(test)]
pub(crate) mod test_support;

pub use hasher::{Blake3Hasher, DEFAULT_HASH_CACHE_CAPACITY};
pub use domain_cache::{DomainCache, DEFAULT_DOMAIN_CACHE_CAPACITY};
pub use processor::TapProcessor;
pub use socket_table::{SocketEntry, SocketTable};
pub use whitelist::Whitelist;

/// Reads and trims the process comm name from `/proc/{pid}/comm`, returning `None` if absent or empty.
pub(crate) fn read_proc_comm(pid: u32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|c| c.trim().to_string())
        .filter(|c| !c.is_empty())
}
