//! Telemetry processing, BLAKE3 executable hasher, and socket state tracking.
//!
//! This crate provides:
//! - [`Blake3Hasher`]: Inode-cached cryptographic executable binary hasher avoiding redundant disk reads.
//! - [`SocketTable`]: Thread-safe concurrent socket table tracking active sockets and implementing [`eyelid_dns::PidResolver`].
//! - [`DomainCache`]: Bounded IP-to-domain mapping cache populated from DNS responses.
//! - [`Whitelist`]: Cryptographic trusted binary whitelist for suppressing high-frequency trusted utilities.

pub mod blocklist;
mod checksum;
pub mod dns_rules;
pub mod domain_cache;
pub mod encrypted_dns;
pub mod hasher;
pub mod helper;
pub mod image_manifest;
pub mod ipnet;
pub mod lineage;
pub mod manifest;
pub mod processor;
pub mod resolver_writers;
pub mod rules;
pub mod socket_table;
pub mod whitelist;

pub use blocklist::Blocklist;
pub use dns_rules::{DnsFinding, DnsRuleChecker};
pub use domain_cache::{DomainCache, DEFAULT_DOMAIN_CACHE_CAPACITY};
pub use hasher::{Blake3Hasher, DEFAULT_HASH_CACHE_CAPACITY};
pub use ipnet::IpNet;
pub use manifest::{
    install_basis, install_basis_version, Annotation, Manifest, ManifestChange, ManifestDoc,
    Tombstone, EYELID_DAEMON_PATH, EYELID_INSTALL_PATHS, INSTALL_BASIS_PREFIX,
};
pub use processor::TapProcessor;
pub use rules::{HashMismatchRule, Rules, Ruleset, RULE_HASH_MISMATCH};
pub use socket_table::{SocketEntry, SocketTable};
pub use whitelist::Whitelist;

/// Reads and trims the process comm name from `/proc/{pid}/comm`, returning `None` if absent or empty.
pub(crate) fn read_proc_comm(pid: u32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|c| c.trim().to_string())
        .filter(|c| !c.is_empty())
}
