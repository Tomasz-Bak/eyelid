//! Detection ruleset evaluated by the tap processor, swappable at runtime.
//!
//! The ruleset is built by the daemon from `rules.toml` and its manifest; this module only
//! holds the configuration and the shared, hot-swappable handle.

use std::sync::{RwLock, RwLockReadGuard};

use eyelid_common::Severity;

use crate::manifest::Manifest;

/// Rule name of the manifest digest check, as it appears in alerts and `rules.toml`.
pub const RULE_HASH_MISMATCH: &str = "hash_mismatch";

/// Configuration of the `hash_mismatch` rule: an exec whose binary digest differs from the one
/// the manifest lists for its path.
#[derive(Debug, Clone)]
pub struct HashMismatchRule {
    /// Whether the rule is evaluated at all.
    pub enabled: bool,
    /// Severity of the alerts it raises.
    pub severity: Severity,
    /// Expected digests per path.
    pub manifest: Manifest,
}

impl Default for HashMismatchRule {
    fn default() -> Self {
        Self { enabled: false, severity: Severity::Critical, manifest: Manifest::default() }
    }
}

/// All detection rules. The default has every rule disabled.
#[derive(Debug, Clone, Default)]
pub struct Ruleset {
    /// The manifest digest check.
    pub hash_mismatch: HashMismatchRule,
}

impl Ruleset {
    /// Number of enabled rules.
    pub fn enabled_count(&self) -> usize {
        usize::from(self.hash_mismatch.enabled)
    }
}

/// Thread-safe holder of the active [`Ruleset`]: the tap thread reads it per exec while the
/// coordinator thread replaces it on `SIGHUP`.
#[derive(Debug, Default)]
pub struct Rules {
    inner: RwLock<Ruleset>,
}

impl Rules {
    /// Creates a handle holding `ruleset`.
    pub fn new(ruleset: Ruleset) -> Self {
        Self { inner: RwLock::new(ruleset) }
    }

    /// Atomically replaces the active ruleset.
    pub fn replace(&self, ruleset: Ruleset) {
        *self.inner.write().unwrap_or_else(|p| p.into_inner()) = ruleset;
    }

    /// Read access to the active ruleset.
    pub fn read(&self) -> RwLockReadGuard<'_, Ruleset> {
        self.inner.read().unwrap_or_else(|p| p.into_inner())
    }
}
