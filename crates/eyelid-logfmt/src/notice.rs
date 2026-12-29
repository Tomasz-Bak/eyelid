//! Notice categories and the operator's severity policy for them (`[notices]` in eyelid.toml).

use std::fmt;

use eyelid_common::Severity;

/// What a daemon notice is about; the stable names appear in the log, in notifications and in
/// the `[notices]` configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NoticeCategory {
    /// Tap loading and event loss (pinned taps discarded, eBPF ring buffer full).
    Taps,
    /// The exe helper was lost.
    ExeHelper,
    /// Log keeper, rotation and output guard.
    Log,
    /// Log sealing disabled or the seal key not saved.
    Seal,
    /// Device event monitoring, buffer overflow.
    Devices,
    /// Hardware baseline fingerprint announcements.
    HardwareBaseline,
    /// Manifest fingerprint announcements.
    Manifest,
    /// Rules disabled at start or a failed reload, resolver writer watch unavailable or degraded.
    Rules,
    /// Passive DNS observer: kernel drops, suppressed malformed datagrams.
    DnsObserver,
    /// Resolver announcements.
    DnsResolvers,
    /// A container seen executing files no manifest covers (first sighting per container).
    Containers,
    /// Frames written before categories existed, and notices without a more specific one.
    General,
}

impl NoticeCategory {
    /// Every category, in documentation order.
    pub const ALL: [NoticeCategory; 12] = [
        Self::Taps,
        Self::ExeHelper,
        Self::Log,
        Self::Seal,
        Self::Devices,
        Self::HardwareBaseline,
        Self::Manifest,
        Self::Rules,
        Self::DnsObserver,
        Self::DnsResolvers,
        Self::Containers,
        Self::General,
    ];

    /// Stable snake_case name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Taps => "taps",
            Self::ExeHelper => "exe_helper",
            Self::Log => "log",
            Self::Seal => "seal",
            Self::Devices => "devices",
            Self::HardwareBaseline => "hardware_baseline",
            Self::Manifest => "manifest",
            Self::Rules => "rules",
            Self::DnsObserver => "dns_observer",
            Self::DnsResolvers => "dns_resolvers",
            Self::Containers => "containers",
            Self::General => "general",
        }
    }

    /// The category named `name`.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == name)
    }

    /// Severity without operator configuration: routine announcements low, degraded modes
    /// high, the rest medium.
    pub const fn default_severity(self) -> Severity {
        match self {
            Self::HardwareBaseline | Self::Manifest | Self::DnsResolvers | Self::Containers => {
                Severity::Low
            }
            Self::Taps | Self::ExeHelper | Self::Log | Self::Seal | Self::Devices => Severity::High,
            Self::Rules | Self::DnsObserver | Self::General => Severity::Medium,
        }
    }

    const fn index(self) -> usize {
        self as usize
    }
}

impl fmt::Display for NoticeCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Severity assigned to each notice category: per-category settings, else the configured
/// default, else the category's built-in severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NoticePolicy {
    default: Option<Severity>,
    categories: [Option<Severity>; NoticeCategory::ALL.len()],
}

impl NoticePolicy {
    /// Severity of every category that has no setting of its own, replacing the built-ins.
    pub fn set_default(&mut self, severity: Severity) {
        self.default = Some(severity);
    }

    /// Severity of one category.
    pub fn set(&mut self, category: NoticeCategory, severity: Severity) {
        self.categories[category.index()] = Some(severity);
    }

    /// Severity a notice of `category` is written with.
    pub fn severity(&self, category: NoticeCategory) -> Severity {
        self.categories[category.index()]
            .or(self.default)
            .unwrap_or_else(|| category.default_severity())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip() {
        for c in NoticeCategory::ALL {
            assert_eq!(NoticeCategory::parse(c.as_str()), Some(c));
            assert!(c.as_str().len() <= 32);
        }
        assert_eq!(NoticeCategory::parse("Taps"), None);
    }

    #[test]
    fn policy_precedence() {
        let mut p = NoticePolicy::default();
        assert_eq!(p.severity(NoticeCategory::Manifest), Severity::Low);
        assert_eq!(p.severity(NoticeCategory::Seal), Severity::High);
        assert_eq!(p.severity(NoticeCategory::Rules), Severity::Medium);
        assert_eq!(p.severity(NoticeCategory::Containers), Severity::Low);
        p.set_default(Severity::Critical);
        assert_eq!(p.severity(NoticeCategory::Manifest), Severity::Critical);
        p.set(NoticeCategory::Manifest, Severity::Low);
        assert_eq!(p.severity(NoticeCategory::Manifest), Severity::Low);
        assert_eq!(p.severity(NoticeCategory::Seal), Severity::Critical);
    }
}
