//! Detection rules evaluated on the DNS observer path, which bypasses the tap processor:
//! `dns_blocklist`, `dns_conflicting_response`, `dns_unlisted_resolver` and
//! `dns_resolver_change`, with the watch on the resolver files the last two share.

use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::Read;
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use eyelid_common::events::{dns_qtype_name, dns_rcode_name};
use eyelid_common::{Alert, DnsAction, DnsEvent};
use eyelid_dns::Conflict;

use crate::resolver_writers::{WriterQueue, WriterRecord};
use crate::rules::{
    Rules, RULE_DNS_BLOCKLIST, RULE_DNS_CONFLICTING_RESPONSE, RULE_DNS_RESOLVER_CHANGE,
    RULE_DNS_UNLISTED_RESOLVER,
};

/// A rule reports the same key at most once per this many nanoseconds.
const ALERT_DEDUP_NS: u64 = 600_000_000_000;
/// The dedup table is cleared when it reaches this many entries.
const MAX_RECENT_ALERTS: usize = 4096;
/// After the resolvers change, queries sent this long after the change may still go to the
/// previous ones (in flight while a VPN reconnects, cached by a long-running client).
pub const RESOLVER_CHANGE_GRACE_NS: u64 = 60_000_000_000;
/// A writer record older than this when its change is reported is not attributed to it.
const WRITER_WINDOW_NS: u64 = 10_000_000_000;
/// Most bytes read from one resolver file.
const MAX_RESOLV_CONF: u64 = 64 * 1024;

/// What a rule check produces for the log.
#[derive(Debug, Clone, PartialEq)]
pub enum DnsFinding {
    Alert(Alert),
    Notice(String),
}

/// Identity of a file's content as far as `stat` tells: device, inode, size, mtime.
type Stamp = (u64, u64, u64, i64, i64);

fn stamp(path: &Path) -> Option<Stamp> {
    let m = std::fs::metadata(path).ok()?;
    Some((m.dev(), m.ino(), m.size(), m.mtime(), m.mtime_nsec()))
}

/// The `nameserver` addresses of resolv.conf text (a scope suffix such as `%eth0` dropped).
pub fn parse_nameservers(text: &str) -> BTreeSet<IpAddr> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next()? == "nameserver").then_some(())?;
            let addr = words.next()?;
            addr.split('%').next()?.parse().ok()
        })
        .collect()
}

fn read_nameservers(path: &Path) -> BTreeSet<IpAddr> {
    let mut text = String::new();
    match File::open(path) {
        Ok(f) => {
            // A file that is not text lists nothing.
            let _ = f.take(MAX_RESOLV_CONF).read_to_string(&mut text);
        }
        Err(_) => return BTreeSet::new(),
    }
    parse_nameservers(&text)
}

fn join_addrs<'a>(addrs: impl IntoIterator<Item = &'a IpAddr>) -> String {
    let list: Vec<String> = addrs.into_iter().map(IpAddr::to_string).collect();
    if list.is_empty() {
        "none".to_string()
    } else {
        list.join(" ")
    }
}

fn join_paths(paths: &[PathBuf]) -> String {
    paths
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The resolvers the resolver files list, re-read whenever one of the files changes.
#[derive(Debug, Default)]
struct ResolverWatch {
    files: Vec<PathBuf>,
    stamps: Vec<Option<Stamp>>,
    loaded: bool,
    current: BTreeSet<IpAddr>,
    /// The resolvers before the last change and the time of the change (epoch ns).
    previous: Option<(BTreeSet<IpAddr>, u64)>,
}

/// What a [`ResolverWatch::refresh`] found.
enum Refresh {
    Unchanged,
    /// First read, or the files to watch were reconfigured.
    Loaded,
    Changed {
        old: BTreeSet<IpAddr>,
    },
}

impl ResolverWatch {
    fn refresh(&mut self, files: &[PathBuf], now_ns: u64) -> Refresh {
        let reconfigured = self.files != files;
        let stamps: Vec<Option<Stamp>> = files.iter().map(|p| stamp(p)).collect();
        if self.loaded && !reconfigured && stamps == self.stamps {
            return Refresh::Unchanged;
        }
        self.stamps = stamps;
        let new: BTreeSet<IpAddr> = files.iter().flat_map(|p| read_nameservers(p)).collect();
        if !self.loaded || reconfigured {
            self.files = files.to_vec();
            self.loaded = true;
            self.current = new;
            self.previous = None;
            return Refresh::Loaded;
        }
        if new == self.current {
            return Refresh::Unchanged;
        }
        let old = std::mem::replace(&mut self.current, new);
        // Two quick changes in a row (a VPN tearing down, then reconnecting) keep both
        // earlier sets acceptable for the grace period.
        let mut previous = old.clone();
        if let Some((p, at)) = &self.previous {
            if now_ns < at.saturating_add(RESOLVER_CHANGE_GRACE_NS) {
                previous.extend(p.iter().copied());
            }
        }
        self.previous = Some((previous, now_ns));
        Refresh::Changed { old }
    }

    /// Whether a query to `ip` sent at `at_ns` went to a listed resolver.
    fn listed(&self, ip: IpAddr, at_ns: u64) -> bool {
        self.current.contains(&ip)
            || self.previous.as_ref().is_some_and(|(p, changed)| {
                p.contains(&ip) && at_ns < changed.saturating_add(RESOLVER_CHANGE_GRACE_NS)
            })
    }
}

/// Evaluates DNS events against the active ruleset. Owned by the observer thread.
pub struct DnsRuleChecker {
    rules: Arc<Rules>,
    /// (rule, first key part, second key part) -> timestamp of the last alert.
    recent: HashMap<(&'static str, String, String), u64>,
    watch: ResolverWatch,
    /// Who wrote the resolver files, when a resolver tap runs.
    writers: Option<Arc<WriterQueue>>,
    /// The resolvers before a change waiting for its writer record.
    held: Option<BTreeSet<IpAddr>>,
}

impl DnsRuleChecker {
    pub fn new(rules: Arc<Rules>) -> Self {
        Self {
            rules,
            recent: HashMap::new(),
            watch: ResolverWatch::default(),
            writers: None,
            held: None,
        }
    }

    /// Attributes resolver changes to the writers `writers` delivers.
    pub fn with_writers(mut self, writers: Arc<WriterQueue>) -> Self {
        self.writers = Some(writers);
        self
    }

    /// Whether an alert of `rule` for `key` at `ts` is not a repeat; records it if so.
    fn fresh(&mut self, rule: &'static str, key: (String, String), ts: u64) -> bool {
        let key = (rule, key.0, key.1);
        if let Some(&last) = self.recent.get(&key) {
            if ts.saturating_sub(last) < ALERT_DEDUP_NS {
                return false;
            }
        }
        if self.recent.len() >= MAX_RECENT_ALERTS {
            self.recent.clear();
        }
        self.recent.insert(key, ts);
        true
    }

    /// Rules on one finished exchange: `dns_blocklist` and `dns_unlisted_resolver`. Only
    /// observed queries count: malformed datagrams and unsolicited responses (no query seen)
    /// never alert, and a late answer is not judged again (its query was). `now_ns` is the current time (epoch ns).
    pub fn check(&mut self, e: &DnsEvent, now_ns: u64, out: &mut Vec<DnsFinding>) {
        if e.action != DnsAction::Observed || e.unsolicited || e.late {
            return;
        }
        if let Some(alert) = self.blocklist(e) {
            out.push(DnsFinding::Alert(alert));
        }
        self.unlisted(e, now_ns, out);
    }

    /// Re-reads the resolver files when one changed (about once a second). A change seen
    /// before any writer record arrived is reported here, one tick later.
    pub fn tick(&mut self, now_ns: u64, out: &mut Vec<DnsFinding>) {
        if let Some(old) = self.held.take() {
            self.report_change(old, now_ns, out);
        }
        self.refresh_resolvers(now_ns, out);
    }

    /// `dns_conflicting_response` for two different responses to one exchange.
    pub fn conflict(&mut self, c: &Conflict, out: &mut Vec<DnsFinding>) {
        let severity = {
            let rs = self.rules.read();
            if !rs.dns_conflicting_response.enabled {
                return;
            }
            rs.dns_conflicting_response.severity
        };
        let qtype = dns_qtype_name(c.qtype);
        let key = (
            c.server.ip().to_string(),
            format!("{} {qtype}", c.domain.to_ascii_lowercase()),
        );
        if !self.fresh(RULE_DNS_CONFLICTING_RESPONSE, key, c.timestamp_ns) {
            return;
        }
        out.push(DnsFinding::Alert(Alert {
            timestamp_ns: c.timestamp_ns,
            rule: RULE_DNS_CONFLICTING_RESPONSE.to_string(),
            severity,
            pid: c.client_pid,
            comm: c.client_comm.clone(),
            summary: format!(
                "two different DNS responses for {} ({qtype}) from {}: one of them is forged",
                c.domain, c.server
            ),
            details: vec![
                ("domain".to_string(), c.domain.clone()),
                ("qtype".to_string(), qtype.to_string()),
                ("server".to_string(), c.server.to_string()),
                ("client".to_string(), c.client.to_string()),
                (
                    "first_rcode".to_string(),
                    dns_rcode_name(Some(c.first_rcode)).to_string(),
                ),
                ("first_answers".to_string(), join_addrs(&c.first_answers)),
                (
                    "second_rcode".to_string(),
                    dns_rcode_name(Some(c.second_rcode)).to_string(),
                ),
                ("second_answers".to_string(), join_addrs(&c.second_answers)),
            ],
        }));
    }

    /// Alert for a query to a blocklisted domain.
    fn blocklist(&mut self, e: &DnsEvent) -> Option<Alert> {
        let (severity, listed) = {
            let ruleset = self.rules.read();
            let rule = &ruleset.dns_blocklist;
            if !rule.enabled {
                return None;
            }
            (rule.severity, rule.blocklist.matches(&e.domain)?.to_owned())
        };
        let key = (
            e.client_pid
                .map_or_else(|| "-".to_string(), |p| p.to_string()),
            listed.clone(),
        );
        if !self.fresh(RULE_DNS_BLOCKLIST, key, e.timestamp_ns) {
            return None;
        }
        Some(Alert {
            timestamp_ns: e.timestamp_ns,
            rule: RULE_DNS_BLOCKLIST.to_string(),
            severity,
            pid: e.client_pid,
            comm: e.client_comm.clone(),
            summary: format!("DNS query for blocklisted domain {}", e.domain),
            details: vec![
                ("domain".to_string(), e.domain.clone()),
                ("listed".to_string(), listed),
                ("qtype".to_string(), e.qtype_name().to_string()),
                ("server".to_string(), e.server_addr.to_string()),
            ],
        })
    }

    /// `dns_unlisted_resolver`: the query went to a server neither listed nor allowed. A miss
    /// re-reads the resolver files first: a VPN writes them just before its first queries,
    /// which may beat the next tick.
    fn unlisted(&mut self, e: &DnsEvent, now_ns: u64, out: &mut Vec<DnsFinding>) {
        let ip = e.server_addr.ip();
        let severity = {
            let rs = self.rules.read();
            let rule = &rs.dns_unlisted_resolver;
            if !rule.enabled
                || (rule.ignore_loopback && ip.to_canonical().is_loopback())
                || rs.dns_resolvers.allowed(ip)
            {
                return;
            }
            rule.severity
        };
        if self.watch.listed(ip, e.timestamp_ns) {
            return;
        }
        self.refresh_resolvers(now_ns, out);
        // Nothing listed: there is no configured resolver to compare with.
        if self.watch.current.is_empty() || self.watch.listed(ip, e.timestamp_ns) {
            return;
        }
        let pid = e
            .client_pid
            .map_or_else(|| "-".to_string(), |p| p.to_string());
        if !self.fresh(
            RULE_DNS_UNLISTED_RESOLVER,
            (pid, ip.to_string()),
            e.timestamp_ns,
        ) {
            return;
        }
        out.push(DnsFinding::Alert(Alert {
            timestamp_ns: e.timestamp_ns,
            rule: RULE_DNS_UNLISTED_RESOLVER.to_string(),
            severity,
            pid: e.client_pid,
            comm: e.client_comm.clone(),
            summary: format!(
                "DNS query for {} to {}, which is not a configured resolver",
                e.domain, e.server_addr
            ),
            details: vec![
                ("domain".to_string(), e.domain.clone()),
                ("qtype".to_string(), e.qtype_name().to_string()),
                ("server".to_string(), e.server_addr.to_string()),
                ("client".to_string(), e.client_addr.to_string()),
                ("resolvers".to_string(), join_addrs(&self.watch.current)),
            ],
        }));
    }

    /// Re-reads the resolver files if one changed; records the first read as a notice and
    /// every change as a `dns_resolver_change` alert (held one tick for the writer, see
    /// [`Self::tick`]).
    fn refresh_resolvers(&mut self, now_ns: u64, out: &mut Vec<DnsFinding>) {
        let (files, change_enabled) = {
            let rs = self.rules.read();
            if !rs.dns_unlisted_resolver.enabled && !rs.dns_resolver_change.enabled {
                return;
            }
            (
                rs.dns_resolvers.resolv_conf.clone(),
                rs.dns_resolver_change.enabled,
            )
        };
        if self.watch.files != files {
            // Reconfigured: the held change belongs to the files being replaced.
            if let Some(old) = self.held.take() {
                self.report_change(old, now_ns, out);
            }
        }
        match self.watch.refresh(&files, now_ns) {
            Refresh::Unchanged => self.drop_stale_writers(),
            Refresh::Loaded => {
                self.drop_stale_writers();
                out.push(DnsFinding::Notice(format!(
                    "DNS resolvers: {} (from {})",
                    join_addrs(&self.watch.current),
                    join_paths(&files)
                )));
            }
            Refresh::Changed { old } => {
                if !change_enabled || self.held.is_some() {
                    // A second change while one is held is reported with it, from the first
                    // `old`.
                    return;
                }
                // The write can be reported after the stat change, and the exec record of a
                // short-lived writer after the write: wait one tick for both.
                if self
                    .writers
                    .as_ref()
                    .is_some_and(|w| w.active_at(now_ns) && !w.settled())
                {
                    self.held = Some(old);
                    return;
                }
                self.report_change(old, now_ns, out);
            }
        }
    }

    /// Discards writer records nothing is waiting for.
    fn drop_stale_writers(&self) {
        if self.held.is_none() {
            if let Some(w) = &self.writers {
                w.take();
            }
        }
    }

    /// The `dns_resolver_change` alert for the resolvers going from `old` to the current ones,
    /// attributed to the writer records since the last refresh.
    fn report_change(&mut self, old: BTreeSet<IpAddr>, now_ns: u64, out: &mut Vec<DnsFinding>) {
        let mut records: Vec<WriterRecord> = self
            .writers
            .as_ref()
            .map(|w| w.take())
            .unwrap_or_default()
            .into_iter()
            .filter(|r| now_ns.saturating_sub(r.timestamp_ns) <= WRITER_WINDOW_NS)
            .collect();
        if let Some(w) = &self.writers {
            w.complete(&mut records, now_ns);
        }
        let new = &self.watch.current;
        let (rule, added) = {
            let rs = self.rules.read();
            if !rs.dns_resolver_change.enabled {
                return;
            }
            let added: Vec<IpAddr> = new
                .difference(&old)
                .copied()
                .filter(|ip| !rs.dns_resolvers.allowed(*ip))
                .collect();
            (rs.dns_resolver_change.clone(), added)
        };
        // Judged only when the tap is trusted and executables can be resolved: otherwise a
        // missing writer or a missing executable says nothing.
        let checked = !rule.writers.is_empty()
            && self
                .writers
                .as_ref()
                .is_some_and(|w| w.active_at(now_ns) && w.exes_resolvable());
        let allowed = |r: &WriterRecord| {
            r.lineage.iter().any(|s| {
                s.exe
                    .as_deref()
                    .is_some_and(|exe| rule.writers.iter().any(|w| w == exe))
            })
        };
        // Every writer of the change must be allowed: one that is not is the finding.
        let writer_ok = checked.then(|| !records.is_empty() && records.iter().all(allowed));
        let mut severity = rule.allowed_severity;
        if !added.is_empty() {
            severity = severity.max(rule.severity);
        }
        if writer_ok == Some(false) {
            severity = severity.max(rule.writer_severity);
        }
        let writer = records
            .iter()
            .find(|r| checked && !allowed(r))
            .or(records.last());
        let describe = |r: &WriterRecord| {
            let exe = r.lineage.first().and_then(|s| s.exe.as_deref());
            format!(
                "{} (pid {}){}",
                r.comm.as_deref().unwrap_or("?"),
                r.pid,
                exe.map(|e| format!(" {e}")).unwrap_or_default()
            )
        };
        let mut details = vec![
            ("old".to_string(), join_addrs(&old)),
            ("new".to_string(), join_addrs(new)),
        ];
        if !added.is_empty() {
            details.push(("added".to_string(), join_addrs(&added)));
        }
        details.push(("files".to_string(), join_paths(&self.watch.files)));
        details.push((
            "writer".to_string(),
            writer.map_or_else(|| "unknown".to_string(), describe),
        ));
        if let Some(w) = writer {
            let chain: Vec<String> = w
                .lineage
                .iter()
                .map(|s| {
                    let name = s.exe.as_deref().or(s.comm.as_deref()).unwrap_or("?");
                    format!("{name}({})", s.pid)
                })
                .collect();
            details.push(("lineage".to_string(), chain.join(" <- ")));
        }
        details.push((
            "writer_allowed".to_string(),
            match writer_ok {
                Some(true) => "yes",
                Some(false) => "no",
                None => "unchecked",
            }
            .to_string(),
        ));
        out.push(DnsFinding::Alert(Alert {
            timestamp_ns: now_ns,
            rule: RULE_DNS_RESOLVER_CHANGE.to_string(),
            severity,
            pid: writer.map(|w| w.pid),
            comm: writer.and_then(|w| w.comm.clone()),
            summary: format!(
                "DNS resolvers changed: {} -> {} ({})",
                join_addrs(&old),
                join_addrs(new),
                writer.map_or_else(
                    || "writer unknown".to_string(),
                    |w| format!(
                        "written by {} (pid {})",
                        w.comm.as_deref().unwrap_or("?"),
                        w.pid
                    )
                )
            ),
            details,
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocklist::Blocklist;
    use crate::rules::Ruleset;
    use eyelid_common::{proto, Severity};

    fn rules(enabled: bool, list: &str) -> Arc<Rules> {
        let mut rs = Ruleset::default();
        rs.dns_blocklist.enabled = enabled;
        rs.dns_blocklist.severity = Severity::Critical;
        rs.dns_blocklist.blocklist = Blocklist::parse(list);
        Arc::new(Rules::new(rs))
    }

    fn event(domain: &str, pid: Option<u32>, ts: u64) -> DnsEvent {
        DnsEvent {
            client_addr: "10.0.0.2:5353".parse().unwrap(),
            server_addr: "1.1.1.1:53".parse().unwrap(),
            client_pid: pid,
            client_comm: pid.map(|_| "curl".to_string()),
            domain: domain.to_string(),
            qtype: proto::QTYPE_A,
            action: DnsAction::Observed,
            rcode: Some(0),
            latency_us: 10,
            timestamp_ns: ts,
            answers: vec![],
            truncated: false,
            unsolicited: false,
            late: false,
        }
    }

    #[test]
    fn alert_fields() {
        let mut c = DnsRuleChecker::new(rules(true, "example.com\n"));
        let a = c.blocklist(&event("Www.Example.com.", Some(7), 5)).unwrap();
        assert_eq!(a.duplicate_detail_key(), None);
        assert_eq!(a.rule, "dns_blocklist");
        assert_eq!(a.severity, Severity::Critical);
        assert_eq!(
            (a.pid, a.comm.as_deref(), a.timestamp_ns),
            (Some(7), Some("curl"), 5)
        );
        assert_eq!(
            a.summary,
            "DNS query for blocklisted domain Www.Example.com."
        );
        let d: Vec<(&str, &str)> = a
            .details
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            d,
            [
                ("domain", "Www.Example.com."),
                ("listed", "example.com"),
                ("qtype", "A"),
                ("server", "1.1.1.1:53")
            ]
        );
    }

    #[test]
    fn non_matches() {
        let mut c = DnsRuleChecker::new(rules(true, "example.com\n"));
        assert!(c.blocklist(&event("example.org", None, 1)).is_none());
    }

    #[test]
    fn unknown_client_has_no_pid() {
        let mut c = DnsRuleChecker::new(rules(true, "example.com"));
        let a = c.blocklist(&event("example.com", None, 1)).unwrap();
        assert_eq!((a.pid, a.comm), (None, None));
    }

    #[test]
    fn dedup_per_pid_and_entry_within_window() {
        let mut c = DnsRuleChecker::new(rules(true, "example.com\nother.net"));
        assert!(c
            .blocklist(&event("a.example.com", Some(1), 1_000))
            .is_some());
        // Same pid, same listed entry, different name: deduped.
        assert!(c
            .blocklist(&event("b.example.com", Some(1), 2_000))
            .is_none());
        // Other pid and other entry are separate keys.
        assert!(c
            .blocklist(&event("a.example.com", Some(2), 2_000))
            .is_some());
        assert!(c.blocklist(&event("other.net", Some(1), 2_000)).is_some());
        // Exactly at the window boundary it reports again.
        assert!(c
            .blocklist(&event("a.example.com", Some(1), 1_000 + ALERT_DEDUP_NS - 1))
            .is_none());
        assert!(c
            .blocklist(&event("a.example.com", Some(1), 1_000 + ALERT_DEDUP_NS))
            .is_some());
    }

    #[test]
    fn dedup_table_is_bounded() {
        let mut c = DnsRuleChecker::new(rules(true, "example.com"));
        for pid in 0..MAX_RECENT_ALERTS as u32 + 10 {
            assert!(c.blocklist(&event("example.com", Some(pid), 1)).is_some());
            assert!(c.recent.len() <= MAX_RECENT_ALERTS);
        }
    }

    #[test]
    fn disabled_rule_and_empty_list_never_alert() {
        let mut c = DnsRuleChecker::new(rules(false, "example.com"));
        assert!(c.blocklist(&event("example.com", Some(1), 1)).is_none());
        let mut c = DnsRuleChecker::new(rules(true, "# nothing\n\n"));
        assert!(c.blocklist(&event("example.com", Some(1), 1)).is_none());
    }

    #[test]
    fn malformed_unsolicited_and_late_never_alert() {
        let mut c = DnsRuleChecker::new(rules(true, "example.com"));
        let check = |c: &mut DnsRuleChecker, e: &DnsEvent| {
            let mut out = Vec::new();
            c.check(e, 1, &mut out);
            out
        };
        let mut e = event("example.com", Some(1), 1);
        e.action = DnsAction::Malformed;
        assert!(check(&mut c, &e).is_empty());
        let mut e = event("example.com", Some(1), 1);
        e.unsolicited = true;
        assert!(check(&mut c, &e).is_empty());
        let mut e = event("example.com", Some(1), 1);
        e.late = true;
        assert!(check(&mut c, &e).is_empty());
        assert_eq!(check(&mut c, &event("example.com", Some(1), 1)).len(), 1);
    }

    #[test]
    fn reload_is_picked_up() {
        let r = rules(true, "example.com");
        let mut c = DnsRuleChecker::new(Arc::clone(&r));
        assert!(c.blocklist(&event("example.com", Some(1), 1)).is_some());
        let mut rs = Ruleset::default();
        rs.dns_blocklist.enabled = true;
        rs.dns_blocklist.blocklist = Blocklist::parse("new.org");
        r.replace(rs);
        assert!(c.blocklist(&event("example.com", Some(2), 1)).is_none());
        assert!(c.blocklist(&event("new.org", Some(2), 1)).is_some());
    }
}

#[cfg(test)]
mod resolver_tests {
    use super::*;
    use crate::rules::Ruleset;
    use eyelid_common::{proto, Severity};
    use std::path::PathBuf;

    const SEC: u64 = 1_000_000_000;

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let d = std::env::temp_dir()
                .join(format!("eyelid-resolvers-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            Dir(d)
        }
        fn file(&self) -> PathBuf {
            self.0.join("resolv.conf")
        }
        /// Replaces the file the way resolvconf and VPN clients do: a new inode by rename.
        fn write(&self, text: &str) {
            let tmp = self.0.join("resolv.conf.new");
            std::fs::write(&tmp, text).unwrap();
            std::fs::rename(&tmp, self.file()).unwrap();
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn rules(dir: &Dir, allow: &[&str]) -> Arc<Rules> {
        let mut rs = Ruleset::default();
        rs.dns_unlisted_resolver.enabled = true;
        rs.dns_resolver_change.enabled = true;
        rs.dns_conflicting_response.enabled = true;
        rs.dns_resolvers.resolv_conf = vec![dir.file(), dir.0.join("absent.conf")];
        rs.dns_resolvers.allow = allow.iter().map(|a| a.parse().unwrap()).collect();
        Arc::new(Rules::new(rs))
    }

    fn query_to(server: &str, pid: u32, ts: u64) -> DnsEvent {
        DnsEvent {
            client_addr: "10.0.0.2:40000".parse().unwrap(),
            server_addr: format!("{server}:53").parse().unwrap(),
            client_pid: Some(pid),
            client_comm: Some("curl".into()),
            domain: "example.com".into(),
            qtype: proto::QTYPE_A,
            action: DnsAction::Observed,
            rcode: Some(0),
            latency_us: 10,
            timestamp_ns: ts,
            answers: vec![],
            truncated: false,
            unsolicited: false,
            late: false,
        }
    }

    fn alerts(out: &[DnsFinding]) -> Vec<&Alert> {
        out.iter()
            .filter_map(|f| match f {
                DnsFinding::Alert(a) => Some(a),
                DnsFinding::Notice(_) => None,
            })
            .collect()
    }

    fn notices(out: &[DnsFinding]) -> Vec<&str> {
        out.iter()
            .filter_map(|f| match f {
                DnsFinding::Notice(n) => Some(n.as_str()),
                DnsFinding::Alert(_) => None,
            })
            .collect()
    }

    fn check(c: &mut DnsRuleChecker, e: &DnsEvent, now: u64) -> Vec<DnsFinding> {
        let mut out = Vec::new();
        c.check(e, now, &mut out);
        out
    }

    fn tick(c: &mut DnsRuleChecker, now: u64) -> Vec<DnsFinding> {
        let mut out = Vec::new();
        c.tick(now, &mut out);
        out
    }

    #[test]
    fn nameservers_parse_with_comments_scopes_and_junk() {
        let got = parse_nameservers(
            "# generated\nnameserver 192.0.2.53\n  nameserver   fe80::1%eth0 \n; nameserver 9.9.9.9\nnameserver bogus\nsearch home\nnameserver\n",
        );
        let want: BTreeSet<IpAddr> = ["192.0.2.53", "fe80::1"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(got, want);
    }

    #[test]
    fn queries_to_listed_allowed_or_loopback_servers_pass_and_others_alert() {
        let dir = Dir::new("unlisted");
        dir.write("nameserver 192.0.2.53\n");
        let mut c = DnsRuleChecker::new(rules(&dir, &["192.168.1.0/24"]));
        let out = tick(&mut c, SEC);
        assert_eq!(
            notices(&out),
            [format!(
                "DNS resolvers: 192.0.2.53 (from {} {})",
                dir.file().display(),
                dir.0.join("absent.conf").display()
            )
            .as_str()]
        );
        assert!(check(&mut c, &query_to("192.0.2.53", 1, SEC), SEC).is_empty());
        assert!(check(&mut c, &query_to("192.168.1.1", 1, SEC), SEC).is_empty());
        assert!(check(&mut c, &query_to("127.0.0.1", 1, SEC), SEC).is_empty());

        let out = check(&mut c, &query_to("8.8.8.8", 7, 2 * SEC), 2 * SEC);
        let a = alerts(&out);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].rule, RULE_DNS_UNLISTED_RESOLVER);
        assert_eq!(a[0].severity, Severity::High);
        assert_eq!((a[0].pid, a[0].comm.as_deref()), (Some(7), Some("curl")));
        assert_eq!(a[0].detail("server"), Some("8.8.8.8:53"));
        assert_eq!(a[0].detail("resolvers"), Some("192.0.2.53"));
        // Once per process and server within the dedup window.
        assert!(check(&mut c, &query_to("8.8.8.8", 7, 3 * SEC), 3 * SEC).is_empty());
        assert_eq!(
            alerts(&check(&mut c, &query_to("8.8.8.8", 8, 3 * SEC), 3 * SEC)).len(),
            1
        );
        // Unsolicited responses and malformed datagrams are no queries.
        let mut e = query_to("9.9.9.9", 7, 4 * SEC);
        e.unsolicited = true;
        assert!(check(&mut c, &e, 4 * SEC).is_empty());
    }

    #[test]
    fn no_listed_resolver_means_nothing_to_compare_with() {
        let dir = Dir::new("empty");
        dir.write("# nothing here\n");
        let mut c = DnsRuleChecker::new(rules(&dir, &[]));
        tick(&mut c, SEC);
        assert!(alerts(&check(&mut c, &query_to("8.8.8.8", 1, SEC), SEC)).is_empty());
    }

    #[test]
    fn a_change_is_alerted_with_a_severity_by_what_it_adds_and_old_servers_get_a_grace() {
        let dir = Dir::new("change");
        dir.write("nameserver 192.168.1.1\n");
        let mut c = DnsRuleChecker::new(rules(&dir, &["192.0.2.0/24"]));
        tick(&mut c, SEC);

        // The VPN connects: an allowed resolver replaces the router. Every change is an alert,
        // low when nothing outside `allow` was added.
        dir.write("nameserver 192.0.2.53\n");
        let out = tick(&mut c, 10 * SEC);
        assert!(notices(&out).is_empty());
        let a = alerts(&out);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].rule, RULE_DNS_RESOLVER_CHANGE);
        assert_eq!(a[0].severity, Severity::Low);
        assert_eq!(
            a[0].summary,
            "DNS resolvers changed: 192.168.1.1 -> 192.0.2.53 (writer unknown)"
        );
        assert_eq!((a[0].pid, a[0].detail("added")), (None, None));
        assert_eq!(a[0].detail("writer_allowed"), Some("unchecked"));
        // A query to the router sent within the grace period is fine; one sent after is not.
        let soon = query_to("192.168.1.1", 1, 10 * SEC + RESOLVER_CHANGE_GRACE_NS - 1);
        assert!(check(&mut c, &soon, 80 * SEC).is_empty());
        let late = query_to("192.168.1.1", 2, 10 * SEC + RESOLVER_CHANGE_GRACE_NS);
        assert_eq!(alerts(&check(&mut c, &late, 80 * SEC)).len(), 1);

        // Something points the system at a resolver nobody allowed.
        dir.write("nameserver 192.0.2.53\nnameserver 203.0.113.53\n");
        let out = tick(&mut c, 100 * SEC);
        let a = alerts(&out);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].rule, RULE_DNS_RESOLVER_CHANGE);
        assert_eq!(a[0].severity, Severity::Medium);
        assert_eq!(a[0].detail("added"), Some("203.0.113.53"));
        assert_eq!(a[0].detail("old"), Some("192.0.2.53"));
        assert_eq!(a[0].detail("new"), Some("192.0.2.53 203.0.113.53"));
        // Nothing changed: nothing reported.
        assert!(tick(&mut c, 101 * SEC).is_empty());
    }

    #[test]
    fn a_query_to_a_new_resolver_before_the_tick_rereads_the_files_first() {
        let dir = Dir::new("race");
        dir.write("nameserver 192.168.1.1\n");
        let mut c = DnsRuleChecker::new(rules(&dir, &[]));
        tick(&mut c, SEC);
        // The VPN rewrites the file and queries its resolver at once, before the next tick.
        dir.write("nameserver 192.0.2.53\n");
        let out = check(&mut c, &query_to("192.0.2.53", 1, 2 * SEC), 2 * SEC);
        assert!(
            !alerts(&out)
                .iter()
                .any(|a| a.rule == RULE_DNS_UNLISTED_RESOLVER),
            "{out:?}"
        );
        // The change itself is still alerted.
        assert!(notices(&out).is_empty());
        assert_eq!(alerts(&out)[0].rule, RULE_DNS_RESOLVER_CHANGE);
    }

    fn step(pid: u32, comm: &str, exe: &str) -> crate::lineage::Step {
        crate::lineage::Step {
            pid,
            comm: Some(comm.into()),
            exe: Some(exe.into()),
        }
    }

    fn record(ts: u64, lineage: Vec<crate::lineage::Step>) -> WriterRecord {
        WriterRecord {
            timestamp_ns: ts,
            pid: lineage[0].pid,
            comm: lineage[0].comm.clone(),
            lineage,
            path: "/tmp/resolv.conf".into(),
        }
    }

    /// A checker whose resolver tap (`active`) delivers through the returned queue, with the
    /// resolvers already read.
    fn with_tap(dir: &Dir, writers: &[&str], active: bool) -> (DnsRuleChecker, Arc<WriterQueue>) {
        let (c, q, _) = with_tap_full(dir, writers, active, true, None);
        (c, q)
    }

    fn with_tap_full(
        dir: &Dir,
        writers: &[&str],
        active: bool,
        exes: bool,
        lineage: Option<Arc<crate::lineage::Lineage>>,
    ) -> (DnsRuleChecker, Arc<WriterQueue>, Arc<Rules>) {
        dir.write("nameserver 192.168.1.1\n");
        let mut rs = Ruleset::default();
        rs.dns_resolver_change.enabled = true;
        rs.dns_resolver_change.writers = writers.iter().map(|w| w.to_string()).collect();
        rs.dns_resolvers.resolv_conf = vec![dir.file()];
        rs.dns_resolvers.allow = vec!["192.0.2.0/24".parse().unwrap()];
        let rules = Arc::new(Rules::new(rs));
        let queue = Arc::new(WriterQueue::new(active, exes, lineage));
        let mut c = DnsRuleChecker::new(Arc::clone(&rules)).with_writers(Arc::clone(&queue));
        tick(&mut c, SEC);
        (c, queue, rules)
    }

    #[test]
    fn a_change_waits_one_tick_for_its_writer_and_is_then_attributed() {
        let dir = Dir::new("held");
        let (mut c, queue) = with_tap(&dir, &["/usr/bin/perl"], true);
        dir.write("nameserver 192.0.2.53\n");
        // Seen by stat before the tap reported the write: nothing yet.
        assert!(tick(&mut c, 2 * SEC).is_empty());
        queue.push(record(2 * SEC + 1, vec![step(7, "perl", "/usr/bin/perl")]));
        let out = tick(&mut c, 3 * SEC);
        let a = alerts(&out);
        assert_eq!(a.len(), 1, "{out:?}");
        assert_eq!((a[0].pid, a[0].comm.as_deref()), (Some(7), Some("perl")));
        assert_eq!(a[0].severity, Severity::Low);
        assert_eq!(a[0].detail("writer"), Some("perl (pid 7) /usr/bin/perl"));
        assert_eq!(a[0].detail("lineage"), Some("/usr/bin/perl(7)"));
        assert_eq!(a[0].detail("writer_allowed"), Some("yes"));
        assert_eq!(
            a[0].summary,
            "DNS resolvers changed: 192.168.1.1 -> 192.0.2.53 (written by perl (pid 7))"
        );
        // Reported once.
        assert!(tick(&mut c, 4 * SEC).is_empty());
    }

    #[test]
    fn a_writer_record_that_beat_the_stat_change_is_used_at_once() {
        let dir = Dir::new("early");
        let (mut c, queue) = with_tap(&dir, &["/usr/bin/perl"], true);
        queue.push(record(2 * SEC, vec![step(7, "perl", "/usr/bin/perl")]));
        dir.write("nameserver 192.0.2.53\n");
        assert_eq!(alerts(&tick(&mut c, 2 * SEC + 1)).len(), 1);
    }

    #[test]
    fn a_shell_started_by_an_allowed_writer_is_allowed() {
        let dir = Dir::new("ancestor");
        let (mut c, queue) = with_tap(&dir, &["/usr/bin/perl"], true);
        dir.write("nameserver 192.0.2.53\n");
        queue.push(record(
            2 * SEC,
            vec![
                step(21, "sh", "/bin/sh"),
                step(20, "perl", "/usr/bin/perl"),
                step(2, "tmux", "/usr/bin/tmux"),
            ],
        ));
        let a = alerts(&tick(&mut c, 2 * SEC))
            .into_iter()
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].severity, Severity::Low);
        assert_eq!(a[0].pid, Some(21));
        assert_eq!(a[0].detail("writer_allowed"), Some("yes"));
        assert_eq!(
            a[0].detail("lineage"),
            Some("/bin/sh(21) <- /usr/bin/perl(20) <- /usr/bin/tmux(2)")
        );

        // The same shell under another parent is not.
        dir.write("nameserver 192.168.1.1\n");
        queue.push(record(
            3 * SEC,
            vec![step(31, "sh", "/bin/sh"), step(30, "bash", "/bin/bash")],
        ));
        let a = alerts(&tick(&mut c, 3 * SEC))
            .into_iter()
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(a[0].severity, Severity::High);
        assert_eq!(a[0].detail("writer_allowed"), Some("no"));
    }

    #[test]
    fn one_disallowed_writer_among_allowed_ones_is_the_finding() {
        let dir = Dir::new("mixed");
        let (mut c, queue) = with_tap(&dir, &["/usr/bin/perl"], true);
        dir.write("nameserver 192.0.2.53\n");
        queue.push(record(2 * SEC, vec![step(7, "perl", "/usr/bin/perl")]));
        queue.push(record(2 * SEC + 1, vec![step(8, "sh", "/bin/sh")]));
        queue.push(record(2 * SEC + 2, vec![step(9, "perl", "/usr/bin/perl")]));
        let a = alerts(&tick(&mut c, 2 * SEC + 3))
            .into_iter()
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].severity, Severity::High);
        assert_eq!((a[0].pid, a[0].comm.as_deref()), (Some(8), Some("sh")));
        assert_eq!(a[0].detail("writer"), Some("sh (pid 8) /bin/sh"));
        assert_eq!(a[0].detail("writer_allowed"), Some("no"));
        assert!(
            a[0].summary.ends_with("(written by sh (pid 8))"),
            "{}",
            a[0].summary
        );
    }

    #[test]
    fn without_resolvable_executables_or_after_lost_events_the_writer_is_not_judged() {
        // No exe helper: lineages carry no executables, so nothing can match `writers`.
        let dir = Dir::new("noexe");
        let (mut c, q, _) = with_tap_full(&dir, &["/usr/bin/perl"], true, false, None);
        dir.write("nameserver 192.0.2.53\n");
        q.push(record(
            2 * SEC,
            vec![crate::lineage::Step {
                pid: 7,
                comm: Some("perl".into()),
                exe: None,
            }],
        ));
        let a = alerts(&tick(&mut c, 2 * SEC))
            .into_iter()
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!((a[0].severity, a[0].pid), (Severity::Low, Some(7)));
        assert_eq!(a[0].detail("writer_allowed"), Some("unchecked"));

        // The helper is lost later: the flag turns off at run time.
        let dir = Dir::new("lostexe");
        let (mut c, q) = with_tap(&dir, &["/usr/bin/perl"], true);
        q.set_exes_resolvable(false);
        dir.write("nameserver 192.0.2.53\n");
        assert!(tick(&mut c, 2 * SEC).is_empty());
        let a = alerts(&tick(&mut c, 3 * SEC))
            .into_iter()
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(a[0].severity, Severity::Low);
        assert_eq!(a[0].detail("writer_allowed"), Some("unchecked"));

        // The kernel queue overflowed: no record proves nothing until the distrust ends.
        let dir = Dir::new("overflow");
        let (mut c, q) = with_tap(&dir, &["/usr/bin/perl"], true);
        q.distrust_until(30 * SEC);
        dir.write("nameserver 192.0.2.53\n");
        let a = alerts(&tick(&mut c, 2 * SEC))
            .into_iter()
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(a[0].severity, Severity::Low);
        assert_eq!(a[0].detail("writer_allowed"), Some("unchecked"));
        dir.write("nameserver 192.168.1.1\n");
        assert!(tick(&mut c, 40 * SEC).is_empty());
        let a = alerts(&tick(&mut c, 41 * SEC))
            .into_iter()
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(a[0].detail("writer_allowed"), Some("no"));
    }

    #[test]
    fn an_unknown_lineage_step_is_completed_from_the_exec_table_one_tick_later() {
        let dir = Dir::new("complete");
        let table = Arc::new(crate::lineage::Lineage::new(16));
        let (mut c, q, _) = with_tap_full(
            &dir,
            &["/usr/bin/perl"],
            true,
            true,
            Some(Arc::clone(&table)),
        );
        dir.write("nameserver 192.0.2.53\n");
        // The write is reported before the exec record of its (exited) writer arrives.
        q.push(WriterRecord {
            timestamp_ns: 2 * SEC,
            pid: 31,
            comm: None,
            lineage: vec![crate::lineage::Step {
                pid: 31,
                comm: None,
                exe: None,
            }],
            path: "/tmp/resolv.conf".into(),
        });
        assert!(tick(&mut c, 2 * SEC).is_empty(), "held for the exec record");
        table.record_exec(
            31,
            crate::lineage::ProcInfo {
                comm: "sh".into(),
                ppid: 30,
                exe: Some("/bin/sh".into()),
                started_ns: None,
            },
            2 * SEC,
        );
        table.record_exec(
            30,
            crate::lineage::ProcInfo {
                comm: "perl".into(),
                ppid: 1,
                exe: Some("/usr/bin/perl".into()),
                started_ns: None,
            },
            2 * SEC,
        );
        let a = alerts(&tick(&mut c, 3 * SEC))
            .into_iter()
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(a.len(), 1);
        assert_eq!(
            (a[0].severity, a[0].comm.as_deref()),
            (Severity::Low, Some("sh"))
        );
        assert_eq!(
            a[0].detail("lineage"),
            Some("/bin/sh(31) <- /usr/bin/perl(30)")
        );
        assert_eq!(a[0].detail("writer_allowed"), Some("yes"));
    }

    #[test]
    fn reconfiguring_the_files_reports_the_change_that_was_held() {
        let dir = Dir::new("reconf");
        let (mut c, _q, rules) = with_tap_full(&dir, &[], true, true, None);
        dir.write("nameserver 192.0.2.53\n");
        assert!(tick(&mut c, 2 * SEC).is_empty());
        let mut rs = rules.read().clone();
        rs.dns_resolvers.resolv_conf = vec![dir.0.join("other.conf")];
        rs.dns_unlisted_resolver.enabled = true;
        rules.replace(rs);
        // A query judged before the next tick re-reads the (now different) files: the held
        // change is reported first, from the files it was seen in.
        let out = check(&mut c, &query_to("203.0.113.9", 3, 3 * SEC), 3 * SEC);
        let a: Vec<_> = alerts(&out)
            .into_iter()
            .filter(|a| a.rule == RULE_DNS_RESOLVER_CHANGE)
            .collect();
        assert_eq!(a.len(), 1, "{out:?}");
        assert_eq!(a[0].detail("new"), Some("192.0.2.53"));
        assert_eq!(a[0].detail("files"), Some(dir.file().to_str().unwrap()));
        assert_eq!(notices(&out).len(), 1, "{out:?}");
        // Nothing is left held for the next tick.
        assert!(alerts(&tick(&mut c, 4 * SEC)).is_empty());
    }

    #[test]
    fn no_writer_record_with_writers_set_is_the_writer_severity() {
        let dir = Dir::new("unknown");
        let (mut c, _queue) = with_tap(&dir, &["/usr/bin/perl"], true);
        dir.write("nameserver 192.0.2.53\n");
        assert!(tick(&mut c, 2 * SEC).is_empty());
        let out = tick(&mut c, 3 * SEC);
        let a = alerts(&out);
        assert_eq!(a.len(), 1);
        assert_eq!((a[0].severity, a[0].pid), (Severity::High, None));
        assert_eq!(a[0].detail("writer"), Some("unknown"));
        assert_eq!(a[0].detail("lineage"), None);
        assert_eq!(a[0].detail("writer_allowed"), Some("no"));
    }

    #[test]
    fn without_a_tap_or_writers_the_writer_is_not_judged() {
        let dir = Dir::new("noscore");
        // Tap not running: no hold, no writer severity.
        let (mut c, _q) = with_tap(&dir, &["/usr/bin/perl"], false);
        dir.write("nameserver 192.0.2.53\n");
        let a = alerts(&tick(&mut c, 2 * SEC))
            .into_iter()
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].severity, Severity::Low);
        assert_eq!(a[0].detail("writer_allowed"), Some("unchecked"));

        // Tap running, `writers` empty: a disallowed-looking writer is only attribution.
        let dir = Dir::new("nowriters");
        let (mut c, q) = with_tap(&dir, &[], true);
        dir.write("nameserver 192.0.2.53\n");
        q.push(record(2 * SEC, vec![step(5, "sh", "/bin/sh")]));
        let a = alerts(&tick(&mut c, 2 * SEC))
            .into_iter()
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!((a[0].severity, a[0].pid), (Severity::Low, Some(5)));
        assert_eq!(a[0].detail("writer_allowed"), Some("unchecked"));
    }

    #[test]
    fn severity_is_the_highest_of_added_server_and_writer() {
        let dir = Dir::new("max");
        let (mut c, q) = with_tap(&dir, &["/usr/bin/perl"], true);
        // An unallowed server written by an allowed writer: the server's severity.
        dir.write("nameserver 203.0.113.53\n");
        q.push(record(2 * SEC, vec![step(7, "perl", "/usr/bin/perl")]));
        let a = alerts(&tick(&mut c, 2 * SEC))
            .into_iter()
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(a[0].severity, Severity::Medium);
        assert_eq!(a[0].detail("added"), Some("203.0.113.53"));
        // By another writer: the writer's.
        dir.write("nameserver 203.0.113.54\n");
        q.push(record(3 * SEC, vec![step(8, "sh", "/bin/sh")]));
        let a = alerts(&tick(&mut c, 3 * SEC))
            .into_iter()
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(a[0].severity, Severity::High);
    }

    #[test]
    fn a_stale_writer_record_is_not_blamed_for_a_later_change() {
        let dir = Dir::new("stale");
        let (mut c, q) = with_tap(&dir, &["/usr/bin/perl"], true);
        // Written (and unchanged in content) long before the change.
        q.push(record(2 * SEC, vec![step(7, "perl", "/usr/bin/perl")]));
        tick(&mut c, 3 * SEC);
        dir.write("nameserver 192.0.2.53\n");
        assert!(tick(&mut c, 60 * SEC).is_empty());
        let a = alerts(&tick(&mut c, 61 * SEC))
            .into_iter()
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!((a[0].pid, a[0].severity), (None, Severity::High));
    }

    #[test]
    fn conflicting_responses_alert_once_per_question_and_server() {
        let dir = Dir::new("conflict");
        let mut c = DnsRuleChecker::new(rules(&dir, &[]));
        let conflict = Conflict {
            client: "10.0.0.2:40000".parse().unwrap(),
            server: "192.0.2.53:53".parse().unwrap(),
            client_pid: Some(4),
            client_comm: Some("firefox".into()),
            domain: "Bank.Test".into(),
            qtype: proto::QTYPE_A,
            first_rcode: 0,
            first_answers: vec!["1.2.3.4".parse().unwrap()],
            second_rcode: 3,
            second_answers: vec![],
            timestamp_ns: 5 * SEC,
        };
        let mut out = Vec::new();
        c.conflict(&conflict, &mut out);
        let a = alerts(&out);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].rule, RULE_DNS_CONFLICTING_RESPONSE);
        assert_eq!(a[0].severity, Severity::Critical);
        assert_eq!((a[0].pid, a[0].timestamp_ns), (Some(4), 5 * SEC));
        let d = |k| a[0].detail(k).unwrap().to_string();
        assert_eq!(
            [
                d("first_rcode"),
                d("first_answers"),
                d("second_rcode"),
                d("second_answers")
            ],
            ["NOERROR", "1.2.3.4", "NXDOMAIN", "none"]
        );
        let mut again = Vec::new();
        c.conflict(
            &Conflict {
                domain: "bank.test".into(),
                ..conflict.clone()
            },
            &mut again,
        );
        assert!(again.is_empty(), "same question and server, deduplicated");

        // Disabled: nothing.
        let mut rs = Ruleset::default();
        rs.dns_conflicting_response.enabled = false;
        let mut c = DnsRuleChecker::new(Arc::new(Rules::new(rs)));
        let mut out = Vec::new();
        c.conflict(&conflict, &mut out);
        assert!(out.is_empty());
    }
}
