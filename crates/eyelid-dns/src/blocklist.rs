//! In-memory domain filtering engine supporting exact and wildcard subdomain matching.
//!
//! Provides fast $O(1)$ exact domain matching via `HashSet` and $O(K)$ wildcard
//! subdomain matching using a reverse-label suffix trie, where $K$ is the label count.

use std::collections::{HashMap, HashSet};

/// Internal node of the reverse-label suffix trie.
#[derive(Default, Debug, Clone, PartialEq, Eq)]
struct TrieNode {
    children: HashMap<String, TrieNode>,
    /// When true, any domain ending with this label sequence (the domain itself and all subdomains) is blocked.
    wildcard_blocked: bool,
}

/// In-memory domain blocklist engine.
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct Blocklist {
    /// Exact domain matches (lowercase, trimmed, without trailing dot).
    exact: HashSet<String>,
    /// Reverse-label trie root for wildcard / subdomain matching.
    wildcard_root: TrieNode,
    /// Total number of distinct domain rules loaded.
    total_rules: usize,
}

impl Blocklist {
    /// Creates an empty `Blocklist`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the total number of rules currently loaded.
    pub fn len(&self) -> usize {
        self.total_rules
    }

    /// Returns true if the blocklist contains zero rules.
    pub fn is_empty(&self) -> bool {
        self.total_rules == 0
    }

    /// Clears all exact and wildcard rules from the blocklist.
    pub fn clear(&mut self) {
        self.exact.clear();
        self.wildcard_root = TrieNode::default();
        self.total_rules = 0;
    }

    /// Inserts an exact domain into the blocklist.
    ///
    /// If the domain contains wildcard patterns (`*`, `||`, etc.), it is
    /// automatically forwarded to [`insert_wildcard`](Self::insert_wildcard).
    pub fn insert_domain(&mut self, domain: &str) {
        let trimmed = domain.trim();
        if trimmed.starts_with("*.")
            || trimmed.starts_with("||")
            || trimmed.starts_with('.')
            || trimmed.contains('*')
        {
            self.insert_wildcard(trimmed);
            return;
        }

        let norm = normalize_domain(trimmed);
        if !norm.is_empty() && self.exact.insert(norm) {
            self.total_rules += 1;
        }
    }

    /// Inserts a wildcard subdomain rule into the blocklist.
    ///
    /// Supports:
    /// - Standard wildcard: `*.example.com` (blocks `example.com` and all subdomains)
    /// - Direct domain as wildcard: `example.com` (blocks `example.com` and all subdomains)
    /// - Adblock-style: `||example.com^` (blocks `example.com` and all subdomains)
    pub fn insert_wildcard(&mut self, wildcard_pattern: &str) {
        let cleaned = clean_wildcard_pattern(wildcard_pattern);
        if cleaned.is_empty() {
            return;
        }

        let labels: Vec<&str> = cleaned.split('.').collect();
        let mut curr = &mut self.wildcard_root;

        for label in labels.iter().rev() {
            curr = curr.children.entry((*label).to_string()).or_default();
        }

        if !curr.wildcard_blocked {
            curr.wildcard_blocked = true;
            self.total_rules += 1;
        }

        // Also add to exact set for immediate O(1) hit on base domain
        self.exact.insert(cleaned);
    }

    /// Evaluates whether a domain matches any exact or wildcard block rule.
    ///
    /// Lookup order:
    /// 1. Exact match in `HashSet` ($O(1)$)
    /// 2. Reverse-label traversal in suffix trie ($O(K)$ where $K$ is label count)
    pub fn is_blocked(&self, domain: &str) -> bool {
        let norm = normalize_domain(domain);
        if norm.is_empty() {
            return false;
        }

        // 1. Fast exact check
        if self.exact.contains(&norm) {
            return true;
        }

        // 2. Wildcard reverse-label trie check
        let mut curr = &self.wildcard_root;
        for label in norm.split('.').rev() {
            if let Some(next) = curr.children.get(label) {
                curr = next;
                if curr.wildcard_blocked {
                    return true;
                }
            } else {
                return false;
            }
        }

        curr.wildcard_blocked
    }

    /// Ingests domain rules from hosts file format or plain domain lists.
    ///
    /// Supported formats:
    /// - Standard `/etc/hosts`: `0.0.0.0 bad.com` or `127.0.0.1 tracker1.com tracker2.com`
    /// - Plain domain per line: `malware.org`
    /// - Wildcards: `*.adservice.google.com`
    /// - Adblock rules: `||telemetry.corp^`
    /// - Comments: Lines starting with `#` or `!`, or inline comments
    ///
    /// Returns the number of rules successfully parsed and added.
    pub fn load_from_hosts_or_list(&mut self, data: &str) -> usize {
        let mut count = 0;

        for line in data.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
                continue;
            }

            // Strip inline comments starting with '#' or '!'
            let content = if let Some(idx) = trimmed.find(['#', '!']) {
                &trimmed[..idx]
            } else {
                trimmed
            };
            let content = content.trim();
            if content.is_empty() || content.starts_with("@@") {
                continue;
            }

            let tokens: Vec<&str> = content.split_whitespace().collect();
            if tokens.is_empty() {
                continue;
            }

            // Check if first token is an IP address (/etc/hosts format)
            if tokens.len() >= 2 && is_hosts_ip(tokens[0]) {
                for &token in &tokens[1..] {
                    let domain = token.trim_end_matches('.');
                    if is_loopback_domain(domain) || domain.is_empty() {
                        continue;
                    }
                    self.insert_domain(domain);
                    count += 1;
                }
            } else {
                // Single rule per line
                self.insert_domain(tokens[0]);
                count += 1;
            }
        }

        count
    }
}

/// Normalizes a domain name: lowercase, trims whitespace, strips trailing dot.
fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Cleans wildcard patterns into a normalized base domain.
fn clean_wildcard_pattern(pattern: &str) -> String {
    let p = pattern.trim();
    // Strip comments
    let p = if let Some(idx) = p.find(['#', '!']) {
        p[..idx].trim()
    } else {
        p
    };
    // Strip adblock syntax
    // Strip adblock modifiers ($third-party) first
    let p = p.split('$').next().unwrap_or(p);
    let p = p.strip_prefix("||").unwrap_or(p);
    let p = p.strip_suffix('^').unwrap_or(p);
    // Strip wildcard symbols
    let p = p.strip_prefix("*.").unwrap_or(p);
    let p = p.strip_prefix('*').unwrap_or(p);
    let p = p.strip_prefix('.').unwrap_or(p);
    normalize_domain(p)
}

/// Checks if a token looks like an IP address in hosts files (0.0.0.0, 127.0.0.1, ::1, etc.).
fn is_hosts_ip(token: &str) -> bool {
    token == "0.0.0.0"
        || token == "127.0.0.1"
        || token == "::1"
        || token == "::"
        || token.parse::<std::net::IpAddr>().is_ok()
}

/// Checks if a domain is a localhost/loopback name that should not be blocked from hosts files.
fn is_loopback_domain(domain: &str) -> bool {
    let lower = domain.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "localhost"
            | "localhost.localdomain"
            | "local"
            | "broadcasthost"
            | "ip6-localhost"
            | "ip6-loopback"
            | "ip6-localnet"
            | "ip6-mcastprefix"
            | "ip6-allnodes"
            | "ip6-allrouters"
            | "ip6-allhosts"
            | "0.0.0.0"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_exact_domain_blocking() {
        let mut blocklist = Blocklist::new();
        blocklist.insert_domain("evil.com");
        blocklist.insert_domain("tracker.net");

        assert!(blocklist.is_blocked("evil.com"));
        assert!(blocklist.is_blocked("EVIL.COM"));
        assert!(blocklist.is_blocked("evil.com."));
        assert!(blocklist.is_blocked("tracker.net"));

        // Exact rules do not block subdomains
        assert!(!blocklist.is_blocked("sub.evil.com"));
        assert!(!blocklist.is_blocked("notevil.com"));
        assert!(!blocklist.is_blocked("evil.com.org"));
        assert!(!blocklist.is_blocked("google.com"));
    }

    #[test]
    fn test_wildcard_subdomain_blocking() {
        let mut blocklist = Blocklist::new();
        blocklist.insert_wildcard("*.google.com");
        blocklist.insert_wildcard("||facebook.com^");

        // Base domain matches
        assert!(blocklist.is_blocked("google.com"));
        assert!(blocklist.is_blocked("facebook.com"));

        // Direct subdomains match
        assert!(blocklist.is_blocked("adservice.google.com"));
        assert!(blocklist.is_blocked("analytics.google.com"));
        assert!(blocklist.is_blocked("graph.facebook.com"));

        // Deep subdomains match
        assert!(blocklist.is_blocked("deep.nested.sub.google.com"));
        assert!(blocklist.is_blocked("pixel.ads.graph.facebook.com"));

        // Case insensitivity
        assert!(blocklist.is_blocked("AdService.GOOGLE.com"));

        // Unrelated domains do not match
        assert!(!blocklist.is_blocked("notgoogle.com"));
        assert!(!blocklist.is_blocked("google.com.cn"));
        assert!(!blocklist.is_blocked("fakefacebook.com"));
    }

    #[test]
    fn test_load_from_hosts_format() {
        let hosts_data = r#"
# Standard loopback mapping
127.0.0.1 localhost
::1 localhost ip6-localhost ip6-loopback

# Ad and tracker entries
0.0.0.0 adservice.google.com tracking.ads.com
127.0.0.1 malware.badsite.ru # inline comment
::1 telemetry.evil.org ! exclamation comment

# Plain list entries
adclick.g.doubleclick.net
*.badnetwork.io
||analytics.tracker.co^$third-party
"#;

        let mut blocklist = Blocklist::new();
        let loaded = blocklist.load_from_hosts_or_list(hosts_data);
        assert_eq!(loaded, 7);

        // Localhost should NOT be blocked
        assert!(!blocklist.is_blocked("localhost"));
        assert!(!blocklist.is_blocked("ip6-localhost"));

        // Blocked domains
        assert!(blocklist.is_blocked("adservice.google.com"));
        assert!(blocklist.is_blocked("tracking.ads.com"));
        assert!(blocklist.is_blocked("malware.badsite.ru"));
        assert!(blocklist.is_blocked("telemetry.evil.org"));
        assert!(blocklist.is_blocked("adclick.g.doubleclick.net"));

        // Wildcard entries
        assert!(blocklist.is_blocked("badnetwork.io"));
        assert!(blocklist.is_blocked("sub.badnetwork.io"));
        assert!(blocklist.is_blocked("analytics.tracker.co"));
        assert!(blocklist.is_blocked("sub.analytics.tracker.co"));
    }

    #[test]
    fn test_clear_and_empty() {
        let mut blocklist = Blocklist::new();
        assert!(blocklist.is_empty());
        assert_eq!(blocklist.len(), 0);

        blocklist.insert_domain("test.com");
        assert!(!blocklist.is_empty());
        assert_eq!(blocklist.len(), 1);

        blocklist.clear();
        assert!(blocklist.is_empty());
        assert_eq!(blocklist.len(), 0);
        assert!(!blocklist.is_blocked("test.com"));
    }

    #[test]
    fn test_exception_rules_ignored() {
        let mut bl = Blocklist::new();
        let count = bl.load_from_hosts_or_list("@@||good.com^\nbad.com\n");
        assert_eq!(count, 1);
        assert!(!bl.is_blocked("good.com"));
        assert!(bl.is_blocked("bad.com"));
    }

    #[test]
    fn test_duplicate_insert_counted_once() {
        let mut blocklist = Blocklist::new();
        assert_eq!(blocklist.len(), 0);

        blocklist.insert_domain("evil.com");
        assert_eq!(blocklist.len(), 1);

        blocklist.insert_domain("evil.com");
        assert_eq!(blocklist.len(), 1);
        assert!(blocklist.is_blocked("evil.com"));
    }

    #[test]
    fn test_hosts_line_with_custom_ip_blocks() {
        let mut blocklist = Blocklist::new();
        let count = blocklist.load_from_hosts_or_list("10.0.0.1 bad.network\n");
        assert_eq!(count, 1);
        assert!(blocklist.is_blocked("bad.network"));
    }

    #[test]
    fn test_insert_domain_leading_dot() {
        let mut bl = Blocklist::new();
        bl.insert_domain(".blocked.org");
        assert!(bl.is_blocked("blocked.org"));
        assert!(bl.is_blocked("sub.blocked.org"));
    }

    #[test]
    fn test_insert_wildcard_increments_len() {
        let mut bl = Blocklist::new();
        assert_eq!(bl.len(), 0);
        bl.insert_wildcard("*.adtracker.com");
        assert_eq!(bl.len(), 1);
        bl.insert_wildcard("*.telemetry.io");
        assert_eq!(bl.len(), 2);
    }

    #[test]
    fn test_load_from_hosts_multi_token_non_ip() {
        let mut bl = Blocklist::new();
        let count = bl.load_from_hosts_or_list("notanip.com second.org\n");
        assert_eq!(count, 1);
        assert!(bl.is_blocked("notanip.com"));
        assert!(!bl.is_blocked("second.org"));
    }
}
