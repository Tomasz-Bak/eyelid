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

        let mut curr = &mut self.wildcard_root;
        for label in cleaned.rsplit('.') {
            curr = curr.children.entry(label.to_string()).or_default();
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

        if self.exact.contains(&norm) {
            return true;
        }

        let mut curr = &self.wildcard_root;
        for label in norm.split('.').rev() {
            let Some(next) = curr.children.get(label) else {
                return false;
            };
            curr = next;
            if curr.wildcard_blocked {
                return true;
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
            let content = strip_comment(trimmed);
            if content.is_empty() || content.starts_with("@@") {
                continue;
            }

            let tokens: Vec<&str> = content.split_whitespace().collect();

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

/// Drops everything from the first `#` or `!` and trims the rest.
fn strip_comment(s: &str) -> &str {
    s.find(['#', '!']).map_or(s, |idx| &s[..idx]).trim()
}

/// Cleans wildcard patterns into a normalized base domain.
fn clean_wildcard_pattern(pattern: &str) -> String {
    let p = strip_comment(pattern.trim());
    // Strip adblock modifiers ($third-party), then the `||` / `^` syntax.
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
    token.parse::<std::net::IpAddr>().is_ok()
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
