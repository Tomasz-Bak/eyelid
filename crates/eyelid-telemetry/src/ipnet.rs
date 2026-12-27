//! An address or address range (`192.0.2.1`, `10.64.0.0/10`, `fd00::/8`) for allowlists.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

/// An IPv4 or IPv6 network: `addr` with its host bits cleared, and the prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    /// Whether `ip` lies in this network. An IPv4 network never contains an IPv6 address
    /// (an IPv4-mapped one included) and the reverse.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                mask32(u32::from(ip), self.prefix) == u32::from(net)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                mask128(u128::from(ip), self.prefix) == u128::from(net)
            }
            _ => false,
        }
    }
}

fn mask32(v: u32, prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        v & (u32::MAX << (32 - u32::from(prefix)))
    }
}

fn mask128(v: u128, prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        v & (u128::MAX << (128 - u32::from(prefix)))
    }
}

impl FromStr for IpNet {
    type Err = String;

    /// `ADDR` (a single host) or `ADDR/PREFIX`. Host bits under the prefix must be zero, so a
    /// typo like `10.0.0.1/8` is an error rather than a silently wider network.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = addr
            .parse()
            .map_err(|_| format!("'{s}' is not an IP address or network"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => max,
            Some(p) => p
                .parse::<u8>()
                .ok()
                .filter(|p| *p <= max)
                .ok_or_else(|| format!("'{s}': prefix length must be 0-{max}"))?,
        };
        let net = IpNet { addr, prefix };
        let clean = match addr {
            IpAddr::V4(a) => mask32(u32::from(a), prefix) == u32::from(a),
            IpAddr::V6(a) => mask128(u128::from(a), prefix) == u128::from(a),
        };
        if !clean {
            return Err(format!("'{s}': host bits set below the /{prefix} prefix"));
        }
        Ok(net)
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let max = if self.addr.is_ipv4() { 32 } else { 128 };
        if self.prefix == max {
            write!(f, "{}", self.addr)
        } else {
            write!(f, "{}/{}", self.addr, self.prefix)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn hosts_and_ranges_match_their_members_only() {
        assert!(net("100.64.0.23").contains(ip("100.64.0.23")));
        assert!(!net("100.64.0.23").contains(ip("100.64.0.24")));
        assert!(net("100.64.0.0/10").contains(ip("100.127.255.255")));
        assert!(!net("100.64.0.0/10").contains(ip("100.128.0.0")));
        assert!(net("0.0.0.0/0").contains(ip("8.8.8.8")));
        assert!(net("fd00::/8").contains(ip("fdaa::1")));
        assert!(!net("fd00::/8").contains(ip("fe80::1")));
        // Families never mix.
        assert!(!net("0.0.0.0/0").contains(ip("::ffff:8.8.8.8")));
        assert!(!net("::/0").contains(ip("8.8.8.8")));
    }

    #[test]
    fn malformed_networks_are_errors() {
        for bad in [
            "",
            "dns",
            "1.2.3",
            "1.2.3.4/33",
            "1.2.3.4/x",
            "::1/129",
            "10.0.0.1/8",
            "fd00::1/8",
        ] {
            assert!(bad.parse::<IpNet>().is_err(), "{bad}");
        }
        assert_eq!(net("10.0.0.0/8").to_string(), "10.0.0.0/8");
        assert_eq!(net("10.0.0.1").to_string(), "10.0.0.1");
    }
}
