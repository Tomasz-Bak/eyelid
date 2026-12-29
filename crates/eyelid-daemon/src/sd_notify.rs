//! systemd service notification (`sd_notify`) and watchdog support, without libsystemd.
//!
//! Messages are single datagrams to the socket named by `$NOTIFY_SOCKET` (a filesystem path, or
//! `@name` for an abstract socket). Without the variable every call is a no-op, and a send that
//! fails is ignored: supervision must never take the daemon down.

use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Connection to the service manager's notification socket.
#[derive(Debug, Default)]
pub struct Notifier {
    socket: Option<UnixDatagram>,
}

impl Notifier {
    /// Connects to `$NOTIFY_SOCKET`; inert when unset or unusable.
    pub fn from_env() -> Self {
        Self::connect(std::env::var("NOTIFY_SOCKET").ok().as_deref())
    }

    /// Connects to the raw `NOTIFY_SOCKET` value; inert when absent, empty or unreachable.
    pub fn connect(value: Option<&str>) -> Self {
        Self {
            socket: value.filter(|v| !v.is_empty()).and_then(open),
        }
    }

    /// True when notifications go somewhere.
    pub fn is_active(&self) -> bool {
        self.socket.is_some()
    }

    fn send(&self, message: &str) {
        if let Some(socket) = &self.socket {
            let _ = socket.send(message.as_bytes());
        }
    }

    /// The daemon is up; `status` is shown by `systemctl status`.
    pub fn ready(&self, status: &str) {
        self.send(&format!("READY=1\nSTATUS={status}"));
    }

    /// A configuration reload begins; follow with [`Notifier::ready`].
    pub fn reloading(&self) {
        self.send(&format!("RELOADING=1\nMONOTONIC_USEC={}", monotonic_usec()));
    }

    /// Shutdown has begun.
    pub fn stopping(&self) {
        self.send("STOPPING=1");
    }

    /// Watchdog keep-alive.
    pub fn watchdog(&self) {
        self.send("WATCHDOG=1");
    }
}

fn open(value: &str) -> Option<UnixDatagram> {
    let socket = UnixDatagram::unbound().ok()?;
    match value.strip_prefix('@') {
        Some(name) => socket
            .connect_addr(&SocketAddr::from_abstract_name(name.as_bytes()).ok()?)
            .ok()?,
        None => socket.connect(value).ok()?,
    }
    Some(socket)
}

/// `CLOCK_MONOTONIC` in microseconds.
fn monotonic_usec() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid out-pointer.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000 + ts.tv_nsec as u64 / 1_000
}

/// Decides when a watchdog keep-alive is sent: about every half timeout, and only if every
/// worker's liveness counter advanced since the previous keep-alive.
#[derive(Debug)]
pub struct Watchdog {
    period: Duration,
    last_ping: Instant,
    seen: Vec<u64>,
}

impl Watchdog {
    /// From `$WATCHDOG_USEC` / `$WATCHDOG_PID`; `None` when the watchdog is not enabled for us.
    pub fn from_env(now: Instant, workers: usize) -> Option<Self> {
        Self::from_values(
            std::env::var("WATCHDOG_USEC").ok().as_deref(),
            std::env::var("WATCHDOG_PID").ok().as_deref(),
            std::process::id(),
            now,
            workers,
        )
    }

    /// Watchdog enabled by a positive numeric `usec` whose `pid` (when given) is `own_pid`.
    pub fn from_values(
        usec: Option<&str>,
        pid: Option<&str>,
        own_pid: u32,
        now: Instant,
        workers: usize,
    ) -> Option<Self> {
        let usec: u64 = usec?.trim().parse().ok().filter(|&u| u > 0)?;
        if let Some(pid) = pid {
            if pid.trim().parse::<u32>().ok()? != own_pid {
                return None;
            }
        }
        Some(Self {
            period: Duration::from_micros(usec / 2),
            last_ping: now,
            seen: vec![0; workers],
        })
    }

    /// Whether to send a keep-alive now, given every worker's current counter. A stalled worker
    /// withholds it (checked again on the next call) so the manager restarts the service.
    pub fn due(&mut self, now: Instant, counters: &[u64]) -> bool {
        debug_assert_eq!(counters.len(), self.seen.len());
        if now.duration_since(self.last_ping) < self.period {
            return false;
        }
        if counters
            .iter()
            .zip(&self.seen)
            .any(|(cur, seen)| cur == seen)
        {
            return false;
        }
        self.seen.copy_from_slice(counters);
        self.last_ping = now;
        true
    }

    /// Reads the counters and sends the keep-alive when [`Watchdog::due`].
    pub fn poll(&mut self, now: Instant, counters: &[Arc<AtomicU64>], notifier: &Notifier) {
        let current: Vec<u64> = counters.iter().map(|c| c.load(Ordering::Relaxed)).collect();
        if self.due(now, &current) {
            notifier.watchdog();
        }
    }
}

/// The liveness counters of the workers that actually started, in order: only those take part
/// in the watchdog, a worker that never ran would stall every ping.
pub fn started(workers: impl IntoIterator<Item = (bool, Arc<AtomicU64>)>) -> Vec<Arc<AtomicU64>> {
    workers
        .into_iter()
        .filter_map(|(running, counter)| running.then_some(counter))
        .collect()
}

/// `STATUS=` text naming the active taps and whether the log is sealed.
pub fn status_line(bpf: bool, dns: bool, sealed: bool) -> String {
    let taps: Vec<&str> = [(bpf, "bpf"), (dns, "dns")]
        .iter()
        .filter(|t| t.0)
        .map(|t| t.1)
        .collect();
    let taps = if taps.is_empty() {
        "none".to_owned()
    } else {
        taps.join("+")
    };
    format!(
        "taps: {taps}; sealing: {}",
        if sealed { "on" } else { "off" }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recv(sock: &UnixDatagram) -> String {
        let mut buf = [0u8; 256];
        let n = sock.recv(&mut buf).unwrap();
        String::from_utf8(buf[..n].to_vec()).unwrap()
    }

    fn bound_in_tempdir() -> (std::path::PathBuf, UnixDatagram) {
        let dir = std::env::temp_dir().join(format!(
            "eyelid-sdn-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("notify.sock");
        let _ = std::fs::remove_file(&path);
        let sock = UnixDatagram::bind(&path).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        (path, sock)
    }

    #[test]
    fn datagrams_over_filesystem_socket() {
        let (path, sock) = bound_in_tempdir();
        let n = Notifier::connect(path.to_str());
        assert!(n.is_active());
        n.ready("taps: bpf; sealing: off");
        assert_eq!(recv(&sock), "READY=1\nSTATUS=taps: bpf; sealing: off");
        n.reloading();
        let msg = recv(&sock);
        let (head, usec) = msg.split_once('\n').unwrap();
        assert_eq!(head, "RELOADING=1");
        let usec = usec.strip_prefix("MONOTONIC_USEC=").unwrap();
        assert!(usec.parse::<u64>().unwrap() > 0);
        n.stopping();
        assert_eq!(recv(&sock), "STOPPING=1");
        n.watchdog();
        assert_eq!(recv(&sock), "WATCHDOG=1");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn datagrams_over_abstract_socket() {
        let name = format!("eyelid-sdn-test-{}", std::process::id());
        let sock =
            UnixDatagram::bind_addr(&SocketAddr::from_abstract_name(name.as_bytes()).unwrap())
                .unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let n = Notifier::connect(Some(&format!("@{name}")));
        assert!(n.is_active());
        n.stopping();
        assert_eq!(recv(&sock), "STOPPING=1");
    }

    #[test]
    fn missing_or_dead_socket_is_inert() {
        for value in [None, Some(""), Some("/nonexistent/eyelid/notify.sock")] {
            let n = Notifier::connect(value);
            assert!(!n.is_active());
            n.ready("x");
            n.reloading();
            n.stopping();
            n.watchdog();
        }
    }

    #[test]
    fn watchdog_enablement() {
        let now = Instant::now();
        let make = |usec, pid| Watchdog::from_values(usec, pid, 42, now, 2);
        assert!(make(None, None).is_none());
        assert!(make(Some("0"), None).is_none());
        assert!(make(Some("junk"), None).is_none());
        assert!(make(Some("30000000"), Some("43")).is_none());
        assert!(make(Some("30000000"), Some("junk")).is_none());
        assert_eq!(
            make(Some("30000000"), None).unwrap().period,
            Duration::from_secs(15)
        );
        assert!(make(Some("30000000"), Some("42")).is_some());
    }

    #[test]
    fn watchdog_withholds_for_stalled_worker() {
        let t0 = Instant::now();
        let mut wd = Watchdog::from_values(Some("30000000"), None, 1, t0, 2).unwrap();
        // Not yet half an interval.
        assert!(!wd.due(t0 + Duration::from_secs(14), &[5, 5]));
        // Due, but the second worker did not move.
        assert!(!wd.due(t0 + Duration::from_secs(15), &[6, 0]));
        // Both advanced: ping, and the baseline moves.
        assert!(wd.due(t0 + Duration::from_secs(16), &[6, 1]));
        assert!(!wd.due(t0 + Duration::from_secs(20), &[9, 9]));
        // Next period: first worker stalled at 6.
        assert!(!wd.due(t0 + Duration::from_secs(31), &[6, 10]));
        assert!(wd.due(t0 + Duration::from_secs(32), &[7, 11]));
    }

    #[test]
    fn watchdog_withholds_for_stalled_tamper_or_resolver_tap() {
        let counter = || Arc::new(AtomicU64::new(0));
        let (observer, log_tap, resolver, absent) = (counter(), counter(), counter(), counter());
        let live = started([
            (true, Arc::clone(&observer)),
            (true, Arc::clone(&log_tap)),
            (true, Arc::clone(&resolver)),
            // Never started: must not hold the pings back.
            (false, absent),
        ]);
        assert_eq!(live.len(), 3);
        let t0 = Instant::now();
        let mut wd = Watchdog::from_values(Some("2000000"), None, 1, t0, live.len()).unwrap();
        let bump = |cs: &[&Arc<AtomicU64>]| {
            for c in cs {
                c.fetch_add(1, Ordering::Relaxed);
            }
        };
        let read = || {
            live.iter()
                .map(|c| c.load(Ordering::Relaxed))
                .collect::<Vec<_>>()
        };
        bump(&[&observer, &log_tap, &resolver]);
        assert!(wd.due(t0 + Duration::from_secs(1), &read()));
        // The log tamper tap thread hung: the others advance, no ping.
        bump(&[&observer, &resolver]);
        assert!(!wd.due(t0 + Duration::from_secs(2), &read()));
        // It recovered: all three advanced since the last ping.
        bump(&[&log_tap]);
        assert!(wd.due(t0 + Duration::from_secs(3), &read()));
        // The resolver tap thread hung.
        bump(&[&observer, &log_tap]);
        assert!(!wd.due(t0 + Duration::from_secs(4), &read()));
        bump(&[&resolver]);
        assert!(wd.due(t0 + Duration::from_secs(5), &read()));
    }

    #[test]
    fn watchdog_without_workers_pings_on_schedule() {
        let t0 = Instant::now();
        let mut wd = Watchdog::from_values(Some("2000000"), None, 1, t0, 0).unwrap();
        assert!(!wd.due(t0, &[]));
        assert!(wd.due(t0 + Duration::from_secs(1), &[]));
    }

    #[test]
    fn status_names_taps() {
        assert_eq!(status_line(true, true, true), "taps: bpf+dns; sealing: on");
        assert_eq!(status_line(false, true, false), "taps: dns; sealing: off");
        assert_eq!(status_line(false, false, false), "taps: none; sealing: off");
    }
}
