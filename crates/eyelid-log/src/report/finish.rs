use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};

use eyelid_common::{proto, SocketEvent, TelemetryRecord};

use super::boot::{detect_boots, BootModel};
use super::builder::{Life, ReportBuilder};
use super::{
    AncestorInfo, BootInfo, DaemonGap, ExecHop, OpenSocket, ProcRef, Report, TargetInfo,
    TargetOrigin, MAX_CHILDREN, MAX_GAPS, MAX_SIBLINGS,
};
use crate::coverage::CoverageGap;

impl ReportBuilder {
    pub fn finish(mut self) -> Report {
        let (devices, devices_total) = self.take_devices();
        let (pid, at_ns, window_ns) = (self.pid, self.at_ns, self.window_ns);
        let mut events = std::mem::take(&mut self.events);
        events.sort_by_key(|r| r.timestamp_ns());

        let resolved = match self.resolve(pid, at_ns) {
            Some(r) => Some(r),
            None if !self.by_pid.contains_key(&pid) && !events.is_empty() => {
                // Only non-exec records exist for this pid (it started before the log).
                let idx = self.lives.len();
                self.lives.push(Life {
                    comm: events.iter().find_map(own_comm).map(str::to_owned),
                    ..Life::unseen(pid)
                });
                self.by_pid.entry(pid).or_default().push(idx);
                Some((idx, true))
            }
            None => None,
        };
        let Some((idx, exact)) = resolved else {
            return Report::not_found(pid, at_ns, window_ns, self.depth);
        };

        let target = self.lives[idx].clone();
        let coverage = std::mem::take(&mut self.coverage).finish();
        let (cov_lo, cov_hi) = (target.start_ns.unwrap_or(at_ns), target.end());
        let coverage_gaps_at_t: Vec<CoverageGap> = coverage
            .gaps
            .iter()
            .filter(|g| g.contains(at_ns))
            .cloned()
            .collect();
        let coverage_hits: Vec<&CoverageGap> = coverage
            .gaps
            .iter()
            .filter(|g| g.contains(at_ns) || g.overlaps(cov_lo, cov_hi))
            .collect();
        let alive = exact;
        let target_info = TargetInfo {
            pid,
            ppid: target.ppid,
            comm: target.comm.clone(),
            exe: target.exe.clone(),
            exe_hash: target.exe_hash,
            start_ns: target.start_ns,
            end_ns: target.end_ns,
            exit_code: target.exit_code,
            duration_ms: target.duration_ms,
            alive_at_t: alive,
            age_at_t_ms: target
                .start_ns
                .filter(|_| alive)
                .map(|s| at_ns.saturating_sub(s) / 1_000_000),
        };

        // Records of this pid belong to the lifetime from its start up to the next lifetime
        // of the same pid; that keeps late records (DNS logged after the exit) attached.
        let lo = target.start();
        let hi = self.by_pid[&pid]
            .iter()
            .copied()
            .filter(|&i| i != idx && (self.lives[i].start(), i) > (target.start(), idx))
            .map(|i| self.lives[i].start())
            .min()
            .unwrap_or(u64::MAX);
        let mine: Vec<TelemetryRecord> = events
            .into_iter()
            .filter(|r| (lo..hi).contains(&r.timestamp_ns()))
            .collect();

        let sockets_at_t = if target.end_ns.is_some_and(|end| end < at_ns) {
            // Dead before T: nothing can still be open.
            Vec::new()
        } else {
            open_sockets(&mine, at_ns)
        };

        let win_lo = at_ns.saturating_sub(window_ns);
        let win_hi = at_ns.saturating_add(window_ns);
        let mut events_before_window = 0;
        let mut events_after_window = 0;
        let mut windowed = Vec::new();
        for rec in mine {
            let ts = rec.timestamp_ns();
            if ts < win_lo {
                events_before_window += 1;
            } else if ts > win_hi {
                events_after_window += 1;
            } else {
                windowed.push(rec);
            }
        }

        let (anc, ancestry_truncated) = self.ancestry(idx, at_ns);
        let ancestry: Vec<AncestorInfo> = anc.iter().map(|a| self.ancestor_info(a)).collect();
        let exec_chain: Vec<ExecHop> = anc
            .iter()
            .rev()
            .map(|a| match *a {
                Anc::Known(i) => self.life_hop(i),
                Anc::Unknown(pid) => ExecHop::unknown(pid),
            })
            .chain(std::iter::once(self.life_hop(idx)))
            .collect();

        // Children that started at or after T, within the target's lifetime.
        let mut kids: Vec<usize> = self
            .by_ppid
            .get(&pid)
            .into_iter()
            .flatten()
            .copied()
            .filter(|&i| {
                let l = &self.lives[i];
                i != idx
                    && l.start_ns.is_some()
                    && l.start() >= at_ns
                    && l.start() >= target.start()
                    && l.start() <= target.end()
            })
            .collect();
        kids.sort_by_key(|&i| (self.lives[i].start(), i));

        // Siblings: same ppid, same system run as the target. With boot markers the run is the
        // system boot (snapshot lifetimes belong to the boot of the daemon start that scanned
        // them); without, an inferred boot from the pid sequence.
        let model = (!self.sessions.is_empty()).then(|| BootModel::new(&self.sessions));
        let (boot_start_ns, boot_inferred, next_boot, target_boot) = match &model {
            Some(m) => {
                let tb = match (target.snapshot, target.session) {
                    (true, Some(s)) => Some(m.session_boot[s as usize]),
                    _ => m.boot_at(target.start_ns.unwrap_or(at_ns)),
                };
                // Before the first marker: from the start of the log up to the first boot.
                let start = tb.map(|b| m.sys[b].start_ns).or(self.first_ts);
                let next = match tb {
                    Some(b) => m.sys.get(b + 1),
                    None => m.sys.first(),
                };
                (start, false, next.map_or(u64::MAX, |b| b.start_ns), tb)
            }
            None => {
                let boots = detect_boots(&self.lives);
                let boot_at = boots.iter().copied().filter(|&b| b <= target.start()).max();
                let next = boots
                    .iter()
                    .copied()
                    .filter(|&b| b > target.start())
                    .min()
                    .unwrap_or(u64::MAX);
                (boot_at.or(self.first_ts), boot_at.is_some(), next, None)
            }
        };
        let in_scope = |l: &Life| -> bool {
            if let (Some(m), true, Some(s)) = (&model, l.snapshot, l.session) {
                return Some(m.session_boot[s as usize]) == target_boot;
            }
            l.start() >= boot_start_ns.unwrap_or(0) && l.start() < next_boot
        };
        let mut sibs: Vec<usize> = match target.ppid {
            Some(ppid) => self
                .by_ppid
                .get(&ppid)
                .into_iter()
                .flatten()
                .copied()
                .filter(|&i| {
                    let l = &self.lives[i];
                    i != idx && l.start_ns.is_some() && in_scope(l)
                })
                .collect(),
            None => Vec::new(),
        };
        sibs.sort_by_key(|&i| (self.lives[i].start(), i));

        let boot = model.as_ref().map(|m| {
            let sb = target_boot.map(|b| &m.sys[b]);
            let (t_lo, t_hi) = (target.start_ns.unwrap_or(at_ns), target.end());
            let hits: Vec<&DaemonGap> = m
                .gaps
                .iter()
                .filter(|g| {
                    g.contains(at_ns) || (g.from_ns < t_hi && g.to_ns.is_none_or(|to| to > t_lo))
                })
                .collect();
            BootInfo {
                system_boot_ns: sb.map(|b| b.start_ns),
                boot_id: sb.and_then(|b| b.boot_id.clone()),
                daemon_starts: sb.map_or(0, |b| b.daemon_starts),
                origin: target.start_ns.map(|_| {
                    if target.snapshot {
                        TargetOrigin::Snapshot
                    } else {
                        TargetOrigin::Live
                    }
                }),
                daemon_down_at_t: m.gaps.iter().any(|g| g.contains(at_ns)),
                gaps_total: hits.len(),
                gaps: hits.into_iter().take(MAX_GAPS).cloned().collect(),
            }
        });

        Report {
            pid,
            at_ns,
            window_ns,
            nearest: !exact,
            target: Some(target_info),
            boot,
            coverage_gaps_at_t,
            coverage_gaps_total: coverage_hits.len(),
            coverage_gaps: coverage_hits.into_iter().take(MAX_GAPS).cloned().collect(),
            ancestry,
            ancestry_depth: self.depth,
            ancestry_truncated,
            exec_chain,
            children_total: kids.len(),
            children: kids
                .iter()
                .take(MAX_CHILDREN)
                .map(|&i| self.proc_ref(i))
                .collect(),
            siblings_total: sibs.len(),
            siblings: sibs
                .iter()
                .take(MAX_SIBLINGS)
                .map(|&i| self.proc_ref(i))
                .collect(),
            boot_start_ns,
            boot_inferred,
            sockets_at_t,
            events: windowed,
            events_before_window,
            events_after_window,
            devices,
            devices_total,
        }
    }

    fn proc_ref(&self, idx: usize) -> ProcRef {
        let l = &self.lives[idx];
        ProcRef {
            pid: l.pid,
            comm: l.comm.clone(),
            exe: l.exe.clone(),
            start_ns: l.start_ns,
            exit_code: l.exit_code,
        }
    }

    fn ancestor_info(&self, a: &Anc) -> AncestorInfo {
        match *a {
            Anc::Unknown(pid) => AncestorInfo {
                pid,
                unknown: true,
                ppid: None,
                comm: None,
                exe: None,
                start_ns: None,
                end_ns: None,
            },
            Anc::Known(i) => {
                let p = &self.lives[i];
                AncestorInfo {
                    pid: p.pid,
                    unknown: false,
                    ppid: p.ppid,
                    comm: p.comm.clone(),
                    exe: p.exe.clone(),
                    start_ns: p.start_ns,
                    end_ns: p.end_ns,
                }
            }
        }
    }

    /// A chain hop for one lifetime: its first image, then the later in-place images.
    fn life_hop(&self, idx: usize) -> ExecHop {
        let l = &self.lives[idx];
        let (comm, exe, exe_hash, execs, execs_dropped) = match self.trails.get(&idx) {
            Some(t) if !t.steps.is_empty() => {
                let first = &t.steps[0];
                (
                    Some(first.comm.clone()),
                    Some(first.exe.clone()),
                    first.exe_hash,
                    t.steps[1..].to_vec(),
                    t.dropped,
                )
            }
            _ => (l.comm.clone(), l.exe.clone(), l.exe_hash, Vec::new(), 0),
        };
        ExecHop {
            pid: l.pid,
            unknown: false,
            comm,
            exe,
            exe_hash,
            start_ns: l.start_ns,
            snapshot: l.snapshot,
            execs,
            execs_dropped,
        }
    }

    /// Parents from the target's parent upward, each the lifetime of that ppid with the greatest
    /// start at or before the child's start. Stops after pid 1, at pid 0 or an unknown ppid, on
    /// a missing record (emitting an `unknown` entry, except below a snapshot lifetime: its
    /// parent predates the daemon and is simply not part of the scan, so it is a real root), on
    /// a cycle, or at `self.depth` entries; the flag says the depth limit cut the chain short.
    fn ancestry(&self, target: usize, at_ns: u64) -> (Vec<Anc>, bool) {
        let mut out = Vec::new();
        let mut seen = HashSet::from([target]);
        let mut child = target;
        loop {
            let c = &self.lives[child];
            let Some(ppid) = c.ppid.filter(|&p| p != 0) else {
                return (out, false);
            };
            if out.len() >= self.depth {
                return (out, true);
            }
            let Some(pi) = self.latest_before(ppid, c.start_ns.unwrap_or(at_ns)) else {
                if !c.snapshot {
                    out.push(Anc::Unknown(ppid));
                }
                return (out, false);
            };
            if !seen.insert(pi) {
                return (out, false);
            }
            out.push(Anc::Known(pi));
            if ppid == 1 {
                return (out, false);
            }
            child = pi;
        }
    }
}

/// One step up the ancestry: a tracked lifetime or a ppid with no record.
enum Anc {
    Known(usize),
    Unknown(u32),
}

fn own_comm(rec: &TelemetryRecord) -> Option<&str> {
    match rec {
        TelemetryRecord::ProcessExec(e) => Some(e.comm.as_str()),
        TelemetryRecord::DnsQuery(e) => e.client_comm.as_deref(),
        TelemetryRecord::EncryptedDns(e) => e.comm.as_deref(),
        TelemetryRecord::ProcessExit(_) | TelemetryRecord::SocketState(_) => None,
    }
}

type SocketKey = (u8, u8, IpAddr, u16, IpAddr, u16);

fn socket_key(s: &SocketEvent) -> SocketKey {
    (s.family, s.protocol, s.saddr, s.sport, s.daddr, s.dport)
}

/// Last-known state per connection at or before `at_ns`, keeping those not CLOSE/TIME_WAIT.
/// `events` must be sorted by timestamp.
fn open_sockets(events: &[TelemetryRecord], at_ns: u64) -> Vec<OpenSocket> {
    let mut last: HashMap<SocketKey, &SocketEvent> = HashMap::new();
    for rec in events {
        if let TelemetryRecord::SocketState(s) = rec {
            if s.timestamp_ns <= at_ns {
                last.insert(socket_key(s), s);
            }
        }
    }
    let mut out: Vec<OpenSocket> = last
        .into_values()
        .filter(|s| s.new_state != proto::TCP_CLOSE && s.new_state != proto::TCP_TIME_WAIT)
        .map(|s| OpenSocket {
            protocol: s.protocol_name().to_owned(),
            local: SocketAddr::new(s.saddr, s.sport),
            remote: SocketAddr::new(s.daddr, s.dport),
            state: SocketEvent::tcp_state_name(s.new_state).to_owned(),
            remote_domain: s.remote_domain.clone(),
            since_ns: s.timestamp_ns,
        })
        .collect();
    out.sort_by_key(|s| (s.protocol.clone(), s.remote, s.local));
    out
}
