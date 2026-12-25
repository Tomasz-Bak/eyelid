use std::io::{self, Write};

use eyelid_common::util;

use super::{BootInfo, ProcRef, Report, TargetOrigin};
use crate::text::{end_or_running, opt, or_q, short_id, ts_or_q};
use eyelid_common::util::{escape_control, format_utc};

fn write_proc_refs(out: &mut dyn Write, total: usize, list: &[ProcRef]) -> io::Result<()> {
    if list.is_empty() {
        return writeln!(out, "  (none)");
    }
    for p in list {
        writeln!(
            out,
            "  pid {}  {}  {}  {}  exit {}",
            p.pid,
            or_q(&p.comm),
            or_q(&p.exe),
            ts_or_q(p.start_ns),
            opt(p.exit_code),
        )?;
    }
    if total > list.len() {
        writeln!(out, "  ... and {} more", total - list.len())?;
    }
    Ok(())
}

impl Report {
    pub fn render_text(&self, out: &mut dyn Write) -> io::Result<()> {
        let Some(t) = &self.target else {
            return writeln!(out, "no instance of pid {} found", self.pid);
        };
        if self.nearest {
            writeln!(
                out,
                "note: no instance of pid {} at {}; showing nearest earlier instance",
                self.pid,
                format_utc(self.at_ns)
            )?;
        }

        writeln!(out, "Process")?;
        writeln!(
            out,
            "  pid {}  ppid {}  {}  {}",
            t.pid,
            opt(t.ppid),
            or_q(&t.comm),
            or_q(&t.exe)
        )?;
        if let Some(h) = &t.exe_hash {
            writeln!(out, "  hash {}", util::hex_encode_32(h))?;
        }
        writeln!(
            out,
            "  {} .. {}  exit {}  {}ms",
            ts_or_q(t.start_ns),
            end_or_running(t.end_ns),
            opt(t.exit_code),
            opt(t.duration_ms),
        )?;
        if t.alive_at_t {
            writeln!(
                out,
                "  alive at {}  age {}ms",
                format_utc(self.at_ns),
                opt(t.age_at_t_ms)
            )?;
        } else {
            writeln!(out, "  not alive at {}", format_utc(self.at_ns))?;
        }
        if let Some(b) = &self.boot {
            match (b.system_boot_ns, &b.boot_id) {
                (Some(ns), id) => writeln!(
                    out,
                    "  boot {}  id {}  {} daemon start(s) in this boot",
                    format_utc(ns),
                    short_id(id.as_deref()),
                    b.daemon_starts
                )?,
                (None, _) => writeln!(out, "  boot: before the first daemon boot marker")?,
            }
            match b.origin {
                Some(TargetOrigin::Snapshot) => {
                    writeln!(out, "  started before daemon (snapshot)")?
                }
                Some(TargetOrigin::Live) if b.system_boot_ns.is_some() => {
                    writeln!(out, "  started after daemon start")?
                }
                _ => {}
            }
            if b.daemon_down_at_t {
                writeln!(
                    out,
                    "  note: daemon not running at T ({}); activity around T may be missing",
                    format_utc(self.at_ns)
                )?;
            }
            for g in &b.gaps {
                writeln!(
                    out,
                    "  daemon down {} .. {}{}",
                    format_utc(g.from_ns),
                    g.to_ns.map_or_else(|| "end of log".to_owned(), format_utc),
                    if g.unclean {
                        "  (unclean stop; start of gap is the last record seen)"
                    } else {
                        ""
                    },
                )?;
            }
            if b.gaps_total > b.gaps.len() {
                writeln!(
                    out,
                    "  ... and {} more daemon-down periods",
                    b.gaps_total - b.gaps.len()
                )?;
            }
        }
        for g in &self.coverage_gaps_at_t {
            writeln!(
                out,
                "  note: log coverage gap at T ({}, no heartbeat {} .. {})",
                g.kind,
                format_utc(g.start_ns),
                format_utc(g.end_ns)
            )?;
        }
        for g in &self.coverage_gaps {
            writeln!(
                out,
                "  coverage gap {} .. {}  {}  {}",
                format_utc(g.start_ns),
                format_utc(g.end_ns),
                g.kind,
                g.detail
            )?;
        }
        if self.coverage_gaps_total > self.coverage_gaps.len() {
            writeln!(
                out,
                "  ... and {} more coverage gaps",
                self.coverage_gaps_total - self.coverage_gaps.len()
            )?;
        }

        writeln!(out, "\nAncestry")?;
        if self.ancestry.is_empty() {
            writeln!(out, "  (none)")?;
        }
        for a in &self.ancestry {
            if a.unknown {
                writeln!(out, "  pid {}  (no exec/exit record in log)", a.pid)?;
            } else {
                writeln!(
                    out,
                    "  pid {}  {}  {}  {} .. {}",
                    a.pid,
                    or_q(&a.comm),
                    or_q(&a.exe),
                    ts_or_q(a.start_ns),
                    end_or_running(a.end_ns),
                )?;
            }
        }
        if self.ancestry_truncated {
            writeln!(out, "  ... (truncated at depth {})", self.ancestry_depth)?;
        }

        writeln!(out, "\nExec chain")?;
        if self.ancestry_truncated {
            writeln!(out, "  ... (truncated at depth {})", self.ancestry_depth)?;
        }
        for h in &self.exec_chain {
            if h.unknown {
                writeln!(
                    out,
                    "  pid {}  ?  ?  ?  (no exec/exit record in log)",
                    h.pid
                )?;
                continue;
            }
            let hash = h.exe_hash.as_ref().map(util::hex_encode_32);
            write!(
                out,
                "  pid {}  {}  {}  {}  {}",
                h.pid,
                or_q(&h.comm),
                or_q(&h.exe),
                short_id(hash.as_deref()),
                ts_or_q(h.start_ns),
            )?;
            if h.snapshot {
                write!(out, "  [snapshot]")?;
            }
            writeln!(out)?;
            if h.execs_dropped > 0 {
                writeln!(
                    out,
                    "      ... {} intermediate execs omitted",
                    h.execs_dropped
                )?;
            }
            for s in &h.execs {
                writeln!(
                    out,
                    "      exec -> {}  {}  {}",
                    escape_control(&s.exe),
                    escape_control(&s.comm),
                    format_utc(s.timestamp_ns)
                )?;
            }
        }

        writeln!(out, "\nChildren")?;
        write_proc_refs(out, self.children_total, &self.children)?;
        writeln!(out, "\nSiblings")?;
        write_proc_refs(out, self.siblings_total, &self.siblings)?;
        match (&self.boot, self.boot_start_ns, self.boot_inferred) {
            (
                Some(BootInfo {
                    system_boot_ns: Some(b),
                    boot_id,
                    ..
                }),
                _,
                _,
            ) => writeln!(
                out,
                "  since system boot {}  (boot {})",
                format_utc(*b),
                short_id(boot_id.as_deref())
            )?,
            (_, Some(b), true) => writeln!(
                out,
                "  since inferred boot {}  (boot inferred)",
                format_utc(b)
            )?,
            (_, Some(b), false) => writeln!(out, "  since start of log {}", format_utc(b))?,
            (_, None, _) => writeln!(out, "  since start of log")?,
        }

        writeln!(out, "\nSockets at T")?;
        if self.sockets_at_t.is_empty() {
            writeln!(out, "  (none)")?;
        }
        for s in &self.sockets_at_t {
            write!(
                out,
                "  {}  {} -> {}  {}",
                s.protocol, s.local, s.remote, s.state
            )?;
            if let Some(d) = &s.remote_domain {
                write!(out, "  ({})", escape_control(d))?;
            }
            writeln!(out, "  since {}", format_utc(s.since_ns))?;
        }
        writeln!(out, "  (unattributed pid 0 sockets are not included)")?;

        writeln!(out, "\nEvents")?;
        if self.events.is_empty() {
            writeln!(out, "  (none)")?;
        }
        let marker = self
            .events
            .iter()
            .position(|r| r.timestamp_ns() >= self.at_ns)
            .unwrap_or(self.events.len());
        for (i, rec) in self.events.iter().enumerate() {
            if i == marker {
                writeln!(out, "---- T = {} ----", format_utc(self.at_ns))?;
            }
            writeln!(out, "  {}", rec.format_plain())?;
        }
        if !self.events.is_empty() && marker == self.events.len() {
            writeln!(out, "---- T = {} ----", format_utc(self.at_ns))?;
        }
        if self.events_before_window > 0 || self.events_after_window > 0 {
            writeln!(
                out,
                "  ({} earlier and {} later events of this instance are outside the window)",
                self.events_before_window, self.events_after_window
            )?;
        }

        if self.devices_total > 0 {
            writeln!(out, "\nDevices near T")?;
            let marker = self
                .devices
                .iter()
                .position(|e| e.timestamp_ns >= self.at_ns)
                .unwrap_or(self.devices.len());
            for (i, ev) in self.devices.iter().enumerate() {
                if i == marker {
                    writeln!(out, "---- T = {} ----", format_utc(self.at_ns))?;
                }
                writeln!(out, "  {}", crate::device::event_line(ev, false))?;
            }
            if marker == self.devices.len() {
                writeln!(out, "---- T = {} ----", format_utc(self.at_ns))?;
            }
            if self.devices_total > self.devices.len() {
                writeln!(
                    out,
                    "  ... and {} more within the window",
                    self.devices_total - self.devices.len()
                )?;
            }
        }
        Ok(())
    }
}
