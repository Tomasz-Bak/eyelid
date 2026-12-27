//! Log scans that run off the UI thread: the history backfill and the report, timeline and
//! summary drill-downs.

use crate::model::HistoryFold;
use crate::tabs::Drill;
use eyelid_log::backfill::{self, Cutoff, RunPlan, ScanCtl, ScanEnd};
use eyelid_log::filter::{Filter, ProcIndex};
use eyelid_log::input::Source;
use eyelid_log::report::{ReportBuilder, DEFAULT_DEPTH};
use eyelid_log::summary::SummaryBuilder;
use eyelid_log::timeline::{self, Selector, TimelineBuilder};
use eyelid_logfmt::body::Body;
use eyelid_logfmt::follow::ReplayStart;
use eyelid_logfmt::reader::Item;
use eyelid_logfmt::segment::list_segments;
use eyelid_tui::worker::JobCtx;
use std::io;
use std::path::{Path, PathBuf};

/// Default window of a report, as in `eyelid-log report`.
const REPORT_WINDOW_NS: u64 = 300 * 1_000_000_000;
/// Rows per top-N list of the summary, as in `eyelid-log summary`.
const SUMMARY_TOP: usize = 10;
/// Bytes per mebibyte.
pub const MIB: u64 = 1024 * 1024;

/// Where the log of the system boot can be read from, besides the followed file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// A directory of named segments.
    Dir(PathBuf),
    /// A single file that is not a named segment.
    File(PathBuf),
    /// A pipe: nothing to scan.
    None,
}

impl Scope {
    /// The scope and, for a segment directory, the cutoff where the live follow began.
    pub fn of(start: Option<&ReplayStart>) -> (Scope, Option<Cutoff>) {
        let Some(start) = start else {
            return (Scope::None, None);
        };
        match Cutoff::from_replay(start) {
            Some(cutoff) => {
                let dir = start.path.parent().unwrap_or(Path::new(".")).to_path_buf();
                (Scope::Dir(dir), Some(cutoff))
            }
            None => (Scope::File(start.path.clone()), None),
        }
    }
}

/// Cancellation and progress of a scan.
pub trait Ctl {
    fn cancelled(&self) -> bool;
    fn progress(&self, done: u64, total: u64);
}

impl Ctl for JobCtx {
    fn cancelled(&self) -> bool {
        JobCtx::cancelled(self)
    }

    fn progress(&self, done: u64, total: u64) {
        JobCtx::progress(self, done, total);
    }
}

/// A scan nobody cancels or watches.
pub struct Blocking;

impl Ctl for Blocking {
    fn cancelled(&self) -> bool {
        false
    }

    fn progress(&self, _done: u64, _total: u64) {}
}

struct Adapter<'a> {
    ctl: &'a dyn Ctl,
    total: u64,
}

impl ScanCtl for Adapter<'_> {
    fn cancelled(&self) -> bool {
        self.ctl.cancelled()
    }

    fn progress(&mut self, done_bytes: u64) {
        self.ctl.progress(done_bytes, self.total);
    }
}

/// What a finished backfill hands the model.
#[derive(Debug)]
pub struct History {
    pub fold: HistoryFold,
    /// Older segments of the boot were left out: the byte budget, or the start of one of its
    /// runs is retired or damaged.
    pub truncated: bool,
}

fn scan_plan(
    plan: &RunPlan,
    cutoff: &Cutoff,
    ctl: &dyn Ctl,
    on: &mut dyn FnMut(&Item),
) -> io::Result<bool> {
    scan_plan_in(plan, cutoff, ctl, &mut |item, _| on(item))
}

/// [`scan_plan`] handing each item the segment it was read from.
fn scan_plan_in(
    plan: &RunPlan,
    cutoff: &Cutoff,
    ctl: &dyn Ctl,
    on: &mut dyn FnMut(&Item, Option<u64>),
) -> io::Result<bool> {
    let mut adapter = Adapter {
        ctl,
        total: plan.total_bytes,
    };
    Ok(backfill::scan(plan, cutoff, &mut adapter, on)? == ScanEnd::Completed)
}

/// Reads the alerts, hardware state and the process, connection, DNS and event state of the
/// current system boot before `cutoff`, across daemon restarts. `None` when cancelled.
pub fn collect_history(
    dir: &Path,
    cutoff: &Cutoff,
    max_bytes: Option<u64>,
    ctl: &dyn Ctl,
) -> io::Result<Option<History>> {
    let plan = backfill::plan(dir, cutoff, max_bytes)?;
    let mut fold = HistoryFold::new();
    let done = scan_plan_in(&plan, cutoff, ctl, &mut |item, segment| {
        fold.ingest(item, segment)
    })?;
    Ok(done.then_some(History {
        fold,
        truncated: plan.truncated,
    }))
}

/// The plan and cutoff that cover the current system boot up to the current end of the live
/// log.
///
/// For a directory the cutoff is the end of the segment being followed (`live_segment`), so
/// a run that was restarted since is never mixed in; without it, the newest segment.
fn plan_to_now(
    scope: &Scope,
    live_segment: Option<u64>,
    max_bytes: Option<u64>,
) -> io::Result<(RunPlan, Cutoff)> {
    match scope {
        Scope::Dir(dir) => {
            let mut segments = list_segments(dir)?;
            let (segment, path) = match live_segment {
                Some(n) => segments
                    .into_iter()
                    .find(|(i, _)| *i == n)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "segment retired"))?,
                None => segments
                    .pop()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no log segments"))?,
            };
            let offset = std::fs::metadata(path)?.len();
            let cutoff = Cutoff { segment, offset };
            Ok((backfill::plan(dir, &cutoff, max_bytes)?, cutoff))
        }
        Scope::File(path) => {
            let len = std::fs::metadata(path)?.len();
            let plan = RunPlan {
                sources: vec![Source::File {
                    path: path.clone(),
                    segment: None,
                }],
                sizes: vec![len],
                run_start_ns: None,
                runs: 0,
                total_bytes: len,
                truncated: false,
            };
            Ok((
                plan,
                Cutoff {
                    segment: 0,
                    offset: 0,
                },
            ))
        }
        Scope::None => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the log comes from a pipe",
        )),
    }
}

/// The text of a drill-down over the current system boot; `None` when cancelled.
pub fn run_drill(
    scope: &Scope,
    live_segment: Option<u64>,
    drill: Drill,
    max_bytes: Option<u64>,
    ctl: &dyn Ctl,
) -> Result<Option<Vec<String>>, String> {
    let err = |e: io::Error| e.to_string();
    let (plan, cutoff) = plan_to_now(scope, live_segment, max_bytes).map_err(err)?;
    let mut out: Vec<u8> = Vec::new();
    let completed = match drill {
        Drill::Report { pid, at_ns } => {
            let mut b = ReportBuilder::new(pid, at_ns, REPORT_WINDOW_NS).with_depth(DEFAULT_DEPTH);
            let done = scan_plan(&plan, &cutoff, ctl, &mut |item| {
                if let Item::Frame(f) = item {
                    match &f.body {
                        Body::Record(rec) => b.add(rec),
                        Body::Boot(x) => b.add_boot(x),
                        Body::Shutdown(x) => b.add_shutdown(x),
                        Body::Heartbeat(x) => b.add_heartbeat(x),
                        Body::DeviceEvent(ev) => b.add_device_event(ev),
                        _ => {}
                    }
                }
            })
            .map_err(err)?;
            if done {
                b.finish().render_text(&mut out).map_err(err)?;
            }
            done
        }
        Drill::Timeline { pid } => {
            let selector = Selector {
                pid: Some(pid),
                ..Selector::default()
            };
            let mut b = TimelineBuilder::new(selector, Filter::default());
            let done = scan_plan(&plan, &cutoff, ctl, &mut |item| {
                if let Item::Frame(f) = item {
                    if let Body::Record(rec) = &f.body {
                        b.add(rec);
                    }
                }
            })
            .map_err(err)?;
            if done {
                let instances = b.finish();
                if instances.is_empty() {
                    out.extend_from_slice(format!("no instance of pid {pid} found\n").as_bytes());
                } else {
                    timeline::render_text(&instances, &mut out).map_err(err)?;
                }
            }
            done
        }
        Drill::Summary => {
            let mut b = SummaryBuilder::new(SUMMARY_TOP);
            let mut procs = ProcIndex::default();
            let done = scan_plan(&plan, &cutoff, ctl, &mut |item| match item {
                Item::Frame(f) => {
                    b.add_body(&f.body);
                    if let Body::Record(rec) = &f.body {
                        procs.observe(rec);
                        b.add_record(rec, &procs);
                    }
                }
                Item::Anomaly(a) => b.add_anomaly("log", a),
            })
            .map_err(err)?;
            if done {
                out.extend_from_slice(b.finish().to_string().as_bytes());
            }
            done
        }
    };
    if !completed {
        return Ok(None);
    }
    Ok(Some(
        String::from_utf8_lossy(&out)
            .lines()
            .map(str::to_string)
            .collect(),
    ))
}

#[cfg(test)]
mod tests;
