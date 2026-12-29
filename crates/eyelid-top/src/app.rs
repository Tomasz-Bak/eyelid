//! The application: wires the model, the tabs and the popups to `eyelid_tui::app`.

use crate::chrome::{self, Footer, Header, HistoryState};
use crate::export::{self, ExportFlow, Step};
use crate::ids::Ids;
use crate::jobs::{self, Blocking, History, Scope, MIB};
use crate::model::{BaselineView, Model, MAX_ALERTS};
use crate::overlay::{Doc, DrillPopup, DrillResult, Overlay};
use crate::tabs::{DocCtx, Drill, Env, Outcome, Request, TabId, Tabs};
use eyelid_common::DeviceClass;
use eyelid_log::backfill::Cutoff;
use eyelid_logfmt::follow::{self, LogSource};
use eyelid_logfmt::notification::Notification;
use eyelid_tui::app::{App, Control};
use eyelid_tui::buffer::{Buffer, Rect};
use eyelid_tui::keys::Key;
use eyelid_tui::layout::{vsplit, Constraint};
use eyelid_tui::style::Style;
use eyelid_tui::widgets::line_edit::LineEdit;
use eyelid_tui::widgets::pager::{Pager, PagerAction};
use eyelid_tui::worker::{Job, JobState};
use std::os::unix::io::RawFd;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Minimum terminal size to draw the tabs.
pub const MIN_COLS: u16 = 40;
pub const MIN_ROWS: u16 = 8;

const TICK: Duration = Duration::from_millis(200);
/// Tick while the log has more to read than one tick's budget.
const BACKLOG_TICK: Duration = Duration::from_millis(5);
/// Longest time one tick spends reading the log.
const READ_BUDGET: Duration = Duration::from_millis(50);
const BASELINE_REFRESH: Duration = Duration::from_secs(2);
const STATUS_TTL: Duration = Duration::from_secs(6);

const HELP: &[&str] = &[
    "Tabs",
    "  1-6, Tab, Shift-Tab   Alerts, Hardware, Processes, Connections, DNS, Events",
    "",
    "Lists",
    "  Up/Down, j/k          move the selection (it follows the row, not the position)",
    "  PgUp/PgDn, Home/End   page, first/last row (g/G too)",
    "  /                     filter (Enter keeps it, Esc clears it)",
    "  Enter                 details of the selected row",
    "",
    "Alerts",
    "  s severity floor (all, medium+, high+, critical)   a mark all seen",
    "  e export the listed alerts (.csv for CSV)",
    "  in a detail: r report  t timeline  h jump to the device",
    "Hardware",
    "  Left/Right switch pane   Enter details   a command to accept the device",
    "Processes, Connections",
    "  Enter report of the process   t timeline",
    "DNS",
    "  Left/Right switch pane   LATE: answer to a query listed unanswered (not counted again)",
    "",
    "Anywhere",
    "  S log summary of the current system boot   p pause   ? this help   q or Ctrl-C quit",
];

/// A transient message in the footer.
struct StatusMsg {
    text: String,
    error: bool,
    until: Instant,
}

/// Where the older part of the system boot is read from.
struct HistoryPlan {
    dir: PathBuf,
    cutoff: Cutoff,
}

type HistoryResult = Result<Option<History>, String>;

pub struct Init {
    pub model: Model,
    pub source: Option<LogSource>,
    pub baseline: BaselineView,
    pub ids: Ids,
    pub history_mb: u64,
    /// Read the older part of the system boot (never for pipes and non-segment files).
    pub history: bool,
}

pub struct Top {
    model: Model,
    source: Option<LogSource>,
    baseline: BaselineView,
    ids: Ids,
    label: String,
    tabs: Tabs,
    active: TabId,
    paused: bool,
    now_ns: u64,
    shown_second: u64,
    rate: f64,
    rate_at: Instant,
    rate_total: u64,
    baseline_at: Instant,
    filter_edit: Option<LineEdit>,
    overlay: Option<Overlay>,
    status: Option<StatusMsg>,
    scope: Scope,
    budget: Option<u64>,
    history_plan: Option<HistoryPlan>,
    history_job: Option<Job<HistoryResult>>,
    history: HistoryState,
    backlog: bool,
    /// A read error that ended the session.
    pub failure: Option<String>,
}

impl Top {
    pub fn new(init: Init) -> Top {
        let Init {
            mut model,
            source,
            baseline,
            ids,
            history_mb,
            history,
        } = init;
        let start = source.as_ref().and_then(|s| s.replay_start());
        let (scope, cutoff) = Scope::of(start.as_ref());
        let history_plan = match (&scope, cutoff) {
            (Scope::Dir(dir), Some(cutoff)) if history => Some(HistoryPlan {
                dir: dir.clone(),
                cutoff,
            }),
            _ => None,
        };
        if history_plan.is_none() {
            model.abandon_history();
        }
        let now_ns = eyelid_common::util::now_epoch_ns();
        let rate_total = model.total_events();
        Top {
            label: source.as_ref().map_or("-", |s| s.label()).to_string(),
            model,
            source,
            baseline,
            ids,
            tabs: Tabs::default(),
            active: TabId::Alerts,
            paused: false,
            now_ns,
            shown_second: now_ns / 1_000_000_000,
            rate: 0.0,
            rate_at: Instant::now(),
            rate_total,
            baseline_at: Instant::now(),
            filter_edit: None,
            overlay: None,
            status: None,
            scope,
            budget: Some(history_mb.saturating_mul(MIB)),
            history_plan,
            history_job: None,
            history: HistoryState::Off,
            backlog: false,
            failure: None,
        }
    }

    #[cfg(test)]
    pub fn set_now_ns(&mut self, ns: u64) {
        self.now_ns = ns;
    }

    #[cfg(test)]
    pub fn set_ids(&mut self, ids: Ids) {
        self.ids = ids;
    }

    pub fn set_active(&mut self, tab: TabId) {
        self.active = tab;
    }

    /// Every alert of the model, oldest first.
    pub fn alerts(&self) -> Vec<Notification> {
        self.model.alerts.iter().map(|e| e.n.clone()).collect()
    }

    /// Reasons the alert list is incomplete, for the export message.
    pub fn export_notes(&self) -> Vec<&'static str> {
        let mut notes = Vec::new();
        if matches!(
            self.history,
            HistoryState::Truncated | HistoryState::TruncatedApproximate
        ) {
            notes.push("history truncated; older alerts not included");
        }
        if self.model.alerts.len() >= MAX_ALERTS {
            notes.push("alert list capped; older alerts not included");
        }
        notes
    }

    /// Why the history could not be read, if so.
    pub fn history_error(&self) -> Option<&str> {
        match &self.history {
            HistoryState::Failed(e) => Some(e),
            _ => None,
        }
    }

    /// Starts reading the older part of the system boot in the background.
    pub fn begin_history(&mut self) {
        let Some(plan) = self.history_plan.take() else {
            return;
        };
        let budget = self.budget;
        let spawned = Job::spawn("eyelid-top-history", move |ctx| -> HistoryResult {
            jobs::collect_history(&plan.dir, &plan.cutoff, budget, ctx).map_err(|e| e.to_string())
        });
        match spawned {
            Ok(job) => {
                self.history_job = Some(job);
                self.history = HistoryState::Running { percent: 0 };
            }
            Err(e) => self.fail_history(format!("cannot start: {e}")),
        }
    }

    /// Reads the older part of the system boot now, on this thread.
    pub fn load_history_blocking(&mut self) {
        let Some(plan) = self.history_plan.take() else {
            return;
        };
        let r = jobs::collect_history(&plan.dir, &plan.cutoff, self.budget, &Blocking)
            .map_err(|e| e.to_string());
        self.finish_history(r);
    }

    fn fail_history(&mut self, msg: String) {
        self.model.abandon_history();
        self.history = HistoryState::Failed(msg);
    }

    fn finish_history(&mut self, r: HistoryResult) {
        match r {
            Ok(Some(h)) => {
                let before = self.model.total_events();
                let approx = self.model.merge_history(h.fold);
                // The rate stays live: the history's events are not a burst.
                self.rate_total += self.model.total_events() - before;
                self.history = HistoryState::finished(h.truncated, approx);
            }
            Ok(None) => {
                self.model.abandon_history();
                self.history = HistoryState::Off;
            }
            Err(e) => self.fail_history(e),
        }
    }

    fn poll_history(&mut self) -> Control {
        let Some(job) = &mut self.history_job else {
            return Control::Continue;
        };
        match job.poll() {
            JobState::Running { done, total } => {
                let percent = (done * 100).checked_div(total).unwrap_or(0).min(100);
                self.history = HistoryState::Running { percent };
            }
            JobState::Done(r) => {
                self.history_job = None;
                self.finish_history(r);
            }
            JobState::Panicked => {
                self.history_job = None;
                self.fail_history("scan panicked".into());
            }
            JobState::Taken => self.history_job = None,
        }
        Control::Redraw
    }

    fn set_status(&mut self, text: impl Into<String>, error: bool) {
        self.status = Some(StatusMsg {
            text: text.into(),
            error,
            until: Instant::now() + STATUS_TTL,
        });
    }

    /// Reads what the log has; true when anything arrived.
    fn ingest(&mut self) -> std::io::Result<bool> {
        let Some(src) = &mut self.source else {
            return Ok(false);
        };
        let start = Instant::now();
        let mut any = false;
        self.backlog = false;
        loop {
            let n = src.read_items(follow::READ_CHUNK_MAX, &mut |item, segment| {
                self.model.ingest_in(item, segment)
            })?;
            any |= n > 0;
            if n < follow::READ_CHUNK_MAX {
                break;
            }
            if start.elapsed() > READ_BUDGET {
                self.backlog = true;
                break;
            }
        }
        Ok(any)
    }

    fn read(&mut self) -> Control {
        match self.ingest() {
            Ok(true) => Control::Redraw,
            Ok(false) => Control::Continue,
            Err(e) => {
                self.failure = Some(format!("{}: {e}", self.label));
                Control::Quit
            }
        }
    }

    fn start_drill(&mut self, drill: Drill) -> Control {
        if self.scope == Scope::None {
            self.set_status("no log to scan: the log comes from a pipe", true);
            return Control::Redraw;
        }
        let title = match drill {
            Drill::Report { pid, .. } => format!("report pid {pid}"),
            Drill::Timeline { pid } => format!("timeline pid {pid}"),
            Drill::Summary => "log summary".to_string(),
        };
        let scope = self.scope.clone();
        let budget = self.budget;
        let live = self
            .source
            .as_ref()
            .and_then(|s| s.position())
            .map(|(segment, _)| segment);
        let spawned = Job::spawn("eyelid-top-scan", move |ctx| -> DrillResult {
            jobs::run_drill(&scope, live, drill, budget, ctx)
        });
        match spawned {
            Ok(job) => {
                self.overlay = Some(Overlay::Drill(DrillPopup {
                    title,
                    job: Some(job),
                    percent: 0,
                    pager: Pager::new(Vec::new()),
                    error: None,
                }));
            }
            Err(e) => self.set_status(format!("cannot start scan: {e}"), true),
        }
        Control::Redraw
    }

    fn poll_drill(&mut self) -> Control {
        let Some(Overlay::Drill(d)) = &mut self.overlay else {
            return Control::Continue;
        };
        let Some(job) = &mut d.job else {
            return Control::Continue;
        };
        match job.poll() {
            JobState::Running { done, total } => {
                d.percent = (done * 100).checked_div(total).unwrap_or(0).min(100);
            }
            JobState::Done(Ok(Some(lines))) => {
                d.job = None;
                d.pager.set_lines(lines);
            }
            JobState::Done(Ok(None)) => self.overlay = None,
            JobState::Done(Err(e)) => {
                d.job = None;
                d.error = Some(e);
            }
            JobState::Panicked => {
                d.job = None;
                d.error = Some("scan panicked".into());
            }
            JobState::Taken => d.job = None,
        }
        Control::Redraw
    }

    fn open_doc(&mut self, title: &str, lines: Vec<String>, ctx: DocCtx) {
        self.overlay = Some(Overlay::Doc(Doc {
            title: title.to_string(),
            pager: Pager::new(lines),
            ctx,
        }));
    }

    fn handle_request(&mut self, req: Request) -> Control {
        match req {
            Request::Detail { title, lines, ctx } => {
                if let Some(seq) = ctx.seq {
                    self.model.mark_seen(seq);
                }
                self.open_doc(&title, lines, ctx);
            }
            Request::Drill(d) => return self.start_drill(d),
            Request::MarkAllSeen => {
                self.model.mark_all_seen();
                self.set_status("all alerts marked seen", false);
            }
            Request::Export(alerts) => {
                let flow = ExportFlow::new(alerts, &export::default_path(self.now_ns));
                self.overlay = Some(Overlay::Export(flow));
            }
            Request::Status(s) => self.set_status(s, false),
        }
        Control::Redraw
    }

    fn overlay_key(&mut self, key: Key) -> Control {
        enum Act {
            None,
            Close,
            Drill(Drill),
            Jump(DeviceClass, String),
            Done(Result<String, String>),
            Cancelled,
        }
        let Some(ov) = &mut self.overlay else {
            return Control::Continue;
        };
        let act = match ov {
            Overlay::Doc(d) => {
                let free = !d.pager.is_searching();
                match (key, d.ctx.pid, &d.ctx.hardware) {
                    (Key::Char('r'), Some(pid), _) if free => Act::Drill(Drill::Report {
                        pid,
                        at_ns: d.ctx.at_ns,
                    }),
                    (Key::Char('t'), Some(pid), _) if free => Act::Drill(Drill::Timeline { pid }),
                    (Key::Char('h'), _, Some((c, k))) if free => Act::Jump(*c, k.clone()),
                    _ => match d.pager.handle_key(key) {
                        PagerAction::Close => Act::Close,
                        PagerAction::None => Act::None,
                    },
                }
            }
            Overlay::Drill(d) => {
                if d.job.is_some() {
                    if matches!(key, Key::Esc | Key::Char('q')) {
                        Act::Close
                    } else {
                        Act::None
                    }
                } else if d.pager.handle_key(key) == PagerAction::Close {
                    Act::Close
                } else {
                    Act::None
                }
            }
            Overlay::Export(flow) => match flow.handle_key(key) {
                Step::Pending => Act::None,
                Step::Cancelled => Act::Cancelled,
                Step::Done(r) => Act::Done(r),
            },
        };
        match act {
            Act::None => {}
            Act::Close => self.overlay = None,
            Act::Drill(d) => return self.start_drill(d),
            Act::Jump(class, key) => {
                self.overlay = None;
                self.tabs.hardware.select(class, &key);
                self.active = TabId::Hardware;
            }
            Act::Cancelled => {
                self.overlay = None;
                self.set_status("export cancelled", false);
            }
            Act::Done(r) => {
                self.overlay = None;
                match r {
                    Ok(m) => self.set_status(m, false),
                    Err(m) => self.set_status(m, true),
                }
            }
        }
        Control::Redraw
    }

    fn filter_key(&mut self, key: Key) -> Control {
        let Some(edit) = &mut self.filter_edit else {
            return Control::Continue;
        };
        match key {
            Key::Enter => self.filter_edit = None,
            Key::Esc => {
                self.filter_edit = None;
                self.tabs.get_mut(self.active).set_filter("");
            }
            k => {
                if edit.handle_key(k) {
                    let text = edit.text();
                    self.tabs.get_mut(self.active).set_filter(&text);
                }
            }
        }
        Control::Redraw
    }

    fn global_key(&mut self, key: Key) -> Option<Control> {
        match key {
            Key::Char('q') => return Some(Control::Quit),
            Key::Char(c @ '1'..='6') => self.active = TabId::ALL[c as usize - '1' as usize],
            Key::Tab => self.active = TabId::ALL[(self.active.index() + 1) % TabId::ALL.len()],
            Key::BackTab => {
                self.active =
                    TabId::ALL[(self.active.index() + TabId::ALL.len() - 1) % TabId::ALL.len()];
            }
            Key::Char('/') => {
                let cur = self.tabs.get(self.active).filter().to_string();
                self.filter_edit = Some(LineEdit::new(&cur));
            }
            Key::Esc => self.tabs.get_mut(self.active).set_filter(""),
            Key::Char('p') => self.paused = !self.paused,
            Key::Char('?') => self.open_doc(
                "help",
                HELP.iter().map(|l| l.to_string()).collect(),
                DocCtx::default(),
            ),
            Key::Char('S') => return Some(self.start_drill(Drill::Summary)),
            _ => return None,
        }
        Some(Control::Redraw)
    }

    fn status_word(&self) -> &'static str {
        if self.paused {
            "PAUSED"
        } else if self.source.as_ref().is_some_and(|s| s.is_ended()) {
            "ENDED"
        } else {
            "LIVE"
        }
    }
}

impl App for Top {
    fn on_key(&mut self, key: Key) -> Control {
        if key == Key::CtrlC {
            return Control::Quit;
        }
        if self.overlay.is_some() {
            return self.overlay_key(key);
        }
        if self.filter_edit.is_some() {
            return self.filter_key(key);
        }
        if let Some(ctl) = self.global_key(key) {
            return ctl;
        }
        let env = Env {
            model: &self.model,
            baseline: &self.baseline,
            ids: &self.ids,
            now_ns: self.now_ns,
        };
        match self.tabs.get_mut(self.active).on_key(key, &env) {
            Outcome::Ignored => Control::Continue,
            Outcome::Handled => Control::Redraw,
            Outcome::Request(r) => self.handle_request(r),
        }
    }

    fn on_tick(&mut self, now: Instant) -> Control {
        self.now_ns = eyelid_common::util::now_epoch_ns();
        let mut dirty = false;
        if !self.paused {
            match self.read() {
                Control::Quit => return Control::Quit,
                Control::Redraw => dirty = true,
                Control::Continue => {}
            }
        }
        let elapsed = now.saturating_duration_since(self.rate_at);
        if elapsed >= Duration::from_secs(1) {
            let total = self.model.total_events();
            self.rate = total.saturating_sub(self.rate_total) as f64 / elapsed.as_secs_f64();
            self.rate_at = now;
            self.rate_total = total;
            dirty = true;
        }
        if now.saturating_duration_since(self.baseline_at) >= BASELINE_REFRESH {
            self.baseline_at = now;
            dirty |= self.baseline.refresh();
        }
        if self.status.as_ref().is_some_and(|s| now >= s.until) {
            self.status = None;
            dirty = true;
        }
        let second = self.now_ns / 1_000_000_000;
        if second != self.shown_second {
            self.shown_second = second;
            dirty = true;
        }
        if dirty {
            Control::Redraw
        } else {
            Control::Continue
        }
    }

    fn wake_fds(&self) -> Vec<RawFd> {
        let mut fds = Vec::new();
        if !self.paused {
            fds.extend(self.source.as_ref().and_then(|s| s.poll_fd()));
        }
        fds.extend(self.history_job.as_ref().map(|j| j.wake_fd()));
        if let Some(Overlay::Drill(d)) = &self.overlay {
            fds.extend(d.job.as_ref().map(|j| j.wake_fd()));
        }
        fds
    }

    fn on_wake(&mut self, fd: RawFd) -> Control {
        if self.history_job.as_ref().is_some_and(|j| j.wake_fd() == fd) {
            return self.poll_history();
        }
        if let Some(Overlay::Drill(d)) = &self.overlay {
            if d.job.as_ref().is_some_and(|j| j.wake_fd() == fd) {
                return self.poll_drill();
            }
        }
        if self.paused {
            return Control::Continue;
        }
        self.read()
    }

    fn tick(&self) -> Duration {
        if self.backlog {
            BACKLOG_TICK
        } else {
            TICK
        }
    }

    fn render(&mut self, buf: &mut Buffer) {
        let area = buf.area();
        if area.w < MIN_COLS || area.h < MIN_ROWS {
            buf.put_in(
                area,
                0,
                &format!("terminal too small (need {MIN_COLS}x{MIN_ROWS})"),
                Style::new(),
            );
            return;
        }
        let rows = vsplit(
            area,
            &[
                Constraint::Fixed(1),
                Constraint::Fixed(1),
                Constraint::Fixed(1),
                Constraint::Fill(1),
                Constraint::Fixed(1),
            ],
        );
        let unseen = self.model.unseen_counts();
        chrome::render_header(
            buf,
            rows[0],
            &Header {
                label: &self.label,
                status: self.status_word(),
                rate: self.rate,
                notice: self.model.notice.as_deref(),
                unseen,
                history: &self.history,
            },
        );
        chrome::render_counters(buf, rows[1], &self.model);
        chrome::render_tabs(buf, rows[2], self.active, unseen);

        let env = Env {
            model: &self.model,
            baseline: &self.baseline,
            ids: &self.ids,
            now_ns: self.now_ns,
        };
        let tab = self.tabs.get_mut(self.active);
        tab.render(buf, rows[3], &env);

        match &self.filter_edit {
            Some(edit) => {
                buf.fill(rows[4], Style::new().dim());
                let n = buf.put_in(rows[4], 0, " filter: ", Style::new().bold());
                let rest = Rect::new(rows[4].x + n, rows[4].y, rows[4].w.saturating_sub(n), 1);
                edit.render(buf, rest, Style::new());
            }
            None => {
                let now = Instant::now();
                let message = self
                    .status
                    .as_ref()
                    .filter(|s| now < s.until)
                    .map(|s| (s.text.as_str(), s.error));
                chrome::render_footer(
                    buf,
                    rows[4],
                    &Footer {
                        hint: tab.hint(),
                        filter: tab.filter(),
                        message,
                    },
                );
            }
        }
        if let Some(ov) = &mut self.overlay {
            ov.render(buf, area);
        }
    }
}

#[cfg(test)]
mod tests;
