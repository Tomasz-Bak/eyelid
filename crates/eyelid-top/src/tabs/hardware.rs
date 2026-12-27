//! Hardware: the six device classes against the baseline file.

mod names;

use super::{is_navigation, navigate, pane_style, short_utc, DocCtx, Env, Outcome, Request, Tab};
use crate::model::{BaselineState, HwItem, InventoryCheck, ItemStatus};
use eyelid_common::device::attr;
use eyelid_common::{format_time, DeviceAction, DeviceClass};
use eyelid_tui::buffer::{Buffer, Rect};
use eyelid_tui::keys::Key;
use eyelid_tui::layout::{hsplit, vsplit, Constraint};
use eyelid_tui::style::{Color, Style};
use eyelid_tui::text::format_age;
use eyelid_tui::widgets::table::{Align, Cell, Column, Row, Table, TableState};
use names::Namer;
use std::collections::HashSet;

/// Width of the class list.
pub(crate) const CLASS_PANE_W: u16 = 41;
/// Most related alerts listed in an item's detail.
const MAX_RELATED: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pane {
    Classes,
    Items,
}

/// How an item compares with the baseline, as listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowStatus {
    Known,
    New,
    Changed,
    Tombstoned,
    /// In the baseline but not present.
    Missing,
    NoBaseline,
}

impl RowStatus {
    fn label(self) -> &'static str {
        match self {
            Self::Known => "known",
            Self::New => "NEW",
            Self::Changed => "CHANGED",
            Self::Tombstoned => "tombstoned",
            Self::Missing => "MISSING",
            Self::NoBaseline => "no baseline",
        }
    }

    fn style(self) -> Style {
        match self {
            Self::Known => Style::new().fg(Color::Green),
            Self::New => Style::new().fg(Color::Yellow).bold(),
            Self::Changed => Style::new().fg(Color::Magenta).bold(),
            Self::Tombstoned => Style::new().fg(Color::Gray),
            Self::Missing => Style::new().fg(Color::Red).bold(),
            Self::NoBaseline => Style::new().fg(Color::Gray),
        }
    }

    /// Needs the operator's attention.
    fn attention(self) -> bool {
        matches!(self, Self::New | Self::Changed | Self::Missing)
    }
}

/// Whether a listed device is here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Presence {
    Present,
    /// Seen in this boot, gone since (removed, or no longer in an inventory).
    Removed,
    /// Known only from the baseline.
    Unseen,
}

/// One listed device of a class.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ItemRow {
    key: String,
    status: RowStatus,
    /// Attributes that differ from the baseline.
    changed: Vec<String>,
    device: String,
    presence: Presence,
    /// How the item was first learned of (`None`: an inventory); unused for `Unseen`.
    first_action: Option<DeviceAction>,
    last_change_ns: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Counts {
    present: usize,
    new: usize,
    changed: usize,
    missing: usize,
    removed: usize,
}

/// Statuses of one class, valid for the generations they were computed at.
struct ClassCache {
    /// [`hw_generation`] of the class.
    hw_gen: u64,
    baseline_gen: u64,
    rows: Vec<ItemRow>,
    counts: Counts,
}

pub struct HardwareTab {
    class: DeviceClass,
    focus: Pane,
    classes: TableState,
    items: TableState,
    filter: String,
    cache: [Option<ClassCache>; 6],
}

impl Default for HardwareTab {
    fn default() -> Self {
        let mut classes = TableState::new();
        classes.selected = Some(DeviceClass::Usb.as_str().to_string());
        Self {
            class: DeviceClass::Usb,
            focus: Pane::Classes,
            classes,
            items: TableState::new(),
            filter: String::new(),
            cache: Default::default(),
        }
    }
}

/// Changes whenever what the rows of `class` are made of changes: network interfaces are
/// named after their PCI or USB parent. Generations only grow, so the sum does too.
fn hw_generation(env: &Env, class: DeviceClass) -> u64 {
    let hw = &env.model.hardware;
    match class {
        DeviceClass::Net => {
            hw.generation(class) + hw.generation(DeviceClass::Pci) + hw.generation(DeviceClass::Usb)
        }
        _ => hw.generation(class),
    }
}

/// How an item was learned of, for the SOURCE column.
fn source_short(action: Option<DeviceAction>) -> &'static str {
    match action {
        None => "inventory",
        Some(DeviceAction::Add) => "hotplug",
        Some(DeviceAction::Remove) => "removal",
        Some(a) => a.as_str(),
    }
}

/// How an item was learned of or last changed, for the details.
fn source_long(action: Option<DeviceAction>) -> &'static str {
    match action {
        None => "inventory",
        Some(DeviceAction::Add) => "hotplug add event",
        Some(DeviceAction::Remove) => "remove event",
        Some(DeviceAction::Change) => "change event",
        Some(DeviceAction::Bind) => "driver bind event",
        Some(DeviceAction::Unbind) => "driver unbind event",
        Some(DeviceAction::Move) => "move event",
        Some(DeviceAction::Rescan) => "rescan",
    }
}

/// Devices seen in this boot that are gone now.
fn removed_style() -> Style {
    Style::new().fg(Color::Red)
}

fn inventory_label(check: Option<&InventoryCheck>) -> (&'static str, Style) {
    match check {
        None => ("-", Style::new().fg(Color::Gray)),
        Some(InventoryCheck::Verified) => ("verified", Style::new().fg(Color::Green)),
        Some(InventoryCheck::Incomplete { .. }) => ("incomplete", Style::new().fg(Color::Yellow)),
        Some(InventoryCheck::Mismatch { .. }) => ("MISMATCH", Style::new().fg(Color::Red).bold()),
    }
}

/// Whether two paths name the same file (compared canonicalized when both exist).
fn same_file(a: &str, b: &str) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

/// `s` as one shell word.
fn shell_quote(s: &str) -> String {
    let plain = !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c));
    if plain {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// The popup of `a`: the command an administrator runs (eyelid-top never runs it).
fn accept_lines(class: DeviceClass, row: &ItemRow) -> Vec<String> {
    let id = format!("{}:{}", class.as_str(), row.key);
    let (verb, why) = if row.status == RowStatus::Missing {
        (
            "remove",
            "This device is in the baseline but not present. To drop it from the baseline, an\nadministrator runs:",
        )
    } else {
        (
            "accept",
            "To accept this device into the baseline, an administrator runs:",
        )
    };
    let mut lines: Vec<String> = why.lines().map(str::to_string).collect();
    lines.push(String::new());
    if id.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
        lines.push(format!(
            "  sudo eyelidd hardware {verb} --reason 'TEXT' {}",
            shell_quote(&id)
        ));
    } else {
        lines.push("  (the device key has characters that cannot be shown safely;".into());
        lines.push("   find it with: eyelid-log hardware)".into());
    }
    lines.push(String::new());
    if row.presence == Presence::Removed && verb == "accept" {
        lines.push("The device is not present now: accept reads the live hardware, so".into());
        lines.push("plug it in again before running the command.".into());
    }
    lines.push("Replace TEXT with the reason for the change.".into());
    lines.push("eyelid-top never runs this command.".into());
    lines
}

impl HardwareTab {
    /// Recomputes the statuses of every class whose hardware or the baseline changed.
    fn refresh(&mut self, env: &Env) {
        let baseline_gen = env.baseline.generation();
        for class in DeviceClass::ALL {
            let hw_gen = hw_generation(env, class);
            let slot = &mut self.cache[class as usize];
            if slot
                .as_ref()
                .is_some_and(|c| c.hw_gen == hw_gen && c.baseline_gen == baseline_gen)
            {
                continue;
            }
            *slot = Some(compute(env, class, hw_gen, baseline_gen));
        }
    }

    fn rows(&self) -> &[ItemRow] {
        self.cache[self.class as usize]
            .as_ref()
            .map_or(&[][..], |c| &c.rows)
    }

    fn classes_table(&self, env: &Env) -> Table {
        let mut table = Table::new(vec![
            Column::fixed("CLASS", 5, Align::Left),
            Column::fixed("PRES", 4, Align::Right),
            Column::fixed("NEW", 3, Align::Right),
            Column::fixed("CHG", 3, Align::Right),
            Column::fixed("MISS", 4, Align::Right),
            Column::fixed("GONE", 4, Align::Right),
            Column::flex("INVENTORY", Align::Left),
        ]);
        let num = |n: usize, style: Style| {
            if n == 0 {
                Cell::styled("-", Style::new().fg(Color::Gray))
            } else {
                Cell::styled(n.to_string(), style)
            }
        };
        for class in DeviceClass::ALL {
            let counts = self.cache[class as usize]
                .as_ref()
                .map(|c| c.counts.clone())
                .unwrap_or_default();
            let (inv, inv_style) =
                inventory_label(env.model.hardware.inventory(class).map(|m| &m.check));
            table.push(Row::new(
                class.as_str(),
                vec![
                    Cell::plain(class.as_str()),
                    Cell::plain(counts.present.to_string()),
                    num(counts.new, RowStatus::New.style()),
                    num(counts.changed, RowStatus::Changed.style()),
                    num(counts.missing, RowStatus::Missing.style()),
                    num(counts.removed, removed_style()),
                    Cell::styled(inv, inv_style),
                ],
            ));
        }
        table
    }

    fn items_table(&self, env: &Env) -> Table {
        let mut table = Table::new(vec![
            Column::fixed("STATUS", 11, Align::Left),
            Column::fixed("KEY", 22, Align::Left),
            Column::flex("DEVICE", Align::Left),
            Column::fixed("PRESENT", 7, Align::Left),
            Column::fixed("SOURCE", 9, Align::Left),
            Column::fixed("LAST CHANGE", 11, Align::Right),
        ]);
        table.filter = self.filter.clone();
        let gone = Style::new().fg(Color::Gray);
        for r in self.rows() {
            let last = if r.last_change_ns == 0 {
                "-".to_string()
            } else {
                format!(
                    "{} ago",
                    format_age(env.now_ns.saturating_sub(r.last_change_ns))
                )
            };
            let (key, device, presence, source) = match r.presence {
                Presence::Present => (
                    Cell::plain(r.key.as_str()),
                    Cell::plain(r.device.as_str()),
                    Cell::plain("yes"),
                    Cell::plain(source_short(r.first_action)),
                ),
                Presence::Removed => (
                    Cell::styled(r.key.as_str(), gone),
                    Cell::styled(r.device.as_str(), gone),
                    Cell::styled("REMOVED", removed_style()),
                    Cell::styled(source_short(r.first_action), gone),
                ),
                Presence::Unseen => (
                    Cell::styled(r.key.as_str(), gone),
                    Cell::styled(r.device.as_str(), gone),
                    Cell::styled("no", gone),
                    Cell::styled("baseline", gone),
                ),
            };
            table.push(Row::new(
                r.key.as_str(),
                vec![
                    Cell::styled(r.status.label(), r.status.style()),
                    key,
                    device,
                    presence,
                    source,
                    Cell::plain(last),
                ],
            ));
        }
        table
    }

    fn events_table(&self, env: &Env) -> Table {
        let mut table = Table::new(vec![
            Column::fixed("TIME UTC", 12, Align::Left),
            Column::fixed("ACTION", 7, Align::Left),
            Column::fixed("CLASS", 5, Align::Left),
            Column::fixed("KEY", 28, Align::Left),
            Column::flex("DEVICE", Align::Left),
        ]);
        table.filter = self.filter.clone();
        let namer = Namer::new(env);
        for (i, ev) in env.model.device_events.iter().enumerate().rev() {
            let name = ev
                .item
                .as_ref()
                .map(|it| namer.describe(it))
                .unwrap_or_default();
            let detail = if name.is_empty() {
                ev.devpath.clone()
            } else {
                format!("{name} ({})", ev.devpath)
            };
            let action = match ev.action {
                DeviceAction::Add => Style::new().fg(Color::Cyan),
                DeviceAction::Remove => removed_style(),
                DeviceAction::Change | DeviceAction::Move | DeviceAction::Rescan => {
                    Style::new().fg(Color::Yellow)
                }
                DeviceAction::Bind | DeviceAction::Unbind => Style::new(),
            };
            table.push(Row::new(
                i.to_string(),
                vec![
                    Cell::plain(format_time(ev.timestamp_ns)),
                    Cell::styled(ev.action.as_str(), action),
                    Cell::plain(ev.class.as_str()),
                    Cell::plain(ev.item.as_ref().map_or("-", |it| it.key.as_str())),
                    Cell::plain(detail),
                ],
            ));
        }
        table
    }

    /// Follows the class list's selection.
    fn sync_class(&mut self) {
        let sel = self
            .classes
            .selected
            .as_deref()
            .and_then(DeviceClass::parse)
            .unwrap_or(self.class);
        if sel != self.class {
            self.class = sel;
            self.items = TableState::new();
        }
    }

    /// Shows `key` of `class` selected in the item list.
    pub fn select(&mut self, class: DeviceClass, key: &str) {
        self.class = class;
        self.classes.selected = Some(class.as_str().to_string());
        self.items = TableState::new();
        self.items.selected = Some(key.to_string());
        self.focus = Pane::Items;
    }

    /// The class and key of the selected item.
    #[cfg(test)]
    pub fn selection(&self) -> (DeviceClass, Option<&str>) {
        (self.class, self.items.selected.as_deref())
    }

    fn baseline_line(env: &Env) -> (String, Style) {
        let b = env.baseline;
        let path = b.path().display();
        let mut style = Style::new().dim();
        let mut text = match b.state() {
            BaselineState::Missing => format!(" baseline {path}: missing"),
            BaselineState::Unreadable(e) => format!(" baseline {path}: unreadable: {e}"),
            BaselineState::Invalid(e) => format!(" baseline {path}: invalid: {e}"),
            BaselineState::Loaded { fingerprint, .. } => {
                format!(" baseline {path}: loaded, fingerprint {fingerprint}")
            }
        };
        match b.fingerprint() {
            Some(fingerprint) => {
                if let Some(d) = &env.model.daemon_baseline {
                    if !same_file(&d.path, &b.path().to_string_lossy()) {
                        text.push_str(&format!("  daemon uses {}", d.path));
                    } else if d.fingerprint != fingerprint {
                        text.push_str(&format!(
                            "  WARNING: the daemon has not loaded this file's current content (daemon fingerprint {})",
                            d.fingerprint
                        ));
                        style = Style::new().fg(Color::Yellow).bold();
                    }
                }
            }
            None => style = Style::new().fg(Color::Yellow),
        }
        (text, style)
    }

    fn item_detail(&self, env: &Env, row: &ItemRow) -> Vec<String> {
        let class = self.class;
        let hw = env.model.hardware.get(class, &row.key);
        let base = env.baseline.item(class, &row.key);
        let namer = Namer::new(env);
        let mut lines = vec![
            format!("class:        {}", class.as_str()),
            format!("key:          {}", row.key),
        ];
        let status = if row.changed.is_empty() {
            row.status.label().to_string()
        } else {
            format!("{} ({})", row.status.label(), row.changed.join(", "))
        };
        lines.push(format!("status:       {status}"));
        let attrs = hw.map(|h| &h.item).or(base);
        if let Some(item) = attrs {
            let name = namer.describe(item);
            if !name.is_empty() {
                lines.push(format!("name:         {name}"));
            }
            if class == DeviceClass::Pci {
                if let Some((base_class, sub)) = namer.pci_class(item) {
                    let kind = match sub {
                        Some(sub) => format!("{base_class} / {sub}"),
                        None => base_class,
                    };
                    lines.push(format!("kind:         {kind}"));
                }
                if let Some(s) = namer.pci_subsystem(item) {
                    lines.push(format!("subsystem:    {s}"));
                }
            }
        }
        match hw {
            Some(h) if h.present => lines.push("present:      yes".into()),
            Some(_) => lines.push("present:      REMOVED (seen in this boot, gone since)".into()),
            None => lines.push("present:      no (known only from the baseline)".into()),
        }
        lines.push("registration:".into());
        if let Some(item) = attrs {
            if let Some(bus) = item.attr(attr::BUS) {
                lines.push(format!("  bus:         {bus}"));
            }
            if let Some(p) = item.attr(attr::PARENT) {
                match namer.parent(p) {
                    Some(name) => lines.push(format!("  parent:      {p} ({name})")),
                    None => lines.push(format!("  parent:      {p}")),
                }
            }
            if let Some(port) = item.attr(attr::PORT) {
                lines.push(format!("  port:        {port}"));
            }
            match item.attr(attr::DRIVER) {
                Some(d) => lines.push(format!("  driver:      {d}")),
                None if class == DeviceClass::Pci => lines.push("  driver:      none bound".into()),
                None => {}
            }
        }
        if let Some(h) = hw {
            if !h.devpath.is_empty() {
                lines.push(format!("  devpath:     {}", h.devpath));
            }
            lines.push(format!(
                "  first seen:  {} (via {})",
                eyelid_common::util::format_utc(h.first_seen_ns),
                source_long(h.first_action)
            ));
            let how = match (h.present, h.last_action) {
                (false, None) => "no longer in the inventory",
                (_, a) => source_long(a),
            };
            lines.push(format!(
                "  last change: {} (via {how})",
                eyelid_common::util::format_utc(h.last_change_ns)
            ));
        } else {
            lines.push("  not seen in this boot".into());
        }
        lines.push("attributes:".into());
        match attrs {
            Some(item) if !item.attrs.is_empty() => {
                for (k, v) in &item.attrs {
                    let mark = if row.changed.contains(k) {
                        "   <- changed"
                    } else {
                        ""
                    };
                    lines.push(format!("  {k}: {v}{mark}"));
                }
            }
            _ => lines.push("  -".into()),
        }
        match base {
            Some(b) if hw.is_some() => {
                lines.push("baseline attributes:".into());
                for (k, v) in &b.attrs {
                    let mark = if row.changed.contains(k) {
                        "   <- differs"
                    } else {
                        ""
                    };
                    lines.push(format!("  {k}: {v}{mark}"));
                }
                for k in row.changed.iter().filter(|k| b.attr(k).is_none()) {
                    lines.push(format!("  {k}: (not in the baseline)   <- differs"));
                }
            }
            Some(_) => {}
            None => lines.push("baseline:     not listed".into()),
        }
        if let Some(a) = env.baseline.annotation(class, &row.key) {
            lines.push(format!(
                "annotation:   changed {} by {} ({}) reason: {}",
                a.changed, a.by, a.basis, a.reason
            ));
        }
        let related: Vec<_> = env
            .model
            .alerts
            .iter()
            .rev()
            .filter(|e| e.n.details.iter().any(|(k, v)| k == "key" && *v == row.key))
            .collect();
        lines.push(format!("related alerts: {}", related.len()));
        for e in related.iter().take(MAX_RELATED) {
            lines.push(format!(
                "  {} {} {}: {}",
                short_utc(e.n.timestamp_ns),
                e.n.severity.as_str(),
                e.n.rule,
                e.n.summary
            ));
        }
        if related.len() > MAX_RELATED {
            lines.push(format!("  ... and {} more", related.len() - MAX_RELATED));
        }
        lines
    }
}

/// Statuses of the items of `class` against the loaded baseline.
fn compute(env: &Env, class: DeviceClass, hw_gen: u64, baseline_gen: u64) -> ClassCache {
    let hw = &env.model.hardware;
    let missing = env.baseline.missing(class, hw);
    let missing_keys: HashSet<&str> = missing.iter().map(|i| i.key.as_str()).collect();
    let namer = Namer::new(env);

    let describe_hw = |h: &HwItem| {
        let d = namer.describe(&h.item);
        if d.is_empty() {
            h.devpath.clone()
        } else {
            d
        }
    };
    let mut rows: Vec<ItemRow> = hw
        .items(class)
        .map(|h| {
            let (status, changed) = if !h.present && missing_keys.contains(h.item.key.as_str()) {
                (RowStatus::Missing, Vec::new())
            } else {
                match env.baseline.status(class, h) {
                    ItemStatus::Known => (RowStatus::Known, Vec::new()),
                    ItemStatus::New => (RowStatus::New, Vec::new()),
                    ItemStatus::Changed(attrs) => (RowStatus::Changed, attrs),
                    ItemStatus::Tombstoned => (RowStatus::Tombstoned, Vec::new()),
                    ItemStatus::NoBaseline => (RowStatus::NoBaseline, Vec::new()),
                }
            };
            ItemRow {
                key: h.item.key.clone(),
                status,
                changed,
                device: describe_hw(h),
                presence: if h.present {
                    Presence::Present
                } else {
                    Presence::Removed
                },
                first_action: h.first_action,
                last_change_ns: h.last_change_ns,
            }
        })
        .collect();
    for item in &missing {
        if hw.get(class, &item.key).is_none() {
            rows.push(ItemRow {
                key: item.key.clone(),
                status: RowStatus::Missing,
                changed: Vec::new(),
                device: namer.describe(item),
                presence: Presence::Unseen,
                first_action: None,
                last_change_ns: 0,
            });
        }
    }
    // Attention first; within each group present devices before removed and unseen ones.
    let order = |r: &ItemRow| (!r.status.attention(), r.presence != Presence::Present);
    rows.sort_by(|a, b| (order(a), &a.key).cmp(&(order(b), &b.key)));

    let present = |r: &&ItemRow| r.presence == Presence::Present;
    let counts = Counts {
        present: hw.class(class).present_count(),
        new: rows
            .iter()
            .filter(present)
            .filter(|r| r.status == RowStatus::New)
            .count(),
        changed: rows
            .iter()
            .filter(present)
            .filter(|r| r.status == RowStatus::Changed)
            .count(),
        missing: missing.len(),
        removed: rows
            .iter()
            .filter(|r| r.presence == Presence::Removed)
            .count(),
    };
    ClassCache {
        hw_gen,
        baseline_gen,
        rows,
        counts,
    }
}

impl Tab for HardwareTab {
    fn hint(&self) -> &'static str {
        "Left/Right pane  Enter details  a accept command"
    }

    fn filter(&self) -> &str {
        &self.filter
    }

    fn set_filter(&mut self, filter: &str) {
        self.filter = filter.to_string();
    }

    fn render(&mut self, buf: &mut Buffer, area: Rect, env: &Env) {
        if area.is_empty() {
            return;
        }
        self.refresh(env);
        self.sync_class();
        let parts = vsplit(
            area,
            &[
                Constraint::Fixed(1),
                Constraint::Fill(3),
                Constraint::Fill(1),
            ],
        );
        let (text, style) = Self::baseline_line(env);
        buf.put_in(parts[0], 0, &text, style);

        let panes = hsplit(
            parts[1],
            &[
                Constraint::Fixed(CLASS_PANE_W.min(area.w)),
                Constraint::Fill(1),
            ],
        );
        let mut classes = self.classes_table(env);
        classes.selected_style = pane_style(self.focus == Pane::Classes);
        classes.render_auto(buf, panes[0], &mut self.classes);

        let mut items = self.items_table(env);
        items.selected_style = pane_style(self.focus == Pane::Items);
        // One column of air between the panes.
        let right = Rect::new(
            panes[1].x.saturating_add(1),
            panes[1].y,
            panes[1].w.saturating_sub(1),
            panes[1].h,
        );
        items.render_auto(buf, right, &mut self.items);

        // Events are only listed: nothing in this pane is ever selected.
        let mut state = TableState::new();
        self.events_table(env).render(buf, parts[2], &mut state);
    }

    fn on_key(&mut self, key: Key, env: &Env) -> Outcome {
        self.refresh(env);
        match key {
            Key::Left => self.focus = Pane::Classes,
            Key::Right => self.focus = Pane::Items,
            k if is_navigation(k) => match self.focus {
                Pane::Classes => {
                    let table = self.classes_table(env);
                    navigate(&mut self.classes, &table, k);
                    self.sync_class();
                }
                Pane::Items => {
                    let table = self.items_table(env);
                    navigate(&mut self.items, &table, k);
                }
            },
            Key::Enter | Key::Char('a') => {
                if self.focus == Pane::Classes {
                    if key == Key::Enter {
                        self.focus = Pane::Items;
                        return Outcome::Handled;
                    }
                    return Outcome::Ignored;
                }
                let table = self.items_table(env);
                self.items.ensure(&table);
                let Some(sel) = table.selected_row(&self.items) else {
                    return Outcome::Ignored;
                };
                let Some(row) = self.rows().iter().find(|r| r.key == sel.key).cloned() else {
                    return Outcome::Ignored;
                };
                let (title, lines) = if key == Key::Enter {
                    (
                        format!("{} {}", self.class.as_str(), row.key),
                        self.item_detail(env, &row),
                    )
                } else {
                    ("accept device".to_string(), accept_lines(self.class, &row))
                };
                return Outcome::Request(Request::Detail {
                    title,
                    lines,
                    ctx: DocCtx::default(),
                });
            }
            _ => return Outcome::Ignored,
        }
        Outcome::Handled
    }
}
