//! Popups drawn over the tabs.

use crate::export::ExportFlow;
use crate::tabs::DocCtx;
use eyelid_tui::buffer::{Buffer, Rect};
use eyelid_tui::style::Style;
use eyelid_tui::widgets::pager::Pager;
use eyelid_tui::widgets::popup::Popup;
use eyelid_tui::worker::Job;

/// `Ok(None)`: cancelled.
pub type DrillResult = Result<Option<Vec<String>>, String>;

/// A text popup: help, an alert, a device.
pub struct Doc {
    pub title: String,
    pub pager: Pager,
    pub ctx: DocCtx,
}

/// A report, timeline or summary being computed, then shown.
pub struct DrillPopup {
    pub title: String,
    pub job: Option<Job<DrillResult>>,
    pub percent: u64,
    pub pager: Pager,
    pub error: Option<String>,
}

pub enum Overlay {
    Doc(Doc),
    Drill(DrillPopup),
    Export(ExportFlow),
}

fn big_popup(title: &str, screen: Rect) -> Popup {
    Popup::new(
        title,
        screen.w.saturating_sub(4),
        screen.h.saturating_sub(2),
    )
}

/// Draws the pager above a one-row hint at the bottom of `inner`.
fn pager_with_hint(buf: &mut Buffer, inner: Rect, pager: &mut Pager, hint: &str) {
    if inner.is_empty() {
        return;
    }
    let text = Rect::new(inner.x, inner.y, inner.w, inner.h.saturating_sub(1));
    pager.render(buf, text);
    buf.put_in(inner, inner.h - 1, hint, Style::new().dim());
}

impl Overlay {
    pub fn render(&mut self, buf: &mut Buffer, screen: Rect) {
        match self {
            Overlay::Doc(d) => {
                let inner = big_popup(&d.title, screen).render(buf, screen);
                let mut hint = String::new();
                if d.ctx.pid.is_some() {
                    hint.push_str("r report  t timeline  ");
                }
                if d.ctx.hardware.is_some() {
                    hint.push_str("h hardware  ");
                }
                hint.push_str("/ search  Esc close");
                pager_with_hint(buf, inner, &mut d.pager, &hint);
            }
            Overlay::Drill(d) => {
                let inner = big_popup(&d.title, screen).render(buf, screen);
                let hint = match (&d.job, &d.error) {
                    (Some(_), _) => format!("scanning {}%  Esc cancel", d.percent),
                    (None, Some(e)) => format!("failed: {e}  Esc close"),
                    (None, None) => "/ search  Esc close".to_string(),
                };
                pager_with_hint(buf, inner, &mut d.pager, &hint);
            }
            Overlay::Export(flow) => {
                let w = screen.w.saturating_sub(4).min(72);
                let inner = Popup::new("export alerts", w, 5).render(buf, screen);
                if inner.is_empty() {
                    return;
                }
                match (flow.confirming(), flow.edit()) {
                    (Some(path), _) => {
                        buf.put_in(inner, 0, &format!("{path} exists"), Style::new());
                        buf.put_in(inner, 1, "overwrite? y/N", Style::new().bold());
                    }
                    (None, Some(edit)) => {
                        buf.put_in(
                            inner,
                            0,
                            &format!("write {} alerts to (.csv = CSV):", flow.count()),
                            Style::new(),
                        );
                        if inner.h > 1 {
                            edit.render(
                                buf,
                                Rect::new(inner.x, inner.y + 1, inner.w, 1),
                                Style::new(),
                            );
                        }
                        buf.put_in(inner, 2, "Enter write  Esc cancel", Style::new().dim());
                    }
                    (None, None) => {}
                }
            }
        }
    }
}
