//! Point-in-time process report: what was pid N at time T, who started it, what it started,
//! which sockets it held and what it did around T.
//!
//! One pass over the log. Every exec/exit of every pid goes into a compact lifetime index
//! (needed for ancestry, children and siblings); full records are kept only for the target pid.
//!
//! Daemon `boot`/`shutdown` markers give the system-boot boundaries (grouped by boot id) and the
//! periods the daemon was down. Logs without markers fall back to a pid-drop heuristic.

const MAX_CHILDREN: usize = 20;
const MAX_SIBLINGS: usize = 20;
/// Ancestry depth: default and upper bound for `ReportBuilder::with_depth`.
pub const DEFAULT_DEPTH: usize = 5;
pub const MAX_DEPTH: usize = 64;
/// Lifetimes after a candidate boot reset that must also show the pid drop.
const BOOT_CONFIRM: usize = 3;
/// Exec-in-place images kept per lifetime; older middle steps are dropped (and counted).
const MAX_EXEC_STEPS: usize = 64;
/// Daemon-down periods listed individually; the total is always exact.
const MAX_GAPS: usize = 10;
/// Device events listed in a report (the nearest to T); the total in the window is exact.
const MAX_DEVICES: usize = 20;
/// Boot markers without a shared boot id are one system boot when their boot times are this close.
const BOOT_TIME_TOLERANCE_NS: u64 = 2_000_000_000;

mod boot;
mod builder;
mod finish;
mod model;
mod render;

pub use builder::ReportBuilder;
pub use model::*;

#[cfg(test)]
mod tests;
