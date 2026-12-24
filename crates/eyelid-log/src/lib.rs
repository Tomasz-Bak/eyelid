//! Reader, filter, summary, process timeline, integrity verification and key setup for eyelidd
//! binary (`.elog`) logs.

pub mod coverage;
#[cfg(test)]
mod fixtures;
pub mod filter;
pub mod input;
pub mod keys;
pub mod report;
pub mod summary;
mod text;
pub mod time;
pub mod timeline;
pub mod verify;
