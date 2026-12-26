//! Reader, filter, summary, process timeline, integrity verification and key setup for eyelidd
//! binary (`.elog`) logs.

pub mod backfill;
pub mod coverage;
pub mod device;
pub mod export;
pub mod filter;
#[cfg(test)]
mod fixtures;
pub mod hardware;
pub mod input;
pub mod keys;
pub mod report;
pub mod summary;
mod text;
pub mod time;
pub mod timeline;
pub mod verify;
pub mod verify_json;
