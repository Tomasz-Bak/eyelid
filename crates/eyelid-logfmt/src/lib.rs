//! Framed, hash-chained and forward-secure sealed log format for eyelidd
//! (see ARCHITECTURE.md sections 6 and 10).

pub mod body;
pub mod chain;
pub mod codec;
pub mod decoder;
pub mod encoder;
pub mod follow;
pub mod frame;
pub mod history;
pub mod json;
pub mod kind;
pub mod notice;
pub mod notification;
pub mod reader;
pub mod render;
pub mod seal;
pub mod segment;

pub use body::split_inventory;

/// Directory holding the log segments.
pub const DEFAULT_LOG_DIR: &str = "/var/log/eyelid";
/// Symlink in the log directory that points at the newest segment.
pub const CURRENT_LINK: &str = "current.elog";
/// Forward-secure sealing state written by `eyelid-log setup-keys`.
pub const DEFAULT_SEAL_KEY_PATH: &str = "/var/lib/eyelid/seal.key";
