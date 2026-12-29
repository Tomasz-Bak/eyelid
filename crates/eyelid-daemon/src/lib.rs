//! Modular system monitor and passive DNS observer daemon foundation library.
//!
//! Provides CLI parsing, configuration file management, Linux capability inspection,
//! privilege dropping, POSIX signal handling, and PID file locking.

pub mod admin_common;
pub mod config;
pub mod coordinator;
pub mod devices;
pub mod exe_helper;
pub mod hardware_admin;
pub mod image_admin;
pub mod log_guard;
pub mod log_keeper;
pub mod log_tap;
pub mod manifest_admin;
pub mod pidfile;
pub mod pkgdb;
pub mod privileges;
pub mod resolver_tap;
pub mod sd_notify;
pub mod seal_store;
pub mod signals;
pub mod snapshot;

pub use config::{ConfigError, DaemonConfig, OutputFormat, DEFAULT_STALE_SOCKET_TIMEOUT_SECS};
pub use coordinator::Coordinator;
pub use pidfile::PidFile;
pub use privileges::{
    check_capabilities, drop_capabilities, drop_privileges, is_root, CapabilityReport, CAP_NET_RAW,
};
pub use signals::{
    check_and_clear_reload_requested, install_handlers, is_shutdown_requested,
    set_reload_requested, set_shutdown_requested,
};
