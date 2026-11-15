//! Modular system monitor and DNS filter daemon foundation library.
//!
//! Provides CLI parsing, configuration file management, Linux capability inspection,
//! privilege dropping, POSIX signal handling, and PID file locking.

pub mod config;
pub mod coordinator;
pub mod exe_helper;
pub mod pidfile;
pub mod privileges;
pub mod resolv;
pub mod resolv_guard;
pub mod signals;
#[cfg(test)]
pub(crate) mod test_support;

pub use config::{ConfigError, DaemonConfig, OutputFormat, DEFAULT_STALE_SOCKET_TIMEOUT_SECS};
pub use coordinator::Coordinator;
pub use pidfile::PidFile;
pub use privileges::{
    check_capabilities, drop_privileges, is_privileged_port, is_root, CapabilityReport,
    CAP_NET_BIND_SERVICE, PRIVILEGED_PORT_LIMIT,
};
pub use signals::{
    check_and_clear_reload_requested, install_handlers, is_shutdown_requested,
    set_reload_requested, set_shutdown_requested,
};
