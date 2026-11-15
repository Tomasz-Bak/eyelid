//! POSIX signal handling for graceful daemon termination and dynamic configuration reload.

use std::sync::atomic::{AtomicBool, Ordering};

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);
static RELOAD_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn signal_handler(sig: libc::c_int) {
    match sig {
        libc::SIGINT | libc::SIGTERM => {
            SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
        }
        libc::SIGHUP => {
            RELOAD_REQUESTED.store(true, Ordering::SeqCst);
        }
        _ => {}
    }
}

/// Installs POSIX signal handlers for `SIGINT`, `SIGTERM`, and `SIGHUP`.
pub fn install_handlers() -> std::io::Result<()> {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = signal_handler as *const () as usize;
        sa.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut sa.sa_mask);

        for &sig in &[libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            if libc::sigaction(sig, &sa, std::ptr::null_mut()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

/// Returns true if `SIGINT` or `SIGTERM` was received requesting graceful shutdown.
pub fn is_shutdown_requested() -> bool {
    SHUTDOWN_REQUESTED.load(Ordering::SeqCst)
}

/// Checks if `SIGHUP` was received requesting reload, clearing the flag atomically.
pub fn check_and_clear_reload_requested() -> bool {
    RELOAD_REQUESTED.swap(false, Ordering::SeqCst)
}

/// Manually sets the shutdown requested status.
pub fn set_shutdown_requested(val: bool) {
    SHUTDOWN_REQUESTED.store(val, Ordering::SeqCst);
}

/// Manually sets the reload requested status.
pub fn set_reload_requested(val: bool) {
    RELOAD_REQUESTED.store(val, Ordering::SeqCst);
}

#[cfg(test)]
pub(crate) static TEST_SIGNAL_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_reload_signal_lifecycle() {
        let _lock = TEST_SIGNAL_LOCK.lock().unwrap();
        set_reload_requested(false);
        assert!(!check_and_clear_reload_requested());

        set_reload_requested(true);
        assert!(check_and_clear_reload_requested());
        // Second check should be cleared
        assert!(!check_and_clear_reload_requested());
    }

    #[test]
    fn test_install_handlers_and_raise() {
        let _lock = TEST_SIGNAL_LOCK.lock().unwrap();
        install_handlers().expect("failed to install signal handlers");

        set_reload_requested(false);
        unsafe {
            libc::raise(libc::SIGHUP);
        }
        assert!(check_and_clear_reload_requested());
        assert!(!check_and_clear_reload_requested());

        set_shutdown_requested(false);
        unsafe {
            libc::raise(libc::SIGTERM);
        }
        assert!(is_shutdown_requested());

        set_shutdown_requested(false);
        unsafe {
            libc::raise(libc::SIGINT);
        }
        assert!(is_shutdown_requested());

        set_shutdown_requested(false);
    }
}
