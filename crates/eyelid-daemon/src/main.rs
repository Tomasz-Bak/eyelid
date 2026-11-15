//! Eyelid daemon standalone executable (`eyelidd`).
//!
//! Modular Linux system monitor and DNS filter daemon integrating
//! in-kernel eBPF observability, cryptographic executable hashing,
//! and RFC 1035 UDP DNS interception with client process attribution.

use std::process;

use eyelid_daemon::config::DaemonConfig;
use eyelid_daemon::coordinator::Coordinator;
use eyelid_daemon::pidfile::PidFile;
use eyelid_daemon::privileges;
use eyelid_daemon::signals;

fn main() {
    let config = match DaemonConfig::from_args_and_file(std::env::args()) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("Error: {}", err);
            process::exit(1);
        }
    };

    if config.show_help {
        print!("{}", DaemonConfig::help_text());
        process::exit(0);
    }

    if config.show_version {
        println!("eyelidd {}", env!("CARGO_PKG_VERSION"));
        process::exit(0);
    }

    if !config.hash_paths.is_empty() {
        let mut hasher = eyelid_telemetry::Blake3Hasher::new(0);
        let mut failed = false;
        for path in &config.hash_paths {
            match hasher.hash_file(path) {
                Ok(h) => println!("{}  {}", eyelid_common::util::hex_encode_32(&h), path.display()),
                Err(err) => {
                    eprintln!("Error: cannot hash '{}': {}", path.display(), err);
                    failed = true;
                }
            }
        }
        process::exit(if failed { 1 } else { 0 });
    }

    if config.check_caps {
        let report = privileges::check_capabilities();
        println!("{}", report.format_report());
        if report.has_required() {
            process::exit(0);
        } else {
            eprintln!("\n{}", report.format_remediation());
            process::exit(1);
        }
    }

    // Unprivileged capability enforcement check:
    // If running unprivileged on a privileged port (< 1024) and missing capabilities,
    // exit immediately with actionable remediation advice.
    // Unprivileged execution on port >= 1024 is permitted for local testing.
    if !privileges::is_root() && privileges::is_privileged_port(config.listen_addr.port()) {
        let report = privileges::check_capabilities();
        if !report.has_required() {
            eprintln!("{}", report.format_remediation());
            process::exit(1);
        }
    }

    // Install POSIX signal handlers for SIGINT, SIGTERM, and SIGHUP
    if let Err(err) = signals::install_handlers() {
        eprintln!("Error installing signal handlers: {}", err);
        process::exit(1);
    }

    // Acquire PID file lock if configured
    let _pidfile = match &config.pidfile {
        Some(path) => match PidFile::create(path) {
            Ok(pf) => Some(pf),
            Err(err) => {
                eprintln!("Error creating PID file '{}': {}", path.display(), err);
                process::exit(1);
            }
        },
        None => None,
    };

    // Initialize and run coordinator
    let coordinator = match Coordinator::new(config) {
        Ok(coord) => coord,
        Err(err) => {
            eprintln!("Error initializing coordinator: {}", err);
            process::exit(1);
        }
    };

    if let Err(err) = coordinator.run() {
        eprintln!("Daemon runtime error: {}", err);
        process::exit(1);
    }
}
