#![forbid(unsafe_code)]

mod app;
mod chrome;
mod cli;
mod export;
mod headless;
mod ids;
mod jobs;
mod load;
mod model;
mod overlay;
mod tabs;
#[cfg(test)]
mod testutil;

use cli::{parse_args, Cli, Mode, UsageError, USAGE};
use eyelid_tui::app::run;
use std::process::exit;

fn die(code: i32, msg: impl std::fmt::Display) -> ! {
    eprintln!("eyelid-top: {msg}");
    exit(code);
}

fn main() {
    let opts = match parse_args(std::env::args().skip(1)) {
        Ok(Cli::Run(opts)) => opts,
        Ok(Cli::Help) => {
            println!("{USAGE}");
            exit(0);
        }
        Ok(Cli::Version) => {
            println!("eyelid-top {}", env!("CARGO_PKG_VERSION"));
            exit(0);
        }
        Err(UsageError) => {
            eprintln!("{USAGE}");
            exit(2);
        }
    };

    let mut top = load::open_top(&opts).unwrap_or_else(|f| die(f.code, f.msg));
    match opts.mode {
        Mode::Interactive => {
            top.begin_history();
            if let Err(err) = run(&mut top) {
                die(1, format_args!("terminal: {err}"));
            }
            if let Some(msg) = top.failure.take() {
                die(1, msg);
            }
        }
        Mode::Snapshot { cols, rows, tab } => {
            top.load_history_blocking();
            for line in headless::snapshot(&mut top, cols, rows, tab) {
                println!("{line}");
            }
        }
        Mode::Export {
            file,
            format,
            force,
        } => {
            top.load_history_blocking();
            match headless::export_alerts(&top, &file, format, force) {
                Ok(msg) => eprintln!("eyelid-top: {msg}"),
                Err(f) => die(f.code, f.msg),
            }
        }
    }
}
