#![deny(unsafe_code)]

//! Nuka v5.4.0 backend server binary and unified `nuka-server admin` CLI.
//! Zero `ort`. Idle RSS budget <= 192 MiB.

use std::sync::Arc;

use clap::Parser;
use nuka_infra_common::crypto::RedactingJsonLayer;
use nuka_infra_common::crypto::disable_core_dumps;
use nuka_infra_common::system_clock::SystemClock;
use nuka_server::admin::{OsCommandRunner, execute_admin};
use nuka_server::cli::{Cli, Command};
use nuka_server::{active_packs, compiled_sku};
use tracing_subscriber::prelude::*;

fn init_tracing(clock: Arc<SystemClock>) {
    let layer = RedactingJsonLayer::with_clock(std::io::stderr(), clock);
    let _ = tracing_subscriber::registry().with(layer).try_init();
}

fn main() {
    let _ = disable_core_dumps();
    let clock = Arc::new(SystemClock::new());
    init_tracing(clock.clone());

    let cli = Cli::parse();
    match cli.command {
        Some(Command::Admin { action }) => {
            let stdin = std::io::stdin();
            let mut locked = stdin.lock();
            let runner = OsCommandRunner;
            match execute_admin(action, clock, &mut locked, &runner) {
                Ok(output) => match serde_json::to_string_pretty(&output) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("error: failed to serialize output: {e}");
                        std::process::exit(1);
                    }
                },
                Err(err) => {
                    eprintln!("error: {err}");
                    std::process::exit(1);
                }
            }
        }
        None => {
            println!(
                "nuka-server v{} (sku: {}, packs: {:?})",
                env!("CARGO_PKG_VERSION"),
                compiled_sku(),
                active_packs()
            );
        }
    }
}
