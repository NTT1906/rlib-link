//! Zero-configuration, cross-platform Rust build deduplicator.
//!
//! Acts as a transparent `RUSTC_WRAPPER` when invoked as `rlib-link <rustc> ...`,
//! and provides cache management subcommands (`gc`, `stats`, `clean`, `config`)
//! otherwise.

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod artifacts;
mod cli;
mod fingerprint;
mod gc;
mod platform;
mod store;
mod wrapper;

use clap::Parser;
use cli::{Cli, Commands, is_wrapper_invocation};

fn main() {
    let args: Vec<String> = std::env::args().collect();

    if is_wrapper_invocation(&args) {
        let rustc = &args[1];
        let rustc_args = args[2..].to_vec();
        let code = wrapper::run_wrapper(rustc, rustc_args);
        std::process::exit(code);
    }

    let cli = Cli::parse_from(args);
    let result = match cli.command {
        Commands::Gc {
            orphans,
            max_size,
            dry_run,
        } => gc::run_gc(orphans, max_size.as_deref(), dry_run),
        Commands::Stats => {
            gc::run_stats();
            Ok(())
        }
        Commands::Clean { yes } => gc::run_clean(yes),
        Commands::Config => {
            gc::run_config();
            Ok(())
        }
    };

    if let Err(e) = result {
        eprintln!("[rlib-link] error: {}", e);
        std::process::exit(1);
    }
}
