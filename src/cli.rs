//! Command-line interface definitions and wrapper-mode detection.

use clap::{Parser, Subcommand};

/// Top-level CLI parser for cache management subcommands.
#[derive(Parser, Debug)]
#[command(
    name = "rlib-link",
    version,
    about = "Zero-configuration, cross-platform Rust build deduplicator via RUSTC_WRAPPER and hardlinks"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

/// Available management subcommands when not running as `RUSTC_WRAPPER`.
#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Garbage-collects unreferenced (orphan) or least-recently-used cache entries.
    Gc {
        /// Removes cached entries with zero remaining hardlinks on disk (`nlink == 1`).
        #[arg(long)]
        orphans: bool,
        /// Evicts least-recently-used entries until total unique cache size is at or below this limit (e.g. `10G`, `500M`).
        #[arg(long)]
        max_size: Option<String>,
        /// Prints what would be removed without deleting anything.
        #[arg(long)]
        dry_run: bool,
    },
    /// Prints cache hit rates, entry counts, and disk space savings.
    Stats,
    /// Removes all cached artifacts across detected cache pools.
    Clean {
        /// Skips the interactive confirmation prompt.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Prints resolved cache directories and platform configuration.
    Config,
}

/// Reports whether `args` matches a Cargo `RUSTC_WRAPPER` invocation (`rlib-link <rustc> [args...]`).
///
/// Rejects leading flags and known subcommand names so CLI invocations never
/// misroute into wrapper mode.
pub fn is_wrapper_invocation(args: &[String]) -> bool {
    if args.len() < 2 {
        return false;
    }
    let first = args[1].as_str();
    if first.starts_with('-') {
        return false;
    }
    if matches!(
        first,
        "gc" | "stats" | "clean" | "config" | "help" | "version"
    ) {
        return false;
    }
    let file_name = std::path::Path::new(first)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(first);
    file_name.eq_ignore_ascii_case("rustc")
        || file_name.to_ascii_lowercase().starts_with("rustc-")
        || file_name.to_ascii_lowercase().starts_with("rustc_")
}
