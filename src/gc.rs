//! Reference-counted garbage collection, cache statistics, and configuration output.

use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

use crate::platform::{all_cache_dirs, hardlink_count};
use crate::store::{CacheManifest, CacheStore};

struct EntryInfo {
    store: CacheStore,
    manifest: CacheManifest,
    total_size: u64,
    is_orphan: bool,
}

/// Runs cache garbage collection across all detected cache pools.
///
/// Defaults to orphan eviction (`nlink == 1`) when neither `orphans` nor
/// `max_size` is specified.
///
/// # Errors
///
/// Returns an error if `max_size` cannot be parsed or removing a cache entry fails.
pub fn run_gc(orphans: bool, max_size: Option<&str>, dry_run: bool) -> io::Result<()> {
    let max_bytes = match max_size {
        Some(spec) => Some(parse_size(spec)?),
        None => None,
    };

    let mut entries = collect_entries();
    let mut removed_count = 0usize;
    let mut reclaimed_bytes = 0u64;

    if orphans || max_bytes.is_none() {
        // Default `rlib-link gc` behaves like `--orphans`.
        let mut remaining = Vec::new();
        for entry in entries {
            if entry.is_orphan {
                if dry_run {
                    println!(
                        "[dry-run] remove orphan {} ({}, {})",
                        entry.manifest.crate_name,
                        &entry.manifest.key[..12],
                        format_bytes(entry.total_size)
                    );
                } else {
                    entry.store.remove_entry(&entry.manifest.key)?;
                }
                removed_count += 1;
                reclaimed_bytes += entry.total_size;
            } else {
                remaining.push(entry);
            }
        }
        entries = remaining;
    }

    if let Some(limit) = max_bytes {
        let mut total_size: u64 = entries.iter().map(|e| e.total_size).sum();
        if total_size > limit {
            // Sort oldest-used first (LRU).
            entries.sort_by_key(|e| e.manifest.last_used_at);
            for entry in entries {
                if total_size <= limit {
                    break;
                }
                if dry_run {
                    println!(
                        "[dry-run] evict LRU {} ({}, {})",
                        entry.manifest.crate_name,
                        &entry.manifest.key[..12],
                        format_bytes(entry.total_size)
                    );
                } else {
                    entry.store.remove_entry(&entry.manifest.key)?;
                }
                total_size = total_size.saturating_sub(entry.total_size);
                removed_count += 1;
                reclaimed_bytes += entry.total_size;
            }
        }
    }

    let action = if dry_run {
        "Would reclaim"
    } else {
        "Reclaimed"
    };
    println!(
        "{} {} across {} cache entr{}.",
        action,
        format_bytes(reclaimed_bytes),
        removed_count,
        if removed_count == 1 { "y" } else { "ies" }
    );
    Ok(())
}

/// Prints cache statistics across all detected cache pools.
pub fn run_stats() {
    let dirs = all_cache_dirs();
    let entries = collect_entries();

    let mut total_hits = 0u64;
    let mut total_misses = 0u64;
    let mut total_bytes_saved = 0u64;
    for dir in &dirs {
        let store = CacheStore::new(dir.clone());
        let s = store.load_stats();
        total_hits += s.hits;
        total_misses += s.misses;
        total_bytes_saved += s.bytes_saved;
    }

    let total_size: u64 = entries.iter().map(|e| e.total_size).sum();
    let orphan_entries = entries.iter().filter(|e| e.is_orphan).count();
    let orphan_size: u64 = entries
        .iter()
        .filter(|e| e.is_orphan)
        .map(|e| e.total_size)
        .sum();
    let total_lookups = total_hits + total_misses;
    let hit_rate = if total_lookups > 0 {
        (total_hits as f64 / total_lookups as f64) * 100.0
    } else {
        0.0
    };

    println!("rlib-link stats");
    println!("  Cache pools:       {}", dirs.len());
    for dir in &dirs {
        println!("    - {}", dir.display());
    }
    println!("  Cached entries:    {}", entries.len());
    println!("  Unique disk size:  {}", format_bytes(total_size));
    println!(
        "  Orphan entries:    {} ({})",
        orphan_entries,
        format_bytes(orphan_size)
    );
    println!("  Cache hits:        {}", total_hits);
    println!("  Cache misses:      {}", total_misses);
    println!("  Hit rate:          {:.1}%", hit_rate);
    println!("  Est. space saved:  {}", format_bytes(total_bytes_saved));
}

/// Removes all cached entries across all detected cache pools.
///
/// # Errors
///
/// Returns an error if reading confirmation from stdin or removing a directory fails.
pub fn run_clean(yes: bool) -> io::Result<()> {
    let dirs = all_cache_dirs();
    if !yes {
        println!("This will delete all cached artifacts in:");
        for d in &dirs {
            println!("  - {}", d.display());
        }
        print!("Continue? [y/N] ");
        let _ = io::stdout().flush();
        let mut answer = String::new();
        io::stdin().read_line(&mut answer)?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            println!("Aborted.");
            return Ok(());
        }
    }

    for dir in dirs {
        if dir.exists() {
            fs::remove_dir_all(&dir)?;
            println!("Removed {}", dir.display());
        }
    }
    Ok(())
}

/// Prints resolved cache directories and platform info.
pub fn run_config() {
    println!(
        "OS:      {} ({})",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    match crate::platform::default_cache_dir() {
        Ok(d) => println!("Primary: {}", d.display()),
        Err(e) => println!("Primary: <error: {}>", e),
    }
    let dirs = all_cache_dirs();
    println!("Active pools:");
    for d in dirs {
        println!(
            "  - {}{}",
            d.display(),
            if d.exists() { "" } else { " (not yet created)" }
        );
    }
    let mode = crate::fingerprint::load_native_hash_mode(None);
    println!(
        "Native hash mode: {} (override via RLIB_NATIVE_HASH or [cache].native_hash_mode in config.toml)",
        mode.as_str()
    );
    let verify_integrity = crate::fingerprint::load_verify_integrity(None);
    println!(
        "Verify integrity: {} (override via RLIB_VERIFY_INTEGRITY or [cache].verify_integrity in config.toml)",
        verify_integrity
    );
    let inner = crate::wrapper::load_inner_wrapper(None);
    println!(
        "Inner wrapper: {} (override via RLIB_INNER_WRAPPER or [wrapper].inner_wrapper in config.toml)",
        inner.as_deref().unwrap_or("<none>")
    );
    println!("\nUsage:");
    println!("  RUSTC_WRAPPER=rlib-link cargo build");
    println!("  RUSTC_WRAPPER=rlib-link cargo check");
}

fn collect_entries() -> Vec<EntryInfo> {
    let mut results = Vec::new();
    for dir in all_cache_dirs() {
        let store = CacheStore::new(dir);
        let entries_root = store.entries_root();
        if !entries_root.is_dir() {
            continue;
        }
        let Ok(shards) = fs::read_dir(&entries_root) else {
            continue;
        };
        for shard in shards.flatten() {
            let Ok(keys) = fs::read_dir(shard.path()) else {
                continue;
            };
            for key_dir in keys.flatten() {
                let meta_path = key_dir.path().join("meta.json");
                let Ok(raw) = fs::read_to_string(&meta_path) else {
                    continue;
                };
                let Ok(manifest) = serde_json::from_str::<CacheManifest>(&raw) else {
                    continue;
                };

                let art_dir = store.artifacts_dir(&manifest.key);
                let mut total_size = 0u64;
                let mut all_unreferenced = !manifest.artifacts.is_empty();
                for art in &manifest.artifacts {
                    let p: PathBuf = art_dir.join(&art.file_name);
                    total_size += art.size;
                    match hardlink_count(&p) {
                        Ok(n) if n > 1 => all_unreferenced = false,
                        Ok(_) => {}
                        Err(_) => {}
                    }
                }
                for nat in &manifest.native_files {
                    total_size += nat.size;
                }

                results.push(EntryInfo {
                    store: store.clone(),
                    manifest,
                    total_size,
                    is_orphan: all_unreferenced,
                });
            }
        }
    }
    results
}

/// Parses human-readable byte sizes such as `10G`, `500M`, `1024K`, or raw bytes.
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidInput`] if `input` does not contain a valid
/// unsigned integer with an optional `B`, `K`/`KB`, `M`/`MB`, or `G`/`GB` suffix.
pub fn parse_size(input: &str) -> io::Result<u64> {
    let s = input.trim().to_ascii_uppercase();
    let (num_str, mult): (&str, u64) =
        if let Some(n) = s.strip_suffix("GB").or_else(|| s.strip_suffix('G')) {
            (n, 1024 * 1024 * 1024)
        } else if let Some(n) = s.strip_suffix("MB").or_else(|| s.strip_suffix('M')) {
            (n, 1024 * 1024)
        } else if let Some(n) = s.strip_suffix("KB").or_else(|| s.strip_suffix('K')) {
            (n, 1024)
        } else if let Some(n) = s.strip_suffix('B') {
            (n, 1)
        } else {
            (s.as_str(), 1)
        };
    let val: u64 = num_str.trim().parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid size specification: `{}` (expected e.g. 10G, 500M, 1024K)",
                input
            ),
        )
    })?;
    Ok(val.saturating_mul(mult))
}

/// Formats a byte count using binary IEC units (`B`, `KiB`, `MiB`, `GiB`).
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GiB", b / GB)
    } else if b >= MB {
        format!("{:.2} MiB", b / MB)
    } else if b >= KB {
        format!("{:.1} KiB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_human_sizes() {
        assert_eq!(parse_size("512").unwrap(), 512);
        assert_eq!(parse_size("10K").unwrap(), 10 * 1024);
        assert_eq!(parse_size("500M").unwrap(), 500 * 1024 * 1024);
        assert_eq!(parse_size("10G").unwrap(), 10 * 1024 * 1024 * 1024);
        assert_eq!(parse_size("2GB").unwrap(), 2 * 1024 * 1024 * 1024);
        assert!(parse_size("abc").is_err());
    }
}
