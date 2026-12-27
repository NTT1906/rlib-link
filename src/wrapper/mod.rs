//! `RUSTC_WRAPPER` orchestration for cache lookups, locked population, and output replay.

pub mod args;

use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use crate::artifacts::{discover_native_out_files, discover_outputs, parse_dep_info};
use crate::debug_log;
use crate::fingerprint::{
    compute_cache_key, hash_file, load_native_hash_mode, rustc_version_verbose,
};
use crate::platform::{cache_dir_for_path, default_cache_dir};
use crate::store::{CacheStore, SourceRecord};
use args::{CacheDecision, RustcArgs, classify};

/// Runs `RUSTC_WRAPPER` interception for `rlib-link <rustc> [raw_args...]`.
///
/// Returns the exit code to propagate back to Cargo.
pub fn run_wrapper(rustc: &str, raw_args: Vec<String>) -> i32 {
    let parsed = match RustcArgs::parse(raw_args.clone()) {
        Ok(p) => p,
        Err(e) => {
            debug_log!("arg parse failed ({}), passing through", e);
            return exec_passthrough(rustc, &raw_args);
        }
    };

    match classify(&parsed) {
        CacheDecision::PassThrough(reason) => {
            debug_log!(
                "pass-through [{}]: {}",
                parsed.crate_name.as_deref().unwrap_or("?"),
                reason
            );
            exec_passthrough(rustc, &raw_args)
        }
        CacheDecision::Cache => run_cached(rustc, &raw_args, &parsed),
    }
}

fn run_cached(rustc: &str, raw_args: &[String], parsed: &RustcArgs) -> i32 {
    let out_dir = match parsed.out_dir.as_deref() {
        Some(d) => d,
        None => return exec_passthrough(rustc, raw_args),
    };
    let crate_name = parsed.crate_name.as_deref().unwrap_or("unknown");

    // Pick per-volume cache pool so hardlinks stay zero-copy on every drive.
    let store = match open_store(out_dir) {
        Ok(s) => s,
        Err(e) => {
            debug_log!("could not open cache store ({}), passing through", e);
            return exec_passthrough(rustc, raw_args);
        }
    };

    let rustc_vv = match rustc_version_verbose(rustc, store.root()) {
        Ok(v) => v,
        Err(e) => {
            debug_log!("rustc -Vv failed ({}), passing through", e);
            return exec_passthrough(rustc, raw_args);
        }
    };

    let native_out_dirs = parsed.native_out_dirs();
    let native_files = discover_native_out_files(&native_out_dirs);
    let native_hash_mode = load_native_hash_mode(Some(store.root()));

    let key = match compute_cache_key(&rustc_vv, parsed, &native_files, native_hash_mode) {
        Ok(k) => k,
        Err(e) => {
            debug_log!("fingerprint failed ({}), passing through", e);
            return exec_passthrough(rustc, raw_args);
        }
    };

    // Fast path avoids taking an advisory file lock on warm cache hits.
    if let Some(mut manifest) = store.load_manifest(&key)
        && store.verify_manifest(&manifest)
        && let Ok(bytes) = store.materialize(&mut manifest, out_dir, &native_out_dirs)
    {
        debug_log!("HIT  {} ({}, {} bytes)", crate_name, &key[..12], bytes);
        replay_output(
            &manifest.stdout,
            &manifest.stderr,
            manifest.orig_out_dir.as_deref(),
            out_dir,
        );
        store.record_hit(bytes);
        return 0;
    }

    // Serialize concurrent Cargo workers racing on the same cache miss.
    let _lock = store.lock_key(&key).ok();

    // Re-check after locking in case another worker populated the entry while we waited.
    if let Some(mut manifest) = store.load_manifest(&key)
        && store.verify_manifest(&manifest)
        && let Ok(bytes) = store.materialize(&mut manifest, out_dir, &native_out_dirs)
    {
        debug_log!("HIT* {} ({}, {} bytes)", crate_name, &key[..12], bytes);
        replay_output(
            &manifest.stdout,
            &manifest.stderr,
            manifest.orig_out_dir.as_deref(),
            out_dir,
        );
        store.record_hit(bytes);
        return 0;
    }

    debug_log!("MISS {} ({})", crate_name, &key[..12]);
    let output = match Command::new(rustc)
        .args(raw_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            eprintln!("[rlib-link] failed to spawn `{}`: {}", rustc, e);
            return 1;
        }
    };

    // Forward compiler output immediately so Cargo / rust-analyzer receive all messages.
    let _ = io::stdout().write_all(&output.stdout);
    let _ = io::stderr().write_all(&output.stderr);

    let code = output.status.code().unwrap_or(1);
    if !output.status.success() {
        store.record_miss();
        return code;
    }

    // Store compiled artifacts into the content-addressed cache.
    match discover_outputs(parsed) {
        Ok(artifacts) if !artifacts.is_empty() => {
            let sources = collect_sources_from_dep_info(&artifacts, parsed);
            let orig_out_dir = Some(out_dir.to_string_lossy().to_string());
            if let Err(e) = store.store_entry(
                &key,
                crate_name,
                parsed.is_proc_macro(),
                orig_out_dir,
                &artifacts,
                &native_files,
                sources,
                output.stdout,
                output.stderr,
            ) {
                debug_log!("failed to store cache entry {}: {}", &key[..12], e);
            }
        }
        Ok(_) => {
            debug_log!("no discoverable artifacts for {}", crate_name);
        }
        Err(e) => {
            debug_log!("artifact discovery failed for {}: {}", crate_name, e);
        }
    }

    store.record_miss();
    code
}

fn open_store(out_dir: &Path) -> io::Result<CacheStore> {
    let preferred = cache_dir_for_path(out_dir)?;
    if fs::create_dir_all(&preferred).is_ok() {
        return Ok(CacheStore::new(preferred));
    }
    let fallback = default_cache_dir()?;
    fs::create_dir_all(&fallback)?;
    Ok(CacheStore::new(fallback))
}

fn collect_sources_from_dep_info(
    artifacts: &[crate::artifacts::DiscoveredArtifact],
    parsed: &RustcArgs,
) -> Vec<SourceRecord> {
    let mut records = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for art in artifacts {
        if art.is_dep_info
            && let Ok(content) = fs::read_to_string(&art.path)
        {
            for dep in parse_dep_info(&content) {
                let s = dep.to_string_lossy().to_string();
                if seen.insert(s.clone())
                    && dep.is_file()
                    && let Ok(digest) = hash_file(&dep)
                {
                    records.push(SourceRecord {
                        path: s,
                        blake3: digest,
                    });
                }
            }
        }
    }

    // Ensure the primary crate root is always tracked even without dep-info.
    if let Some(input) = parsed.input.as_deref() {
        let p = Path::new(input);
        let s = p.to_string_lossy().to_string();
        if seen.insert(s.clone())
            && p.is_file()
            && let Ok(digest) = hash_file(p)
        {
            records.push(SourceRecord {
                path: s,
                blake3: digest,
            });
        }
    }

    records
}

/// Replays captured `stdout`/`stderr`, rewriting any references to the original `out_dir`
/// (including JSON-escaped backslashes on Windows) so Cargo tracks the current build's outputs.
fn replay_output(stdout: &[u8], stderr: &[u8], orig_out_dir: Option<&str>, new_out_dir: &Path) {
    let new_str = new_out_dir.to_string_lossy();
    let write_stream = |buf: &[u8], is_stderr: bool| {
        if buf.is_empty() {
            return;
        }
        let rewritten = match orig_out_dir {
            Some(orig) if orig != new_str.as_ref() => rewrite_out_dir_bytes(buf, orig, &new_str),
            _ => buf.to_vec(),
        };
        if is_stderr {
            let _ = io::stderr().write_all(&rewritten);
        } else {
            let _ = io::stdout().write_all(&rewritten);
        }
    };
    write_stream(stdout, false);
    write_stream(stderr, true);
}

fn rewrite_out_dir_bytes(buf: &[u8], orig: &str, new: &str) -> Vec<u8> {
    let Ok(text) = std::str::from_utf8(buf) else {
        return buf.to_vec();
    };
    let mut out = text.replace(orig, new);
    // Also handle JSON-escaped Windows paths (`D:\\proj\\target\\debug\\deps`).
    if orig.contains('\\') {
        let orig_esc = orig.replace('\\', "\\\\");
        let new_esc = new.replace('\\', "\\\\");
        out = out.replace(&orig_esc, &new_esc);
    }
    // Also handle forward-slash normalized variants.
    let orig_fwd = orig.replace('\\', "/");
    let new_fwd = new.replace('\\', "/");
    if orig_fwd != orig {
        out = out.replace(&orig_fwd, &new_fwd);
    }
    out.into_bytes()
}

fn exec_passthrough(rustc: &str, raw_args: &[String]) -> i32 {
    match Command::new(rustc)
        .args(raw_args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
    {
        Ok(status) => status.code().unwrap_or(1),
        Err(e) => {
            eprintln!("[rlib-link] failed to execute `{}`: {}", rustc, e);
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_json_escaped_out_dir() {
        let input = br#"{"$message_type":"artifact","artifact":"D:\\projA\\target\\debug\\deps\\libfoo-1.rlib"}"#;
        let out = rewrite_out_dir_bytes(
            input,
            r"D:\projA\target\debug\deps",
            r"D:\projB\target\debug\deps",
        );
        let out_str = std::str::from_utf8(&out).unwrap();
        assert!(out_str.contains(r"D:\\projB\\target\\debug\\deps\\libfoo-1.rlib"));
        assert!(!out_str.contains("projA"));
    }
}
