//! `RUSTC_WRAPPER` orchestration for cache lookups, locked population, and output replay.

pub mod args;

use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use crate::artifacts::{discover_native_out_files, discover_outputs, parse_dep_info};
use crate::debug_log;
use crate::fingerprint::{
    compute_cache_key, hash_file, load_native_hash_mode, load_verify_integrity,
    rustc_version_verbose, strip_toml_comment,
};
use crate::platform::{cache_dir_for_path, default_cache_dir};
use crate::store::{CacheStore, SourceRecord};
use args::{CacheDecision, RustcArgs, classify};

/// Environment variable overriding `[wrapper].inner_wrapper` from `config.toml`.
pub const ENV_INNER_WRAPPER: &str = "RLIB_INNER_WRAPPER";

/// Resolves the optional inner compiler wrapper (e.g., `sccache`) for cache misses
/// and pass-through invocations.
///
/// Precedence: `RLIB_INNER_WRAPPER` (if set, even if empty) ->
/// `<cache_dir>/config.toml` -> primary OS cache dir `config.toml` -> `None`.
///
/// Self-referential values are rejected with a stderr warning to prevent infinite recursion.
pub fn load_inner_wrapper(cache_dir: Option<&Path>) -> Option<String> {
    let raw =
        resolve_raw_inner_wrapper(std::env::var(ENV_INNER_WRAPPER).ok().as_deref(), cache_dir)?;
    validate_inner_wrapper(&raw)
}

fn resolve_raw_inner_wrapper(
    env_override: Option<&str>,
    cache_dir: Option<&Path>,
) -> Option<String> {
    if let Some(env_val) = env_override {
        return normalize_wrapper_value(env_val);
    }
    if let Some(dir) = cache_dir
        && let Some(val) = read_inner_wrapper_from_config_toml(&dir.join("config.toml"))
    {
        return val;
    }
    if let Ok(primary) = default_cache_dir()
        && let Some(val) = read_inner_wrapper_from_config_toml(&primary.join("config.toml"))
    {
        return val;
    }
    None
}

fn read_inner_wrapper_from_config_toml(path: &Path) -> Option<Option<String>> {
    let content = fs::read_to_string(path).ok()?;
    parse_inner_wrapper_toml(&content)
}

fn parse_inner_wrapper_toml(content: &str) -> Option<Option<String>> {
    let mut in_wrapper_section = false;
    for raw_line in content.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let section = line[1..line.len() - 1].trim();
            in_wrapper_section = section.eq_ignore_ascii_case("wrapper");
            continue;
        }
        if in_wrapper_section
            && let Some((k, v)) = line.split_once('=')
            && k.trim() == "inner_wrapper"
        {
            return Some(normalize_wrapper_value(v));
        }
    }
    None
}

fn normalize_wrapper_value(raw: &str) -> Option<String> {
    let cleaned = raw.trim().trim_matches('"').trim_matches('\'').trim();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.to_string())
    }
}

/// Rejects any `inner_wrapper` that points to `rlib-link` itself to prevent fork-bombs.
fn validate_inner_wrapper(candidate: &str) -> Option<String> {
    let current_exe = std::env::current_exe().ok();
    validate_inner_wrapper_against(candidate, current_exe.as_deref())
}

fn validate_inner_wrapper_against(candidate: &str, current_exe: Option<&Path>) -> Option<String> {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return None;
    }

    let cand_path = Path::new(trimmed);
    let cand_stem = cand_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(trimmed);

    // File-stem guard catches `rlib-link`, `rlib-link.exe`, or renamed copies of the active binary.
    let current_stem = current_exe
        .and_then(|p| p.file_stem())
        .and_then(|s| s.to_str());
    let matches_stem = cand_stem.eq_ignore_ascii_case("rlib-link")
        || current_stem.is_some_and(|s| cand_stem.eq_ignore_ascii_case(s));

    if matches_stem {
        eprintln!(
            "[rlib-link] warning: ignoring self-referential inner_wrapper `{}`",
            trimmed
        );
        return None;
    }

    // Canonical path guard catches symlinks or alternate filenames resolving to the same binary.
    if let Some(exe) = current_exe
        && let Ok(exe_canon) = fs::canonicalize(exe)
        && let Some(cand_canon) = resolve_executable_canonical(cand_path)
        && cand_canon == exe_canon
    {
        eprintln!(
            "[rlib-link] warning: ignoring self-referential inner_wrapper `{}`",
            trimmed
        );
        return None;
    }

    Some(trimmed.to_string())
}

fn resolve_executable_canonical(cand: &Path) -> Option<std::path::PathBuf> {
    if cand.components().count() > 1 || cand.is_absolute() {
        return fs::canonicalize(cand).ok();
    }
    let path_var = std::env::var_os("PATH")?;
    #[cfg(windows)]
    let exts: Vec<String> = std::env::var("PATHEXT")
        .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string())
        .split(';')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    for dir in std::env::split_paths(&path_var) {
        let direct = dir.join(cand);
        if let Ok(canon) = fs::canonicalize(&direct) {
            return Some(canon);
        }
        #[cfg(windows)]
        if cand.extension().is_none() {
            for ext in &exts {
                let with_ext = dir.join(format!("{}{}", cand.to_string_lossy(), ext));
                if let Ok(canon) = fs::canonicalize(&with_ext) {
                    return Some(canon);
                }
            }
        }
    }
    None
}

/// Builds the compiler [`Command`], optionally chaining through `inner_wrapper`.
pub(crate) fn build_compiler_command(
    inner_wrapper: Option<&str>,
    rustc: &str,
    raw_args: &[String],
) -> Command {
    let mut cmd = if let Some(wrapper) = inner_wrapper {
        let mut c = Command::new(wrapper);
        c.arg(rustc);
        c
    } else {
        Command::new(rustc)
    };
    cmd.args(raw_args);
    cmd
}

/// Runs `RUSTC_WRAPPER` interception for `rlib-link <rustc> [raw_args...]`.
///
/// Returns the exit code to propagate back to Cargo.
pub fn run_wrapper(rustc: &str, raw_args: Vec<String>) -> i32 {
    let parsed = match RustcArgs::parse(raw_args.clone()) {
        Ok(p) => p,
        Err(e) => {
            debug_log!("arg parse failed ({}), passing through", e);
            let inner = load_inner_wrapper(None);
            return exec_passthrough(inner.as_deref(), rustc, &raw_args);
        }
    };

    match classify(&parsed) {
        CacheDecision::PassThrough(reason) => {
            debug_log!(
                "pass-through [{}]: {}",
                parsed.crate_name.as_deref().unwrap_or("?"),
                reason
            );
            let cache_dir = parsed
                .out_dir
                .as_deref()
                .and_then(|d| cache_dir_for_path(d).ok());
            let inner = load_inner_wrapper(cache_dir.as_deref());
            exec_passthrough(inner.as_deref(), rustc, &raw_args)
        }
        CacheDecision::Cache => run_cached(rustc, &raw_args, &parsed),
    }
}

fn run_cached(rustc: &str, raw_args: &[String], parsed: &RustcArgs) -> i32 {
    let out_dir = match parsed.out_dir.as_deref() {
        Some(d) => d,
        None => {
            let inner = load_inner_wrapper(None);
            return exec_passthrough(inner.as_deref(), rustc, raw_args);
        }
    };
    let crate_name = parsed.crate_name.as_deref().unwrap_or("unknown");

    // Pick per-volume cache pool so hardlinks stay zero-copy on every drive.
    let store = match open_store(out_dir) {
        Ok(s) => s,
        Err(e) => {
            debug_log!("could not open cache store ({}), passing through", e);
            let inner = load_inner_wrapper(None);
            return exec_passthrough(inner.as_deref(), rustc, raw_args);
        }
    };

    let rustc_vv = match rustc_version_verbose(rustc, store.root()) {
        Ok(v) => v,
        Err(e) => {
            debug_log!("rustc -Vv failed ({}), passing through", e);
            let inner = load_inner_wrapper(Some(store.root()));
            return exec_passthrough(inner.as_deref(), rustc, raw_args);
        }
    };

    let native_out_dirs = parsed.native_out_dirs();
    let native_files = discover_native_out_files(&native_out_dirs);
    let native_hash_mode = load_native_hash_mode(Some(store.root()));
    let verify_integrity = load_verify_integrity(Some(store.root()));

    let key = match compute_cache_key(
        &rustc_vv,
        parsed,
        &native_files,
        native_hash_mode,
        Some(store.root()),
    ) {
        Ok(k) => k,
        Err(e) => {
            debug_log!("fingerprint failed ({}), passing through", e);
            let inner = load_inner_wrapper(Some(store.root()));
            return exec_passthrough(inner.as_deref(), rustc, raw_args);
        }
    };

    // Fast path avoids taking an advisory file lock on warm cache hits.
    if let Some(mut manifest) = store.load_manifest(&key)
        && store.verify_manifest(&manifest, verify_integrity)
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
        && store.verify_manifest(&manifest, verify_integrity)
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
    let inner = load_inner_wrapper(Some(store.root()));
    if let Some(ref w) = inner {
        debug_log!("chaining cache miss through inner_wrapper `{}`", w);
    }
    let output = match build_compiler_command(inner.as_deref(), rustc, raw_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            eprintln!("[rlib-link] failed to spawn compiler command: {}", e);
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
                verify_integrity,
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

fn exec_passthrough(inner_wrapper: Option<&str>, rustc: &str, raw_args: &[String]) -> i32 {
    if let Some(w) = inner_wrapper {
        debug_log!("chaining pass-through through inner_wrapper `{}`", w);
    }
    match build_compiler_command(inner_wrapper, rustc, raw_args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
    {
        Ok(status) => status.code().unwrap_or(1),
        Err(e) => {
            eprintln!("[rlib-link] failed to execute compiler command: {}", e);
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

    #[test]
    fn parses_wrapper_config_toml_and_env_precedence() {
        let toml = r#"
[wrapper]
# optional fallback wrapper
inner_wrapper = "sccache" # inline comment
"#;
        assert_eq!(
            parse_inner_wrapper_toml(toml),
            Some(Some("sccache".to_string()))
        );

        let empty_toml = "[wrapper]\ninner_wrapper = \"   \"\n";
        assert_eq!(parse_inner_wrapper_toml(empty_toml), Some(None));

        let dir = std::env::temp_dir().join(format!("rlib_link_wrap_cfg_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("config.toml"), toml).unwrap();

        // Env var unset -> falls back to config.toml
        assert_eq!(
            resolve_raw_inner_wrapper(None, Some(&dir)),
            Some("sccache".to_string())
        );
        // Env var set to value -> overrides config.toml
        assert_eq!(
            resolve_raw_inner_wrapper(Some("ccache"), Some(&dir)),
            Some("ccache".to_string())
        );
        // Env var set to empty/whitespace -> explicitly disables config.toml value
        assert_eq!(resolve_raw_inner_wrapper(Some("   "), Some(&dir)), None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn builds_command_with_and_without_inner_wrapper() {
        let args = vec!["--crate-name".to_string(), "demo".to_string()];

        let direct = build_compiler_command(None, "rustc", &args);
        assert_eq!(direct.get_program(), "rustc");
        let direct_args: Vec<_> = direct.get_args().collect();
        assert_eq!(direct_args, vec!["--crate-name", "demo"]);

        let chained = build_compiler_command(Some("sccache"), "rustc", &args);
        assert_eq!(chained.get_program(), "sccache");
        let chained_args: Vec<_> = chained.get_args().collect();
        assert_eq!(chained_args, vec!["rustc", "--crate-name", "demo"]);
    }

    #[test]
    fn rejects_self_referential_inner_wrapper() {
        let exe = std::env::current_exe().ok();
        assert_eq!(
            validate_inner_wrapper_against("rlib-link", exe.as_deref()),
            None
        );
        assert_eq!(
            validate_inner_wrapper_against("rlib-link.exe", exe.as_deref()),
            None
        );
        assert_eq!(
            validate_inner_wrapper_against("RLIB-LINK.EXE", exe.as_deref()),
            None
        );
        if let Some(ref p) = exe {
            assert_eq!(
                validate_inner_wrapper_against(&p.to_string_lossy(), exe.as_deref()),
                None
            );
        }
        assert_eq!(
            validate_inner_wrapper_against("sccache", exe.as_deref()),
            Some("sccache".to_string())
        );
    }
}
