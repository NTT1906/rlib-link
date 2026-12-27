//! Deterministic BLAKE3 fingerprinting for `rustc` invocations and native `-sys` archives.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;
use std::process::Command;
use std::time::UNIX_EPOCH;

use crate::artifacts::DiscoveredNativeFile;
use crate::platform::{atomic_write, default_cache_dir, normalize_path};
use crate::wrapper::args::RustcArgs;

/// Schema version embedded in every cache key and manifest.
///
/// Bump whenever the fingerprint scheme or manifest layout changes incompatibly.
pub const CACHE_SCHEMA_VERSION: u32 = 2;

/// Environment variable overriding `native_hash_mode` from `config.toml`.
pub const ENV_NATIVE_HASH: &str = "RLIB_NATIVE_HASH";
/// Environment variable overriding `[cache].verify_integrity` from `config.toml`.
pub const ENV_VERIFY_INTEGRITY: &str = "RLIB_VERIFY_INTEGRITY";

/// Resolves whether full BLAKE3 artifact integrity hashing is enabled on store/verify.
///
/// Precedence: `RLIB_VERIFY_INTEGRITY` (if set) -> `<cache_dir>/config.toml` ->
/// primary OS cache dir `config.toml` -> `false` (default for fast cold builds).
pub fn load_verify_integrity(cache_dir: Option<&Path>) -> bool {
    resolve_verify_integrity(
        std::env::var(ENV_VERIFY_INTEGRITY).ok().as_deref(),
        cache_dir,
    )
}

fn resolve_verify_integrity(env_override: Option<&str>, cache_dir: Option<&Path>) -> bool {
    if let Some(v) = env_override {
        return matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        );
    }
    if let Some(dir) = cache_dir
        && let Some(val) = read_verify_integrity_from_config_toml(&dir.join("config.toml"))
    {
        return val;
    }
    if let Ok(primary) = default_cache_dir()
        && let Some(val) = read_verify_integrity_from_config_toml(&primary.join("config.toml"))
    {
        return val;
    }
    false
}

fn read_verify_integrity_from_config_toml(path: &Path) -> Option<bool> {
    let content = fs::read_to_string(path).ok()?;
    parse_verify_integrity_toml(&content)
}

fn parse_verify_integrity_toml(content: &str) -> Option<bool> {
    let mut in_cache_section = false;
    for raw_line in content.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let section = line[1..line.len() - 1].trim();
            in_cache_section = section.eq_ignore_ascii_case("cache");
            continue;
        }
        if in_cache_section
            && let Some((k, v)) = line.split_once('=')
            && k.trim() == "verify_integrity"
        {
            return match v
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .to_ascii_lowercase()
                .as_str()
            {
                "true" | "1" | "yes" | "on" => Some(true),
                "false" | "0" | "no" | "off" => Some(false),
                _ => None,
            };
        }
    }
    None
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DigestCacheEntry {
    path: String,
    file_size: u64,
    mtime_nanos: u128,
    blake3: String,
}

/// Computes the BLAKE3 digest of `path`, reusing a sharded on-disk cache inside
/// `cache_dir` keyed by `(canonical_path, size, mtime)`.
///
/// Uses a git-style 2-second "racy clean" guard so files modified within the
/// current filesystem timestamp window are always hashed freshly.
///
/// # Errors
///
/// Returns an error if the file cannot be opened or read.
pub fn hash_file_cached(path: &Path, cache_dir: &Path) -> io::Result<String> {
    const RACY_WINDOW_NANOS: u128 = 2_000_000_000;

    let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let path_str = canon.to_string_lossy().to_string();
    let (file_size, mtime_nanos) = match file_stamp(&canon) {
        Ok(s) => s,
        Err(_) => return hash_file(path),
    };
    let now_nanos = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let is_settled = now_nanos.saturating_sub(mtime_nanos) > RACY_WINDOW_NANOS;

    let path_hash = blake3::hash(path_str.as_bytes()).to_hex().to_string();
    let prefix = path_hash.get(..2).unwrap_or("00");
    let entry_path = cache_dir
        .join("digests")
        .join(prefix)
        .join(format!("{}.json", path_hash));

    if is_settled
        && let Ok(raw) = fs::read_to_string(&entry_path)
        && let Ok(entry) = serde_json::from_str::<DigestCacheEntry>(&raw)
        && entry.path == path_str
        && entry.file_size == file_size
        && entry.mtime_nanos == mtime_nanos
    {
        return Ok(entry.blake3);
    }

    let digest = hash_file(&canon)?;
    if is_settled {
        let entry = DigestCacheEntry {
            path: path_str,
            file_size,
            mtime_nanos,
            blake3: digest.clone(),
        };
        if let Ok(json) = serde_json::to_vec(&entry) {
            let _ = atomic_write(&entry_path, &json);
        }
    }
    Ok(digest)
}

/// Controls how native C/C++ archives (`.lib`, `.obj`, `.a`) in `-L native=...` are fingerprinted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NativeHashMode {
    /// Parses `!<arch>\n` (`.lib`/`.a`) and COFF (`.obj`) headers and masks out timestamps.
    #[default]
    Normalize,
    /// Hashes exact raw bytes of every native artifact.
    Strict,
    /// Skips `-L native=...` archive contents during fingerprinting.
    Ignore,
}

impl NativeHashMode {
    pub fn as_str(self) -> &'static str {
        match self {
            NativeHashMode::Normalize => "normalize",
            NativeHashMode::Strict => "strict",
            NativeHashMode::Ignore => "ignore",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .to_ascii_lowercase()
            .as_str()
        {
            "normalize" => Some(NativeHashMode::Normalize),
            "strict" => Some(NativeHashMode::Strict),
            "ignore" => Some(NativeHashMode::Ignore),
            _ => None,
        }
    }
}

/// Resolves the active `NativeHashMode`:
/// 1. `RLIB_NATIVE_HASH` environment variable
/// 2. `config.toml` inside `cache_dir`
/// 3. `config.toml` inside `default_cache_dir()`
/// 4. Default: `NativeHashMode::Normalize`
pub fn load_native_hash_mode(cache_dir: Option<&Path>) -> NativeHashMode {
    if let Ok(env_val) = std::env::var(ENV_NATIVE_HASH)
        && let Some(mode) = NativeHashMode::parse(&env_val)
    {
        return mode;
    }
    if let Some(dir) = cache_dir
        && let Some(mode) = read_mode_from_config_toml(&dir.join("config.toml"))
    {
        return mode;
    }
    if let Ok(primary) = default_cache_dir()
        && let Some(mode) = read_mode_from_config_toml(&primary.join("config.toml"))
    {
        return mode;
    }
    NativeHashMode::default()
}

fn read_mode_from_config_toml(path: &Path) -> Option<NativeHashMode> {
    let content = fs::read_to_string(path).ok()?;
    parse_native_hash_mode_toml(&content)
}

fn parse_native_hash_mode_toml(content: &str) -> Option<NativeHashMode> {
    let mut in_cache_section = false;
    for raw_line in content.lines() {
        // Strip inline comments outside quotes simply by splitting on `#` when no quotes precede it.
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let section = line[1..line.len() - 1].trim();
            in_cache_section = section.eq_ignore_ascii_case("cache");
            continue;
        }
        if in_cache_section
            && let Some((k, v)) = line.split_once('=')
            && k.trim() == "native_hash_mode"
        {
            return NativeHashMode::parse(v);
        }
    }
    None
}

pub(crate) fn strip_toml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (i, ch) in line.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return &line[..i],
            _ => {}
        }
    }
    line
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct RustcVersionCache {
    entries: BTreeMap<String, RustcVersionEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RustcVersionEntry {
    file_size: u64,
    mtime_nanos: u128,
    version_verbose: String,
}

/// Returns the `rustc -Vv` output for `rustc`, memoized inside `cache_dir`.
///
/// Memoized entries are keyed by canonical compiler path, file size, and mtime
/// so `rustup update` invalidates cached version strings automatically.
///
/// # Errors
///
/// Returns an error if spawning `rustc -Vv` fails or it exits unsuccessfully.
pub fn rustc_version_verbose(rustc: &str, cache_dir: &Path) -> io::Result<String> {
    let rustc_path = fs::canonicalize(rustc).unwrap_or_else(|_| Path::new(rustc).to_path_buf());
    let key = rustc_path.to_string_lossy().to_string();
    let (file_size, mtime_nanos) = file_stamp(&rustc_path).unwrap_or((0, 0));

    let cache_path = cache_dir.join("rustc-vv-cache.json");
    let mut cache: RustcVersionCache = fs::read_to_string(&cache_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    if file_size > 0
        && let Some(entry) = cache.entries.get(&key)
        && entry.file_size == file_size
        && entry.mtime_nanos == mtime_nanos
    {
        return Ok(entry.version_verbose.clone());
    }

    let output = Command::new(rustc).arg("-Vv").output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "rustc -Vv failed with status {}",
            output.status
        )));
    }
    let version_verbose = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if file_size > 0 {
        cache.entries.insert(
            key,
            RustcVersionEntry {
                file_size,
                mtime_nanos,
                version_verbose: version_verbose.clone(),
            },
        );
        if let Ok(json) = serde_json::to_vec_pretty(&cache) {
            let _ = atomic_write(&cache_path, &json);
        }
    }
    Ok(version_verbose)
}

/// Computes the lowercase hex BLAKE3 digest of a file's contents.
///
/// # Errors
///
/// Returns an error if the file cannot be opened or read.
pub fn hash_file(path: &Path) -> io::Result<String> {
    let mut file = File::open(normalize_path(path))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

/// Computes the BLAKE3 digest for a native `-L native=...` file according to `mode`.
///
/// Returns `Ok(None)` when `mode` is [`NativeHashMode::Ignore`].
///
/// # Errors
///
/// Returns an error if the file metadata or contents cannot be read.
pub fn hash_native_file(path: &Path, mode: NativeHashMode) -> io::Result<Option<String>> {
    match mode {
        NativeHashMode::Ignore => Ok(None),
        NativeHashMode::Strict => hash_file(path).map(Some),
        NativeHashMode::Normalize => {
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase());
            let should_normalize = matches!(ext.as_deref(), Some("lib" | "a" | "obj" | "o"));
            if !should_normalize {
                return hash_file(path).map(Some);
            }
            let norm = normalize_path(path);
            let meta = fs::metadata(&norm)?;
            // Guard against unbounded memory usage on huge archives (> 128 MiB).
            if meta.len() > 128 * 1024 * 1024 {
                return hash_file(path).map(Some);
            }
            let bytes = fs::read(&norm)?;
            let mut hasher = blake3::Hasher::new();
            hash_native_bytes_normalized(&bytes, &mut hasher);
            Ok(Some(hasher.finalize().to_hex().to_string()))
        }
    }
}

/// Hashes native archive (`!<arch>\n`) or COFF object bytes while masking embedded timestamps.
/// Falls back to hashing raw bytes verbatim if the format is unrecognized or malformed.
pub fn hash_native_bytes_normalized(bytes: &[u8], hasher: &mut blake3::Hasher) {
    if bytes.starts_with(b"!<arch>\n") && hash_ar_normalized(bytes, hasher) {
        return;
    }
    if hash_coff_normalized(bytes, hasher) {
        return;
    }
    hasher.update(bytes);
}

fn hash_ar_normalized(bytes: &[u8], out_hasher: &mut blake3::Hasher) -> bool {
    const MAGIC: &[u8] = b"!<arch>\n";
    const HDR_LEN: usize = 60;

    // Validate full archive into a temporary hasher so any malformed trailing member
    // cleanly falls back to hashing the unmodified raw bytes.
    let mut tmp = blake3::Hasher::new();
    tmp.update(MAGIC);
    let mut pos = MAGIC.len();

    while pos < bytes.len() {
        if pos + HDR_LEN > bytes.len() {
            return false;
        }
        let header = &bytes[pos..pos + HDR_LEN];
        if header[58] != 0x60 || header[59] != 0x0A {
            return false;
        }
        let size_str = match std::str::from_utf8(&header[48..58]) {
            Ok(s) => s.trim(),
            Err(_) => return false,
        };
        let member_size: usize = match size_str.parse() {
            Ok(n) => n,
            Err(_) => return false,
        };
        let payload_start = pos + HDR_LEN;
        let payload_end = match payload_start.checked_add(member_size) {
            Some(end) if end <= bytes.len() => end,
            _ => return false,
        };

        let raw_name = &header[0..16];
        let name_trimmed = std::str::from_utf8(raw_name).unwrap_or("").trim();
        let is_longnames_table = name_trimmed == "//";

        // Mask the 12-byte ASCII decimal timestamp field at header offset 16..28.
        let mut masked_hdr = [0u8; HDR_LEN];
        masked_hdr.copy_from_slice(header);
        masked_hdr[16..28].fill(0);

        // Normalize inline `<16-hex>-` cc hash prefix in member header name if applicable.
        if !is_longnames_table && name_trimmed != "/" && !name_trimmed.starts_with('/') {
            let clean = name_trimmed.trim_end_matches('/');
            let stripped = strip_cc_hash_prefix(clean);
            if stripped.len() != clean.len() {
                masked_hdr[0..16].fill(b' ');
                let bytes_to_copy = stripped.as_bytes();
                let copy_len = bytes_to_copy.len().min(16);
                masked_hdr[..copy_len].copy_from_slice(&bytes_to_copy[..copy_len]);
                if copy_len < 16 && name_trimmed.ends_with('/') {
                    masked_hdr[copy_len] = b'/';
                }
            }
        }
        tmp.update(&masked_hdr);

        let payload = &bytes[payload_start..payload_end];
        if is_longnames_table {
            hash_ar_longnames_normalized(payload, &mut tmp);
        } else if !hash_coff_normalized(payload, &mut tmp) {
            tmp.update(payload);
        }

        pos = payload_end;
        // Odd-sized archive members are padded with a single '\n' byte.
        if member_size % 2 == 1 && pos < bytes.len() {
            tmp.update(&bytes[pos..pos + 1]);
            pos += 1;
        }
    }

    // Commit normalized hash digest to output hasher.
    out_hasher.update(tmp.finalize().as_bytes());
    true
}

/// Normalizes `ar` `//` extended longname tables by stripping strict `<16-hex>-`
/// `cc` path-hash prefixes from `.o`/`.obj` member filenames.
fn hash_ar_longnames_normalized(payload: &[u8], hasher: &mut blake3::Hasher) {
    let mut i = 0;
    while i < payload.len() {
        // Longname entries are delimited by `\0` (Windows lib.exe) or `\n` (GNU ar, often `/\n`).
        let mut end = i;
        while end < payload.len() && payload[end] != 0 && payload[end] != b'\n' {
            end += 1;
        }
        let entry = &payload[i..end];
        if let Ok(entry_str) = std::str::from_utf8(entry) {
            // Preserve any leading directory prefix and trailing `/`.
            let has_slash = entry_str.ends_with('/');
            let no_slash = entry_str.strip_suffix('/').unwrap_or(entry_str);
            let normalized = normalize_path_str_cc_prefix(no_slash);
            hasher.update(normalized.as_bytes());
            if has_slash {
                hasher.update(b"/");
            }
        } else {
            hasher.update(entry);
        }
        if end < payload.len() {
            hasher.update(&payload[end..end + 1]);
            i = end + 1;
        } else {
            break;
        }
    }
}

/// Returns true for temporary compiler feature-probe files emitted by the `cc` crate
/// (`flag_check.c`, `flag_check.cpp`, `flag_check.obj`, `flag_check.o`).
pub fn is_cc_flag_check_file(path: &Path) -> bool {
    path.file_stem()
        .and_then(|s| s.to_str())
        .map(|s| s.eq_ignore_ascii_case("flag_check"))
        .unwrap_or(false)
}

/// Strictly strips a leading `<16-hex>-` hash prefix from `.o` or `.obj` filenames.
/// Returns `name` unchanged if it does not match `^[0-9a-fA-F]{16}-.+\.(o|obj)$`.
pub fn strip_cc_hash_prefix(name: &str) -> &str {
    let lower = name.to_ascii_lowercase();
    if !(lower.ends_with(".o") || lower.ends_with(".obj")) {
        return name;
    }
    let bytes = name.as_bytes();
    if bytes.len() > 17 && bytes[16] == b'-' && bytes[..16].iter().all(|b| b.is_ascii_hexdigit()) {
        &name[17..]
    } else {
        name
    }
}

fn normalize_path_str_cc_prefix(s: &str) -> String {
    if let Some(pos) = s.rfind(['/', '\\']) {
        let dir = &s[..=pos];
        let file = &s[pos + 1..];
        format!("{}{}", dir, strip_cc_hash_prefix(file))
    } else {
        strip_cc_hash_prefix(s).to_string()
    }
}

fn is_known_coff_machine(machine: u16) -> bool {
    matches!(
        machine,
        0x014c // IMAGE_FILE_MACHINE_I386
            | 0x8664 // IMAGE_FILE_MACHINE_AMD64
            | 0xAA64 // IMAGE_FILE_MACHINE_ARM64
            | 0x01C4 // IMAGE_FILE_MACHINE_ARMNT
    )
}

/// Streams COFF object bytes (standard, BigObj, or short import header) into `hasher`
/// with the 4-byte `TimeDateStamp` zeroed out, avoiding a full-file heap copy.
fn hash_coff_normalized(bytes: &[u8], hasher: &mut blake3::Hasher) -> bool {
    if bytes.len() >= 20 {
        let machine = u16::from_le_bytes([bytes[0], bytes[1]]);
        if is_known_coff_machine(machine) {
            // Standard COFF object header: TimeDateStamp is at offset 4..8.
            hasher.update(&bytes[..4]);
            hasher.update(&[0u8; 4]);
            hasher.update(&bytes[8..]);
            return true;
        }
        // Check for COFF BigObj (Version=2) or Short Import Header (Version=0):
        // Sig1=0x0000, Sig2=0xFFFF, Version:u16, Machine:u16, TimeDateStamp:u32 (offset 8..12).
        let sig1 = u16::from_le_bytes([bytes[0], bytes[1]]);
        let sig2 = u16::from_le_bytes([bytes[2], bytes[3]]);
        if sig1 == 0x0000 && sig2 == 0xFFFF {
            let version = u16::from_le_bytes([bytes[4], bytes[5]]);
            let m = u16::from_le_bytes([bytes[6], bytes[7]]);
            if (version == 0 || version == 2) && is_known_coff_machine(m) {
                hasher.update(&bytes[..8]);
                hasher.update(&[0u8; 4]);
                hasher.update(&bytes[12..]);
                return true;
            }
        }
    }
    false
}

/// Computes the deterministic content-addressed BLAKE3 cache key for a `rustc` invocation.
///
/// Uses length-prefixed framing for every field to prevent concatenation collisions
/// across adjacent flag values, and excludes `--out-dir` so separate workspaces share entries.
///
/// # Errors
///
/// Returns an error if the primary input file, any `--extern` artifact, or any
/// included native `OUT_DIR` file cannot be read.
pub fn compute_cache_key(
    rustc_vv: &str,
    args: &RustcArgs,
    native_files: &[DiscoveredNativeFile],
    native_hash_mode: NativeHashMode,
    digest_cache_dir: Option<&Path>,
) -> io::Result<String> {
    let mut h = blake3::Hasher::new();

    let feed = |hasher: &mut blake3::Hasher, tag: &str, val: &str| {
        hasher.update(tag.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(&(val.len() as u64).to_le_bytes());
        hasher.update(val.as_bytes());
        hasher.update(&[0xffu8]);
    };

    feed(&mut h, "schema", &CACHE_SCHEMA_VERSION.to_string());
    feed(&mut h, "rustc-vv", rustc_vv);
    feed(
        &mut h,
        "crate-name",
        args.crate_name.as_deref().unwrap_or(""),
    );

    let mut crate_types: Vec<&str> = args.crate_types.iter().map(String::as_str).collect();
    crate_types.sort_unstable();
    for ct in crate_types {
        feed(&mut h, "crate-type", ct);
    }

    let mut emits: Vec<&str> = args.emit.iter().map(String::as_str).collect();
    emits.sort_unstable();
    for e in emits {
        feed(&mut h, "emit", e);
    }

    feed(&mut h, "target", args.target.as_deref().unwrap_or(""));
    feed(&mut h, "edition", args.edition.as_deref().unwrap_or(""));
    feed(&mut h, "cap-lints", args.cap_lints.as_deref().unwrap_or(""));
    feed(
        &mut h,
        "error-format",
        args.error_format.as_deref().unwrap_or(""),
    );

    let mut json_opts: Vec<&str> = args.json_options.iter().map(String::as_str).collect();
    json_opts.sort_unstable();
    for j in json_opts {
        feed(&mut h, "json", j);
    }

    let mut cfgs: Vec<&str> = args.cfgs.iter().map(String::as_str).collect();
    cfgs.sort_unstable();
    for cfg in cfgs {
        feed(&mut h, "cfg", cfg);
    }

    let mut cg: Vec<&str> = args.codegen_flags.iter().map(String::as_str).collect();
    cg.sort_unstable();
    for c in cg {
        feed(&mut h, "codegen", c);
    }

    let mut z: Vec<&str> = args.unstable_flags.iter().map(String::as_str).collect();
    z.sort_unstable();
    for flag in z {
        feed(&mut h, "unstable", flag);
    }

    let mut libs: Vec<&str> = args.link_libs.iter().map(String::as_str).collect();
    libs.sort_unstable();
    for lib in libs {
        feed(&mut h, "link-lib", lib);
    }

    let mut remaps: Vec<&str> = args.remap_path_prefix.iter().map(String::as_str).collect();
    remaps.sort_unstable();
    for r in remaps {
        feed(&mut h, "remap", r);
    }

    // Hash relevant compiler/Cargo environment variables.
    for (k, v) in collect_relevant_env() {
        feed(&mut h, "env-k", &k);
        feed(&mut h, "env-v", &v);
    }

    // Hash primary crate root file content.
    if let Some(input) = args.input.as_deref() {
        let input_path = Path::new(input);
        let input_hash = hash_file(input_path)?;
        feed(&mut h, "input-hash", &input_hash);
    }

    // Hash transitive `--extern` dependency contents.
    let mut externs: Vec<(&str, Option<&Path>)> = args
        .externs
        .iter()
        .map(|(n, p)| (n.as_str(), p.as_deref()))
        .collect();
    externs.sort_unstable_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(&b.1)));
    for (name, path_opt) in externs {
        feed(&mut h, "extern-name", name);
        if let Some(p) = path_opt {
            if p.is_file() {
                let dep_hash = match digest_cache_dir {
                    Some(dir) => hash_file_cached(p, dir)?,
                    None => hash_file(p)?,
                };
                feed(&mut h, "extern-hash", &dep_hash);
            } else {
                feed(&mut h, "extern-missing", &p.to_string_lossy());
            }
        }
    }

    // Hash `-sys` native OUT_DIR files according to configured `native_hash_mode`.
    feed(&mut h, "native-hash-mode", native_hash_mode.as_str());
    if native_hash_mode != NativeHashMode::Ignore {
        let mut ordered: Vec<(usize, String, &DiscoveredNativeFile)> = native_files
            .iter()
            .filter(|nf| {
                // In `normalize` mode, ignore `cc` crate flag_check.* probe files.
                // `strict` mode stays completely untouched for bit-for-bit verification.
                !(native_hash_mode == NativeHashMode::Normalize
                    && is_cc_flag_check_file(&nf.rel_path))
            })
            .map(|nf| {
                let rel_raw = nf.rel_path.to_string_lossy().to_string();
                let rel_key = if native_hash_mode == NativeHashMode::Normalize {
                    normalize_path_str_cc_prefix(&rel_raw)
                } else {
                    rel_raw
                };
                (nf.dir_index, rel_key, nf)
            })
            .collect();
        ordered.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        for (dir_idx, rel_key, nf) in ordered {
            feed(&mut h, "native-dir", &dir_idx.to_string());
            feed(&mut h, "native-rel", &rel_key);
            if let Some(nf_hash) = hash_native_file(&nf.abs_path, native_hash_mode)? {
                feed(&mut h, "native-hash", &nf_hash);
            }
        }
    }

    Ok(h.finalize().to_hex().to_string())
}

fn collect_relevant_env() -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in std::env::vars() {
        if matches!(
            k.as_str(),
            "RUSTFLAGS" | "CARGO_ENCODED_RUSTFLAGS" | "RUSTDOCFLAGS"
        ) || k.starts_with("CARGO_CFG_")
            || k.starts_with("CARGO_FEATURE_")
        {
            map.insert(k, v);
        }
    }
    map
}

fn file_stamp(path: &Path) -> io::Result<(u64, u128)> {
    let meta = fs::metadata(path)?;
    let mtime = meta
        .modified()?
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Ok((meta.len(), mtime))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_base_args(input: &Path) -> RustcArgs {
        RustcArgs::parse(vec![
            "--crate-name".into(),
            "demo".into(),
            "--crate-type".into(),
            "lib".into(),
            "--emit=dep-info,metadata,link".into(),
            "--out-dir".into(),
            r"D:\projA\target\debug\deps".into(),
            input.to_string_lossy().to_string(),
        ])
        .unwrap()
    }

    #[test]
    fn key_ignores_out_dir_and_tracks_flags_and_compiler() {
        let dir = std::env::temp_dir().join(format!("rlib_link_fp_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let src = dir.join("lib.rs");
        fs::write(&src, "pub fn answer() -> i32 { 42 }\n").unwrap();

        let a = make_base_args(&src);
        let mut b = make_base_args(&src);
        b.out_dir = Some(r"D:\projB\target\debug\deps".into());

        let k1 =
            compute_cache_key("rustc 1.98.0", &a, &[], NativeHashMode::Normalize, None).unwrap();
        let k2 =
            compute_cache_key("rustc 1.98.0", &b, &[], NativeHashMode::Normalize, None).unwrap();
        assert_eq!(k1, k2, "different --out-dir must share the same cache key");

        let k_rustc =
            compute_cache_key("rustc 1.99.0", &a, &[], NativeHashMode::Normalize, None).unwrap();
        assert_ne!(k1, k_rustc, "compiler version change must change key");

        let mut c = a.clone();
        c.cfgs.push("feature=\"extra\"".into());
        let k_cfg =
            compute_cache_key("rustc 1.98.0", &c, &[], NativeHashMode::Normalize, None).unwrap();
        assert_ne!(k1, k_cfg, "feature cfg change must change key");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn normalizes_ar_and_coff_timestamps() {
        fn build_ar_with_ts(ts: &str, coff_ts: u32) -> Vec<u8> {
            let mut ar = Vec::new();
            ar.extend_from_slice(b"!<arch>\n");
            // Synthetic COFF AMD64 object (32 bytes)
            let mut obj = vec![0u8; 32];
            obj[0..2].copy_from_slice(&0x8664u16.to_le_bytes());
            obj[4..8].copy_from_slice(&coff_ts.to_le_bytes());
            obj[20..32].copy_from_slice(b"CODE_PAYLOAD");

            let hdr = format!(
                "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                "foo.obj/",
                ts,
                0,
                0,
                "100644",
                obj.len()
            );
            assert_eq!(hdr.len(), 60);
            ar.extend_from_slice(hdr.as_bytes());
            ar.extend_from_slice(&obj);
            ar
        }

        let ar1 = build_ar_with_ts("1700000001", 0x1111_2222);
        let ar2 = build_ar_with_ts("1700009999", 0x3333_4444);
        assert_ne!(ar1, ar2);

        let mut h1 = blake3::Hasher::new();
        let mut h2 = blake3::Hasher::new();
        hash_native_bytes_normalized(&ar1, &mut h1);
        hash_native_bytes_normalized(&ar2, &mut h2);
        assert_eq!(h1.finalize(), h2.finalize());
    }

    #[test]
    fn parses_config_toml_native_hash_mode() {
        let toml = r#"
[cache]
# comment
native_hash_mode = "strict" # inline comment
"#;
        assert_eq!(
            parse_native_hash_mode_toml(toml),
            Some(NativeHashMode::Strict)
        );
    }

    #[test]
    fn strips_only_strict_16_hex_cc_prefix_on_objects() {
        assert_eq!(strip_cc_hash_prefix("95d15ef86dc24eb9-foo.o"), "foo.o");
        assert_eq!(
            strip_cc_hash_prefix("ce18e2ad39331a72-mimalloc-static.obj"),
            "mimalloc-static.obj"
        );
        // Must NOT strip non-hex, wrong length, or non-object extensions.
        assert_eq!(strip_cc_hash_prefix("my-custom-foo.o"), "my-custom-foo.o");
        assert_eq!(
            strip_cc_hash_prefix("95d15ef86dc24eb9-foo.txt"),
            "95d15ef86dc24eb9-foo.txt"
        );
        assert_eq!(
            strip_cc_hash_prefix("95d15ef86dc24eb-foo.o"),
            "95d15ef86dc24eb-foo.o"
        );
        assert_eq!(
            strip_cc_hash_prefix("95d15ef86dc24ebg-foo.o"),
            "95d15ef86dc24ebg-foo.o"
        );
    }

    #[test]
    fn normalizes_longname_table_cc_prefixes() {
        fn build_ar_with_longname(long_member_name: &str) -> Vec<u8> {
            let mut ar = Vec::new();
            ar.extend_from_slice(b"!<arch>\n");

            let table = format!("{}/\n", long_member_name);
            let tbl_hdr = format!(
                "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                "//",
                "1700000000",
                0,
                0,
                "0",
                table.len()
            );
            ar.extend_from_slice(tbl_hdr.as_bytes());
            ar.extend_from_slice(table.as_bytes());
            if table.len() % 2 == 1 {
                ar.push(b'\n');
            }

            let mut obj = vec![0u8; 28];
            obj[0..2].copy_from_slice(&0x8664u16.to_le_bytes());
            obj[4..8].copy_from_slice(&0xAABB_CCDDu32.to_le_bytes());
            obj[20..28].copy_from_slice(b"OBJ_DATA");
            let mem_hdr = format!(
                "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                "/0",
                "1700000000",
                0,
                0,
                "100644",
                obj.len()
            );
            ar.extend_from_slice(mem_hdr.as_bytes());
            ar.extend_from_slice(&obj);
            ar
        }

        let ar1 = build_ar_with_longname("95d15ef86dc24eb9-foo.o");
        let ar2 = build_ar_with_longname("ce18e2ad39331a72-foo.o");
        assert_ne!(ar1, ar2);

        let mut h1 = blake3::Hasher::new();
        let mut h2 = blake3::Hasher::new();
        hash_native_bytes_normalized(&ar1, &mut h1);
        hash_native_bytes_normalized(&ar2, &mut h2);
        assert_eq!(h1.finalize(), h2.finalize());
    }

    #[test]
    fn ignores_flag_check_only_in_normalize_mode() {
        let dir = std::env::temp_dir().join(format!("rlib_link_fc_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let src = dir.join("lib.rs");
        fs::write(&src, "pub fn x() {}\n").unwrap();
        let probe = dir.join("flag_check.obj");
        fs::write(&probe, b"probe-a").unwrap();

        let args = make_base_args(&src);
        let nf = vec![DiscoveredNativeFile {
            dir_index: 0,
            rel_path: std::path::PathBuf::from("flag_check.obj"),
            abs_path: probe.clone(),
            size: 7,
        }];

        // Normalize ignores flag_check.obj
        let k_norm_with =
            compute_cache_key("rustc 1.98.0", &args, &nf, NativeHashMode::Normalize, None).unwrap();
        let k_norm_without =
            compute_cache_key("rustc 1.98.0", &args, &[], NativeHashMode::Normalize, None).unwrap();
        assert_eq!(k_norm_with, k_norm_without);

        // Strict still hashes flag_check.obj
        let k_strict_with =
            compute_cache_key("rustc 1.98.0", &args, &nf, NativeHashMode::Strict, None).unwrap();
        let k_strict_without =
            compute_cache_key("rustc 1.98.0", &args, &[], NativeHashMode::Strict, None).unwrap();
        assert_ne!(k_strict_with, k_strict_without);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_verify_integrity_toml_and_env_precedence() {
        let toml = "[cache]\nverify_integrity = true # check checksums\n";
        assert_eq!(parse_verify_integrity_toml(toml), Some(true));
        let toml_false = "[cache]\nverify_integrity = false\n";
        assert_eq!(parse_verify_integrity_toml(toml_false), Some(false));

        let dir = std::env::temp_dir().join(format!("rlib_link_vi_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("config.toml"), toml).unwrap();

        assert!(resolve_verify_integrity(None, Some(&dir)));
        assert!(!resolve_verify_integrity(Some("0"), Some(&dir)));
        assert!(resolve_verify_integrity(Some("true"), Some(&dir)));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hash_file_cached_matches_direct_hash() {
        let dir = std::env::temp_dir().join(format!("rlib_link_hc_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("dep.rlib");
        fs::write(&file, b"rlib-contents-123").unwrap();

        let direct = hash_file(&file).unwrap();
        let cached = hash_file_cached(&file, &dir).unwrap();
        assert_eq!(direct, cached);

        let _ = fs::remove_dir_all(&dir);
    }
}
