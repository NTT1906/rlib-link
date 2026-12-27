//! `rustc` command-line argument parsing, `@argfile` expansion, and cache classification.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Parsed representation of a `rustc` command line.
#[derive(Debug, Clone, Default)]
pub struct RustcArgs {
    pub crate_name: Option<String>,
    pub crate_types: Vec<String>,
    pub emit: Vec<String>,
    pub out_dir: Option<PathBuf>,
    pub output_file: Option<PathBuf>,
    pub target: Option<String>,
    pub edition: Option<String>,
    pub cap_lints: Option<String>,
    pub error_format: Option<String>,
    pub json_options: Vec<String>,
    pub metadata: Option<String>,
    pub extra_filename: Option<String>,
    pub opt_level: Option<String>,
    pub debuginfo: Option<String>,
    pub incremental: Option<PathBuf>,
    /// `--extern <name>=<path>` or `--extern <name>` (path may be None for prelude/search).
    pub externs: Vec<(String, Option<PathBuf>)>,
    /// `-L [kind=]path` search paths.
    pub search_paths: Vec<(Option<String>, PathBuf)>,
    /// `-l [kind=]name` link libraries.
    pub link_libs: Vec<String>,
    /// `--cfg <spec>` flags.
    pub cfgs: Vec<String>,
    /// All `-C <opt>` flags.
    pub codegen_flags: Vec<String>,
    /// All `-Z <opt>` flags.
    pub unstable_flags: Vec<String>,
    /// All `--remap-path-prefix` flags.
    pub remap_path_prefix: Vec<String>,
    /// Positional source file input (`-` for stdin).
    pub input: Option<String>,
    /// True if invocation is a probe (`-v`, `-V`, `-vV`, `-Vv`, `--version`, `--help`, `--print`).
    pub is_probe: bool,
    /// True if `--test` is passed.
    pub is_test: bool,
    /// True if any `--emit` requests `dep-info`.
    pub emits_dep_info: bool,
    /// True if `--emit` uses explicit `kind=path` syntax.
    pub has_explicit_emit_path: bool,
}

impl RustcArgs {
    /// Parses `rustc` arguments after recursively expanding `@argfile` response files.
    ///
    /// # Errors
    ///
    /// Returns an error if a referenced `@argfile` cannot be read or exceeds the
    /// recursion depth limit.
    pub fn parse(raw_args: Vec<String>) -> io::Result<Self> {
        let expanded_args = expand_argfiles(&raw_args)?;
        let mut parsed = RustcArgs::default();

        let mut i = 0;
        while i < expanded_args.len() {
            let arg = &expanded_args[i];
            match arg.as_str() {
                "-v" | "-V" | "-vV" | "-Vv" | "--version" | "--help" | "-h" => {
                    parsed.is_probe = true;
                }
                "--print" => {
                    parsed.is_probe = true;
                    i += 1;
                }
                s if s.starts_with("--print=") => {
                    parsed.is_probe = true;
                }
                "--test" => {
                    parsed.is_test = true;
                }
                "--crate-name" => {
                    if let Some(val) = expanded_args.get(i + 1) {
                        parsed.crate_name = Some(val.clone());
                        i += 1;
                    }
                }
                s if s.starts_with("--crate-name=") => {
                    parsed.crate_name = Some(s["--crate-name=".len()..].to_string());
                }
                "--crate-type" => {
                    if let Some(val) = expanded_args.get(i + 1) {
                        for ct in val.split(',') {
                            parsed.crate_types.push(ct.to_string());
                        }
                        i += 1;
                    }
                }
                s if s.starts_with("--crate-type=") => {
                    for ct in s["--crate-type=".len()..].split(',') {
                        parsed.crate_types.push(ct.to_string());
                    }
                }
                "--emit" => {
                    if let Some(val) = expanded_args.get(i + 1) {
                        parsed.push_emit(val);
                        i += 1;
                    }
                }
                s if s.starts_with("--emit=") => {
                    parsed.push_emit(&s["--emit=".len()..]);
                }
                "--out-dir" => {
                    if let Some(val) = expanded_args.get(i + 1) {
                        parsed.out_dir = Some(PathBuf::from(val));
                        i += 1;
                    }
                }
                s if s.starts_with("--out-dir=") => {
                    parsed.out_dir = Some(PathBuf::from(&s["--out-dir=".len()..]));
                }
                "-o" => {
                    if let Some(val) = expanded_args.get(i + 1) {
                        parsed.output_file = Some(PathBuf::from(val));
                        i += 1;
                    }
                }
                "--target" => {
                    if let Some(val) = expanded_args.get(i + 1) {
                        parsed.target = Some(val.clone());
                        i += 1;
                    }
                }
                s if s.starts_with("--target=") => {
                    parsed.target = Some(s["--target=".len()..].to_string());
                }
                "--edition" => {
                    if let Some(val) = expanded_args.get(i + 1) {
                        parsed.edition = Some(val.clone());
                        i += 1;
                    }
                }
                s if s.starts_with("--edition=") => {
                    parsed.edition = Some(s["--edition=".len()..].to_string());
                }
                "--cap-lints" => {
                    if let Some(val) = expanded_args.get(i + 1) {
                        parsed.cap_lints = Some(val.clone());
                        i += 1;
                    }
                }
                s if s.starts_with("--cap-lints=") => {
                    parsed.cap_lints = Some(s["--cap-lints=".len()..].to_string());
                }
                "--error-format" => {
                    if let Some(val) = expanded_args.get(i + 1) {
                        parsed.error_format = Some(val.clone());
                        i += 1;
                    }
                }
                s if s.starts_with("--error-format=") => {
                    parsed.error_format = Some(s["--error-format=".len()..].to_string());
                }
                "--json" => {
                    if let Some(val) = expanded_args.get(i + 1) {
                        parsed.json_options.push(val.clone());
                        i += 1;
                    }
                }
                s if s.starts_with("--json=") => {
                    parsed.json_options.push(s["--json=".len()..].to_string());
                }
                "--cfg" => {
                    if let Some(val) = expanded_args.get(i + 1) {
                        parsed.cfgs.push(val.clone());
                        i += 1;
                    }
                }
                s if s.starts_with("--cfg=") => {
                    parsed.cfgs.push(s["--cfg=".len()..].to_string());
                }
                "--extern" => {
                    if let Some(val) = expanded_args.get(i + 1) {
                        parsed.push_extern(val);
                        i += 1;
                    }
                }
                s if s.starts_with("--extern=") => {
                    parsed.push_extern(&s["--extern=".len()..]);
                }
                "--remap-path-prefix" => {
                    if let Some(val) = expanded_args.get(i + 1) {
                        parsed.remap_path_prefix.push(val.clone());
                        i += 1;
                    }
                }
                s if s.starts_with("--remap-path-prefix=") => {
                    parsed
                        .remap_path_prefix
                        .push(s["--remap-path-prefix=".len()..].to_string());
                }
                "-L" => {
                    if let Some(val) = expanded_args.get(i + 1) {
                        parsed.push_search_path(val);
                        i += 1;
                    }
                }
                s if s.starts_with("-L") && s.len() > 2 => {
                    parsed.push_search_path(&s[2..]);
                }
                "-l" => {
                    if let Some(val) = expanded_args.get(i + 1) {
                        parsed.link_libs.push(val.clone());
                        i += 1;
                    }
                }
                s if s.starts_with("-l") && s.len() > 2 => {
                    parsed.link_libs.push(s[2..].to_string());
                }
                "-C" => {
                    if let Some(val) = expanded_args.get(i + 1) {
                        parsed.push_codegen(val);
                        i += 1;
                    }
                }
                s if s.starts_with("-C") && s.len() > 2 => {
                    parsed.push_codegen(&s[2..]);
                }
                "-Z" => {
                    if let Some(val) = expanded_args.get(i + 1) {
                        parsed.unstable_flags.push(val.clone());
                        i += 1;
                    }
                }
                s if s.starts_with("-Z") && s.len() > 2 => {
                    parsed.unstable_flags.push(s[2..].to_string());
                }
                // Consume known value-taking flags so their values aren't mistaken for input.
                "-A" | "-W" | "-D" | "-F" | "--allow" | "--warn" | "--deny" | "--forbid"
                | "--color" | "--check-cfg" | "--sysroot" | "--force-warn" | "--diag-dir"
                | "--diagnostic-width" => {
                    i += 1;
                }
                "-" => {
                    parsed.input = Some("-".to_string());
                }
                s if !s.starts_with('-') => {
                    parsed.input = Some(s.to_string());
                }
                _ => {}
            }
            i += 1;
        }

        if parsed.crate_types.is_empty() {
            parsed.crate_types.push("bin".to_string());
        }

        Ok(parsed)
    }

    fn push_emit(&mut self, val: &str) {
        for part in val.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((kind, _path)) = trimmed.split_once('=') {
                self.has_explicit_emit_path = true;
                if kind == "dep-info" {
                    self.emits_dep_info = true;
                }
                self.emit.push(trimmed.to_string());
            } else {
                if trimmed == "dep-info" {
                    self.emits_dep_info = true;
                }
                self.emit.push(trimmed.to_string());
            }
        }
    }

    fn push_extern(&mut self, val: &str) {
        // Handle Cargo's `noprelude:name=path` or `force:name=path` modifiers if present.
        let clean = if let Some((_, rest)) = val.split_once(':') {
            // Avoid stripping Windows drive letters (e.g. C:\...) if there is no `=`.
            if val.contains('=') && val.find(':').unwrap_or(usize::MAX) < val.find('=').unwrap_or(0)
            {
                rest
            } else {
                val
            }
        } else {
            val
        };
        if let Some((name, path)) = clean.split_once('=') {
            self.externs
                .push((name.to_string(), Some(PathBuf::from(path))));
        } else {
            self.externs.push((clean.to_string(), None));
        }
    }

    fn push_search_path(&mut self, val: &str) {
        // Watch out for Windows drive letters like `-L C:\foo\bar`.
        if let Some(eq_idx) = val.find('=') {
            let kind = &val[..eq_idx];
            if matches!(
                kind,
                "dependency" | "crate" | "native" | "framework" | "all"
            ) {
                self.search_paths
                    .push((Some(kind.to_string()), PathBuf::from(&val[eq_idx + 1..])));
                return;
            }
        }
        self.search_paths.push((None, PathBuf::from(val)));
    }

    fn push_codegen(&mut self, val: &str) {
        self.codegen_flags.push(val.to_string());
        if let Some((k, v)) = val.split_once('=') {
            match k {
                "metadata" => self.metadata = Some(v.to_string()),
                "extra-filename" => self.extra_filename = Some(v.to_string()),
                "opt-level" => self.opt_level = Some(v.to_string()),
                "debuginfo" => self.debuginfo = Some(v.to_string()),
                "incremental" => self.incremental = Some(PathBuf::from(v)),
                _ => {}
            }
        }
    }

    /// Returns true if this invocation is a procedural macro crate.
    pub fn is_proc_macro(&self) -> bool {
        self.crate_types.iter().any(|t| t == "proc-macro")
    }

    /// Returns true if this invocation only produces cacheable library/metadata/proc-macro outputs.
    pub fn has_cacheable_crate_type(&self) -> bool {
        !self.crate_types.is_empty()
            && self
                .crate_types
                .iter()
                .all(|t| matches!(t.as_str(), "lib" | "rlib" | "proc-macro"))
    }

    /// Returns the expected filename suffix (`extra-filename`, defaulting to empty).
    pub fn extra_suffix(&self) -> &str {
        self.extra_filename.as_deref().unwrap_or("")
    }

    /// Returns any `-L native=<path>` search paths pointing inside a Cargo `build/<crate>/out` directory.
    pub fn native_out_dirs(&self) -> Vec<PathBuf> {
        self.search_paths
            .iter()
            .filter_map(|(kind, path)| {
                if kind.as_deref() == Some("native") && is_cargo_build_out_dir(path) {
                    Some(path.clone())
                } else {
                    None
                }
            })
            .collect()
    }
}

fn is_cargo_build_out_dir(path: &Path) -> bool {
    let comps: Vec<String> = path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    // Look for .../build/<pkg>-<hash>/out
    if let Some(pos) = comps.iter().position(|c| c == "build")
        && pos + 2 < comps.len()
        && comps[pos + 2] == "out"
    {
        return true;
    }
    false
}

/// Expands `@path` response files recursively (matching `rustc`'s newline-delimited argfile format).
fn expand_argfiles(args: &[String]) -> io::Result<Vec<String>> {
    expand_argfiles_inner(args, 0)
}

fn expand_argfiles_inner(args: &[String], depth: usize) -> io::Result<Vec<String>> {
    if depth > 8 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "argfile recursion depth exceeded",
        ));
    }
    let mut out = Vec::with_capacity(args.len());
    for arg in args {
        if let Some(path_str) = arg.strip_prefix('@')
            && !path_str.is_empty()
            && Path::new(path_str).exists()
        {
            let content = fs::read_to_string(path_str)?;
            let mut nested = Vec::new();
            for line in content.lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    nested.push(trimmed.to_string());
                }
            }
            let expanded = expand_argfiles_inner(&nested, depth + 1)?;
            out.extend(expanded);
            continue;
        }
        out.push(arg.clone());
    }
    Ok(out)
}

/// Reports whether `input` belongs to an external Cargo registry or git checkout.
pub fn is_external_crate_source(input: &Path) -> bool {
    let norm = input.to_string_lossy().replace('\\', "/");
    norm.contains("/.cargo/registry/src/") || norm.contains("/.cargo/git/checkouts/")
}

/// Decision on whether a `rustc` invocation should be cached or passed through directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheDecision {
    Cache,
    PassThrough(&'static str),
}

/// Classifies whether a parsed `rustc` invocation should be cached or passed through.
pub fn classify(args: &RustcArgs) -> CacheDecision {
    if crate::platform::env_flag(crate::platform::ENV_DISABLE) {
        return CacheDecision::PassThrough("disabled via RLIB_LINK_DISABLE");
    }
    if args.is_probe {
        return CacheDecision::PassThrough("compiler probe");
    }
    if args.input.is_none() {
        return CacheDecision::PassThrough("no input file");
    }
    if args.input.as_deref() == Some("-") {
        return CacheDecision::PassThrough("stdin input");
    }
    if args.is_test {
        return CacheDecision::PassThrough("test harness");
    }
    if args.crate_name.as_deref() == Some("build_script_build") {
        return CacheDecision::PassThrough("build script");
    }
    if args.crate_name.is_none() {
        return CacheDecision::PassThrough("missing --crate-name");
    }
    if args.out_dir.is_none() {
        return CacheDecision::PassThrough("missing --out-dir");
    }
    if args.output_file.is_some() {
        return CacheDecision::PassThrough("explicit -o output");
    }
    if args.has_explicit_emit_path {
        return CacheDecision::PassThrough("explicit --emit=kind=path");
    }
    if !args.has_cacheable_crate_type() {
        return CacheDecision::PassThrough("non-cacheable crate type");
    }
    if args.incremental.is_some() {
        return CacheDecision::PassThrough("incremental compilation enabled");
    }
    // Primary workspace crates change rapidly during dev; pass them through directly.
    if std::env::var_os("CARGO_PRIMARY_PACKAGE").is_some() {
        return CacheDecision::PassThrough("primary workspace package");
    }
    if let Some(input) = args.input.as_deref()
        && !is_external_crate_source(Path::new(input))
    {
        // Also allow caching non-registry crates only if explicitly opted in;
        // default pass-through keeps local workspace crates instant and risk-free.
        return CacheDecision::PassThrough("local/non-registry source");
    }
    CacheDecision::Cache
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_typical_cargo_dep_invocation() {
        let raw = vec![
            "--crate-name".into(),
            "serde".into(),
            "--edition=2021".into(),
            r"C:\Users\dev\.cargo\registry\src\index.crates.io-abc\serde-1.0.228\src\lib.rs".into(),
            "--crate-type".into(),
            "lib".into(),
            "--emit=dep-info,metadata,link".into(),
            "-C".into(),
            "embed-bitcode=no".into(),
            "-C".into(),
            "debuginfo=2".into(),
            "--cfg".into(),
            r#"feature="std""#.into(),
            "-C".into(),
            "metadata=abcdef1234".into(),
            "-C".into(),
            "extra-filename=-abcdef1234".into(),
            "--out-dir".into(),
            r"D:\code\proj\target\debug\deps".into(),
            "-L".into(),
            r"dependency=D:\code\proj\target\debug\deps".into(),
            "--extern".into(),
            r"serde_core=D:\code\proj\target\debug\deps\libserde_core-111.rmeta".into(),
        ];
        let parsed = RustcArgs::parse(raw).unwrap();
        assert_eq!(parsed.crate_name.as_deref(), Some("serde"));
        assert_eq!(parsed.edition.as_deref(), Some("2021"));
        assert_eq!(parsed.metadata.as_deref(), Some("abcdef1234"));
        assert_eq!(parsed.extra_filename.as_deref(), Some("-abcdef1234"));
        assert_eq!(parsed.opt_level, None);
        assert_eq!(parsed.debuginfo.as_deref(), Some("2"));
        assert!(parsed.emits_dep_info);
        assert_eq!(parsed.externs.len(), 1);
        assert_eq!(parsed.externs[0].0, "serde_core");
        assert_eq!(classify(&parsed), CacheDecision::Cache);
    }

    #[test]
    fn passes_through_probes_and_bins() {
        let probe = RustcArgs::parse(vec!["-vV".into()]).unwrap();
        assert_eq!(
            classify(&probe),
            CacheDecision::PassThrough("compiler probe")
        );

        let bin = RustcArgs::parse(vec![
            "--crate-name".into(),
            "app".into(),
            "--crate-type".into(),
            "bin".into(),
            "--out-dir".into(),
            "target/debug".into(),
            "src/main.rs".into(),
        ])
        .unwrap();
        assert_eq!(
            classify(&bin),
            CacheDecision::PassThrough("non-cacheable crate type")
        );
    }

    #[test]
    fn expands_argfile() {
        let dir = std::env::temp_dir().join(format!("rlib_link_argfile_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let argfile = dir.join("args.rsp");
        fs::write(&argfile, "--crate-name\nfoo\n--crate-type=lib\n").unwrap();
        let parsed = RustcArgs::parse(vec![format!("@{}", argfile.display())]).unwrap();
        assert_eq!(parsed.crate_name.as_deref(), Some("foo"));
        assert_eq!(parsed.crate_types, vec!["lib"]);
        let _ = fs::remove_dir_all(&dir);
    }
}
