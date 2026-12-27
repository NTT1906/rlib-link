//! Discovery of `rustc` outputs, `.d` dep-info parsing, and `-sys` native files.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::wrapper::args::RustcArgs;

/// Discovered output artifact produced by `rustc` in `--out-dir`.
#[derive(Debug, Clone)]
pub struct DiscoveredArtifact {
    pub file_name: String,
    pub path: PathBuf,
    pub size: u64,
    pub is_dep_info: bool,
}

/// Discovered native file from a `-sys` crate's `OUT_DIR`.
#[derive(Debug, Clone)]
pub struct DiscoveredNativeFile {
    /// Index of the `native_out_dirs` entry this came from.
    pub dir_index: usize,
    /// Path relative to that `OUT_DIR`.
    pub rel_path: PathBuf,
    /// Absolute source path.
    pub abs_path: PathBuf,
    pub size: u64,
}

/// Discovers output artifacts emitted by `rustc` into `--out-dir`.
///
/// Returns an empty list if `--crate-name` or `--out-dir` is absent.
///
/// # Errors
///
/// Currently infallible in practice; returns [`io::Result`] to keep the
/// artifact discovery interface uniform across platforms.
pub fn discover_outputs(args: &RustcArgs) -> io::Result<Vec<DiscoveredArtifact>> {
    let crate_name = match args.crate_name.as_deref() {
        Some(n) => n.replace('-', "_"),
        None => return Ok(Vec::new()),
    };
    let out_dir = match args.out_dir.as_deref() {
        Some(d) => d,
        None => return Ok(Vec::new()),
    };
    let suffix = args.extra_suffix();

    let mut candidates: Vec<(String, bool)> = Vec::new();
    let emit_all = args.emit.is_empty();
    let emits = |kind: &str| {
        emit_all
            || args.emit.iter().any(|e| {
                let k = e.split_once('=').map(|(k, _)| k).unwrap_or(e.as_str());
                k == kind
            })
    };

    if emits("dep-info") {
        candidates.push((format!("{}{}.d", crate_name, suffix), true));
    }
    if emits("metadata") {
        candidates.push((format!("lib{}{}.rmeta", crate_name, suffix), false));
    }
    if emits("link") {
        if args.crate_types.iter().any(|t| t == "lib" || t == "rlib") {
            candidates.push((format!("lib{}{}.rlib", crate_name, suffix), false));
        }
        if args.is_proc_macro() {
            #[cfg(windows)]
            {
                candidates.push((format!("{}{}.dll", crate_name, suffix), false));
                candidates.push((format!("{}{}.dll.lib", crate_name, suffix), false));
                candidates.push((format!("{}{}.dll.exp", crate_name, suffix), false));
                candidates.push((format!("{}{}.pdb", crate_name, suffix), false));
            }
            #[cfg(target_os = "macos")]
            {
                candidates.push((format!("lib{}{}.dylib", crate_name, suffix), false));
            }
            #[cfg(all(unix, not(target_os = "macos")))]
            {
                candidates.push((format!("lib{}{}.so", crate_name, suffix), false));
            }
        }
    }

    let mut found = Vec::new();
    for (file_name, is_dep_info) in candidates {
        let path = out_dir.join(&file_name);
        if let Ok(meta) = fs::metadata(&path)
            && meta.is_file()
        {
            found.push(DiscoveredArtifact {
                file_name,
                path,
                size: meta.len(),
                is_dep_info,
            });
        }
    }
    Ok(found)
}

/// Parses a `rustc` `.d` dep-info file and returns its unique dependency paths.
///
/// Ignores target paths (left of `:`) and comment lines, and handles backslash
/// line continuations, escaped spaces, and Windows drive letters (`C:\...`).
pub fn parse_dep_info(content: &str) -> Vec<PathBuf> {
    let mut deps = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let joined = content.replace("\\\r\n", " ").replace("\\\n", " ");
    for line in joined.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(colon_pos) = find_dep_colon(line) else {
            continue;
        };
        let rhs = line[colon_pos + 1..].trim();
        if rhs.is_empty() {
            continue;
        }
        for token in split_dep_tokens(rhs) {
            let p = PathBuf::from(token);
            if seen.insert(p.clone()) {
                deps.push(p);
            }
        }
    }
    deps
}

fn find_dep_colon(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b':' {
            let is_drive = i > 0
                && bytes[i - 1].is_ascii_alphabetic()
                && (i == 1 || bytes[i - 2].is_ascii_whitespace())
                && i + 1 < bytes.len()
                && (bytes[i + 1] == b'\\' || bytes[i + 1] == b'/');
            if !is_drive && (i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace()) {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn split_dep_tokens(s: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(&next) = chars.peek()
                && (next == ' ' || next == '\t' || next == '#')
            {
                let _ = chars.next();
                current.push(next);
                continue;
            }
            current.push(ch);
        } else if ch.is_whitespace() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Discovers cacheable native library/header files inside `-L native=<out_dir>` directories.
pub fn discover_native_out_files(out_dirs: &[PathBuf]) -> Vec<DiscoveredNativeFile> {
    let mut files = Vec::new();
    for (dir_index, dir) in out_dirs.iter().enumerate() {
        if !dir.is_dir() {
            continue;
        }
        collect_native_recursive(dir_index, dir, dir, &mut files);
    }
    files.sort_by(|a, b| {
        a.dir_index
            .cmp(&b.dir_index)
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });
    files
}

fn collect_native_recursive(
    dir_index: usize,
    root: &Path,
    current: &Path,
    out: &mut Vec<DiscoveredNativeFile>,
) {
    let Ok(entries) = fs::read_dir(current) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            collect_native_recursive(dir_index, root, &path, out);
        } else if ft.is_file()
            && is_native_artifact_file(&path)
            && let (Ok(rel), Ok(meta)) = (path.strip_prefix(root), entry.metadata())
        {
            out.push(DiscoveredNativeFile {
                dir_index,
                rel_path: rel.to_path_buf(),
                abs_path: path,
                size: meta.len(),
            });
        }
    }
}

fn is_native_artifact_file(path: &Path) -> bool {
    match path.extension().and_then(|e| e.to_str()) {
        Some(ext) => matches!(
            ext.to_ascii_lowercase().as_str(),
            "lib" | "a" | "dll" | "so" | "dylib" | "def" | "exp" | "h" | "hpp" | "o" | "obj"
        ),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_and_unix_dep_info() {
        let content = "\
D:\\proj\\target\\debug\\deps\\libfoo-123.rlib: \
C:\\Users\\dev\\.cargo\\registry\\src\\foo\\src\\lib.rs \
C:\\Users\\dev\\.cargo\\registry\\src\\foo\\src\\my\\ file.rs\n\
\n\
# env-dep:FOO=bar\n\
";
        let deps = parse_dep_info(content);
        assert_eq!(deps.len(), 2);
        assert_eq!(
            deps[0],
            PathBuf::from(r"C:\Users\dev\.cargo\registry\src\foo\src\lib.rs")
        );
        assert_eq!(
            deps[1],
            PathBuf::from(r"C:\Users\dev\.cargo\registry\src\foo\src\my file.rs")
        );
    }
}
