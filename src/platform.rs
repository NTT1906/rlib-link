//! Cross-platform filesystem, cache-pool resolution, and hardlink utilities.

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

/// Environment variable overriding the default cache root directory.
pub const ENV_CACHE_DIR: &str = "RLIB_LINK_CACHE_DIR";
/// Environment variable to disable caching and force pass-through (`1` or `true`).
pub const ENV_DISABLE: &str = "RLIB_LINK_DISABLE";
/// Environment variable to emit diagnostic logs to stderr (`1` or `true`).
pub const ENV_DEBUG: &str = "RLIB_LINK_DEBUG";

/// Returns true if a boolean-ish env var is enabled (`1`, `true`, `yes`, `on`).
pub fn env_flag(name: &str) -> bool {
    match std::env::var(name) {
        Ok(v) => matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        Err(_) => false,
    }
}

/// Returns whether `RLIB_LINK_DEBUG` is enabled, cached after the first lookup
/// to avoid repeated OS environment queries on the wrapper hot path.
pub fn debug_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| env_flag(ENV_DEBUG))
}

/// Logs a debug message to stderr when `RLIB_LINK_DEBUG` is enabled.
#[macro_export]
macro_rules! debug_log {
    ($($arg:tt)*) => {
        if $crate::platform::debug_enabled() {
            eprintln!("[rlib-link] {}", format_args!($($arg)*));
        }
    };
}

/// Resolves the primary OS-native cache directory.
///
/// Checks `RLIB_LINK_CACHE_DIR` first, then falls back to `dirs::cache_dir()`
/// joined with `rlib-link` (`%LOCALAPPDATA%\rlib-link` on Windows,
/// `~/Library/Caches/rlib-link` on macOS, `~/.cache/rlib-link` on Linux).
///
/// # Errors
///
/// Returns [`io::ErrorKind::NotFound`] if the OS cache directory cannot be
/// determined and `RLIB_LINK_CACHE_DIR` is unset.
pub fn default_cache_dir() -> io::Result<PathBuf> {
    if let Ok(override_dir) = std::env::var(ENV_CACHE_DIR) {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            return Ok(normalize_path(Path::new(trimmed)));
        }
    }
    let base = dirs::cache_dir().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "could not determine OS cache directory; set RLIB_LINK_CACHE_DIR",
        )
    })?;
    Ok(base.join("rlib-link"))
}

/// Extracts the volume root for a path on Windows (e.g., `D:\`), or `/` on Unix.
pub fn volume_root(path: &Path) -> Option<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let mut components = abs.components();
    match (components.next(), components.next()) {
        (Some(Component::Prefix(prefix)), Some(Component::RootDir)) => {
            let mut root = PathBuf::new();
            root.push(Component::Prefix(prefix));
            root.push(Component::RootDir);
            Some(root)
        }
        (Some(Component::RootDir), _) => Some(PathBuf::from(Component::RootDir.as_os_str())),
        _ => None,
    }
}

/// Resolves the cache pool directory sharing a volume with `target_dir`.
///
/// On Windows, returns `<DRIVE>:\.rlib-link-cache` when `target_dir` resides on
/// a different drive than the OS cache directory so hardlinks remain zero-copy.
/// An explicit `RLIB_LINK_CACHE_DIR` overrides per-drive pooling.
///
/// # Errors
///
/// Returns an error if the primary OS cache directory cannot be resolved and
/// `RLIB_LINK_CACHE_DIR` is unset.
pub fn cache_dir_for_path(target_dir: &Path) -> io::Result<PathBuf> {
    if let Ok(override_dir) = std::env::var(ENV_CACHE_DIR) {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            return Ok(normalize_path(Path::new(trimmed)));
        }
    }

    let primary = default_cache_dir()?;
    #[cfg(windows)]
    {
        if same_volume(&primary, target_dir) {
            return Ok(primary);
        }
        if let Some(root) = volume_root(target_dir) {
            // Strip \\?\ so the pool path remains human-readable in logs and `rlib-link config`.
            let root_clean = strip_verbatim_prefix(&root);
            let pool = root_clean.join(".rlib-link-cache");
            return Ok(pool);
        }
    }
    #[cfg(not(windows))]
    {
        let _ = target_dir;
    }
    Ok(primary)
}

/// Returns all known cache directories (primary OS cache + any per-drive pools).
pub fn all_cache_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(primary) = default_cache_dir() {
        dirs.push(primary);
    }
    #[cfg(windows)]
    {
        for letter in b'A'..=b'Z' {
            let candidate = PathBuf::from(format!("{}:\\.rlib-link-cache", letter as char));
            if candidate.exists() && !dirs.iter().any(|d| d == &candidate) {
                dirs.push(candidate);
            }
        }
    }
    dirs
}

/// Checks whether two paths appear to live on the same volume/filesystem.
pub fn same_volume(a: &Path, b: &Path) -> bool {
    #[cfg(windows)]
    {
        let va = volume_root(a).map(|p| strip_verbatim_prefix(&p));
        let vb = volume_root(b).map(|p| strip_verbatim_prefix(&p));
        match (va, vb) {
            (Some(pa), Some(pb)) => pa
                .to_string_lossy()
                .eq_ignore_ascii_case(&pb.to_string_lossy()),
            _ => false,
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (fs::metadata(a), fs::metadata(b)) {
            (Ok(ma), Ok(mb)) => ma.dev() == mb.dev(),
            _ => false,
        }
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (a, b);
        false
    }
}

/// Returns true if an `io::Error` indicates a cross-device/cross-volume link failure.
pub fn is_cross_device_error(err: &io::Error) -> bool {
    match err.raw_os_error() {
        // Windows: ERROR_NOT_SAME_DEVICE = 17
        #[cfg(windows)]
        Some(17) => true,
        // POSIX: EXDEV = 18 (Linux/macOS)
        #[cfg(unix)]
        Some(18) => true,
        _ => false,
    }
}

/// Removes `path` if it exists.
///
/// On Windows, clears the read-only attribute and retries when deletion initially
/// fails with [`io::ErrorKind::PermissionDenied`].
///
/// # Errors
///
/// Returns any filesystem error other than [`io::ErrorKind::NotFound`].
pub fn remove_file_if_exists(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        #[cfg(windows)]
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            if let Ok(meta) = fs::metadata(path) {
                let mut perms = meta.permissions();
                if perms.readonly() {
                    // Windows-only arm: clears the NTFS read-only attribute so the file
                    // can be unlinked; does not grant Unix world-writable mode bits.
                    #[allow(clippy::permissions_set_readonly_false)]
                    perms.set_readonly(false);
                    let _ = fs::set_permissions(path, perms);
                    return fs::remove_file(path);
                }
            }
            Err(e)
        }
        Err(e) => Err(e),
    }
}

/// Strips the Windows extended-length verbatim prefix (`\\?\` or `\\?\UNC\`).
pub fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{}", rest));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

/// Normalizes a path for filesystem operations.
/// On Windows, adds the `\\?\` extended-length prefix for absolute paths >= 240 chars.
pub fn normalize_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if s.starts_with(r"\\?\") {
            return path.to_path_buf();
        }
        if path.is_absolute() && s.len() >= 240 {
            if let Some(unc) = s.strip_prefix(r"\\") {
                return PathBuf::from(format!(r"\\?\UNC\{}", unc));
            }
            return PathBuf::from(format!(r"\\?\{}", s));
        }
    }
    path.to_path_buf()
}

/// Returns the hardlink count (`nlink`) for `path` using `GetFileInformationByHandle`.
///
/// # Errors
///
/// Returns an error if `path` cannot be opened or the Win32 query fails.
#[cfg(windows)]
pub fn hardlink_count(path: &Path) -> io::Result<u64> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };

    let file = fs::File::open(normalize_path(path))?;
    // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain C struct where an all-zero
    // bit pattern is valid, and it is overwritten by `GetFileInformationByHandle`
    // before any field is read.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `file` owns a valid open Win32 file handle for the duration of this
    // call, and `&mut info` is a uniquely borrowed, properly aligned output buffer.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut info) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info.nNumberOfLinks as u64)
}

/// Returns the hardlink count (`nlink`) for `path` on Unix filesystems.
///
/// # Errors
///
/// Returns an error if file metadata cannot be queried.
#[cfg(unix)]
pub fn hardlink_count(path: &Path) -> io::Result<u64> {
    use std::os::unix::fs::MetadataExt;
    Ok(fs::metadata(path)?.nlink())
}

#[cfg(not(any(windows, unix)))]
pub fn hardlink_count(_path: &Path) -> io::Result<u64> {
    Ok(1)
}

/// Replaces `dst` with a hardlink pointing to `src`.
///
/// Unlinks any existing `dst` first so hardlinked cache entries are never
/// truncated or mutated in place.
///
/// # Errors
///
/// Returns an error if parent directories cannot be created, removing an
/// existing `dst` fails, or [`fs::hard_link`] fails (including cross-device errors).
pub fn hardlink_replace(src: &Path, dst: &Path) -> io::Result<()> {
    let src_n = normalize_path(src);
    let dst_n = normalize_path(dst);
    if let Some(parent) = dst_n.parent() {
        fs::create_dir_all(parent)?;
    }
    remove_file_if_exists(&dst_n)?;
    fs::hard_link(&src_n, &dst_n)
}

/// Copies `src` to `dst` atomically via a unique temporary file in `dst`'s directory.
///
/// # Errors
///
/// Returns an error if `dst` has no parent directory, directory creation fails,
/// copying fails, or renaming the temporary file into place fails.
pub fn atomic_copy(src: &Path, dst: &Path) -> io::Result<()> {
    let src_n = normalize_path(src);
    let dst_n = normalize_path(dst);
    let parent = dst_n
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "destination has no parent"))?;
    fs::create_dir_all(parent)?;
    let tmp = unique_temp_path(
        parent,
        dst_n
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .as_ref(),
    );
    if let Err(e) = fs::copy(&src_n, &tmp) {
        let _ = remove_file_if_exists(&tmp);
        return Err(e);
    }
    if let Err(e) = atomic_rename(&tmp, &dst_n) {
        let _ = remove_file_if_exists(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Writes `bytes` to `dst` atomically via a unique temporary file in `dst`'s directory.
///
/// # Errors
///
/// Returns an error if `dst` has no parent directory, directory creation fails,
/// writing fails, or renaming the temporary file into place fails.
pub fn atomic_write(dst: &Path, bytes: &[u8]) -> io::Result<()> {
    let dst_n = normalize_path(dst);
    let parent = dst_n
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "destination has no parent"))?;
    fs::create_dir_all(parent)?;
    let tmp = unique_temp_path(
        parent,
        dst_n
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .as_ref(),
    );
    if let Err(e) = fs::write(&tmp, bytes) {
        let _ = remove_file_if_exists(&tmp);
        return Err(e);
    }
    if let Err(e) = atomic_rename(&tmp, &dst_n) {
        let _ = remove_file_if_exists(&tmp);
        return Err(e);
    }
    Ok(())
}

fn atomic_rename(src: &Path, dst: &Path) -> io::Result<()> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        #[cfg(windows)]
        Err(_) => {
            // Windows rename can fail if destination exists; remove destination and retry.
            remove_file_if_exists(dst)?;
            fs::rename(src, dst)
        }
        #[cfg(not(windows))]
        Err(e) => Err(e),
    }
}

pub fn unique_temp_path(dir: &Path, stem: &str) -> PathBuf {
    use std::time::{SystemTime, UNIX_EPOCH};
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    dir.join(format!(".{}.{}.{}.tmp", stem, pid, nanos))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_root_windows_style() {
        #[cfg(windows)]
        {
            assert_eq!(
                volume_root(Path::new(r"D:\code\rust\rlib-link")),
                Some(PathBuf::from(r"D:\"))
            );
            assert!(same_volume(Path::new(r"D:\a"), Path::new(r"d:\b")));
            assert!(!same_volume(Path::new(r"C:\a"), Path::new(r"D:\b")));
        }
    }

    #[test]
    fn hardlink_count_tracks_links() {
        let dir = std::env::temp_dir().join(format!("rlib_link_test_nlink_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let a = dir.join("a.bin");
        let b = dir.join("b.bin");
        fs::write(&a, b"hello world").unwrap();
        assert_eq!(hardlink_count(&a).unwrap(), 1);
        hardlink_replace(&a, &b).unwrap();
        assert_eq!(hardlink_count(&a).unwrap(), 2);
        assert_eq!(hardlink_count(&b).unwrap(), 2);
        fs::remove_file(&b).unwrap();
        assert_eq!(hardlink_count(&a).unwrap(), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
