//! Content-addressed artifact store backed by hardlinks and advisory file locks.

use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::artifacts::{DiscoveredArtifact, DiscoveredNativeFile};
use crate::fingerprint::{CACHE_SCHEMA_VERSION, hash_file};
use crate::platform::{
    atomic_copy, atomic_write, hardlink_replace, is_cross_device_error, normalize_path,
    remove_file_if_exists,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactRecord {
    pub file_name: String,
    pub size: u64,
    #[serde(default)]
    pub blake3: Option<String>,
    pub is_dep_info: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeRecord {
    pub dir_index: usize,
    pub rel_path: String,
    pub size: u64,
    #[serde(default)]
    pub blake3: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceRecord {
    pub path: String,
    pub blake3: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheManifest {
    pub schema_version: u32,
    pub key: String,
    pub crate_name: String,
    pub is_proc_macro: bool,
    pub created_at: u64,
    pub last_used_at: u64,
    pub artifacts: Vec<ArtifactRecord>,
    #[serde(default)]
    pub native_files: Vec<NativeRecord>,
    #[serde(default)]
    pub sources: Vec<SourceRecord>,
    #[serde(default)]
    pub orig_out_dir: Option<String>,
    #[serde(default)]
    pub stdout: Vec<u8>,
    #[serde(default)]
    pub stderr: Vec<u8>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoreStats {
    pub hits: u64,
    pub misses: u64,
    pub passes: u64,
    pub bytes_saved: u64,
}

/// Content-addressed artifact store rooted at a single cache directory (typically per volume).
#[derive(Debug, Clone)]
pub struct CacheStore {
    root: PathBuf,
}

impl CacheStore {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn entries_root(&self) -> PathBuf {
        self.root.join("entries")
    }

    pub fn entry_dir(&self, key: &str) -> PathBuf {
        let prefix = key.get(..2).unwrap_or("00");
        self.entries_root().join(prefix).join(key)
    }

    pub fn manifest_path(&self, key: &str) -> PathBuf {
        self.entry_dir(key).join("meta.json")
    }

    pub fn artifacts_dir(&self, key: &str) -> PathBuf {
        self.entry_dir(key).join("artifacts")
    }

    pub fn native_dir(&self, key: &str) -> PathBuf {
        self.entry_dir(key).join("native")
    }

    fn lock_path(&self, key: &str) -> PathBuf {
        let prefix = key.get(..2).unwrap_or("00");
        self.root
            .join("locks")
            .join(prefix)
            .join(format!("{}.lock", key))
    }

    /// Acquires an exclusive advisory lock for `key` to prevent parallel Cargo races.
    ///
    /// # Errors
    ///
    /// Returns an error if the lock directory/file cannot be created or locked.
    pub fn lock_key(&self, key: &str) -> io::Result<File> {
        let lp = self.lock_path(key);
        if let Some(parent) = lp.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lp)?;
        file.lock_exclusive()?;
        Ok(file)
    }

    /// Loads a manifest if it exists and matches the current schema version.
    pub fn load_manifest(&self, key: &str) -> Option<CacheManifest> {
        let raw = fs::read_to_string(self.manifest_path(key)).ok()?;
        let manifest: CacheManifest = serde_json::from_str(&raw).ok()?;
        if manifest.schema_version != CACHE_SCHEMA_VERSION {
            return None;
        }
        Some(manifest)
    }

    /// Verifies that all cached artifact files exist and all recorded source files still match.
    ///
    /// When `verify_integrity` is `true`, also re-hashes any artifact that has a stored
    /// BLAKE3 digest to catch silent same-size corruption.
    pub fn verify_manifest(&self, manifest: &CacheManifest, verify_integrity: bool) -> bool {
        let art_dir = self.artifacts_dir(&manifest.key);
        for art in &manifest.artifacts {
            let p = art_dir.join(&art.file_name);
            let Ok(meta) = fs::metadata(&p) else {
                return false;
            };
            if meta.len() != art.size {
                return false;
            }
            if verify_integrity && let Some(ref expected) = art.blake3 {
                match hash_file(&p) {
                    Ok(actual) if &actual == expected => {}
                    _ => return false,
                }
            }
        }
        let nat_dir = self.native_dir(&manifest.key);
        for nat in &manifest.native_files {
            let p = nat_dir.join(nat.dir_index.to_string()).join(&nat.rel_path);
            if !p.is_file() {
                return false;
            }
        }
        for src in &manifest.sources {
            let p = Path::new(&src.path);
            match hash_file(p) {
                Ok(h) if h == src.blake3 => {}
                _ => return false,
            }
        }
        true
    }

    /// Materializes cached artifacts into `out_dir` using zero-copy hardlinks.
    ///
    /// Falls back to an atomic copy on cross-device link errors (`EXDEV` /
    /// Windows `ERROR_NOT_SAME_DEVICE`).
    ///
    /// # Errors
    ///
    /// Returns an error if creating `out_dir` or linking/copying any artifact fails.
    pub fn materialize(
        &self,
        manifest: &mut CacheManifest,
        out_dir: &Path,
        native_out_dirs: &[PathBuf],
    ) -> io::Result<u64> {
        fs::create_dir_all(normalize_path(out_dir))?;
        let art_dir = self.artifacts_dir(&manifest.key);
        let mut total_bytes = 0u64;

        for art in &manifest.artifacts {
            let src = art_dir.join(&art.file_name);
            let dst = out_dir.join(&art.file_name);
            link_or_copy(&src, &dst)?;
            total_bytes += art.size;
        }

        // Restore any missing `-sys` native OUT_DIR files.
        let nat_dir = self.native_dir(&manifest.key);
        for nat in &manifest.native_files {
            if let Some(target_root) = native_out_dirs.get(nat.dir_index) {
                let dst = target_root.join(&nat.rel_path);
                if !dst.exists() {
                    let src = nat_dir.join(nat.dir_index.to_string()).join(&nat.rel_path);
                    let _ = link_or_copy(&src, &dst);
                }
            }
        }

        // Update last_used_at in place without cloning stdout/stderr buffers.
        manifest.last_used_at = now_secs();
        if let Ok(json) = serde_json::to_vec(manifest) {
            let _ = atomic_write(&self.manifest_path(&manifest.key), &json);
        }

        Ok(total_bytes)
    }

    /// Stores freshly compiled artifacts and optional native `OUT_DIR` files into the cache.
    ///
    /// Links artifacts into the store first so same-volume builds keep a single
    /// physical copy on disk immediately.
    ///
    /// # Errors
    ///
    /// Returns an error if creating cache directories, linking/copying artifacts,
    /// hashing files, or writing `meta.json` fails.
    #[allow(clippy::too_many_arguments)]
    pub fn store_entry(
        &self,
        key: &str,
        crate_name: &str,
        is_proc_macro: bool,
        orig_out_dir: Option<String>,
        artifacts: &[DiscoveredArtifact],
        native_files: &[DiscoveredNativeFile],
        sources: Vec<SourceRecord>,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        verify_integrity: bool,
    ) -> io::Result<CacheManifest> {
        let art_dir = self.artifacts_dir(key);
        fs::create_dir_all(&art_dir)?;

        let mut art_records = Vec::with_capacity(artifacts.len());
        for art in artifacts {
            let dst = art_dir.join(&art.file_name);
            link_or_copy(&art.path, &dst)?;
            let digest = if verify_integrity {
                Some(hash_file(&dst)?)
            } else {
                None
            };
            art_records.push(ArtifactRecord {
                file_name: art.file_name.clone(),
                size: art.size,
                blake3: digest,
                is_dep_info: art.is_dep_info,
            });
        }

        let mut nat_records = Vec::with_capacity(native_files.len());
        let nat_root = self.native_dir(key);
        for nf in native_files {
            let dst = nat_root.join(nf.dir_index.to_string()).join(&nf.rel_path);
            link_or_copy(&nf.abs_path, &dst)?;
            let digest = if verify_integrity {
                Some(hash_file(&dst)?)
            } else {
                None
            };
            nat_records.push(NativeRecord {
                dir_index: nf.dir_index,
                rel_path: nf.rel_path.to_string_lossy().to_string(),
                size: nf.size,
                blake3: digest,
            });
        }

        let now = now_secs();
        let manifest = CacheManifest {
            schema_version: CACHE_SCHEMA_VERSION,
            key: key.to_string(),
            crate_name: crate_name.to_string(),
            is_proc_macro,
            created_at: now,
            last_used_at: now,
            artifacts: art_records,
            native_files: nat_records,
            sources,
            orig_out_dir,
            stdout,
            stderr,
        };

        let json = serde_json::to_vec(&manifest)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        atomic_write(&self.manifest_path(key), &json)?;
        Ok(manifest)
    }

    pub fn record_hit(&self, bytes_saved: u64) {
        self.update_stats(|s| {
            s.hits += 1;
            s.bytes_saved += bytes_saved;
        });
    }

    pub fn record_miss(&self) {
        self.update_stats(|s| s.misses += 1);
    }

    pub fn load_stats(&self) -> StoreStats {
        let path = self.root.join("stats.json");
        fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn update_stats<F: FnOnce(&mut StoreStats)>(&self, f: F) {
        let _ = fs::create_dir_all(&self.root);
        let lock_path = self.root.join("stats.lock");
        let Ok(lock_file) = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
        else {
            return;
        };
        if lock_file.lock_exclusive().is_err() {
            return;
        }
        let mut stats = self.load_stats();
        f(&mut stats);
        if let Ok(json) = serde_json::to_vec_pretty(&stats) {
            let _ = atomic_write(&self.root.join("stats.json"), &json);
        }
        let _ = lock_file.unlock();
    }

    /// Removes a cache entry directory and its advisory lock file.
    ///
    /// # Errors
    ///
    /// Returns an error if removing the entry directory fails.
    pub fn remove_entry(&self, key: &str) -> io::Result<()> {
        let dir = self.entry_dir(key);
        if dir.exists() {
            fs::remove_dir_all(dir)?;
        }
        let _ = remove_file_if_exists(&self.lock_path(key));
        Ok(())
    }
}

/// Attempts a zero-copy hardlink; falls back to an atomic copy on cross-device errors.
fn link_or_copy(src: &Path, dst: &Path) -> io::Result<()> {
    match hardlink_replace(src, dst) {
        Ok(()) => Ok(()),
        Err(e) if is_cross_device_error(&e) => atomic_copy(src, dst),
        Err(e) => Err(e),
    }
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_and_verify_respect_verify_integrity_flag() {
        let dir = std::env::temp_dir().join(format!("rlib_link_store_vi_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let out_file = dir.join("libdemo.rlib");
        fs::write(&out_file, b"ABCDEFGH").unwrap();
        let artifacts = vec![DiscoveredArtifact {
            file_name: "libdemo.rlib".to_string(),
            path: out_file,
            size: 8,
            is_dep_info: false,
        }];

        let store = CacheStore::new(dir.join("cache"));

        // Fast mode skips artifact hashing.
        let m_fast = store
            .store_entry(
                "aa1111111111",
                "demo",
                false,
                None,
                &artifacts,
                &[],
                vec![],
                vec![],
                vec![],
                false,
            )
            .unwrap();
        assert!(m_fast.artifacts[0].blake3.is_none());
        assert!(store.verify_manifest(&m_fast, false));
        assert!(store.verify_manifest(&m_fast, true));

        // Strict integrity mode records hash and catches same-size corruption.
        let m_strict = store
            .store_entry(
                "bb2222222222",
                "demo",
                false,
                None,
                &artifacts,
                &[],
                vec![],
                vec![],
                vec![],
                true,
            )
            .unwrap();
        assert!(m_strict.artifacts[0].blake3.is_some());
        assert!(store.verify_manifest(&m_strict, true));

        let cached = store.artifacts_dir("bb2222222222").join("libdemo.rlib");
        fs::write(&cached, b"ZZZZZZZZ").unwrap();
        assert!(
            store.verify_manifest(&m_strict, false),
            "size-only check passes when integrity verification is disabled"
        );
        assert!(
            !store.verify_manifest(&m_strict, true),
            "integrity check catches same-size corruption"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
