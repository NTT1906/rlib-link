# rlib-link

A zero-configuration, cross-platform Rust build deduplicator forked from **[fuji-184/RLib](https://github.com/fuji-184/RLib)**.

`rlib-link` operates as a transparent `RUSTC_WRAPPER` that caches compiled external registry/git dependencies in a content-addressed BLAKE3 store and materializes them into each project's `target/` directory using filesystem **hardlinks** — keeping **1 physical copy** on disk across all your projects on the same volume.

---

## Comparison

| Dimension | Original RLib | sccache | `rlib-link` |
| :--- | :--- | :--- | :--- |
| **CLI & Workflow** | Manual wrapper (`rlib this cargo`) & `rlib.list` | Transparent `RUSTC_WRAPPER` | **Transparent `RUSTC_WRAPPER`** |
| **Disk Deduplication** | Single copy in `~/.rlib` via manual `--extern` | Compressed cache + duplicate copies in every `target/` | **1 physical copy total** via hardlinks into `target/<profile>/deps/` |
| **IDE Support** | Bypassed by `rust-analyzer` | Full support | **Full support** (accelerates `cargo check` / `rust-analyzer`) |
| **OS Support** | Unix-centric (`~/.rlib`, `mold`) | Cross-platform | **Windows 11, macOS, and Linux** |
| **Native & Macro Crates** | `.rlib` only | C/C++ objects; skips proc-macros | **`.rlib`, `.rmeta`, `.d`, proc-macros, and `-sys` `OUT_DIR` snapshots** |

---

## Features

- **Zero-config `RUSTC_WRAPPER`:** Works with `cargo build`, `cargo check`, `cargo test`, and `rust-analyzer` without `rlib.list` or wrapper commands. Local workspace crates, binaries, tests, build scripts, incremental builds, and compiler probes pass straight through to `rustc`.
- **Zero-copy hardlink storage:** Hardlinks cached `.rlib`, `.rmeta`, `.d`, and `proc-macro` shared libraries (`.dll`/`.so`/`.dylib`, plus MSVC `.dll.lib`/`.dll.exp`/`.pdb` when present) directly into `target/<profile>/deps/`.
- **Cross-volume Windows support:** Automatically maintains per-drive cache pools (e.g., `D:\.rlib-link-cache`) so hardlinks stay zero-copy on every drive, with atomic copy fallback on cross-device errors (`EXDEV` / `ERROR_NOT_SAME_DEVICE`).
- **Content-addressed BLAKE3 fingerprinting:** Hashes `rustc -Vv` (memoized and invalidated by compiler binary size/mtime), normalized flags/features/`-C`/`-Z`, relevant env vars (`RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_CFG_*`, `CARGO_FEATURE_*`), crate root, transitive `--extern` file digests (via a sharded per-path cache with a 2s racy-clean guard), and `-L native=...` `OUT_DIR` artifacts. Excludes `--out-dir` so separate workspaces share entries.
- **Fast cold builds with optional integrity hashing (`verify_integrity`):** Skips redundant post-compile artifact hashing by default for faster cold builds; enable `[cache].verify_integrity = true` (or `RLIB_VERIFY_INTEGRITY=1`) to record and verify BLAKE3 digests on cached artifacts against silent same-size corruption.
- **Configurable `-sys` native hashing (`native_hash_mode`):**
  - `normalize` *(default)* — Masks `ar` (`.lib`/`.a`) member timestamps (`16..28`) and COFF header `TimeDateStamp` fields (standard `.obj` at `4..8`, BigObj and import headers at `8..12`) without extra heap copies, skips `cc` `flag_check.*` probe files, and strictly strips `^[0-9a-fA-F]{16}-` `cc` path-hash prefixes on `.o`/`.obj` names (including inside `ar` `//` extended longname tables). Falls back to raw bytes for unrecognized/malformed formats.
  - `strict` — Hashes exact raw bytes of every `-L native=...` artifact as-is. *(Users can set `CFLAGS=/Brepro` externally for deterministic MSVC output.)*
  - `ignore` — Skips `-L native=...` archive contents while still hashing crate flags, features, and `rustc` args. Fastest for large `-sys` crates, though unsafe if local C/C++ sources or system headers change without a crate version/feature bump.
- **Reference-counted garbage collection (`gc`):** Uses OS hardlink counts (`nlink` via `GetFileInformationByHandle` on Windows / `MetadataExt::nlink()` on Unix) to safely detect and remove orphaned entries (`nlink == 1`), plus `--max-size` LRU eviction.
- **Optional fallback wrapper chaining (`inner_wrapper`):** On local cache misses and pass-through targets, optionally delegates to another compiler wrapper such as `sccache` (`<wrapper> <rustc> <args...>`) with a built-in self-recursion guard to prevent fork-bombs. Local hardlink cache hits skip both the inner wrapper and `rustc`.
- **Concurrency & safety:** Uses `fs2` per-key advisory locks, atomic temp-to-rename writes, unlink-before-link immutability, Windows `@argfile` expansion, extended-length `\\?\` path normalization, and stdout/stderr JSON replay with `out_dir` rewriting.

---

## Quick Start

### Build & Install

```bash
cargo install --path .
```

### Enable as `RUSTC_WRAPPER`

**PowerShell (Windows):**
```powershell
$env:RUSTC_WRAPPER = "rlib-link"
cargo build
```

**Bash / Zsh (Linux / macOS):**
```bash
export RUSTC_WRAPPER=rlib-link
cargo build
```

**Persistent (`~/.cargo/config.toml`):**
```toml
[build]
rustc-wrapper = "rlib-link"
```

---

## CLI Commands

```bash
# Show resolved cache directories, OS info, and active native_hash_mode
rlib-link config

# Show cache hit rates, entry counts, orphan count, and estimated space saved
rlib-link stats

# Dry-run orphan garbage collection (entries with nlink == 1)
rlib-link gc --orphans --dry-run

# Remove orphaned entries
rlib-link gc --orphans

# Evict least-recently-used entries to stay under 10 GiB
rlib-link gc --max-size 10G

# Clear all cache pools
rlib-link clean --yes
```

---

## Configuration

Create `config.toml` inside your cache directory (check `rlib-link config` for the exact path — `%LOCALAPPDATA%\rlib-link\config.toml` on Windows, `~/Library/Caches/rlib-link/config.toml` on macOS, `~/.cache/rlib-link/config.toml` on Linux). When using a per-drive pool (e.g., `D:\.rlib-link-cache\config.toml`), that file takes precedence over the primary OS cache directory:

```toml
[cache]
# Options: "normalize" (default), "strict", "ignore"
native_hash_mode = "normalize"
# Record & verify full BLAKE3 digests on cached artifacts (slower cold builds; catches same-size corruption).
verify_integrity = false

[wrapper]
# Optional fallback wrapper (e.g. "sccache") for cache misses and pass-through targets.
# Empty or whitespace-only disables chaining and invokes `rustc` directly.
inner_wrapper = ""
```

> **Precedence & recursion guard:** `RLIB_INNER_WRAPPER` (even if set to `""`/`"   "` to disable) overrides `<cache_dir>/config.toml`, which overrides the primary OS cache dir `config.toml`. Self-referential values (matching `rlib-link`, `rlib-link.exe`, or the active executable's canonical path) are rejected with a stderr warning and fall back to calling `rustc` directly.

> **Note (Windows MSVC `-sys` crates):** Cargo runs `build.rs` directly outside `RUSTC_WRAPPER`. Even with `normalize` masking `ar`/COFF timestamps, `flag_check.*` probes, and `<16-hex>-` `cc` prefixes, some MSVC `.lib`/`.obj` payloads still embed workspace paths (such as CodeView debug records) and may miss across separate `target/` directories. Use `RLIB_NATIVE_HASH=ignore` (or `native_hash_mode = "ignore"`) when you want maximum cross-workspace reuse on those crates.

### Environment Variables

| Variable | Description |
| :--- | :--- |
| `RLIB_LINK_CACHE_DIR` | Override the cache root directory (disables automatic per-drive pooling). |
| `RLIB_NATIVE_HASH` | Override `native_hash_mode` (`normalize`, `strict`, `ignore`). |
| `RLIB_VERIFY_INTEGRITY` | Override `[cache].verify_integrity` (`1`/`true` to enable, `0`/`false` to disable). |
| `RLIB_INNER_WRAPPER` | Override `[wrapper].inner_wrapper` (e.g. `sccache`). Set to `""` to force direct `rustc` execution. |
| `RLIB_LINK_DISABLE` | Set to `1` to bypass caching and pass all invocations straight to `rustc`. |
| `RLIB_LINK_DEBUG` | Set to `1` to print hit/miss/pass-through diagnostics to stderr. |

---

## Benchmarks

### 1. Cross-Project Reuse (`hello-win-app` → `bye-win-app`)

Two separate Windows GUI apps sharing `eframe 0.28.1`, `tokio 1.54.1`, and `serde_json 1.0.154`, with different unique dependencies (`clap` vs. `blake3` + `anyhow`), measured with `rlib-link` only (`inner_wrapper` disabled):

| Project | Role | Build Time | Cache Delta | Space Saved |
| :--- | :--- | :---: | :---: | :---: |
| **`hello-win-app`** (`eframe` + `tokio` + `serde_json` + `clap`) | Cold | **40.74s** | +138 cached *(+48 already in `D:\.rlib-link-cache`)* | 0 B |
| **`bye-win-app`** (`eframe` + `tokio` + `serde_json` + `blake3` + `anyhow`) | **Warm** | **10.40s** *(3.9× faster, -74.5%)* | **121 hits**, only **9 new misses** | **447.36 MiB** |

### 2. Warm Rebuild vs. `sccache` (155-Crate Project)

Measured on a real-world 155-crate Windows project (`cargo build --offline` into two fresh `target/` directories `t1` and `t2` on the same NTFS volume):

| Tool | Warm Rebuild (`t2`) | Cache Hit Rate | Disk Space Saved (`t2`) |
| :--- | :---: | :---: | :---: |
| **`sccache` only** | 18.36s | — | 0 B (copies into every `target/`) |
| **`rlib-link` (+ `sccache` fallback)** | **10.49s** *(1.75× faster)* | **149 / 155 (96.1%)** | **476.5 MiB** (`499,646,048` B) |

---

## License

Dual-licensed under `MIT OR Apache-2.0`.
