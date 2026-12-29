//! Atomic `.panograph/current.manifest`, OS `flock` single-writer lock,
//! worktree base hardlinking, epoch GC, and Class 1–4 shadow rebuild orchestration.

use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};

use fs4::fs_std::FileExt;
use pano_core::{UpgradeClass, VersionEnvelope, classify_upgrade};
use serde::{Deserialize, Serialize};

use crate::cg_format::{
    CgSnapshot, CgSnapshotBuilder, SnapshotBuildInput, atomic_write_bytes,
    atomic_write_manifest_bytes,
};
use crate::db::{ContractRecord, PanoDb, open_db_rw};
use crate::migrate::backup_file_timestamped;
use crate::{Result, StorageError};

/// Canonical manifest file name inside `.panograph/`.
pub const CURRENT_MANIFEST_FILE: &str = "current.manifest";

/// Canonical linked-worktree manifest file name inside `<wt>/.panograph/`.
pub const WORKTREE_MANIFEST_FILE: &str = "worktree.manifest";

/// Canonical linked-worktree overlay metadata (tombstoned files, added paths, contracts).
pub const OVERLAY_META_FILE: &str = "overlay.meta.json";

/// Canonical single-writer OS `flock` path inside `.panograph/`.
pub const WRITE_LOCK_FILE: &str = "write.lock";

/// Lock-free atomic snapshot manifest persisted at `.panograph/current.manifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurrentManifest {
    pub version_envelope: VersionEnvelope,
    pub repo_fingerprint: String,
    pub base_commit_oid: String,
    pub epoch: u64,
    pub nonce: u64,
    pub delta_seq: u32,
    pub db_wal_gen: u64,
}

impl CurrentManifest {
    /// Read and parse a `current.manifest` file.
    pub fn read_from(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    /// Serialize to canonical pretty JSON and atomically `rename` into `path` with `sync_all()`.
    pub fn write_atomic(&self, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self)?;
        atomic_write_manifest_bytes(path, &bytes)
    }

    /// Relative snapshot file name for this manifest's active base graph (`graph.<epoch>.cg`).
    #[must_use]
    pub fn base_graph_filename(&self) -> String {
        format!("graph.{}.cg", self.epoch)
    }

    /// Relative delta file name when `delta_seq > 0` (`delta.<epoch>.<seq>.cg`).
    #[must_use]
    pub fn delta_graph_filename(&self) -> Option<String> {
        if self.delta_seq == 0 {
            None
        } else {
            Some(format!("delta.{}.{}.cg", self.epoch, self.delta_seq))
        }
    }
}

/// Pinned linked-worktree manifest persisted at `<wt>/.panograph/worktree.manifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeManifest {
    pub base_epoch: u64,
    pub base_nonce: u64,
    pub overlay_seq: u32,
    pub repo_fingerprint: String,
    pub base_commit_oid: String,
    pub pinned_base_rel: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_delta_rel: Option<String>,
    /// Optional POSIX prefix of the worktree's main repo inside an enclosing umbrella index
    /// (e.g. `Some("talotrace-agent-core")` for a prefix-mapped worktree overlay).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_prefix: Option<String>,
    /// Optional canonical path to the base index root (umbrella root when `base_prefix` is set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_root: Option<String>,
}

/// Shared single-source-of-truth path mapper for normal indexes, single-repo worktrees,
/// and prefix-mapped worktree overlays anchored to an enclosing umbrella index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DualRootMapper {
    base_root: std::path::PathBuf,
    overlay: Option<(String, std::path::PathBuf)>,
}

impl DualRootMapper {
    /// Construct a mapper for a single root directory (no prefix remapping).
    #[must_use]
    pub fn single(root: std::path::PathBuf) -> Self {
        Self {
            base_root: root,
            overlay: None,
        }
    }

    /// Construct a mapper routing `<prefix>/<rest>` to `wt_root/<rest>` and all other
    /// umbrella-relative paths to `base_root/<path>`.
    #[must_use]
    pub fn with_overlay(
        base_root: std::path::PathBuf,
        prefix: Option<String>,
        wt_root: std::path::PathBuf,
    ) -> Self {
        let normalized_prefix = prefix
            .map(|p| p.trim_matches('/').to_string())
            .filter(|p| !p.is_empty());
        Self {
            base_root,
            overlay: normalized_prefix.map(|p| (p, wt_root)),
        }
    }

    /// Base index root directory (umbrella root for prefix-mapped worktrees).
    #[must_use]
    pub fn base_root(&self) -> &Path {
        &self.base_root
    }

    /// Active `(prefix, wt_root)` mapping if this is a prefix-mapped worktree overlay.
    #[must_use]
    pub fn overlay(&self) -> Option<(&str, &Path)> {
        self.overlay.as_ref().map(|(p, r)| (p.as_str(), r.as_path()))
    }

    /// Map a worktree-relative POSIX path to its canonical umbrella-relative POSIX path.
    #[must_use]
    pub fn to_umbrella_rel(&self, wt_rel: &str) -> String {
        let cleaned = wt_rel.trim_start_matches('/');
        match &self.overlay {
            Some((prefix, _)) => format!("{prefix}/{cleaned}"),
            None => cleaned.to_string(),
        }
    }

    /// Strip `<prefix>/` from an umbrella-relative path if it belongs to the overlaid worktree.
    #[must_use]
    pub fn strip_overlay_prefix<'a>(&self, umb_rel: &'a str) -> Option<&'a str> {
        let (prefix, _) = self.overlay.as_ref()?;
        let rest = umb_rel.strip_prefix(prefix.as_str())?;
        rest.strip_prefix('/')
    }

    /// Resolve an umbrella-relative POSIX path to a verified on-disk path inside either
    /// `wt_root` (for overlaid `<prefix>/...` files) or `base_root` (for sibling files).
    /// Returns `None` on traversal attempts, absolute paths, or symlink escapes outside root.
    #[must_use]
    pub fn resolve_disk_path(&self, umb_rel: &str) -> Option<std::path::PathBuf> {
        if umb_rel.is_empty()
            || umb_rel.starts_with('/')
            || umb_rel.contains('\\')
            || umb_rel.split('/').any(|s| s == "..")
        {
            return None;
        }
        let (root, rel) = if let Some((prefix, wt_root)) = &self.overlay {
            if let Some(rest) = umb_rel.strip_prefix(prefix.as_str()).and_then(|s| s.strip_prefix('/')) {
                (wt_root.as_path(), rest)
            } else {
                (self.base_root.as_path(), umb_rel)
            }
        } else {
            (self.base_root.as_path(), umb_rel)
        };
        if rel.is_empty() {
            return None;
        }
        let candidate = root.join(rel);
        let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        if let Ok(canon_cand) = fs::canonicalize(&candidate) {
            if canon_cand.starts_with(&canon_root) {
                Some(canon_cand)
            } else {
                None
            }
        } else {
            Some(candidate)
        }
    }
}

impl WorktreeManifest {
    /// Read a `worktree.manifest` file.
    pub fn read_from(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    /// Atomically write `worktree.manifest`.
    pub fn write_atomic(&self, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self)?;
        atomic_write_manifest_bytes(path, &bytes)
    }
}

/// Edge metadata entry persisted in `overlay.meta.json` for Bit-31 overlay edges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayEdgeMeta {
    pub src: pano_core::NodeId,
    pub dst: pano_core::NodeId,
    pub kind: u8,
    pub callsite_line: u32,
    pub metadata_json: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synth_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registered_at: Option<pano_core::FileId>,
}

/// Overlay sidecar metadata persisted at `<wt>/.panograph/overlay.meta.json` alongside `overlay.cg`.
///
/// Tracks which `main` files were modified or deleted in the worktree, the paths of newly added
/// worktree files, and the freshly evaluated contracts for overlay files so `QueryEngine` in a
/// linked worktree reflects exact worktree contracts and file visibility without mutating `main`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayMeta {
    pub base_epoch: u64,
    pub overlay_seq: u32,
    pub tombstoned_file_ids: Vec<u32>,
    pub added_files: Vec<(u32, String)>,
    pub contracts: Vec<ContractRecord>,
    #[serde(default)]
    pub edge_meta: Vec<OverlayEdgeMeta>,
    #[serde(default)]
    pub unresolved_refs: Vec<crate::db::UnresolvedRefRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packages: Option<Vec<crate::db::PackageRecord>>,
}

impl OverlayMeta {
    /// Read an `overlay.meta.json` file.
    pub fn read_from(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    /// Atomically write `overlay.meta.json`.
    pub fn write_atomic(&self, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec(self)?;
        atomic_write_manifest_bytes(path, &bytes)
    }
}

/// Enforce Class 4 (`UnsupportedNewerIndex`) write refusal before any mutating operation.
///
/// Returns the classified [`UpgradeClass`] when writes are permitted, or
/// [`StorageError::UnsupportedNewerIndex`] naming `mise up github:samhvw8/panograph`.
pub fn guard_write_access(
    disk: &VersionEnvelope,
    current: &VersionEnvelope,
) -> Result<UpgradeClass> {
    let class = classify_upgrade(disk, current);
    if let UpgradeClass::UnsupportedNewerIndex {
        required_min_ver,
        current_ver,
        upgrade_cmd,
    } = class
    {
        return Err(StorageError::UnsupportedNewerIndex {
            required_min_ver,
            current_ver,
            upgrade_cmd,
        });
    }
    Ok(class)
}

/// Text of `.panograph/.gitignore`. Git ignores the index files and sees the files that a team
/// commits: the project config and its framework packs.
const INDEX_DIR_GITIGNORE: &str =
    "*\n!.gitignore\n!config.toml\n!frameworks/\n!frameworks/**\n";

/// Create the index directory, with a `.gitignore` that keeps index files out of git.
///
/// A `.gitignore` that exists stays as it is: it belongs to the user.
pub fn ensure_index_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    let ignore = dir.join(".gitignore");
    if !ignore.exists() {
        fs::write(&ignore, INDEX_DIR_GITIGNORE)?;
    }
    Ok(())
}

/// Exclusive OS `flock` single-writer guard over `.panograph/write.lock`.
///
/// Kernel automatically releases the lock on process exit or `SIGKILL`.
pub struct WriteLock {
    file: File,
    path: PathBuf,
}

impl WriteLock {
    /// Block until an exclusive OS `flock` is acquired on `<panograph_dir>/write.lock`.
    /// Prints a one-line notice to stderr if another writer currently holds the lock.
    pub fn acquire(panograph_dir: &Path) -> Result<Self> {
        fs::create_dir_all(panograph_dir)?;
        let path = panograph_dir.join(WRITE_LOCK_FILE);
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)?;
        match FileExt::try_lock_exclusive(&file) {
            Ok(()) => return Ok(Self { file, path }),
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.raw_os_error() == fs4::lock_contended_error().raw_os_error() =>
            {
                eprintln!(
                    "pano: waiting for write lock {} (another writer is active)...",
                    path.display()
                );
            }
            Err(err) => return Err(StorageError::Io(err)),
        }
        FileExt::lock_exclusive(&file)?;
        Ok(Self { file, path })
    }

    /// Attempt to acquire an exclusive OS `flock` without blocking.
    ///
    /// Returns [`StorageError::LockHeld`] if another writer holds the lock.
    pub fn try_acquire(panograph_dir: &Path) -> Result<Self> {
        fs::create_dir_all(panograph_dir)?;
        let path = panograph_dir.join(WRITE_LOCK_FILE);
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)?;
        match FileExt::try_lock_exclusive(&file) {
            Ok(()) => Ok(Self { file, path }),
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.raw_os_error() == fs4::lock_contended_error().raw_os_error() =>
            {
                Err(StorageError::LockHeld {
                    path: path.display().to_string(),
                })
            }
            Err(err) => Err(StorageError::Io(err)),
        }
    }

    /// Attempt to acquire an exclusive OS `flock`, waiting up to `timeout` before
    /// returning [`StorageError::LockHeld`].
    pub fn acquire_timeout(panograph_dir: &Path, timeout: std::time::Duration) -> Result<Self> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match Self::try_acquire(panograph_dir) {
                Ok(lock) => return Ok(lock),
                Err(StorageError::LockHeld { path }) => {
                    let now = std::time::Instant::now();
                    if now >= deadline {
                        return Err(StorageError::LockHeld { path });
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    std::thread::sleep(remaining.min(std::time::Duration::from_millis(10)));
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Lock file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for WriteLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.file);
    }
}

/// Hardlink main worktree's immutable `graph.<epoch>.cg` into
/// `<worktree_panograph_dir>/base/graph.<epoch>.cg` so main compaction can never
/// invalidate the worktree's base inode.
///
/// Falls back to an atomic copy only on cross-device link (`EXDEV`) errors.
pub fn pin_worktree_base(
    main_panograph_dir: &Path,
    worktree_panograph_dir: &Path,
    epoch: u64,
) -> Result<PathBuf> {
    let filename = format!("graph.{epoch}.cg");
    let src = main_panograph_dir.join("snapshots").join(&filename);
    if !src.exists() {
        return Err(StorageError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("main base snapshot not found: {}", src.display()),
        )));
    }
    let base_dir = worktree_panograph_dir.join("base");
    fs::create_dir_all(&base_dir)?;
    let dst = base_dir.join(&filename);
    if dst.exists() {
        return Ok(dst);
    }

    match fs::hard_link(&src, &dst) {
        Ok(()) => Ok(dst),
        Err(err) if is_cross_device_error(&err) => {
            let bytes = fs::read(&src)?;
            atomic_write_bytes(&dst, &bytes)?;
            Ok(dst)
        }
        Err(err) => Err(StorageError::Io(err)),
    }
}

/// Hardlink main worktree's immutable `delta.<epoch>.<delta_seq>.cg` into
/// `<worktree_panograph_dir>/base/<delta_filename>` so a linked worktree sees the exact
/// `(base + main_delta)` graph matching `main_db` without racing main compaction.
pub fn pin_worktree_delta(
    main_panograph_dir: &Path,
    worktree_panograph_dir: &Path,
    delta_filename: &str,
) -> Result<PathBuf> {
    let src = main_panograph_dir.join("snapshots").join(delta_filename);
    if !src.exists() {
        return Err(StorageError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("main delta snapshot not found: {}", src.display()),
        )));
    }
    let base_dir = worktree_panograph_dir.join("base");
    fs::create_dir_all(&base_dir)?;
    let dst = base_dir.join(delta_filename);
    if dst.exists() {
        return Ok(dst);
    }

    match fs::hard_link(&src, &dst) {
        Ok(()) => Ok(dst),
        Err(err) if is_cross_device_error(&err) => {
            let bytes = fs::read(&src)?;
            atomic_write_bytes(&dst, &bytes)?;
            Ok(dst)
        }
        Err(err) => Err(StorageError::Io(err)),
    }
}

#[cfg(unix)]
fn is_cross_device_error(err: &std::io::Error) -> bool {
    err.raw_os_error() == Some(18) // EXDEV on macOS and Linux
}

#[cfg(not(unix))]
fn is_cross_device_error(_err: &std::io::Error) -> bool {
    true
}

/// Reclaim obsolete snapshot files strictly older than `current_epoch - 1`
/// (`epoch < current_epoch.saturating_sub(1)`), keeping the active and previous epochs
/// pinned for in-flight readers (**zero `SIGBUS`**).
pub fn gc_old_snapshots(panograph_dir: &Path, current_epoch: u64) -> Result<Vec<PathBuf>> {
    let snapshots_dir = panograph_dir.join("snapshots");
    if !snapshots_dir.exists() {
        return Ok(Vec::new());
    }
    let min_keep = current_epoch.saturating_sub(1);
    let mut removed = Vec::new();

    for entry in fs::read_dir(&snapshots_dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some(ep) = parse_snapshot_epoch(name)
            && ep < min_keep
        {
            fs::remove_file(&path)?;
            removed.push(path);
        }
    }

    removed.sort();
    Ok(removed)
}

fn parse_snapshot_epoch(file_name: &str) -> Option<u64> {
    if let Some(rest) = file_name
        .strip_prefix("graph.")
        .and_then(|s| s.strip_suffix(".cg"))
    {
        return rest.parse::<u64>().ok();
    }
    if let Some(rest) = file_name
        .strip_prefix("delta.")
        .and_then(|s| s.strip_suffix(".cg"))
    {
        let (ep, _seq) = rest.split_once('.')?;
        return ep.parse::<u64>().ok();
    }
    None
}

/// Shadow rebuild workspace inside `.panograph/rebuild.v<ver>/` implementing Blueprint Class 3
/// (`BreakingShadowRebuild`) while keeping the prior `graph.<epoch>.cg` + `current.manifest`
/// continuously readable until atomic commit.
///
/// If dropped without calling [`Self::commit`], the live index and `current.manifest` remain
/// 100% untouched.
pub struct ShadowRebuildSession {
    panograph_dir: PathBuf,
    staging_dir: PathBuf,
    new_epoch: u64,
    new_nonce: u64,
    current_env: VersionEnvelope,
    _lock: WriteLock,
    committed: bool,
}

impl ShadowRebuildSession {
    /// Start a shadow rebuild after checking `UpgradeClass` (refusing `UnsupportedNewerIndex`)
    /// and acquiring the single-writer OS `flock`.
    pub fn begin(
        panograph_dir: &Path,
        current_env: VersionEnvelope,
        new_nonce: u64,
    ) -> Result<Self> {
        let manifest_path = panograph_dir.join(CURRENT_MANIFEST_FILE);
        let prev_epoch = if manifest_path.exists() {
            let disk = CurrentManifest::read_from(&manifest_path)?;
            let _class = guard_write_access(&disk.version_envelope, &current_env)?;
            disk.epoch
        } else {
            0
        };

        let lock = WriteLock::acquire(panograph_dir)?;
        let staging_dir = panograph_dir.join(format!("rebuild.v{}", current_env.db_schema_ver));
        if staging_dir.exists() {
            fs::remove_dir_all(&staging_dir)?;
        }
        fs::create_dir_all(&staging_dir)?;

        Ok(Self {
            panograph_dir: panograph_dir.to_path_buf(),
            staging_dir,
            new_epoch: prev_epoch.saturating_add(1),
            new_nonce,
            current_env,
            _lock: lock,
            committed: false,
        })
    }

    /// Directory where fresh rebuild artifacts (`panograph.db`, `graph.<epoch>.cg`) are staged.
    #[must_use]
    pub fn staging_dir(&self) -> &Path {
        &self.staging_dir
    }

    /// Epoch assigned to the shadow rebuild.
    #[must_use]
    pub const fn new_epoch(&self) -> u64 {
        self.new_epoch
    }

    /// Open a fresh writable `panograph.db` inside the shadow staging directory.
    pub fn open_staged_db(&self) -> Result<PanoDb> {
        open_db_rw(&self.staging_dir.join("panograph.db"))
    }

    /// Compile and atomically write the staged `graph.<new_epoch>.cg` inside `staging_dir`.
    pub fn write_staged_graph(&self, input: &SnapshotBuildInput) -> Result<PathBuf> {
        let graph_path = self.staging_dir.join(format!("graph.{}.cg", self.new_epoch));
        let _header = CgSnapshotBuilder::write_atomic(input, &graph_path)?;
        // Validate the staged snapshot before commit.
        let _ = CgSnapshot::open(&graph_path)?;
        Ok(graph_path)
    }

    /// Atomically publish the staged DB + `graph.<new_epoch>.cg`, back up any prior DB,
    /// flip `.panograph/current.manifest`, and clean up the staging directory.
    pub fn commit(
        mut self,
        repo_fingerprint: String,
        base_commit_oid: String,
        db_wal_gen: u64,
    ) -> Result<CurrentManifest> {
        let staged_graph = self.staging_dir.join(format!("graph.{}.cg", self.new_epoch));
        if !staged_graph.exists() {
            return Err(StorageError::Migration(format!(
                "shadow rebuild missing staged snapshot {}",
                staged_graph.display()
            )));
        }

        // Verify staged snapshot passes full validation before flipping live pointers.
        let _ = CgSnapshot::open(&staged_graph)?;

        let snapshots_dir = self.panograph_dir.join("snapshots");
        fs::create_dir_all(&snapshots_dir)?;
        let live_graph = snapshots_dir.join(format!("graph.{}.cg", self.new_epoch));
        fs::rename(&staged_graph, &live_graph)?;

        let staged_db = self.staging_dir.join("panograph.db");
        if staged_db.exists() {
            let live_db = self.panograph_dir.join("panograph.db");
            if live_db.exists() {
                let _ = backup_file_timestamped(&live_db)?;
            }
            // Remove stale WAL/SHM companions from old DB before replacing.
            let _ = fs::remove_file(self.panograph_dir.join("panograph.db-wal"));
            let _ = fs::remove_file(self.panograph_dir.join("panograph.db-shm"));
            fs::rename(&staged_db, &live_db)?;
        }

        let manifest = CurrentManifest {
            version_envelope: self.current_env.clone(),
            repo_fingerprint,
            base_commit_oid,
            epoch: self.new_epoch,
            nonce: self.new_nonce,
            delta_seq: 0,
            db_wal_gen,
        };
        manifest.write_atomic(&self.panograph_dir.join(CURRENT_MANIFEST_FILE))?;

        self.committed = true;
        let _ = fs::remove_dir_all(&self.staging_dir);
        Ok(manifest)
    }
}

impl Drop for ShadowRebuildSession {
    fn drop(&mut self) {
        if !self.committed {
            // Leave live index untouched; discard uncommitted staging workspace.
            let _ = fs::remove_dir_all(&self.staging_dir);
        }
    }
}
