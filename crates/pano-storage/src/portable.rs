//! Portable commit-keyed snapshot bundles (`.tar.zst`).
//!
//! Packs and unpacks `(current.manifest, snapshots/graph.<epoch>.cg, panograph.db)` into a
//! genuine POSIX ustar tar stream compressed with `zstd` — zero extra crate dependencies.
//!
//! Security & portability invariants enforced on both pack and unpack:
//! - Hard-rejects any absolute path, backslash, drive letter, or `..` traversal (`E302`)
//!   in archive member paths, `panograph.db` (`packages`, `files`), and `graph.cg` (`FST_REV_PATHS`).
//! - Verifies `xxh3_128`, `extractor_abi_ver`, `repo_fingerprint`, `base_commit_oid`, and
//!   `VersionEnvelope` (`UnsupportedNewerIndex` refusal) before publishing into `.panograph/`.

use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use pano_core::{
    CURRENT_EXTRACTOR_ABI_VER, UpgradeClass, VersionEnvelope, classify_upgrade,
    validate_repo_rel_path,
};

use crate::cg_format::{CgSnapshot, atomic_write_bytes};
use crate::db::{RoOpenOptions, open_db_ro};
use crate::manifest::{CURRENT_MANIFEST_FILE, CurrentManifest};
use crate::{Result, StorageError};

const TAR_BLOCK_SIZE: usize = 512;
/// Hard ceiling on decompressed portable bundle size (512 MiB) to guard against zstd bombs.
const MAX_DECOMPRESSED_BYTES: usize = 512 * 1024 * 1024;

/// Options when packing a `.panograph/` directory into a portable `.tar.zst` bundle.
#[derive(Debug, Clone)]
pub struct PortablePackOptions {
    /// Zstd compression level (`1..=19`, default `3`).
    pub compression_level: i32,
}

impl Default for PortablePackOptions {
    fn default() -> Self {
        Self {
            compression_level: 3,
        }
    }
}

/// Options when unpacking and validating a portable `.tar.zst` bundle.
#[derive(Debug, Clone)]
pub struct PortableUnpackOptions {
    /// Binary's current [`VersionEnvelope`] used for `VersionEnvelope` & `extractor_abi_ver` checks.
    pub current_envelope: VersionEnvelope,
    /// If set, require exact `repo_fingerprint` match.
    pub expected_repo_fingerprint: Option<String>,
    /// If set, require exact `base_commit_oid` match.
    pub expected_commit_oid: Option<String>,
    /// Optional isolated RO cache directory for validating the unpacked DB.
    pub ro_cache_dir: Option<PathBuf>,
}

impl Default for PortableUnpackOptions {
    fn default() -> Self {
        Self {
            current_envelope: VersionEnvelope::current(),
            expected_repo_fingerprint: None,
            expected_commit_oid: None,
            ro_cache_dir: None,
        }
    }
}

/// Summary returned after packing or unpacking a portable snapshot bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortableBundleMetadata {
    pub manifest: CurrentManifest,
    pub graph_filename: String,
    pub compressed_bytes: u64,
}

/// Pack a `.panograph/` directory (`current.manifest`, active `graph.<epoch>.cg`, `panograph.db`)
/// into a portable `.tar.zst` bundle at `out_path`.
///
/// Rejects any non-portable/absolute path inside `panograph.db` or `graph.cg` with `E302`.
pub fn pack_portable_snapshot(
    panograph_dir: &Path,
    out_path: &Path,
    opts: &PortablePackOptions,
) -> Result<PortableBundleMetadata> {
    let manifest_path = panograph_dir.join(CURRENT_MANIFEST_FILE);
    let manifest = CurrentManifest::read_from(&manifest_path)?;

    let graph_filename = manifest.base_graph_filename();
    let graph_rel = format!("snapshots/{graph_filename}");
    let graph_path = panograph_dir.join(&graph_rel);
    let db_path = panograph_dir.join("panograph.db");

    if !graph_path.exists() {
        return Err(StorageError::Portable(format!(
            "missing active snapshot {}",
            graph_path.display()
        )));
    }
    if !db_path.exists() {
        return Err(StorageError::Portable(format!(
            "missing panograph.db at {}",
            db_path.display()
        )));
    }

    // Validate `graph.cg` integrity (xxh3_128 + bytecheck + CSR + portable FST paths `E302`).
    let snapshot = CgSnapshot::open(&graph_path)?;
    snapshot.validate_portable_paths()?;

    if u32::from(snapshot.header().extractor_abi_ver) != manifest.version_envelope.extractor_abi_ver
    {
        return Err(StorageError::Portable(format!(
            "extractor_abi_ver mismatch between graph.cg ({}) and manifest ({})",
            snapshot.header().extractor_abi_ver,
            manifest.version_envelope.extractor_abi_ver
        )));
    }

    // Validate every path in `panograph.db` obeys `E302` repo-relative POSIX portability.
    let ro_db = open_db_ro(&db_path, &RoOpenOptions::default())?;
    ro_db.validate_all_portable_paths()?;

    // Read canonical files for archive packing.
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    let graph_bytes = fs::read(&graph_path)?;
    let db_bytes = fs::read(&db_path)?;

    let mut tar_buf = Vec::new();
    write_ustar_entry(&mut tar_buf, CURRENT_MANIFEST_FILE, &manifest_bytes)?;
    write_ustar_entry(&mut tar_buf, &graph_rel, &graph_bytes)?;
    write_ustar_entry(&mut tar_buf, "panograph.db", &db_bytes)?;
    // POSIX tar EOF marker: two 512-byte zero blocks.
    tar_buf.extend_from_slice(&[0u8; TAR_BLOCK_SIZE * 2]);

    let compressed = zstd::stream::encode_all(Cursor::new(&tar_buf), opts.compression_level)?;
    atomic_write_bytes(out_path, &compressed)?;

    Ok(PortableBundleMetadata {
        manifest,
        graph_filename,
        compressed_bytes: compressed.len() as u64,
    })
}

/// Unpack and strictly validate a portable `.tar.zst` bundle into `target_panograph_dir`.
///
/// Enforces:
/// - `E302` repo-relative POSIX path validation on every tar entry AND every DB/FST path.
/// - `VersionEnvelope` & `extractor_abi_ver` verification (refuses incompatible/newer ABI).
/// - `xxh3_128` + `bytecheck` + CSR validation on `graph.<epoch>.cg`.
/// - `repo_fingerprint` & `base_commit_oid` verification against header & caller expectations.
pub fn unpack_portable_snapshot(
    bundle_path: &Path,
    target_panograph_dir: &Path,
    opts: &PortableUnpackOptions,
) -> Result<PortableBundleMetadata> {
    let compressed = fs::read(bundle_path)?;
    let compressed_bytes = compressed.len() as u64;

    let mut decoder = zstd::stream::read::Decoder::new(Cursor::new(&compressed))?;
    let mut tar_bytes = Vec::new();
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let n = std::io::Read::read(&mut decoder, &mut chunk)?;
        if n == 0 {
            break;
        }
        if tar_bytes.len().saturating_add(n) > MAX_DECOMPRESSED_BYTES {
            return Err(StorageError::Portable(
                "portable bundle exceeds maximum allowed decompressed size".to_string(),
            ));
        }
        tar_bytes.extend_from_slice(&chunk[..n]);
    }

    let entries = parse_ustar_entries(&tar_bytes)?;

    // Reject any non-canonical/absolute tar entry path with `E302`.
    for name in entries.keys() {
        validate_repo_rel_path(name)?;
    }

    let manifest_raw = entries.get(CURRENT_MANIFEST_FILE).ok_or_else(|| {
        StorageError::Portable(format!("bundle missing {CURRENT_MANIFEST_FILE}"))
    })?;
    let manifest: CurrentManifest = serde_json::from_slice(manifest_raw)?;

    // Check VersionEnvelope compatibility (refuse Class 4 newer index & mismatched extractor ABI).
    let class = classify_upgrade(&manifest.version_envelope, &opts.current_envelope);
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
    if manifest.version_envelope.extractor_abi_ver != opts.current_envelope.extractor_abi_ver {
        return Err(StorageError::Portable(format!(
            "incompatible extractor_abi_ver in bundle: got {}, expected {}",
            manifest.version_envelope.extractor_abi_ver, opts.current_envelope.extractor_abi_ver
        )));
    }
    if let Some(expected_fp) = &opts.expected_repo_fingerprint
        && &manifest.repo_fingerprint != expected_fp
    {
        return Err(StorageError::Portable(format!(
            "repo_fingerprint mismatch: bundle has {}, expected {expected_fp}",
            manifest.repo_fingerprint
        )));
    }
    if let Some(expected_oid) = &opts.expected_commit_oid
        && &manifest.base_commit_oid != expected_oid
    {
        return Err(StorageError::Portable(format!(
            "base_commit_oid mismatch: bundle has {}, expected {expected_oid}",
            manifest.base_commit_oid
        )));
    }

    let graph_filename = manifest.base_graph_filename();
    let graph_rel = format!("snapshots/{graph_filename}");
    let graph_raw = entries
        .get(&graph_rel)
        .or_else(|| entries.get(&graph_filename))
        .ok_or_else(|| StorageError::Portable(format!("bundle missing {graph_rel}")))?;
    let db_raw = entries
        .get("panograph.db")
        .ok_or_else(|| StorageError::Portable("bundle missing panograph.db".to_string()))?;

    // Stage into a sibling temporary directory to validate fully before touching live dir.
    fs::create_dir_all(target_panograph_dir)?;
    let stage_dir = target_panograph_dir.join(format!(".unpack.tmp.{}", std::process::id()));
    if stage_dir.exists() {
        fs::remove_dir_all(&stage_dir)?;
    }
    fs::create_dir_all(&stage_dir)?;

    let staged_graph = stage_dir.join(&graph_filename);
    let staged_db = stage_dir.join("panograph.db");

    let validate_result: Result<()> = (|| {
        atomic_write_bytes(&staged_graph, graph_raw)?;
        atomic_write_bytes(&staged_db, db_raw)?;

        // Validate graph.cg: xxh3_128 + bytecheck + CSR + portable paths (`E302`) + ABI + identity.
        let snap = CgSnapshot::open(&staged_graph)?;
        snap.validate_portable_paths()?;

        let header = snap.header();
        if u32::from(header.extractor_abi_ver) != CURRENT_EXTRACTOR_ABI_VER
            || u32::from(header.extractor_abi_ver) != opts.current_envelope.extractor_abi_ver
        {
            return Err(StorageError::Portable(format!(
                "graph.cg header extractor_abi_ver {} does not match binary {}",
                header.extractor_abi_ver, opts.current_envelope.extractor_abi_ver
            )));
        }
        if header.snapshot_epoch != manifest.epoch || header.snapshot_nonce != manifest.nonce {
            return Err(StorageError::SnapshotMismatch(format!(
                "graph.cg (epoch={}, nonce={}) disagrees with manifest (epoch={}, nonce={})",
                header.snapshot_epoch, header.snapshot_nonce, manifest.epoch, manifest.nonce
            )));
        }

        // Validate DB integrity and `E302` portable paths.
        let db = open_db_ro(
            &staged_db,
            &RoOpenOptions {
                ro_cache_dir: opts.ro_cache_dir.clone(),
            },
        )?;
        db.validate_all_portable_paths()?;
        if !db.integrity_check_ok()? {
            return Err(StorageError::Portable(
                "unpacked panograph.db failed PRAGMA integrity_check".to_string(),
            ));
        }

        Ok(())
    })();

    if let Err(err) = validate_result {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(err);
    }

    // Publish validated artifacts atomically into `target_panograph_dir`.
    let snapshots_dir = target_panograph_dir.join("snapshots");
    fs::create_dir_all(&snapshots_dir)?;
    fs::rename(&staged_graph, snapshots_dir.join(&graph_filename))?;
    let _ = fs::remove_file(target_panograph_dir.join("panograph.db-wal"));
    let _ = fs::remove_file(target_panograph_dir.join("panograph.db-shm"));
    fs::rename(&staged_db, target_panograph_dir.join("panograph.db"))?;
    manifest.write_atomic(&target_panograph_dir.join(CURRENT_MANIFEST_FILE))?;
    let _ = fs::remove_dir_all(&stage_dir);

    Ok(PortableBundleMetadata {
        manifest,
        graph_filename,
        compressed_bytes,
    })
}

fn write_ustar_entry(out: &mut Vec<u8>, name: &str, data: &[u8]) -> Result<()> {
    let name_bytes = name.as_bytes();
    if name_bytes.len() > 100 {
        return Err(StorageError::Portable(format!(
            "tar member path exceeds 100-byte ustar limit: '{name}'"
        )));
    }
    let mut header = [0u8; TAR_BLOCK_SIZE];
    header[0..name_bytes.len()].copy_from_slice(name_bytes);
    write_octal(&mut header[100..108], 0o644);
    write_octal(&mut header[108..116], 0);
    write_octal(&mut header[116..124], 0);
    write_octal(&mut header[124..136], data.len() as u64);
    write_octal(&mut header[136..148], 0);
    // Checksum field filled with spaces while computing header checksum.
    header[148..156].fill(b' ');
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");

    let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    let chk_str = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(chk_str.as_bytes());

    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    let rem = data.len() % TAR_BLOCK_SIZE;
    if rem != 0 {
        out.resize(out.len() + (TAR_BLOCK_SIZE - rem), 0u8);
    }
    Ok(())
}

fn write_octal(slot: &mut [u8], value: u64) {
    let width = slot.len() - 1;
    let formatted = format!("{value:0width$o}\0");
    let bytes = formatted.as_bytes();
    let start = bytes.len().saturating_sub(slot.len());
    slot.copy_from_slice(&bytes[start..]);
}

fn parse_ustar_entries(bytes: &[u8]) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut pos = 0usize;
    let mut entries = BTreeMap::new();

    while pos + TAR_BLOCK_SIZE <= bytes.len() {
        let hdr = &bytes[pos..pos + TAR_BLOCK_SIZE];
        if hdr.iter().all(|&b| b == 0) {
            break;
        }

        // Verify tar header checksum.
        let stored_chk = parse_octal(&hdr[148..156])?;
        let computed_chk: u64 = hdr[0..148]
            .iter()
            .chain(std::iter::repeat_n(&b' ', 8))
            .chain(hdr[156..TAR_BLOCK_SIZE].iter())
            .map(|&b| u64::from(b))
            .sum();
        if stored_chk != computed_chk {
            return Err(StorageError::Portable(format!(
                "corrupt tar header checksum at offset {pos}"
            )));
        }

        let raw_name = &hdr[0..100];
        let name_end = raw_name.iter().position(|&b| b == 0).unwrap_or(raw_name.len());
        let name = std::str::from_utf8(&raw_name[..name_end])
            .map_err(|_| StorageError::Portable("non-UTF8 tar member name".to_string()))?
            .to_string();

        let size = parse_octal(&hdr[124..136])? as usize;
        pos += TAR_BLOCK_SIZE;
        let data_end = pos
            .checked_add(size)
            .ok_or_else(|| StorageError::Portable("tar entry size overflow".to_string()))?;
        if data_end > bytes.len() {
            return Err(StorageError::Portable(format!(
                "truncated tar entry '{name}'"
            )));
        }
        entries.insert(name, bytes[pos..data_end].to_vec());

        let padded = if size % TAR_BLOCK_SIZE == 0 {
            size
        } else {
            size + (TAR_BLOCK_SIZE - (size % TAR_BLOCK_SIZE))
        };
        pos += padded;
    }

    Ok(entries)
}

fn parse_octal(field: &[u8]) -> Result<u64> {
    let trimmed = std::str::from_utf8(field)
        .map_err(|_| StorageError::Portable("non-UTF8 octal tar field".to_string()))?
        .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    if trimmed.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(trimmed, 8)
        .map_err(|e| StorageError::Portable(format!("invalid octal tar field '{trimmed}': {e}")))
}
