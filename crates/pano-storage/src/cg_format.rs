//! Immutable, 64-byte-aligned, zero-copy `mmap` graph snapshot format (`graph.cg`).
//!
//! Enforces all 5 mandatory `rkyv`/`mmap` undefined-behavior guardrails structurally:
//! 1. **Never `MmapMut`**: written via `BufWriter<File>` to sibling `.tmp`, `sync_all()`,
//!    atomic `rename`, and mapped strictly read-only via `memmap2::Mmap::map`.
//! 2. **64-byte section alignment**: verifies `(mmap.as_ptr() as usize) % 64 == 0`,
//!    every `SectionDescriptor.offset % 64 == 0`, bounds within `mmap.len()`, and
//!    non-overlapping section ranges.
//! 3. **Flat O(1) `bytecheck`**: validates `rkyv`-archived `NodesSoa`, `CsrSection`,
//!    and `Postings` via `rkyv::access::<Archived..., rkyv::rancor::Error>` before any read,
//!    plus `xxh3_128` integrity validation.
//! 4. **Clamped CSR slices**: validates every `offsets[i] <= offsets[i+1] <= col_peer.len()`
//!    on open and uses `.get()` bounds-checked slicing on every query.
//! 5. **Safe lifetime binding**: holds `Yoke<CgView<'static>, Arc<Mmap>>` inside `CgSnapshot`
//!    so every zero-copy slice borrows safely from `Arc<Mmap>` with zero self-referential `unsafe`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{BufWriter, Cursor, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use fst::{IntoStreamer, Map, MapBuilder, Streamer};
use memmap2::Mmap;
use pano_core::{
    CURRENT_CG_FORMAT_VER, CURRENT_DB_SCHEMA_VER, CURRENT_EXTRACTOR_ABI_VER,
    CURRENT_MIN_READER_VER, EdgeFlags, EdgeKind, FileId, NodeId, NodeKind, PackageId, SemVer,
    UPGRADE_COMMAND, validate_repo_rel_path,
};
use rkyv::{Archive, Deserialize, Serialize, rancor};
use roaring::RoaringBitmap;
use xxhash_rust::xxh3::xxh3_128;
use yoke::{Yoke, Yokeable};

use crate::{Result, StorageError};

/// Magic bytes for immutable base snapshots (`graph.cg`).
pub const GRAPH_MAGIC: [u8; 8] = *b"PANOGR01";

/// Magic bytes for immutable delta / worktree overlay snapshots (`delta.cg`, `overlay.cg`).
pub const DELTA_MAGIC: [u8; 8] = *b"PANODL01";

/// Exact byte size of [`GraphHeader`] (3 cache lines).
pub const HEADER_SIZE: usize = 192;

/// Mandatory alignment of `GraphHeader` and every payload section in bytes.
pub const SECTION_ALIGN: usize = 64;

/// Endianness validation marker stored in `GraphHeader::endian_marker`.
pub const ENDIAN_MARKER: u16 = 0x0102;

/// Header flag: file is a delta snapshot.
pub const FLAG_IS_DELTA: u32 = 1 << 0;
/// Header flag: file contains `OBSERVED_CSR`.
pub const FLAG_HAS_OBSERVED: u32 = 1 << 1;
/// Header flag: file is a Bit-31 worktree overlay.
pub const FLAG_IS_OVERLAY: u32 = 1 << 2;
/// Header flag: all stored paths verified repo-relative POSIX portable.
pub const FLAG_IS_PORTABLE: u32 = 1 << 3;
/// Header flag: `base_commit_oid` uses full 32-byte SHA-256 (`base_commit_oid || commit_oid_ext`).
pub const FLAG_SHA256_COMMIT_OID: u32 = 1 << 4;

/// Node flag bit definitions (matching `nodes.flags` in `panograph.db`).
pub const NODE_FLAG_EXPORTED: u32 = 1 << 0;
pub const NODE_FLAG_ASYNC: u32 = 1 << 1;
pub const NODE_FLAG_STATIC: u32 = 1 << 2;
pub const NODE_FLAG_ABSTRACT: u32 = 1 << 3;
pub const NODE_FLAG_TEST: u32 = 1 << 4;
pub const NODE_FLAG_GENERATED: u32 = 1 << 5;
pub const NODE_FLAG_SYNTHETIC: u32 = 1 << 6;
pub const NODE_FLAG_ENTRYPOINT: u32 = 1 << 7;
pub const NODE_FLAG_DEFAULT_EXPORT: u32 = 1 << 8;
/// Return path is dominated by an input/auth validation guard on all normal exits (`W1.4`).
pub const NODE_FLAG_VALIDATED_MUST: u32 = 1 << 9;
/// Return path has conditional validation on at least one branch (`W1.4`).
pub const NODE_FLAG_VALIDATED_MAY: u32 = 1 << 10;
/// File or symbol resides in a macro-heavy C/C++ translation unit (`W1.4`).
pub const NODE_FLAG_MACRO_HEAVY: u32 = 1 << 11;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Exact 192-byte (`3 * 64B` cache lines, zero uninitialized padding) binary header
/// for `graph.cg`.
#[repr(C, align(64))]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GraphHeader {
    // --- Cache line 0 (bytes 0..64) ---
    pub magic: [u8; 8],         // 0..8
    pub format_ver: u16,        // 8..10
    pub endian_marker: u16,     // 10..12
    pub extractor_abi_ver: u16, // 12..14
    pub schema_ver: u16,        // 14..16
    pub min_reader_ver: u32,    // 16..20
    pub flags: u32,             // 20..24
    pub snapshot_epoch: u64,    // 24..32
    pub snapshot_nonce: u64,    // 32..40
    pub xxh3_128: [u8; 16],     // 40..56 (covers payload bytes[192..])
    pub file_len: u64,          // 56..64

    // --- Cache line 1 (bytes 64..128) ---
    pub section_table_off: u64, // 64..72 (must equal 192)
    pub section_count: u32,     // 72..76
    pub node_count: u32,        // 76..80
    pub edge_count: u32,        // 80..84
    pub file_count: u32,        // 84..88
    pub pkg_count: u32,         // 88..92
    pub delta_seq: u32,         // 92..96
    pub base_epoch: u64,        // 96..104
    pub base_nonce: u64,        // 104..112
    pub reserved_cl1: [u8; 16], // 112..128

    // --- Cache line 2 (bytes 128..192) ---
    pub repo_fingerprint: [u8; 32], // 128..160
    pub base_commit_oid: [u8; 20],  // 160..180
    pub commit_oid_ext: [u8; 12],   // 180..192
}

const _: () = assert!(core::mem::size_of::<GraphHeader>() == HEADER_SIZE);
const _: () = assert!(core::mem::align_of::<GraphHeader>() == SECTION_ALIGN);

impl GraphHeader {
    /// Encode this header into a canonical 192-byte little-endian array.
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; HEADER_SIZE] {
        let mut buf = [0u8; HEADER_SIZE];
        buf[0..8].copy_from_slice(&self.magic);
        buf[8..10].copy_from_slice(&self.format_ver.to_le_bytes());
        buf[10..12].copy_from_slice(&self.endian_marker.to_le_bytes());
        buf[12..14].copy_from_slice(&self.extractor_abi_ver.to_le_bytes());
        buf[14..16].copy_from_slice(&self.schema_ver.to_le_bytes());
        buf[16..20].copy_from_slice(&self.min_reader_ver.to_le_bytes());
        buf[20..24].copy_from_slice(&self.flags.to_le_bytes());
        buf[24..32].copy_from_slice(&self.snapshot_epoch.to_le_bytes());
        buf[32..40].copy_from_slice(&self.snapshot_nonce.to_le_bytes());
        buf[40..56].copy_from_slice(&self.xxh3_128);
        buf[56..64].copy_from_slice(&self.file_len.to_le_bytes());

        buf[64..72].copy_from_slice(&self.section_table_off.to_le_bytes());
        buf[72..76].copy_from_slice(&self.section_count.to_le_bytes());
        buf[76..80].copy_from_slice(&self.node_count.to_le_bytes());
        buf[80..84].copy_from_slice(&self.edge_count.to_le_bytes());
        buf[84..88].copy_from_slice(&self.file_count.to_le_bytes());
        buf[88..92].copy_from_slice(&self.pkg_count.to_le_bytes());
        buf[92..96].copy_from_slice(&self.delta_seq.to_le_bytes());
        buf[96..104].copy_from_slice(&self.base_epoch.to_le_bytes());
        buf[104..112].copy_from_slice(&self.base_nonce.to_le_bytes());
        buf[112..128].copy_from_slice(&self.reserved_cl1);

        buf[128..160].copy_from_slice(&self.repo_fingerprint);
        buf[160..180].copy_from_slice(&self.base_commit_oid);
        buf[180..192].copy_from_slice(&self.commit_oid_ext);
        buf
    }

    /// Decode a 192-byte little-endian header safely with zero `unsafe`.
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < HEADER_SIZE {
            return Err(StorageError::CorruptGraph(format!(
                "truncated header: {} bytes < {HEADER_SIZE}",
                bytes.len()
            )));
        }
        let read_u16 = |off: usize| -> u16 { u16::from_le_bytes([bytes[off], bytes[off + 1]]) };
        let read_u32 = |off: usize| -> u32 {
            u32::from_le_bytes([
                bytes[off],
                bytes[off + 1],
                bytes[off + 2],
                bytes[off + 3],
            ])
        };
        let read_u64 = |off: usize| -> u64 {
            u64::from_le_bytes([
                bytes[off],
                bytes[off + 1],
                bytes[off + 2],
                bytes[off + 3],
                bytes[off + 4],
                bytes[off + 5],
                bytes[off + 6],
                bytes[off + 7],
            ])
        };

        let mut magic = [0u8; 8];
        magic.copy_from_slice(&bytes[0..8]);
        let mut xxh3 = [0u8; 16];
        xxh3.copy_from_slice(&bytes[40..56]);
        let mut reserved_cl1 = [0u8; 16];
        reserved_cl1.copy_from_slice(&bytes[112..128]);
        let mut repo_fingerprint = [0u8; 32];
        repo_fingerprint.copy_from_slice(&bytes[128..160]);
        let mut base_commit_oid = [0u8; 20];
        base_commit_oid.copy_from_slice(&bytes[160..180]);
        let mut commit_oid_ext = [0u8; 12];
        commit_oid_ext.copy_from_slice(&bytes[180..192]);

        Ok(Self {
            magic,
            format_ver: read_u16(8),
            endian_marker: read_u16(10),
            extractor_abi_ver: read_u16(12),
            schema_ver: read_u16(14),
            min_reader_ver: read_u32(16),
            flags: read_u32(20),
            snapshot_epoch: read_u64(24),
            snapshot_nonce: read_u64(32),
            xxh3_128: xxh3,
            file_len: read_u64(56),
            section_table_off: read_u64(64),
            section_count: read_u32(72),
            node_count: read_u32(76),
            edge_count: read_u32(80),
            file_count: read_u32(84),
            pkg_count: read_u32(88),
            delta_seq: read_u32(92),
            base_epoch: read_u64(96),
            base_nonce: read_u64(104),
            reserved_cl1,
            repo_fingerprint,
            base_commit_oid,
            commit_oid_ext,
        })
    }
}

/// Canonical payload section identifiers inside `graph.cg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u32)]
pub enum SectionKind {
    Strtab = 1,
    NodesSoa = 2,
    FwdCsr = 3,
    RevCsr = 4,
    Roaring = 5,
    FstExact = 6,
    FstSegments = 7,
    FstRevPaths = 8,
    FstContracts = 9,
    PostingsU32 = 10,
}

impl SectionKind {
    /// Convert a raw `u32` tag into [`SectionKind`].
    #[must_use]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            1 => Some(Self::Strtab),
            2 => Some(Self::NodesSoa),
            3 => Some(Self::FwdCsr),
            4 => Some(Self::RevCsr),
            5 => Some(Self::Roaring),
            6 => Some(Self::FstExact),
            7 => Some(Self::FstSegments),
            8 => Some(Self::FstRevPaths),
            9 => Some(Self::FstContracts),
            10 => Some(Self::PostingsU32),
            _ => None,
        }
    }
}

/// Fixed 32-byte section descriptor stored in the section table at offset 192.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SectionDescriptor {
    pub kind: u32,
    pub flags: u32,
    pub offset: u64,
    pub len: u64,
    pub elem_count: u64,
}

const _: () = assert!(core::mem::size_of::<SectionDescriptor>() == 32);

impl SectionDescriptor {
    const BYTE_LEN: usize = 32;

    fn to_le_bytes(self) -> [u8; Self::BYTE_LEN] {
        let mut buf = [0u8; Self::BYTE_LEN];
        buf[0..4].copy_from_slice(&self.kind.to_le_bytes());
        buf[4..8].copy_from_slice(&self.flags.to_le_bytes());
        buf[8..16].copy_from_slice(&self.offset.to_le_bytes());
        buf[16..24].copy_from_slice(&self.len.to_le_bytes());
        buf[24..32].copy_from_slice(&self.elem_count.to_le_bytes());
        buf
    }

    fn from_le_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < Self::BYTE_LEN {
            return Err(StorageError::CorruptGraph(
                "truncated section descriptor".to_string(),
            ));
        }
        let read_u32 = |o: usize| u32::from_le_bytes([bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]]);
        let read_u64 = |o: usize| {
            u64::from_le_bytes([
                bytes[o],
                bytes[o + 1],
                bytes[o + 2],
                bytes[o + 3],
                bytes[o + 4],
                bytes[o + 5],
                bytes[o + 6],
                bytes[o + 7],
            ])
        };
        Ok(Self {
            kind: read_u32(0),
            flags: read_u32(4),
            offset: read_u64(8),
            len: read_u64(16),
            elem_count: read_u64(24),
        })
    }
}

/// Tag classifying bitsets stored in the `ROARING` section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum BitmapTag {
    NodeKind = 1,
    PackageId = 2,
    Language = 3,
    IsTest = 4,
    IsGenerated = 5,
    IsExported = 6,
    IsEntrypoint = 7,
}

impl BitmapTag {
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::NodeKind),
            2 => Some(Self::PackageId),
            3 => Some(Self::Language),
            4 => Some(Self::IsTest),
            5 => Some(Self::IsGenerated),
            6 => Some(Self::IsExported),
            7 => Some(Self::IsEntrypoint),
            _ => None,
        }
    }
}

const _: () = assert!((EdgeKind::Decorates as u8) < 16);

/// Pack `(EdgeKind, EdgeFlags)` into the compact `u16` CSR v2 slot:
/// low 4 bits = `EdgeKind` (`0..=11`, capacity `0..=15`), high 12 bits = `EdgeFlags` (`0..=11`).
#[must_use]
pub const fn pack_kind_flags(kind: EdgeKind, flags: EdgeFlags) -> u16 {
    ((flags.bits() & 0x0FFF) << 4) | ((kind as u16) & 0x000F)
}

/// Unpack a compact `u16` CSR v2 slot into `(EdgeKind, EdgeFlags)`.
#[must_use]
pub const fn unpack_kind_flags(raw: u16) -> Option<(EdgeKind, EdgeFlags)> {
    let Some(kind) = EdgeKind::from_u8((raw & 0x000F) as u8) else {
        return None;
    };
    let flags = EdgeFlags::from_bits_truncate(raw >> 4);
    Some((kind, flags))
}

/// Unpack a legacy `v0.1.0` (`format_ver == 1`) `u16` CSR slot into `(EdgeKind, EdgeFlags)`.
/// Low 6 bits = `EdgeKind`, high 10 bits = `EdgeFlags`.
#[must_use]
pub const fn unpack_kind_flags_v1(raw: u16) -> Option<(EdgeKind, EdgeFlags)> {
    let Some(kind) = EdgeKind::from_u8((raw & 0x003F) as u8) else {
        return None;
    };
    let mut flags = EdgeFlags::from_bits_truncate(raw >> 6);
    if flags.contains(EdgeFlags::DYNAMIC) {
        flags = flags.with_provenance(pano_core::ProvenanceTier::Ambiguous);
    }
    Some((kind, flags))
}

#[inline]
const fn unpack_kind_flags_for_ver(raw: u16, format_ver: u16) -> Option<(EdgeKind, EdgeFlags)> {
    if format_ver == 1 {
        unpack_kind_flags_v1(raw)
    } else {
        unpack_kind_flags(raw)
    }
}

#[inline]
const fn unpack_line_conf_for_ver(raw: u32, flags: EdgeFlags, format_ver: u16) -> (u32, u8) {
    if format_ver == 1 {
        let conf = if flags.contains(EdgeFlags::DYNAMIC) {
            20
        } else {
            100
        };
        (raw, conf)
    } else {
        unpack_line_conf(raw, flags)
    }
}

/// Pack `(callsite_line: 24-bit, confidence: 8-bit 0..=100)` into the existing `u32` CSR slot
/// at 0 extra bytes per edge (`0.00%` CSR size delta).
#[must_use]
pub const fn pack_line_conf(callsite_line: u32, confidence: u8) -> u32 {
    let clamped_line = if callsite_line > 0x00FF_FFFF {
        0x00FF_FFFF
    } else {
        callsite_line
    };
    let clamped_conf = if confidence > 100 { 100 } else { confidence };
    ((clamped_conf as u32) << 24) | clamped_line
}

/// Unpack `(callsite_line, confidence)` from a packed `u32` CSR slot.
///
/// When the stored confidence byte is `0`, falls back to `flags.provenance().default_confidence_u8()`.
#[must_use]
pub const fn unpack_line_conf(raw: u32, flags: EdgeFlags) -> (u32, u8) {
    let line = raw & 0x00FF_FFFF;
    let raw_conf = (raw >> 24) as u8;
    let conf = if raw_conf == 0 {
        flags.provenance().default_confidence_u8()
    } else if raw_conf > 100 {
        100
    } else {
        raw_conf
    };
    (line, conf)
}

/// Owned symbol node record used when building snapshots, deltas, and query outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeRecord {
    pub nid: NodeId,
    pub file_id: FileId,
    pub pkg_id: PackageId,
    pub kind: NodeKind,
    pub lang: u8,
    pub flags: u32,
    pub arity: u8,
    pub start_line: u32,
    pub end_line: u32,
    pub name: String,
    pub qualified_name: String,
}

/// Directed edge input used when building CSR snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CsrEdgeInput {
    pub src: NodeId,
    pub dst: NodeId,
    pub kind: EdgeKind,
    pub flags: EdgeFlags,
    pub callsite_line: u32,
    /// Confidence score `0..=100` (`0` = use tier default from `flags.provenance()`).
    pub confidence: u8,
}

impl CsrEdgeInput {
    /// Construct a [`CsrEdgeInput`] deriving default confidence from `flags.provenance()`.
    #[must_use]
    pub const fn new(
        src: NodeId,
        dst: NodeId,
        kind: EdgeKind,
        flags: EdgeFlags,
        callsite_line: u32,
    ) -> Self {
        Self {
            src,
            dst,
            kind,
            flags,
            callsite_line,
            confidence: flags.provenance().default_confidence_u8(),
        }
    }
}

/// Single neighbor entry yielded by forward or reverse CSR adjacency lookups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdjacentEdge {
    pub peer: NodeId,
    pub kind: EdgeKind,
    pub flags: EdgeFlags,
    pub callsite_line: u32,
    /// Edge confidence `1..=100` (`100` = `1.00`).
    pub confidence: u8,
}

/// Contract-to-node posting entry indexed in `FST_CONTRACTS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractPostingInput {
    pub contract_key: String,
    pub nid: NodeId,
}

/// Complete input bundle required to build an immutable `graph.cg` snapshot.
#[derive(Debug, Clone)]
pub struct SnapshotBuildInput {
    pub epoch: u64,
    pub nonce: u64,
    pub repo_fingerprint: [u8; 32],
    pub base_commit_oid: [u8; 20],
    pub pkg_count: u32,
    pub files: Vec<(FileId, String)>,
    pub nodes: Vec<NodeRecord>,
    pub edges: Vec<CsrEdgeInput>,
    pub contracts: Vec<ContractPostingInput>,
    pub is_portable: bool,
}

/// Flat `rkyv`-archived Structure-of-Arrays node table (zero nested pointers).
#[derive(Debug, Clone, Archive, Serialize, Deserialize)]
pub struct NodesSoa {
    pub nid: Vec<u32>,
    pub file_id: Vec<u32>,
    pub pkg_id: Vec<u32>,
    pub kind: Vec<u8>,
    pub lang: Vec<u8>,
    pub flags: Vec<u32>,
    pub arity: Vec<u8>,
    pub start_line: Vec<u32>,
    pub end_line: Vec<u32>,
    pub name_off: Vec<u32>,
    pub name_len: Vec<u16>,
    pub qname_off: Vec<u32>,
    pub qname_len: Vec<u16>,
}

/// Flat `rkyv`-archived CSR adjacency section (`FWD_CSR` or `REV_CSR`).
#[derive(Debug, Clone, Archive, Serialize, Deserialize)]
pub struct CsrSection {
    pub row_ptr: Vec<u32>,
    pub col_peer: Vec<u32>,
    pub callsite_line: Vec<u32>,
    pub kind_flags: Vec<u16>,
}

/// Flat `rkyv`-archived posting list section (`POSTINGS_U32`).
#[derive(Debug, Clone, Archive, Serialize, Deserialize)]
pub struct PostingsSection {
    pub items: Vec<u32>,
}

/// Zero-copy borrowed view over an `Arc<Mmap>` bound via [`Yoke`].
#[derive(Yokeable)]
struct CgView<'a> {
    header: GraphHeader,
    strtab: &'a [u8],
    nodes_soa: &'a ArchivedNodesSoa,
    fwd_csr: &'a ArchivedCsrSection,
    rev_csr: &'a ArchivedCsrSection,
    postings: &'a ArchivedPostingsSection,
    fst_exact_bytes: &'a [u8],
    fst_segments_bytes: &'a [u8],
    fst_rev_paths_bytes: &'a [u8],
    fst_contracts_bytes: &'a [u8],
}

/// Immutable, zero-copy `mmap`-backed snapshot (`graph.cg`).
#[derive(Clone)]
pub struct CgSnapshot {
    yoke: Arc<Yoke<CgView<'static>, Arc<Mmap>>>,
    bitmaps: Arc<HashMap<(BitmapTag, u32), RoaringBitmap>>,
}

/// Builder compiling a [`SnapshotBuildInput`] into an atomic 64-byte-aligned `graph.cg` file.
pub struct CgSnapshotBuilder;

impl CgSnapshotBuilder {
    /// Serialize `input` into a deterministic byte buffer matching the exact `graph.cg` layout.
    pub fn build_bytes(input: &SnapshotBuildInput) -> Result<Vec<u8>> {
        // Enforce repo-relative POSIX path invariant (`E302`) on every file before writing.
        for (_, path) in &input.files {
            validate_repo_rel_path(path)?;
        }

        // Deduplicate & sort nodes strictly ascending by `nid` for O(log N) binary search.
        let mut nodes = input.nodes.clone();
        nodes.sort_by_key(|n| n.nid.raw());
        for pair in nodes.windows(2) {
            if pair[0].nid == pair[1].nid {
                return Err(StorageError::CorruptGraph(format!(
                    "duplicate NodeId {} in snapshot build input",
                    pair[0].nid
                )));
            }
        }

        let node_count = nodes.len();
        let mut nid_to_idx: HashMap<u32, usize> = HashMap::with_capacity(node_count);
        for (idx, n) in nodes.iter().enumerate() {
            nid_to_idx.insert(n.nid.raw(), idx);
        }

        // Build deduplicated STRTAB + NodesSoa + Roaring bitmaps + lexicon postings.
        let mut strtab = Vec::<u8>::new();
        let mut intern_map: HashMap<String, (u32, u16)> = HashMap::new();
        let mut intern_str = |s: &str| -> Result<(u32, u16)> {
            if let Some(&loc) = intern_map.get(s) {
                return Ok(loc);
            }
            let off = u32::try_from(strtab.len())
                .map_err(|_| StorageError::CorruptGraph("STRTAB exceeds 4 GiB".to_string()))?;
            let len = u16::try_from(s.len()).map_err(|_| {
                StorageError::CorruptGraph(format!("string exceeds 64 KiB limit: {}", s.len()))
            })?;
            strtab.extend_from_slice(s.as_bytes());
            intern_map.insert(s.to_string(), (off, len));
            Ok((off, len))
        };

        let mut soa = NodesSoa {
            nid: Vec::with_capacity(node_count),
            file_id: Vec::with_capacity(node_count),
            pkg_id: Vec::with_capacity(node_count),
            kind: Vec::with_capacity(node_count),
            lang: Vec::with_capacity(node_count),
            flags: Vec::with_capacity(node_count),
            arity: Vec::with_capacity(node_count),
            start_line: Vec::with_capacity(node_count),
            end_line: Vec::with_capacity(node_count),
            name_off: Vec::with_capacity(node_count),
            name_len: Vec::with_capacity(node_count),
            qname_off: Vec::with_capacity(node_count),
            qname_len: Vec::with_capacity(node_count),
        };

        let mut bitmaps: BTreeMap<(BitmapTag, u32), RoaringBitmap> = BTreeMap::new();
        let mut exact_map: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();
        let mut seg_map: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();

        for n in &nodes {
            let (name_off, name_len) = intern_str(&n.name)?;
            let (qname_off, qname_len) = intern_str(&n.qualified_name)?;

            soa.nid.push(n.nid.raw());
            soa.file_id.push(n.file_id.raw());
            soa.pkg_id.push(n.pkg_id.raw());
            soa.kind.push(n.kind as u8);
            soa.lang.push(n.lang);
            soa.flags.push(n.flags);
            soa.arity.push(n.arity);
            soa.start_line.push(n.start_line);
            soa.end_line.push(n.end_line);
            soa.name_off.push(name_off);
            soa.name_len.push(name_len);
            soa.qname_off.push(qname_off);
            soa.qname_len.push(qname_len);

            bitmaps
                .entry((BitmapTag::NodeKind, u32::from(n.kind as u8)))
                .or_default()
                .insert(n.nid.raw());
            bitmaps
                .entry((BitmapTag::PackageId, n.pkg_id.raw()))
                .or_default()
                .insert(n.nid.raw());
            bitmaps
                .entry((BitmapTag::Language, u32::from(n.lang)))
                .or_default()
                .insert(n.nid.raw());
            if (n.flags & NODE_FLAG_TEST) != 0 {
                bitmaps
                    .entry((BitmapTag::IsTest, 0))
                    .or_default()
                    .insert(n.nid.raw());
            }
            if (n.flags & NODE_FLAG_GENERATED) != 0 {
                bitmaps
                    .entry((BitmapTag::IsGenerated, 0))
                    .or_default()
                    .insert(n.nid.raw());
            }
            if (n.flags & NODE_FLAG_EXPORTED) != 0 {
                bitmaps
                    .entry((BitmapTag::IsExported, 0))
                    .or_default()
                    .insert(n.nid.raw());
            }
            if (n.flags & NODE_FLAG_ENTRYPOINT) != 0 {
                bitmaps
                    .entry((BitmapTag::IsEntrypoint, 0))
                    .or_default()
                    .insert(n.nid.raw());
            }

            let lower_name = n.name.to_ascii_lowercase();
            if !lower_name.is_empty() {
                exact_map.entry(lower_name).or_default().insert(n.nid.raw());
            }
            for seg in split_identifier_segments(&n.name)
                .into_iter()
                .chain(split_identifier_segments(&n.qualified_name))
            {
                seg_map.entry(seg).or_default().insert(n.nid.raw());
            }
        }

        // Build bidirectional CSR (filtering edges whose endpoints exist in `nodes`, deduplicated).
        let mut fwd_adj: Vec<Vec<AdjacentEdge>> = vec![Vec::new(); node_count];
        let mut rev_adj: Vec<Vec<AdjacentEdge>> = vec![Vec::new(); node_count];
        let mut unique_edges: BTreeSet<CsrEdgeInput> = BTreeSet::new();
        for &e in &input.edges {
            if nid_to_idx.contains_key(&e.src.raw()) && nid_to_idx.contains_key(&e.dst.raw()) {
                unique_edges.insert(e);
            }
        }
        let edge_count = unique_edges.len();
        for e in unique_edges {
            let src_idx = nid_to_idx[&e.src.raw()];
            let dst_idx = nid_to_idx[&e.dst.raw()];
            let conf = if e.confidence == 0 {
                e.flags.provenance().default_confidence_u8()
            } else {
                e.confidence.min(100)
            };
            fwd_adj[src_idx].push(AdjacentEdge {
                peer: e.dst,
                kind: e.kind,
                flags: e.flags,
                callsite_line: e.callsite_line,
                confidence: conf,
            });
            rev_adj[dst_idx].push(AdjacentEdge {
                peer: e.src,
                kind: e.kind,
                flags: e.flags,
                callsite_line: e.callsite_line,
                confidence: conf,
            });
        }
        for list in &mut fwd_adj {
            list.sort();
        }
        for list in &mut rev_adj {
            list.sort();
        }

        let fwd_csr = build_csr_section(&fwd_adj);
        let rev_csr = build_csr_section(&rev_adj);

        // Build unified POSTINGS_U32 + 4 BurntSushi FST lexicons.
        let mut postings = Vec::<u32>::new();
        let fst_exact_bytes = build_posting_fst(&exact_map, &mut postings)?;
        let fst_segments_bytes = build_posting_fst(&seg_map, &mut postings)?;

        let mut contract_map: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();
        for c in &input.contracts {
            if !c.contract_key.is_empty() {
                contract_map
                    .entry(c.contract_key.clone())
                    .or_default()
                    .insert(c.nid.raw());
            }
        }
        let fst_contracts_bytes = build_posting_fst(&contract_map, &mut postings)?;

        let mut rev_paths: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
        for (fid, path) in &input.files {
            let rev: Vec<u8> = path.as_bytes().iter().rev().copied().collect();
            rev_paths.insert(rev, u64::from(fid.raw()));
        }
        let mut rev_path_builder = MapBuilder::memory();
        for (k, v) in rev_paths {
            rev_path_builder.insert(k, v)?;
        }
        let fst_rev_paths_bytes = rev_path_builder.into_inner()?;

        let roaring_bytes = encode_roaring_section(&bitmaps)?;
        let nodes_soa_bytes = rkyv::to_bytes::<rancor::Error>(&soa)
            .map_err(|e| StorageError::CorruptGraph(format!("rkyv serialize NodesSoa: {e}")))?;
        let fwd_csr_bytes = rkyv::to_bytes::<rancor::Error>(&fwd_csr)
            .map_err(|e| StorageError::CorruptGraph(format!("rkyv serialize FwdCsr: {e}")))?;
        let rev_csr_bytes = rkyv::to_bytes::<rancor::Error>(&rev_csr)
            .map_err(|e| StorageError::CorruptGraph(format!("rkyv serialize RevCsr: {e}")))?;
        let postings_bytes = rkyv::to_bytes::<rancor::Error>(&PostingsSection {
            items: postings.clone(),
        })
        .map_err(|e| StorageError::CorruptGraph(format!("rkyv serialize Postings: {e}")))?;

        let raw_sections: [(SectionKind, &[u8], u64); 10] = [
            (SectionKind::Strtab, &strtab, strtab.len() as u64),
            (
                SectionKind::NodesSoa,
                nodes_soa_bytes.as_slice(),
                node_count as u64,
            ),
            (
                SectionKind::FwdCsr,
                fwd_csr_bytes.as_slice(),
                edge_count as u64,
            ),
            (
                SectionKind::RevCsr,
                rev_csr_bytes.as_slice(),
                edge_count as u64,
            ),
            (
                SectionKind::Roaring,
                &roaring_bytes,
                bitmaps.len() as u64,
            ),
            (
                SectionKind::FstExact,
                &fst_exact_bytes,
                exact_map.len() as u64,
            ),
            (
                SectionKind::FstSegments,
                &fst_segments_bytes,
                seg_map.len() as u64,
            ),
            (
                SectionKind::FstRevPaths,
                &fst_rev_paths_bytes,
                input.files.len() as u64,
            ),
            (
                SectionKind::FstContracts,
                &fst_contracts_bytes,
                contract_map.len() as u64,
            ),
            (
                SectionKind::PostingsU32,
                postings_bytes.as_slice(),
                postings.len() as u64,
            ),
        ];

        let section_count = raw_sections.len();
        let table_bytes_len = section_count * SectionDescriptor::BYTE_LEN;
        let first_payload_off = align_up(HEADER_SIZE + table_bytes_len, SECTION_ALIGN);

        let mut descriptors = Vec::with_capacity(section_count);
        let mut cursor = first_payload_off;
        for (kind, data, elem_count) in &raw_sections {
            debug_assert_eq!(cursor % SECTION_ALIGN, 0);
            descriptors.push(SectionDescriptor {
                kind: *kind as u32,
                flags: 0,
                offset: cursor as u64,
                len: data.len() as u64,
                elem_count: *elem_count,
            });
            cursor = align_up(cursor + data.len(), SECTION_ALIGN);
        }

        let total_len = cursor;
        let mut out = vec![0u8; total_len];

        // Write section descriptors at offset 192.
        for (i, desc) in descriptors.iter().enumerate() {
            let start = HEADER_SIZE + i * SectionDescriptor::BYTE_LEN;
            out[start..start + SectionDescriptor::BYTE_LEN].copy_from_slice(&desc.to_le_bytes());
        }

        // Write 64-byte-aligned payload sections.
        for (desc, (_, data, _)) in descriptors.iter().zip(raw_sections.iter()) {
            let start = desc.offset as usize;
            let end = start + data.len();
            out[start..end].copy_from_slice(data);
        }

        let payload_hash = xxh3_128(&out[HEADER_SIZE..]).to_le_bytes();
        let min_reader_ver = SemVer::parse(CURRENT_MIN_READER_VER)?.pack_u32()?;
        let mut flags = 0u32;
        if input.is_portable {
            flags |= FLAG_IS_PORTABLE;
        }

        let header = GraphHeader {
            magic: GRAPH_MAGIC,
            format_ver: CURRENT_CG_FORMAT_VER as u16,
            endian_marker: ENDIAN_MARKER,
            extractor_abi_ver: CURRENT_EXTRACTOR_ABI_VER as u16,
            schema_ver: CURRENT_DB_SCHEMA_VER as u16,
            min_reader_ver,
            flags,
            snapshot_epoch: input.epoch,
            snapshot_nonce: input.nonce,
            xxh3_128: payload_hash,
            file_len: total_len as u64,
            section_table_off: HEADER_SIZE as u64,
            section_count: section_count as u32,
            node_count: node_count as u32,
            edge_count: edge_count as u32,
            file_count: input.files.len() as u32,
            pkg_count: input.pkg_count,
            delta_seq: 0,
            base_epoch: 0,
            base_nonce: 0,
            reserved_cl1: [0u8; 16],
            repo_fingerprint: input.repo_fingerprint,
            base_commit_oid: input.base_commit_oid,
            commit_oid_ext: [0u8; 12],
        };

        out[0..HEADER_SIZE].copy_from_slice(&header.to_le_bytes());
        Ok(out)
    }

    /// Build `input` and write atomically to `dest` (`BufWriter` -> `.tmp` -> `sync_all()` -> `rename`).
    ///
    /// Guardrail #1: NEVER uses `MmapMut`.
    pub fn write_atomic(input: &SnapshotBuildInput, dest: &Path) -> Result<GraphHeader> {
        let bytes = Self::build_bytes(input)?;
        let header = GraphHeader::from_le_bytes(&bytes)?;
        atomic_write_bytes(dest, &bytes)?;
        Ok(header)
    }
}

impl CgSnapshot {
    /// Open and strictly validate an immutable `graph.cg` snapshot via read-only `mmap`.
    ///
    /// Enforces all 5 UB Guardrails before returning:
    /// - Guardrail #1: strictly read-only `Mmap::map` (never `MmapMut`).
    /// - Guardrail #2: 64-byte alignment & bounds & non-overlap on `mmap` and all sections.
    /// - Guardrail #3: header magic/endian/version/length, full `xxh3_128` verification, and
    ///   `rkyv::access` `bytecheck` on `NodesSoa`, `FwdCsr`, `RevCsr`, `Postings`.
    /// - Guardrail #4: monotonic, clamped CSR offsets + valid `EdgeKind` discriminants.
    /// - Guardrail #5: `Yoke<CgView<'static>, Arc<Mmap>>` lifetime binding.
    pub fn open(path: &Path) -> Result<Self> {
        let file = File::open(path)?;
        // SAFETY: Guardrail #1 — strictly read-only mapping of an immutable, atomically-renamed
        // snapshot file; writers never mutate or truncate published `.cg` files in place.
        let mmap = unsafe { Mmap::map(&file)? };
        Self::from_mmap(Arc::new(mmap))
    }

    /// O(1) hot-path read-only open enforcing all 5 UB Guardrails (read-only `Mmap::map`,
    /// 64-byte alignment & section bounds, header magic/endian/version/length, O(1) `rkyv`
    /// `bytecheck` & length validation, `yoke` lifetime binding) WITHOUT eager full-file
    /// `xxh3_128`, full-table UTF-8 re-scan, or eager RoaringBitmap deserialization.
    ///
    /// Full `xxh3_128` verification runs on write via [`Self::open`], on bounds anomalies, and
    /// under `pano check --health` (per Guardrail #3).
    pub fn open_fast(path: &Path) -> Result<Self> {
        let file = File::open(path)?;
        // SAFETY: Guardrail #1 — strictly read-only mapping of an immutable, atomically-renamed
        // snapshot file; writers never mutate or truncate published `.cg` files in place.
        let mmap = unsafe { Mmap::map(&file)? };
        Self::from_mmap_fast(Arc::new(mmap))
    }

    /// [`Self::open_fast`] with the checksum and the bitmaps that selectors read.
    ///
    /// The writer ran the full table scans of [`Self::open`] on the same bytes, so the checksum
    /// stands for them. It cannot go: a damaged lexicon makes the `fst` crate panic.
    pub fn open_for_queries(path: &Path) -> Result<Self> {
        let mut snapshot = Self::open_fast(path)?;
        let bytes: &[u8] = snapshot.yoke.backing_cart().as_ref();
        if xxh3_128(&bytes[HEADER_SIZE..]).to_le_bytes() != snapshot.header().xxh3_128 {
            return Err(StorageError::CorruptGraph("xxh3_128 payload checksum mismatch".to_string()));
        }
        let sections = parse_and_validate_sections(snapshot.header(), bytes)?;
        let (start, end) = sections
            .get(&SectionKind::Roaring)
            .copied()
            .ok_or_else(|| StorageError::CorruptGraph("missing ROARING section".to_string()))?;
        snapshot.bitmaps = Arc::new(decode_roaring_section(&bytes[start..end])?);
        Ok(snapshot)
    }

    /// Validate and construct a [`CgSnapshot`] in O(1) from an already-opened read-only `Arc<Mmap>`.
    pub fn from_mmap_fast(mmap: Arc<Mmap>) -> Result<Self> {
        let bytes: &[u8] = mmap.as_ref();

        // Guardrail #2a: mmap base alignment check.
        if (bytes.as_ptr() as usize) % SECTION_ALIGN != 0 {
            return Err(StorageError::CorruptGraph(
                "mmap base pointer is not 64-byte aligned".to_string(),
            ));
        }

        // Guardrail #3a: O(1) header magic, endian, version, file_len, and section bounds.
        let header = GraphHeader::from_le_bytes(bytes)?;
        validate_header(&header, bytes.len())?;
        let section_ranges = parse_and_validate_sections(&header, bytes)?;

        // Guardrail #5: Attach validated zero-copy view to `Arc<Mmap>` via `Yoke`.
        let yoke = Yoke::try_attach_to_cart(mmap, |cart: &Mmap| -> Result<CgView<'_>> {
            let slice: &[u8] = cart.as_ref();
            let sec = |kind: SectionKind| -> Result<&[u8]> {
                let (s, e) = section_ranges.get(&kind).copied().ok_or_else(|| {
                    StorageError::CorruptGraph(format!("missing required section {kind:?}"))
                })?;
                slice.get(s..e).ok_or_else(|| {
                    StorageError::CorruptGraph(format!("section {kind:?} out of bounds"))
                })
            };

            let strtab = sec(SectionKind::Strtab)?;
            let nodes_soa =
                rkyv::access::<ArchivedNodesSoa, rancor::Error>(sec(SectionKind::NodesSoa)?)
                    .map_err(|e| {
                        StorageError::CorruptGraph(format!("rkyv bytecheck NodesSoa failed: {e}"))
                    })?;
            let fwd_csr = rkyv::access::<ArchivedCsrSection, rancor::Error>(sec(
                SectionKind::FwdCsr,
            )?)
            .map_err(|e| {
                StorageError::CorruptGraph(format!("rkyv bytecheck FwdCsr failed: {e}"))
            })?;
            let rev_csr = rkyv::access::<ArchivedCsrSection, rancor::Error>(sec(
                SectionKind::RevCsr,
            )?)
            .map_err(|e| {
                StorageError::CorruptGraph(format!("rkyv bytecheck RevCsr failed: {e}"))
            })?;
            let postings = rkyv::access::<ArchivedPostingsSection, rancor::Error>(sec(
                SectionKind::PostingsU32,
            )?)
            .map_err(|e| {
                StorageError::CorruptGraph(format!("rkyv bytecheck Postings failed: {e}"))
            })?;

            // O(1) structural column count checks (per-access UTF-8 and CSR bounds remain clamped).
            let n = header.node_count as usize;
            if nodes_soa.nid.len() != n
                || nodes_soa.file_id.len() != n
                || nodes_soa.pkg_id.len() != n
                || nodes_soa.kind.len() != n
                || nodes_soa.lang.len() != n
                || nodes_soa.flags.len() != n
                || nodes_soa.arity.len() != n
                || nodes_soa.start_line.len() != n
                || nodes_soa.end_line.len() != n
                || nodes_soa.name_off.len() != n
                || nodes_soa.name_len.len() != n
                || nodes_soa.qname_off.len() != n
                || nodes_soa.qname_len.len() != n
            {
                return Err(StorageError::CorruptGraph(
                    "NodesSoa column lengths do not match header.node_count".to_string(),
                ));
            }
            if fwd_csr.row_ptr.len() != n + 1 || rev_csr.row_ptr.len() != n + 1 {
                return Err(StorageError::CorruptGraph(
                    "CSR row_ptr length does not match header.node_count + 1".to_string(),
                ));
            }

            let fst_exact_bytes = sec(SectionKind::FstExact)?;
            let fst_segments_bytes = sec(SectionKind::FstSegments)?;
            let fst_rev_paths_bytes = sec(SectionKind::FstRevPaths)?;
            let fst_contracts_bytes = sec(SectionKind::FstContracts)?;

            Ok(CgView {
                header,
                strtab,
                nodes_soa,
                fwd_csr,
                rev_csr,
                postings,
                fst_exact_bytes,
                fst_segments_bytes,
                fst_rev_paths_bytes,
                fst_contracts_bytes,
            })
        })?;

        Ok(Self {
            yoke: Arc::new(yoke),
            bitmaps: Arc::new(HashMap::new()),
        })
    }

    /// Validate and construct a [`CgSnapshot`] from an already-opened read-only `Arc<Mmap>`.
    pub fn from_mmap(mmap: Arc<Mmap>) -> Result<Self> {
        let bytes: &[u8] = mmap.as_ref();

        // Guardrail #2a: mmap base alignment check.
        if (bytes.as_ptr() as usize) % SECTION_ALIGN != 0 {
            return Err(StorageError::CorruptGraph(
                "mmap base pointer is not 64-byte aligned".to_string(),
            ));
        }

        // Guardrail #3a: header length, magic, endian, version, file_len, and xxh3_128 check.
        let header = GraphHeader::from_le_bytes(bytes)?;
        validate_header(&header, bytes.len())?;

        let actual_hash = xxh3_128(&bytes[HEADER_SIZE..]).to_le_bytes();
        if actual_hash != header.xxh3_128 {
            return Err(StorageError::CorruptGraph(
                "xxh3_128 payload checksum mismatch".to_string(),
            ));
        }

        // Parse & validate section descriptors (Guardrail #2b).
        let section_ranges = parse_and_validate_sections(&header, bytes)?;
        let roaring_range = section_ranges
            .get(&SectionKind::Roaring)
            .copied()
            .ok_or_else(|| StorageError::CorruptGraph("missing ROARING section".to_string()))?;
        let bitmaps = decode_roaring_section(&bytes[roaring_range.0..roaring_range.1])?;

        // Guardrail #5: Attach validated zero-copy view to `Arc<Mmap>` via `Yoke`.
        let yoke = Yoke::try_attach_to_cart(mmap, |cart: &Mmap| -> Result<CgView<'_>> {
            let slice: &[u8] = cart.as_ref();
            let sec = |kind: SectionKind| -> Result<&[u8]> {
                let (s, e) = section_ranges.get(&kind).copied().ok_or_else(|| {
                    StorageError::CorruptGraph(format!("missing required section {kind:?}"))
                })?;
                slice.get(s..e).ok_or_else(|| {
                    StorageError::CorruptGraph(format!("section {kind:?} out of bounds"))
                })
            };

            let strtab = sec(SectionKind::Strtab)?;
            let nodes_soa =
                rkyv::access::<ArchivedNodesSoa, rancor::Error>(sec(SectionKind::NodesSoa)?)
                    .map_err(|e| {
                        StorageError::CorruptGraph(format!("rkyv bytecheck NodesSoa failed: {e}"))
                    })?;
            let fwd_csr = rkyv::access::<ArchivedCsrSection, rancor::Error>(sec(
                SectionKind::FwdCsr,
            )?)
            .map_err(|e| {
                StorageError::CorruptGraph(format!("rkyv bytecheck FwdCsr failed: {e}"))
            })?;
            let rev_csr = rkyv::access::<ArchivedCsrSection, rancor::Error>(sec(
                SectionKind::RevCsr,
            )?)
            .map_err(|e| {
                StorageError::CorruptGraph(format!("rkyv bytecheck RevCsr failed: {e}"))
            })?;
            let postings = rkyv::access::<ArchivedPostingsSection, rancor::Error>(sec(
                SectionKind::PostingsU32,
            )?)
            .map_err(|e| {
                StorageError::CorruptGraph(format!("rkyv bytecheck Postings failed: {e}"))
            })?;

            // Validate NodesSoa structural invariants & STRTAB UTF-8 bounds.
            validate_nodes_soa(nodes_soa, strtab, header.node_count as usize)?;

            // Guardrail #4: Validate monotonic clamped CSR slices & valid EdgeKinds on open.
            validate_csr_section(fwd_csr, header.node_count as usize, header.format_ver, "FWD_CSR")?;
            validate_csr_section(rev_csr, header.node_count as usize, header.format_ver, "REV_CSR")?;

            // Validate all 4 BurntSushi FST lexicons on open.
            let fst_exact_bytes = sec(SectionKind::FstExact)?;
            let fst_segments_bytes = sec(SectionKind::FstSegments)?;
            let fst_rev_paths_bytes = sec(SectionKind::FstRevPaths)?;
            let fst_contracts_bytes = sec(SectionKind::FstContracts)?;

            Map::new(fst_exact_bytes).map_err(|e| {
                StorageError::CorruptGraph(format!("corrupt FST_EXACT: {e}"))
            })?;
            Map::new(fst_segments_bytes).map_err(|e| {
                StorageError::CorruptGraph(format!("corrupt FST_SEGMENTS: {e}"))
            })?;
            Map::new(fst_rev_paths_bytes).map_err(|e| {
                StorageError::CorruptGraph(format!("corrupt FST_REV_PATHS: {e}"))
            })?;
            Map::new(fst_contracts_bytes).map_err(|e| {
                StorageError::CorruptGraph(format!("corrupt FST_CONTRACTS: {e}"))
            })?;

            Ok(CgView {
                header,
                strtab,
                nodes_soa,
                fwd_csr,
                rev_csr,
                postings,
                fst_exact_bytes,
                fst_segments_bytes,
                fst_rev_paths_bytes,
                fst_contracts_bytes,
            })
        })?;

        Ok(Self {
            yoke: Arc::new(yoke),
            bitmaps: Arc::new(bitmaps),
        })
    }

    /// Return the parsed 192-byte [`GraphHeader`].
    #[must_use]
    pub fn header(&self) -> &GraphHeader {
        &self.yoke.get().header
    }

    /// Number of dense nodes in this snapshot.
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.yoke.get().nodes_soa.nid.len()
    }

    /// Total number of directed edges in this snapshot.
    #[must_use]
    pub fn edge_count(&self) -> usize {
        self.yoke.get().fwd_csr.col_peer.len()
    }

    /// Resolve a `NodeId` to its dense slot index via O(log N) binary search on `NODES_SOA.nid`.
    #[must_use]
    pub fn dense_index(&self, nid: NodeId) -> Option<usize> {
        let nids = self.yoke.get().nodes_soa.nid.as_slice();
        nids.binary_search_by_key(&nid.raw(), |v| v.to_native()).ok()
    }

    /// Check if `nid` exists in this snapshot.
    #[must_use]
    pub fn contains_node(&self, nid: NodeId) -> bool {
        self.dense_index(nid).is_some()
    }

    /// Retrieve a [`NodeRecord`] by `NodeId` in O(log N).
    #[must_use]
    pub fn get_node(&self, nid: NodeId) -> Option<NodeRecord> {
        let idx = self.dense_index(nid)?;
        self.get_node_by_index(idx)
    }

    /// Retrieve a [`NodeRecord`] by dense index `0..node_count()`.
    #[must_use]
    pub fn get_node_by_index(&self, idx: usize) -> Option<NodeRecord> {
        let view = self.yoke.get();
        let soa = view.nodes_soa;
        let raw_nid = soa.nid.get(idx)?.to_native();
        let file_id = FileId(soa.file_id.get(idx)?.to_native());
        let pkg_id = PackageId(soa.pkg_id.get(idx)?.to_native());
        let kind = NodeKind::from_u8(*soa.kind.get(idx)?)?;
        let lang = *soa.lang.get(idx)?;
        let flags = soa.flags.get(idx)?.to_native();
        let arity = *soa.arity.get(idx)?;
        let start_line = soa.start_line.get(idx)?.to_native();
        let end_line = soa.end_line.get(idx)?.to_native();
        let name_off = soa.name_off.get(idx)?.to_native() as usize;
        let name_len = usize::from(soa.name_len.get(idx)?.to_native());
        let qname_off = soa.qname_off.get(idx)?.to_native() as usize;
        let qname_len = usize::from(soa.qname_len.get(idx)?.to_native());

        let name = std::str::from_utf8(view.strtab.get(name_off..name_off + name_len)?)
            .ok()?
            .to_string();
        let qualified_name =
            std::str::from_utf8(view.strtab.get(qname_off..qname_off + qname_len)?)
                .ok()?
                .to_string();

        Some(NodeRecord {
            nid: NodeId(raw_nid),
            file_id,
            pkg_id,
            kind,
            lang,
            flags,
            arity,
            start_line,
            end_line,
            name,
            qualified_name,
        })
    }

    /// Iterate all `NodeId`s stored in this snapshot in ascending order.
    pub fn all_node_ids(&self) -> Vec<NodeId> {
        self.yoke
            .get()
            .nodes_soa
            .nid
            .as_slice()
            .iter()
            .map(|v| NodeId(v.to_native()))
            .collect()
    }

    /// Return the distinct set of `FileId`s present in this snapshot.
    #[must_use]
    pub fn all_file_ids(&self) -> std::collections::HashSet<FileId> {
        self.yoke
            .get()
            .nodes_soa
            .file_id
            .as_slice()
            .iter()
            .map(|v| FileId(v.to_native()))
            .collect()
    }

    /// Zero-string-allocation scan returning every `NodeId` whose `file_id` matches `pred`.
    #[must_use]
    pub fn nids_matching_files<F: Fn(FileId) -> bool>(&self, pred: F) -> Vec<NodeId> {
        let soa = self.yoke.get().nodes_soa;
        let nids = soa.nid.as_slice();
        let fids = soa.file_id.as_slice();
        let mut out = Vec::new();
        for (nid, fid) in nids.iter().zip(fids.iter()) {
            if pred(FileId(fid.to_native())) {
                out.push(NodeId(nid.to_native()));
            }
        }
        out
    }

    /// Scan `file_id` column with zero string allocations and materialize [`NodeRecord`]s ONLY
    /// for nodes whose `file_id` matches `pred`.
    #[must_use]
    pub fn node_records_matching_files<F: Fn(FileId) -> bool>(&self, pred: F) -> Vec<NodeRecord> {
        let fids = self.yoke.get().nodes_soa.file_id.as_slice();
        let mut out = Vec::new();
        for (idx, fid) in fids.iter().enumerate() {
            if pred(FileId(fid.to_native()))
                && let Some(rec) = self.get_node_by_index(idx)
            {
                out.push(rec);
            }
        }
        out
    }

    /// Forward outgoing neighbors of `src` (clamped, bounds-checked CSR read).
    #[must_use]
    pub fn forward_neighbors(&self, src: NodeId) -> Vec<AdjacentEdge> {
        let Some(idx) = self.dense_index(src) else {
            return Vec::new();
        };
        read_csr_row(self.yoke.get().fwd_csr, idx, self.header().format_ver)
    }

    /// Reverse incoming callers of `dst` (clamped, bounds-checked CSR read).
    #[must_use]
    pub fn reverse_neighbors(&self, dst: NodeId) -> Vec<AdjacentEdge> {
        let Some(idx) = self.dense_index(dst) else {
            return Vec::new();
        };
        read_csr_row(self.yoke.get().rev_csr, idx, self.header().format_ver)
    }

    /// Lookup a precomputed `RoaringBitmap` by `(tag, key)`.
    #[must_use]
    pub fn bitmap(&self, tag: BitmapTag, key: u32) -> Option<&RoaringBitmap> {
        self.bitmaps.get(&(tag, key))
    }

    /// Lookup exact symbol name (case-insensitive) via `FST_EXACT` + `POSTINGS_U32`.
    #[must_use]
    pub fn lookup_exact(&self, name: &str) -> Vec<NodeId> {
        let view = self.yoke.get();
        let Ok(map) = Map::new(view.fst_exact_bytes) else {
            return Vec::new();
        };
        let key = name.to_ascii_lowercase();
        let Some(packed) = map.get(key.as_bytes()) else {
            return Vec::new();
        };
        decode_postings(view.postings, packed)
    }

    /// True if any live symbol in `FST_EXACT` contains `wanted_folded` (lowercase ASCII
    /// alphanumerics only) after folding out separators, streaming zero-alloc over the mmap FST.
    #[must_use]
    pub fn any_exact_name_folded_contains<F: Fn(NodeId) -> bool>(
        &self,
        wanted_folded: &str,
        is_live: F,
    ) -> bool {
        if wanted_folded.is_empty() {
            return false;
        }
        let view = self.yoke.get();
        let Ok(map) = Map::new(view.fst_exact_bytes) else {
            return false;
        };
        let mut folded = String::with_capacity(64);
        let mut stream = map.stream();
        while let Some((k, packed)) = stream.next() {
            folded.clear();
            for &b in k {
                if b.is_ascii_alphanumeric() {
                    folded.push(char::from(b.to_ascii_lowercase()));
                }
            }
            if folded.contains(wanted_folded)
                && decode_postings(view.postings, packed)
                    .into_iter()
                    .any(&is_live)
            {
                return true;
            }
        }
        false
    }

    /// Lookup identifier segment token (case-insensitive) via `FST_SEGMENTS` + `POSTINGS_U32`.
    #[must_use]
    pub fn lookup_segment(&self, segment: &str) -> Vec<NodeId> {
        let view = self.yoke.get();
        let Ok(map) = Map::new(view.fst_segments_bytes) else {
            return Vec::new();
        };
        let key = segment.to_ascii_lowercase();
        let Some(packed) = map.get(key.as_bytes()) else {
            return Vec::new();
        };
        decode_postings(view.postings, packed)
    }

    /// Lookup contract postings by exact contract key via `FST_CONTRACTS` + `POSTINGS_U32`.
    #[must_use]
    pub fn lookup_contract(&self, contract_key: &str) -> Vec<NodeId> {
        let view = self.yoke.get();
        let Ok(map) = Map::new(view.fst_contracts_bytes) else {
            return Vec::new();
        };
        let Some(packed) = map.get(contract_key.as_bytes()) else {
            return Vec::new();
        };
        decode_postings(view.postings, packed)
    }

    /// Lookup all `FileId`s whose POSIX path ends with `suffix` in O(|suffix| + matches) via `FST_REV_PATHS`.
    #[must_use]
    pub fn lookup_path_suffix(&self, suffix: &str) -> Vec<FileId> {
        let view = self.yoke.get();
        let Ok(map) = Map::new(view.fst_rev_paths_bytes) else {
            return Vec::new();
        };
        let rev_prefix: Vec<u8> = suffix.as_bytes().iter().rev().copied().collect();
        let mut out = Vec::new();
        let mut stream = map.range().ge(&rev_prefix).into_stream();
        while let Some((k, v)) = stream.next() {
            if !k.starts_with(&rev_prefix) {
                break;
            }
            if let Ok(fid) = u32::try_from(v) {
                out.push(FileId(fid));
            }
        }
        out
    }

    /// Verify every path stored inside `FST_REV_PATHS` obeys the `E302` repo-relative POSIX invariant.
    pub fn validate_portable_paths(&self) -> Result<()> {
        let view = self.yoke.get();
        let map = Map::new(view.fst_rev_paths_bytes)?;
        let mut stream = map.stream();
        while let Some((rev_key, _)) = stream.next() {
            let fwd: Vec<u8> = rev_key.iter().rev().copied().collect();
            let path = std::str::from_utf8(&fwd).map_err(|e| {
                StorageError::CorruptGraph(format!("non-UTF8 path in FST_REV_PATHS: {e}"))
            })?;
            validate_repo_rel_path(path)?;
        }
        Ok(())
    }
}

/// Write `bytes` atomically via sibling `.tmp` + `sync_all()` + `rename` (Guardrail #1).
pub(crate) fn atomic_write_bytes(dest: &Path, bytes: &[u8]) -> Result<()> {
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let pid = std::process::id();
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{seq}"));

    {
        let file = File::create(&tmp_path)?;
        let mut writer = BufWriter::new(file);
        writer.write_all(bytes)?;
        writer.flush()?;
        writer.into_inner().map_err(|e| e.into_error())?.sync_all()?;
    }

    fs::rename(&tmp_path, dest)?;
    Ok(())
}

/// Atomic temp-file write + `sync_data()` + `rename()` for small JSON manifests written
/// immediately after an already-`sync_all()`'d `.cg` artifact (avoids a double `F_FULLFSYNC`
/// stall on macOS APFS while preserving atomic POSIX replacement).
pub(crate) fn atomic_write_manifest_bytes(dest: &Path, bytes: &[u8]) -> Result<()> {
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let pid = std::process::id();
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("manifest");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{seq}"));

    {
        let file = File::create(&tmp_path)?;
        let mut writer = BufWriter::new(file);
        writer.write_all(bytes)?;
        writer.flush()?;
        writer
            .into_inner()
            .map_err(|e| e.into_error())?
            .sync_data()?;
    }

    fs::rename(&tmp_path, dest)?;
    Ok(())
}

fn align_up(val: usize, align: usize) -> usize {
    let rem = val % align;
    if rem == 0 { val } else { val + (align - rem) }
}

fn validate_header(header: &GraphHeader, actual_file_len: usize) -> Result<()> {
    if header.magic != GRAPH_MAGIC {
        return Err(StorageError::CorruptGraph(format!(
            "invalid graph magic: expected {:?}, found {:?}",
            GRAPH_MAGIC, header.magic
        )));
    }
    if header.endian_marker != ENDIAN_MARKER {
        return Err(StorageError::CorruptGraph(format!(
            "wrong endian marker: {:#06x}",
            header.endian_marker
        )));
    }
    if u32::from(header.format_ver) > CURRENT_CG_FORMAT_VER {
        let req = SemVer::unpack_u32(header.min_reader_ver);
        return Err(StorageError::UnsupportedNewerIndex {
            required_min_ver: req.to_string(),
            current_ver: env!("CARGO_PKG_VERSION").to_string(),
            upgrade_cmd: UPGRADE_COMMAND.to_string(),
        });
    }
    if header.format_ver == 0 || u32::from(header.format_ver) > CURRENT_CG_FORMAT_VER {
        return Err(StorageError::CorruptGraph(format!(
            "unsupported cg format_ver: {}",
            header.format_ver
        )));
    }
    let current_ver = SemVer::parse(env!("CARGO_PKG_VERSION"))?;
    let required_ver = SemVer::unpack_u32(header.min_reader_ver);
    if required_ver > current_ver {
        return Err(StorageError::UnsupportedNewerIndex {
            required_min_ver: required_ver.to_string(),
            current_ver: current_ver.to_string(),
            upgrade_cmd: UPGRADE_COMMAND.to_string(),
        });
    }
    if header.file_len != actual_file_len as u64 {
        return Err(StorageError::CorruptGraph(format!(
            "file length mismatch: header says {}, mmap is {}",
            header.file_len, actual_file_len
        )));
    }
    if header.section_table_off != HEADER_SIZE as u64 {
        return Err(StorageError::CorruptGraph(format!(
            "invalid section_table_off: {} (expected {HEADER_SIZE})",
            header.section_table_off
        )));
    }
    if header.section_count == 0 || header.section_count > 64 {
        return Err(StorageError::CorruptGraph(format!(
            "invalid section_count: {}",
            header.section_count
        )));
    }
    Ok(())
}

fn parse_and_validate_sections(
    header: &GraphHeader,
    bytes: &[u8],
) -> Result<HashMap<SectionKind, (usize, usize)>> {
    let count = header.section_count as usize;
    let table_len = count
        .checked_mul(SectionDescriptor::BYTE_LEN)
        .ok_or_else(|| StorageError::CorruptGraph("section table size overflow".to_string()))?;
    let table_end = HEADER_SIZE
        .checked_add(table_len)
        .ok_or_else(|| StorageError::CorruptGraph("section table end overflow".to_string()))?;
    if table_end > bytes.len() {
        return Err(StorageError::CorruptGraph(
            "section table extends past EOF".to_string(),
        ));
    }

    let mut map = HashMap::with_capacity(count);
    let mut intervals: Vec<(usize, usize)> = Vec::with_capacity(count);

    for i in 0..count {
        let desc_off = HEADER_SIZE + i * SectionDescriptor::BYTE_LEN;
        let desc = SectionDescriptor::from_le_bytes(&bytes[desc_off..desc_off + SectionDescriptor::BYTE_LEN])?;
        let kind = SectionKind::from_u32(desc.kind).ok_or_else(|| {
            StorageError::CorruptGraph(format!("unknown section kind: {}", desc.kind))
        })?;

        // Guardrail #2: 64-byte alignment + bounds check.
        if desc.offset % (SECTION_ALIGN as u64) != 0 {
            return Err(StorageError::CorruptGraph(format!(
                "section {kind:?} offset {} is not 64-byte aligned",
                desc.offset
            )));
        }
        let start = usize::try_from(desc.offset)
            .map_err(|_| StorageError::CorruptGraph("section offset overflow".to_string()))?;
        let len = usize::try_from(desc.len)
            .map_err(|_| StorageError::CorruptGraph("section len overflow".to_string()))?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| StorageError::CorruptGraph("section end overflow".to_string()))?;

        if start < table_end || end > bytes.len() {
            return Err(StorageError::CorruptGraph(format!(
                "section {kind:?} range [{start}..{end}) out of valid payload bounds [{table_end}..{})",
                bytes.len()
            )));
        }
        if map.insert(kind, (start, end)).is_some() {
            return Err(StorageError::CorruptGraph(format!(
                "duplicate section {kind:?}"
            )));
        }
        intervals.push((start, end));
    }

    // Verify no overlapping section payloads.
    intervals.sort_by_key(|&(s, _)| s);
    for pair in intervals.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(StorageError::CorruptGraph(
                "overlapping section ranges in graph.cg".to_string(),
            ));
        }
    }

    Ok(map)
}

fn validate_nodes_soa(soa: &ArchivedNodesSoa, strtab: &[u8], expected_n: usize) -> Result<()> {
    let lens = [
        soa.nid.len(),
        soa.file_id.len(),
        soa.pkg_id.len(),
        soa.kind.len(),
        soa.lang.len(),
        soa.flags.len(),
        soa.arity.len(),
        soa.start_line.len(),
        soa.end_line.len(),
        soa.name_off.len(),
        soa.name_len.len(),
        soa.qname_off.len(),
        soa.qname_len.len(),
    ];
    if lens.iter().any(|&l| l != expected_n) {
        return Err(StorageError::CorruptGraph(format!(
            "NODES_SOA column length mismatch vs header node_count={expected_n}"
        )));
    }

    let mut prev_nid: Option<u32> = None;
    for i in 0..expected_n {
        let nid = soa.nid[i].to_native();
        if let Some(prev) = prev_nid
            && nid <= prev
        {
            return Err(StorageError::CorruptGraph(
                "NODES_SOA nid column is not strictly ascending".to_string(),
            ));
        }
        prev_nid = Some(nid);

        if NodeKind::from_u8(soa.kind[i]).is_none() {
            return Err(StorageError::CorruptGraph(format!(
                "invalid NodeKind discriminant {} at row {i}",
                soa.kind[i]
            )));
        }

        let n_off = soa.name_off[i].to_native() as usize;
        let n_len = usize::from(soa.name_len[i].to_native());
        let n_end = n_off
            .checked_add(n_len)
            .ok_or_else(|| StorageError::CorruptGraph("name_off overflow".to_string()))?;
        let name_slice = strtab
            .get(n_off..n_end)
            .ok_or_else(|| StorageError::CorruptGraph("name slice out of STRTAB bounds".to_string()))?;
        std::str::from_utf8(name_slice)
            .map_err(|_| StorageError::CorruptGraph("invalid UTF-8 in STRTAB name".to_string()))?;

        let q_off = soa.qname_off[i].to_native() as usize;
        let q_len = usize::from(soa.qname_len[i].to_native());
        let q_end = q_off
            .checked_add(q_len)
            .ok_or_else(|| StorageError::CorruptGraph("qname_off overflow".to_string()))?;
        let q_slice = strtab
            .get(q_off..q_end)
            .ok_or_else(|| StorageError::CorruptGraph("qname slice out of STRTAB bounds".to_string()))?;
        std::str::from_utf8(q_slice)
            .map_err(|_| StorageError::CorruptGraph("invalid UTF-8 in STRTAB qname".to_string()))?;
    }

    Ok(())
}

fn validate_csr_section(
    csr: &ArchivedCsrSection,
    node_count: usize,
    format_ver: u16,
    label: &str,
) -> Result<()> {
    let expected_ptrs = node_count
        .checked_add(1)
        .ok_or_else(|| StorageError::CorruptGraph(format!("{label}: node_count overflow")))?;
    if csr.row_ptr.len() != expected_ptrs {
        return Err(StorageError::CorruptGraph(format!(
            "{label}: row_ptr len {} != node_count + 1 ({expected_ptrs})",
            csr.row_ptr.len()
        )));
    }
    let edge_len = csr.col_peer.len();
    if csr.callsite_line.len() != edge_len || csr.kind_flags.len() != edge_len {
        return Err(StorageError::CorruptGraph(format!(
            "{label}: edge array length mismatch"
        )));
    }

    let mut prev = 0usize;
    for (i, ptr) in csr.row_ptr.as_slice().iter().enumerate() {
        let cur = ptr.to_native() as usize;
        if i == 0 && cur != 0 {
            return Err(StorageError::CorruptGraph(format!(
                "{label}: row_ptr[0] must be 0, found {cur}"
            )));
        }
        if cur < prev || cur > edge_len {
            return Err(StorageError::CorruptGraph(format!(
                "{label}: non-monotonic or out-of-range row_ptr[{i}]={cur} (prev={prev}, edges={edge_len})"
            )));
        }
        prev = cur;
    }

    for (i, kf) in csr.kind_flags.as_slice().iter().enumerate() {
        if unpack_kind_flags_for_ver(kf.to_native(), format_ver).is_none() {
            return Err(StorageError::CorruptGraph(format!(
                "{label}: invalid EdgeKind in kind_flags[{i}]={:#06x}",
                kf.to_native()
            )));
        }
    }

    Ok(())
}

fn read_csr_row(csr: &ArchivedCsrSection, idx: usize, format_ver: u16) -> Vec<AdjacentEdge> {
    let Some(start) = csr.row_ptr.get(idx).map(|v| v.to_native() as usize) else {
        return Vec::new();
    };
    let Some(end) = csr.row_ptr.get(idx + 1).map(|v| v.to_native() as usize) else {
        return Vec::new();
    };
    if start > end || end > csr.col_peer.len() {
        return Vec::new();
    }
    let Some(peers) = csr.col_peer.as_slice().get(start..end) else {
        return Vec::new();
    };
    let Some(lines) = csr.callsite_line.as_slice().get(start..end) else {
        return Vec::new();
    };
    let Some(kfs) = csr.kind_flags.as_slice().get(start..end) else {
        return Vec::new();
    };

    let mut out = Vec::with_capacity(end - start);
    for i in 0..peers.len() {
        if let Some((kind, flags)) = unpack_kind_flags_for_ver(kfs[i].to_native(), format_ver) {
            let (callsite_line, confidence) =
                unpack_line_conf_for_ver(lines[i].to_native(), flags, format_ver);
            out.push(AdjacentEdge {
                peer: NodeId(peers[i].to_native()),
                kind,
                flags,
                callsite_line,
                confidence,
            });
        }
    }
    out
}

fn build_csr_section(adj: &[Vec<AdjacentEdge>]) -> CsrSection {
    let mut row_ptr = Vec::with_capacity(adj.len() + 1);
    let total_edges: usize = adj.iter().map(Vec::len).sum();
    let mut col_peer = Vec::with_capacity(total_edges);
    let mut callsite_line = Vec::with_capacity(total_edges);
    let mut kind_flags = Vec::with_capacity(total_edges);

    row_ptr.push(0u32);
    for list in adj {
        for e in list {
            col_peer.push(e.peer.raw());
            callsite_line.push(pack_line_conf(e.callsite_line, e.confidence));
            kind_flags.push(pack_kind_flags(e.kind, e.flags));
        }
        row_ptr.push(col_peer.len() as u32);
    }

    CsrSection {
        row_ptr,
        col_peer,
        callsite_line,
        kind_flags,
    }
}

fn build_posting_fst(
    entries: &BTreeMap<String, BTreeSet<u32>>,
    postings: &mut Vec<u32>,
) -> Result<Vec<u8>> {
    let mut builder = MapBuilder::memory();
    for (key, nids) in entries {
        let off = postings.len() as u64;
        let count = nids.len() as u64;
        if count > 0x00FF_FFFF {
            return Err(StorageError::CorruptGraph(
                "posting list exceeds 24-bit count limit".to_string(),
            ));
        }
        postings.extend(nids.iter().copied());
        let packed = (off << 24) | count;
        builder.insert(key.as_bytes(), packed)?;
    }
    Ok(builder.into_inner()?)
}

fn decode_postings(postings: &ArchivedPostingsSection, packed: u64) -> Vec<NodeId> {
    let off = (packed >> 24) as usize;
    let count = (packed & 0x00FF_FFFF) as usize;
    let Some(end) = off.checked_add(count) else {
        return Vec::new();
    };
    let Some(slice) = postings.items.as_slice().get(off..end) else {
        return Vec::new();
    };
    slice.iter().map(|v| NodeId(v.to_native())).collect()
}

fn encode_roaring_section(bitmaps: &BTreeMap<(BitmapTag, u32), RoaringBitmap>) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(&(bitmaps.len() as u32).to_le_bytes());
    for (&(tag, key), bm) in bitmaps {
        let mut encoded = Vec::new();
        bm.serialize_into(&mut encoded)?;
        out.push(tag as u8);
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&key.to_le_bytes());
        out.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
        out.extend_from_slice(&encoded);
    }
    Ok(out)
}

fn decode_roaring_section(bytes: &[u8]) -> Result<HashMap<(BitmapTag, u32), RoaringBitmap>> {
    if bytes.len() < 4 {
        return Err(StorageError::CorruptGraph(
            "truncated ROARING section header".to_string(),
        ));
    }
    let count = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    let max_possible = (bytes.len() - 4) / 12;
    if count > max_possible {
        return Err(StorageError::CorruptGraph(format!(
            "ROARING entry count {count} exceeds section bounds (max {max_possible})"
        )));
    }
    let mut pos = 4usize;
    let mut map = HashMap::with_capacity(count);

    for _ in 0..count {
        if pos + 12 > bytes.len() {
            return Err(StorageError::CorruptGraph(
                "truncated ROARING entry header".to_string(),
            ));
        }
        let tag = BitmapTag::from_u8(bytes[pos]).ok_or_else(|| {
            StorageError::CorruptGraph(format!("unknown BitmapTag {}", bytes[pos]))
        })?;
        let key = u32::from_le_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]);
        let len = u32::from_le_bytes([
            bytes[pos + 8],
            bytes[pos + 9],
            bytes[pos + 10],
            bytes[pos + 11],
        ]) as usize;
        pos += 12;

        let end = pos
            .checked_add(len)
            .ok_or_else(|| StorageError::CorruptGraph("ROARING entry overflow".to_string()))?;
        let slice = bytes
            .get(pos..end)
            .ok_or_else(|| StorageError::CorruptGraph("truncated ROARING payload".to_string()))?;
        let bm = RoaringBitmap::deserialize_from(Cursor::new(slice)).map_err(|e| {
            StorageError::CorruptGraph(format!("corrupt RoaringBitmap payload: {e}"))
        })?;
        map.insert((tag, key), bm);
        pos = end;
    }

    if pos != bytes.len() {
        return Err(StorageError::CorruptGraph(
            "trailing garbage in ROARING section".to_string(),
        ));
    }
    Ok(map)
}

/// Split camelCase / PascalCase / snake_case / module-delimited symbol names into lowercase segments.
pub fn split_identifier_segments(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = input.chars().collect();

    for (i, &ch) in chars.iter().enumerate() {
        if !ch.is_alphanumeric() {
            if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
            continue;
        }
        let prev_lower = i > 0 && chars[i - 1].is_lowercase();
        let next_lower = i + 1 < chars.len() && chars[i + 1].is_lowercase();
        if ch.is_uppercase() && !current.is_empty() && (prev_lower || next_lower) {
            out.push(std::mem::take(&mut current));
        }
        current.push(ch.to_ascii_lowercase());
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}
