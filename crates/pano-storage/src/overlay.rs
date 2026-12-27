//! Incremental `delta.cg`, Bit-31 worktree `overlay.cg`, and exact associative
//! effective-adjacency algebra (`E_eff`) over stacked graph layers.
//!
//! Given immutable base `B`, optional `delta` `(T_1, R_1, V_1, E_1)`, and optional
//! worktree `overlay` `(T_2, R_2, V_2, E_2)`:
//! - Forward neighbors of `u`:
//!   `(u ∉ T ∧ u ∉ R ? { e ∈ E_base_fwd(u) | e.dst ∉ T } : ∅) ∪ { e ∈ E_delta_fwd(u) | e.dst ∉ T }`
//! - Reverse callers of `v`:
//!   `(v ∉ T ? { e ∈ E_base_rev(v) | e.src ∉ T ∧ e.src ∉ R } : ∅) ∪ { e ∈ E_delta_rev(v) | e.src ∉ T }`
//! - Associative 3-layer composition (`Base + MainDelta + WorktreeOverlay`):
//!   An edge `(u, v)` from layer `i` survives iff neither endpoint is tombstoned in layer `>= i`
//!   (respecting resurrection if a higher layer re-adds a node) and `u` is NOT in `R_j` for any
//!   strictly higher layer `j > i`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Cursor;
use std::path::Path;

use memmap2::Mmap;
use pano_core::{FileId, NodeId, NodeKind, PackageId};
use rkyv::{Archive, Deserialize, Serialize, rancor};
use roaring::RoaringBitmap;
use xxhash_rust::xxh3::xxh3_128;

use crate::cg_format::{
    AdjacentEdge, CgSnapshot, CsrEdgeInput, DELTA_MAGIC, FLAG_IS_DELTA, FLAG_IS_OVERLAY,
    NodeRecord, atomic_write_bytes, pack_kind_flags, pack_line_conf, unpack_kind_flags,
    unpack_line_conf,
};
use crate::{Result, StorageError};

const DELTA_HEADER_SIZE: usize = 64;

/// Primitive wire record for serializing `NodeRecord` inside `DeltaPayload`.
#[derive(Debug, Clone, Archive, Serialize, Deserialize)]
struct DeltaNodeWire {
    nid: u32,
    file_id: u32,
    pkg_id: u32,
    kind: u8,
    lang: u8,
    flags: u32,
    arity: u8,
    start_line: u32,
    end_line: u32,
    name: String,
    qualified_name: String,
}

/// Binary-serializable payload of a `DeltaGraph` (validated via `rkyv` `bytecheck`).
#[derive(Debug, Clone, Archive, Serialize, Deserialize)]
struct DeltaPayload {
    tombstones_roaring: Vec<u8>,
    replaced_sources_roaring: Vec<u8>,
    added_nodes: Vec<DeltaNodeWire>,
    /// Flat directed edge tuples `(src, dst, callsite_line, kind_flags)`.
    edges: Vec<(u32, u32, u32, u16)>,
}

/// Immutable incremental delta (`delta.cg`) or Bit-31 worktree overlay (`overlay.cg`).
#[derive(Debug, Clone)]
pub struct DeltaGraph {
    pub base_epoch: u64,
    pub base_nonce: u64,
    pub delta_seq: u32,
    pub is_overlay: bool,
    pub tombstone_nids: RoaringBitmap,
    pub replaced_source_nids: RoaringBitmap,
    pub added_nodes: BTreeMap<NodeId, NodeRecord>,
    pub fwd_edges: BTreeMap<NodeId, Vec<AdjacentEdge>>,
    pub rev_edges: BTreeMap<NodeId, Vec<AdjacentEdge>>,
}

/// Ergonomic builder for constructing a [`DeltaGraph`] (main delta or Bit-31 worktree overlay).
#[derive(Debug, Clone)]
pub struct DeltaGraphBuilder {
    base_epoch: u64,
    base_nonce: u64,
    delta_seq: u32,
    is_overlay: bool,
    tombstone_nids: RoaringBitmap,
    replaced_source_nids: RoaringBitmap,
    added_nodes: BTreeMap<NodeId, NodeRecord>,
    edges: BTreeSet<CsrEdgeInput>,
}

impl DeltaGraphBuilder {
    /// Start building a main-worktree `delta.cg` paired with `(base_epoch, base_nonce)`.
    #[must_use]
    pub fn new_delta(base_epoch: u64, base_nonce: u64, delta_seq: u32) -> Self {
        Self {
            base_epoch,
            base_nonce,
            delta_seq,
            is_overlay: false,
            tombstone_nids: RoaringBitmap::new(),
            replaced_source_nids: RoaringBitmap::new(),
            added_nodes: BTreeMap::new(),
            edges: BTreeSet::new(),
        }
    }

    /// Start building a linked-worktree `overlay.cg` (Bit-31 `NodeId` namespace) paired with
    /// `(base_epoch, base_nonce)`.
    #[must_use]
    pub fn new_overlay(base_epoch: u64, base_nonce: u64, delta_seq: u32) -> Self {
        Self {
            base_epoch,
            base_nonce,
            delta_seq,
            is_overlay: true,
            tombstone_nids: RoaringBitmap::new(),
            replaced_source_nids: RoaringBitmap::new(),
            added_nodes: BTreeMap::new(),
            edges: BTreeSet::new(),
        }
    }

    /// Record a deleted/retired `NodeId` in `tombstone_nids` (`T`).
    pub fn tombstone(&mut self, nid: NodeId) -> &mut Self {
        self.tombstone_nids.insert(nid.raw());
        self
    }

    /// Record a `NodeId` whose entire outgoing edge set is replaced in this layer (`R`).
    pub fn replace_source(&mut self, nid: NodeId) -> &mut Self {
        self.replaced_source_nids.insert(nid.raw());
        self
    }

    /// Add or update a node in this delta/overlay layer.
    pub fn add_node(&mut self, node: NodeRecord) -> &mut Self {
        self.added_nodes.insert(node.nid, node);
        self
    }

    /// Add a directed edge in this delta/overlay layer.
    pub fn add_edge(&mut self, edge: CsrEdgeInput) -> &mut Self {
        self.edges.insert(edge);
        self
    }

    /// Finalize into a [`DeltaGraph`] with sorted forward and reverse adjacency lists.
    #[must_use]
    pub fn build(self) -> DeltaGraph {
        let mut fwd_edges: BTreeMap<NodeId, Vec<AdjacentEdge>> = BTreeMap::new();
        let mut rev_edges: BTreeMap<NodeId, Vec<AdjacentEdge>> = BTreeMap::new();

        for e in self.edges {
            let conf = if e.confidence == 0 {
                e.flags.provenance().default_confidence_u8()
            } else {
                e.confidence.min(100)
            };
            fwd_edges.entry(e.src).or_default().push(AdjacentEdge {
                peer: e.dst,
                kind: e.kind,
                flags: e.flags,
                callsite_line: e.callsite_line,
                confidence: conf,
            });
            rev_edges.entry(e.dst).or_default().push(AdjacentEdge {
                peer: e.src,
                kind: e.kind,
                flags: e.flags,
                callsite_line: e.callsite_line,
                confidence: conf,
            });
        }
        for list in fwd_edges.values_mut() {
            list.sort();
        }
        for list in rev_edges.values_mut() {
            list.sort();
        }

        DeltaGraph {
            base_epoch: self.base_epoch,
            base_nonce: self.base_nonce,
            delta_seq: self.delta_seq,
            is_overlay: self.is_overlay,
            tombstone_nids: self.tombstone_nids,
            replaced_source_nids: self.replaced_source_nids,
            added_nodes: self.added_nodes,
            fwd_edges,
            rev_edges,
        }
    }
}

impl DeltaGraph {
    /// Serialize this delta/overlay into a checksummed binary byte buffer.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut tomb_buf = Vec::new();
        self.tombstone_nids.serialize_into(&mut tomb_buf)?;
        let mut repl_buf = Vec::new();
        self.replaced_source_nids.serialize_into(&mut repl_buf)?;

        let mut edges = Vec::new();
        for (&src, list) in &self.fwd_edges {
            for e in list {
                edges.push((
                    src.raw(),
                    e.peer.raw(),
                    pack_line_conf(e.callsite_line, e.confidence),
                    pack_kind_flags(e.kind, e.flags),
                ));
            }
        }

        let payload = DeltaPayload {
            tombstones_roaring: tomb_buf,
            replaced_sources_roaring: repl_buf,
            added_nodes: self
                .added_nodes
                .values()
                .map(|n| DeltaNodeWire {
                    nid: n.nid.raw(),
                    file_id: n.file_id.raw(),
                    pkg_id: n.pkg_id.raw(),
                    kind: n.kind as u8,
                    lang: n.lang,
                    flags: n.flags,
                    arity: n.arity,
                    start_line: n.start_line,
                    end_line: n.end_line,
                    name: n.name.clone(),
                    qualified_name: n.qualified_name.clone(),
                })
                .collect(),
            edges,
        };
        let payload_bytes = rkyv::to_bytes::<rancor::Error>(&payload)
            .map_err(|e| StorageError::CorruptGraph(format!("rkyv serialize DeltaPayload: {e}")))?;

        let total_len = DELTA_HEADER_SIZE + payload_bytes.len();
        let checksum = xxh3_128(payload_bytes.as_slice()).to_le_bytes();
        let mut flags = FLAG_IS_DELTA;
        if self.is_overlay {
            flags |= FLAG_IS_OVERLAY;
        }

        let mut out = vec![0u8; total_len];
        out[0..8].copy_from_slice(&DELTA_MAGIC);
        out[8..12].copy_from_slice(&flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.delta_seq.to_le_bytes());
        out[16..24].copy_from_slice(&self.base_epoch.to_le_bytes());
        out[24..32].copy_from_slice(&self.base_nonce.to_le_bytes());
        out[32..48].copy_from_slice(&checksum);
        out[48..56].copy_from_slice(&(total_len as u64).to_le_bytes());
        // bytes 56..64 reserved zero
        out[DELTA_HEADER_SIZE..].copy_from_slice(payload_bytes.as_slice());

        Ok(out)
    }

    /// Write atomically to `dest` (`BufWriter` -> `.tmp` -> `sync_all()` -> `rename`).
    pub fn write_atomic(&self, dest: &Path) -> Result<()> {
        let bytes = self.to_bytes()?;
        atomic_write_bytes(dest, &bytes)
    }

    /// Write already-serialized delta bytes atomically to `dest` (avoids serializing twice when
    /// callers already checked `bytes.len() <= MAX_DELTA_BYTES`).
    pub fn write_serialized_atomic(bytes: &[u8], dest: &Path) -> Result<()> {
        atomic_write_bytes(dest, bytes)
    }

    /// Load and validate a `delta.cg` or `overlay.cg` file strictly read-only via `Mmap::map`.
    pub fn open(path: &Path) -> Result<Self> {
        let file = File::open(path)?;
        // SAFETY: strictly read-only mapping of an immutable atomically-renamed delta file.
        let mmap = unsafe { Mmap::map(&file)? };
        Self::from_bytes(&mmap)
    }

    /// Validate and decode a `DeltaGraph` from raw bytes (enforcing magic, length, `xxh3_128`,
    /// `rkyv::access` `bytecheck`, and Roaring integrity).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < DELTA_HEADER_SIZE {
            return Err(StorageError::CorruptGraph(format!(
                "truncated delta header: {} < {DELTA_HEADER_SIZE}",
                bytes.len()
            )));
        }
        if bytes[0..8] != DELTA_MAGIC {
            return Err(StorageError::CorruptGraph(
                "invalid delta magic".to_string(),
            ));
        }
        let flags = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let delta_seq = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let base_epoch = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let base_nonce = u64::from_le_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]);
        let mut expected_hash = [0u8; 16];
        expected_hash.copy_from_slice(&bytes[32..48]);
        let declared_len = u64::from_le_bytes([
            bytes[48], bytes[49], bytes[50], bytes[51], bytes[52], bytes[53], bytes[54], bytes[55],
        ]);
        if declared_len != bytes.len() as u64 {
            return Err(StorageError::CorruptGraph(format!(
                "delta length mismatch: header {declared_len} vs actual {}",
                bytes.len()
            )));
        }

        let payload_slice = &bytes[DELTA_HEADER_SIZE..];
        let actual_hash = xxh3_128(payload_slice).to_le_bytes();
        if actual_hash != expected_hash {
            return Err(StorageError::CorruptGraph(
                "delta xxh3_128 checksum mismatch".to_string(),
            ));
        }

        // Copy into aligned buffer if needed for `rkyv::access` alignment (64B header guarantees
        // 64B alignment when mmap-backed, and we also safely handle unaligned byte slices).
        let mut aligned = rkyv::util::AlignedVec::<16>::with_capacity(payload_slice.len());
        aligned.extend_from_slice(payload_slice);
        let archived =
            rkyv::access::<ArchivedDeltaPayload, rancor::Error>(aligned.as_slice()).map_err(
                |e| StorageError::CorruptGraph(format!("rkyv bytecheck DeltaPayload failed: {e}")),
            )?;
        let decoded: DeltaPayload = rkyv::deserialize::<DeltaPayload, rancor::Error>(archived)
            .map_err(|e| {
                StorageError::CorruptGraph(format!("rkyv deserialize DeltaPayload failed: {e}"))
            })?;

        let tombstone_nids =
            RoaringBitmap::deserialize_from(Cursor::new(&decoded.tombstones_roaring)).map_err(
                |e| StorageError::CorruptGraph(format!("corrupt delta tombstones: {e}")),
            )?;
        let replaced_source_nids =
            RoaringBitmap::deserialize_from(Cursor::new(&decoded.replaced_sources_roaring))
                .map_err(|e| {
                    StorageError::CorruptGraph(format!("corrupt delta replaced_sources: {e}"))
                })?;

        let is_overlay = (flags & FLAG_IS_OVERLAY) != 0;
        let mut builder = if is_overlay {
            DeltaGraphBuilder::new_overlay(base_epoch, base_nonce, delta_seq)
        } else {
            DeltaGraphBuilder::new_delta(base_epoch, base_nonce, delta_seq)
        };
        builder.tombstone_nids = tombstone_nids;
        builder.replaced_source_nids = replaced_source_nids;
        for n in decoded.added_nodes {
            let kind = NodeKind::from_u8(n.kind).ok_or_else(|| {
                StorageError::CorruptGraph(format!("invalid NodeKind {} in delta node", n.kind))
            })?;
            builder.add_node(NodeRecord {
                nid: NodeId(n.nid),
                file_id: FileId(n.file_id),
                pkg_id: PackageId(n.pkg_id),
                kind,
                lang: n.lang,
                flags: n.flags,
                arity: n.arity,
                start_line: n.start_line,
                end_line: n.end_line,
                name: n.name,
                qualified_name: n.qualified_name,
            });
        }
        for (src, dst, raw_line_conf, kf) in decoded.edges {
            let (kind, eflags) = unpack_kind_flags(kf).ok_or_else(|| {
                StorageError::CorruptGraph(format!("invalid EdgeKind in delta edge: {kf:#06x}"))
            })?;
            let (callsite_line, confidence) = unpack_line_conf(raw_line_conf, eflags);
            builder.add_edge(CsrEdgeInput {
                src: NodeId(src),
                dst: NodeId(dst),
                kind,
                flags: eflags,
                callsite_line,
                confidence,
            });
        }
        Ok(builder.build())
    }

    /// Number of edges stored in this delta layer.
    #[must_use]
    pub fn edge_count(&self) -> usize {
        self.fwd_edges.values().map(Vec::len).sum()
    }
}

/// Composed multi-layer read view: immutable `CgSnapshot` base + optional main `DeltaGraph`
/// + optional Bit-31 worktree `overlay: DeltaGraph`.
#[derive(Clone)]
pub struct StackedGraph {
    base: CgSnapshot,
    delta: Option<DeltaGraph>,
    overlay: Option<DeltaGraph>,
}

impl StackedGraph {
    /// Construct a `StackedGraph` validating snapshot pairing (`base_epoch`, `base_nonce`).
    pub fn new(
        base: CgSnapshot,
        delta: Option<DeltaGraph>,
        overlay: Option<DeltaGraph>,
    ) -> Result<Self> {
        let base_epoch = base.header().snapshot_epoch;
        let base_nonce = base.header().snapshot_nonce;

        if let Some(d) = &delta
            && (d.base_epoch != base_epoch || d.base_nonce != base_nonce)
        {
            return Err(StorageError::SnapshotMismatch(format!(
                "delta paired with (epoch={}, nonce={}) does not match base (epoch={base_epoch}, nonce={base_nonce})",
                d.base_epoch, d.base_nonce
            )));
        }
        if let Some(o) = &overlay
            && (o.base_epoch != base_epoch || o.base_nonce != base_nonce)
        {
            return Err(StorageError::SnapshotMismatch(format!(
                "overlay paired with (epoch={}, nonce={}) does not match base (epoch={base_epoch}, nonce={base_nonce})",
                o.base_epoch, o.base_nonce
            )));
        }

        Ok(Self {
            base,
            delta,
            overlay,
        })
    }

    /// Reference to the underlying immutable base snapshot.
    #[must_use]
    pub fn base(&self) -> &CgSnapshot {
        &self.base
    }

    /// Reference to the optional main delta layer.
    #[must_use]
    pub fn delta(&self) -> Option<&DeltaGraph> {
        self.delta.as_ref()
    }

    /// Reference to the optional worktree overlay layer.
    #[must_use]
    pub fn overlay(&self) -> Option<&DeltaGraph> {
        self.overlay.as_ref()
    }

    /// True iff `nid` is tombstoned in `delta`.
    #[inline]
    fn in_t1(&self, nid: NodeId) -> bool {
        self.delta
            .as_ref()
            .is_some_and(|d| d.tombstone_nids.contains(nid.raw()))
    }

    /// True iff `nid` is tombstoned in `overlay`.
    #[inline]
    fn in_t2(&self, nid: NodeId) -> bool {
        self.overlay
            .as_ref()
            .is_some_and(|o| o.tombstone_nids.contains(nid.raw()))
    }

    /// True iff `nid` is in `delta.replaced_source_nids` (`R_1`).
    #[inline]
    fn in_r1(&self, nid: NodeId) -> bool {
        self.delta
            .as_ref()
            .is_some_and(|d| d.replaced_source_nids.contains(nid.raw()))
    }

    /// True iff `nid` is in `overlay.replaced_source_nids` (`R_2`).
    #[inline]
    fn in_r2(&self, nid: NodeId) -> bool {
        self.overlay
            .as_ref()
            .is_some_and(|o| o.replaced_source_nids.contains(nid.raw()))
    }

    /// True iff `nid` is live in the effective vertex set `V_eff`.
    #[must_use]
    pub fn contains_node(&self, nid: NodeId) -> bool {
        if self.in_t2(nid) {
            return false;
        }
        if self
            .overlay
            .as_ref()
            .is_some_and(|o| o.added_nodes.contains_key(&nid))
        {
            return true;
        }
        if self.in_t1(nid) {
            return false;
        }
        if self
            .delta
            .as_ref()
            .is_some_and(|d| d.added_nodes.contains_key(&nid))
        {
            return true;
        }
        self.base.contains_node(nid)
    }

    /// Resolve a live node's metadata from highest layer down (`overlay -> delta -> base`).
    #[must_use]
    pub fn get_node(&self, nid: NodeId) -> Option<NodeRecord> {
        if self.in_t2(nid) {
            return None;
        }
        if let Some(o) = &self.overlay
            && let Some(node) = o.added_nodes.get(&nid)
        {
            return Some(node.clone());
        }
        if self.in_t1(nid) {
            return None;
        }
        if let Some(d) = &self.delta
            && let Some(node) = d.added_nodes.get(&nid)
        {
            return Some(node.clone());
        }
        self.base.get_node(nid)
    }

    /// True if any live symbol across `overlay -> delta -> base` has a separator-folded name
    /// containing `wanted_folded` (lowercase ASCII alphanumerics only), without scanning or
    /// materializing every `NodeRecord` in the snapshot.
    #[must_use]
    pub fn has_live_name_containing_folded(&self, wanted_folded: &str) -> bool {
        if wanted_folded.is_empty() {
            return false;
        }
        let matches = |name: &str| {
            let mut folded = String::with_capacity(name.len());
            for b in name.bytes() {
                if b.is_ascii_alphanumeric() {
                    folded.push(char::from(b.to_ascii_lowercase()));
                }
            }
            folded.contains(wanted_folded)
        };
        if let Some(o) = &self.overlay
            && o.added_nodes
                .values()
                .any(|n| !self.in_t2(n.nid) && matches(&n.name))
        {
            return true;
        }
        if let Some(d) = &self.delta
            && d.added_nodes
                .values()
                .any(|n| !self.in_t1(n.nid) && !self.in_t2(n.nid) && matches(&n.name))
        {
            return true;
        }
        self.base
            .any_exact_name_folded_contains(wanted_folded, |nid| self.contains_node(nid))
    }

    /// All live `NodeId`s in `V_eff`, sorted ascending.
    #[must_use]
    pub fn all_live_node_ids(&self) -> Vec<NodeId> {
        let mut set: BTreeSet<NodeId> = self.base.all_node_ids().into_iter().collect();
        if let Some(d) = &self.delta {
            for raw in &d.tombstone_nids {
                set.remove(&NodeId(raw));
            }
            for &nid in d.added_nodes.keys() {
                if !d.tombstone_nids.contains(nid.raw()) {
                    set.insert(nid);
                }
            }
        }
        if let Some(o) = &self.overlay {
            for raw in &o.tombstone_nids {
                set.remove(&NodeId(raw));
            }
            for &nid in o.added_nodes.keys() {
                if !o.tombstone_nids.contains(nid.raw()) {
                    set.insert(nid);
                }
            }
        }
        set.into_iter().collect()
    }

    /// Exact effective forward adjacency `E_eff^fwd(u)` across `base + delta + overlay`.
    #[must_use]
    pub fn forward_neighbors(&self, u: NodeId) -> Vec<AdjacentEdge> {
        if !self.contains_node(u) {
            return Vec::new();
        }
        let mut merged: BTreeSet<AdjacentEdge> = BTreeSet::new();

        // Layer 0 (Base): survives iff u ∉ (T_1 ∪ T_2) ∧ u ∉ (R_1 ∪ R_2) ∧ v ∉ (T_1 ∪ T_2)
        if !self.in_t1(u) && !self.in_t2(u) && !self.in_r1(u) && !self.in_r2(u) {
            for e in self.base.forward_neighbors(u) {
                if !self.in_t1(e.peer) && !self.in_t2(e.peer) {
                    merged.insert(e);
                }
            }
        }

        // Layer 1 (Delta): survives iff u ∉ (T_1 ∪ T_2) ∧ u ∉ R_2 ∧ v ∉ (T_1 ∪ T_2)
        if let Some(d) = &self.delta
            && !self.in_t1(u)
            && !self.in_t2(u)
            && !self.in_r2(u)
            && let Some(edges) = d.fwd_edges.get(&u)
        {
            for &e in edges {
                if !self.in_t1(e.peer) && !self.in_t2(e.peer) && self.contains_node(e.peer) {
                    merged.insert(e);
                }
            }
        }

        // Layer 2 (Overlay): survives iff u ∉ T_2 ∧ v ∉ T_2 ∧ v ∈ V_eff
        if let Some(o) = &self.overlay
            && !self.in_t2(u)
            && let Some(edges) = o.fwd_edges.get(&u)
        {
            for &e in edges {
                if !self.in_t2(e.peer) && self.contains_node(e.peer) {
                    merged.insert(e);
                }
            }
        }

        merged.into_iter().collect()
    }

    /// Exact effective reverse callers `E_eff^rev(v)` across `base + delta + overlay`.
    ///
    /// Applies the load-bearing `u ∉ R` filter so replaced sources from lower layers
    /// never ghost-appear as callers of `v`.
    #[must_use]
    pub fn reverse_neighbors(&self, v: NodeId) -> Vec<AdjacentEdge> {
        if !self.contains_node(v) {
            return Vec::new();
        }
        let mut merged: BTreeSet<AdjacentEdge> = BTreeSet::new();

        // Layer 0 (Base): survives iff v ∉ (T_1 ∪ T_2) ∧ u ∉ (T_1 ∪ T_2) ∧ u ∉ (R_1 ∪ R_2)
        if !self.in_t1(v) && !self.in_t2(v) {
            for e in self.base.reverse_neighbors(v) {
                let u = e.peer;
                if !self.in_t1(u) && !self.in_t2(u) && !self.in_r1(u) && !self.in_r2(u) {
                    merged.insert(e);
                }
            }
        }

        // Layer 1 (Delta): survives iff v ∉ (T_1 ∪ T_2) ∧ u ∉ (T_1 ∪ T_2) ∧ u ∉ R_2
        if let Some(d) = &self.delta
            && !self.in_t1(v)
            && !self.in_t2(v)
            && let Some(edges) = d.rev_edges.get(&v)
        {
            for &e in edges {
                let u = e.peer;
                if !self.in_t1(u) && !self.in_t2(u) && !self.in_r2(u) && self.contains_node(u) {
                    merged.insert(e);
                }
            }
        }

        // Layer 2 (Overlay): survives iff v ∉ T_2 ∧ u ∉ T_2 ∧ u ∈ V_eff
        if let Some(o) = &self.overlay
            && !self.in_t2(v)
            && let Some(edges) = o.rev_edges.get(&v)
        {
            for &e in edges {
                let u = e.peer;
                if !self.in_t2(u) && self.contains_node(u) {
                    merged.insert(e);
                }
            }
        }

        merged.into_iter().collect()
    }
}
