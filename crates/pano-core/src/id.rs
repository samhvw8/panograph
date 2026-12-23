//! Deterministic semantic-hash `NodeId` allocator (`pano-core::id`).
//!
//! Computes `blake3_128(file_id.to_le_bytes() || [kind as u8] || qualified_name || [0x00] || [arity])`
//! and maps it into either the 31-bit base namespace `[1 ..= 0x7FFF_FFFF]` or the Bit-31 worktree
//! overlay namespace `[0x8000_0000 ..= 0xFFFF_FFFE]`, with deterministic linear-probe collision
//! resolution backed by a `HashSet<u32>`.

use std::collections::{HashMap, HashSet};

use crate::types::{FileId, NodeId, NodeKind};

/// Namespace partition for allocated [`NodeId`]s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IdNamespace {
    /// Base snapshot namespace `[1 ..= 0x7FFF_FFFF]`.
    Base,
    /// Worktree overlay namespace `[0x8000_0000 ..= 0xFFFF_FFFE]`.
    Overlay,
}

/// Compute the canonical 128-bit semantic hash for a symbol identity.
///
/// Preimage layout (exact §3.5 specification):
/// `file_id.to_le_bytes() || [kind as u8] || qualified_name.as_bytes() || [0x00] || [arity]`
#[must_use]
pub fn semantic_hash_128(
    file_id: FileId,
    kind: NodeKind,
    qualified_name: &str,
    arity: u8,
) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&file_id.0.to_le_bytes());
    hasher.update(&[kind as u8]);
    hasher.update(qualified_name.as_bytes());
    hasher.update(&[0x00]);
    hasher.update(&[arity]);
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    out
}

/// Map a 128-bit semantic hash to its initial candidate [`NodeId`] in `namespace`.
///
/// Guarantees:
/// - `IdNamespace::Base` -> `[1 ..= 0x7FFF_FFFF]` (never `0`, never overlay, never `INVALID`)
/// - `IdNamespace::Overlay` -> `[0x8000_0000 ..= 0xFFFF_FFFE]` (Bit-31 set, never `INVALID`)
#[must_use]
pub const fn candidate_node_id(raw_hash128: &[u8; 16], namespace: IdNamespace) -> NodeId {
    let low31 = u32::from_le_bytes([
        raw_hash128[0],
        raw_hash128[1],
        raw_hash128[2],
        raw_hash128[3],
    ]) & NodeId::BASE_MAX;

    match namespace {
        IdNamespace::Base => {
            let h = if low31 == 0 { 1 } else { low31 };
            NodeId(h)
        }
        IdNamespace::Overlay => {
            let offset = if low31 == NodeId::BASE_MAX { 0 } else { low31 };
            NodeId(NodeId::OVERLAY_BIT | offset)
        }
    }
}

/// Advance a candidate `NodeId` by one linear-probe step inside `namespace`, wrapping safely.
#[must_use]
const fn next_probe(current: u32, namespace: IdNamespace) -> u32 {
    match namespace {
        IdNamespace::Base => {
            if current >= NodeId::BASE_MAX {
                1
            } else {
                current + 1
            }
        }
        IdNamespace::Overlay => {
            if current >= NodeId::OVERLAY_MAX {
                NodeId::OVERLAY_BIT
            } else {
                current + 1
            }
        }
    }
}

/// Result of allocating a [`NodeId`] via [`NodeIdAllocator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllocatedNodeId {
    pub id: NodeId,
    pub raw_hash128: [u8; 16],
    /// True if linear probing moved the ID away from its primary hash bucket.
    pub collided: bool,
}

/// Input record for deterministic batch allocation (§3.5 collision ordering).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchNodeInput<'a> {
    pub file_path: &'a str,
    pub file_id: FileId,
    pub kind: NodeKind,
    pub qualified_name: &'a str,
    pub arity: u8,
    pub start_line: u32,
}

/// Deterministic semantic-hash [`NodeId`] allocator with linear-probe collision tracking.
#[derive(Debug, Clone)]
pub struct NodeIdAllocator {
    namespace: IdNamespace,
    occupied: HashSet<u32>,
    assigned: HashMap<[u8; 16], NodeId>,
    collisions: HashMap<[u8; 16], NodeId>,
}

impl NodeIdAllocator {
    /// Create a fresh allocator for the base snapshot namespace (`[1 ..= 0x7FFF_FFFF]`).
    #[must_use]
    pub fn new_base() -> Self {
        Self::new(IdNamespace::Base)
    }

    /// Create a fresh allocator for the Bit-31 worktree overlay namespace (`[0x8000_0000 ..= 0xFFFF_FFFE]`).
    #[must_use]
    pub fn new_overlay() -> Self {
        Self::new(IdNamespace::Overlay)
    }

    /// Create an empty allocator for `namespace`.
    #[must_use]
    pub fn new(namespace: IdNamespace) -> Self {
        Self {
            namespace,
            occupied: HashSet::new(),
            assigned: HashMap::new(),
            collisions: HashMap::new(),
        }
    }

    /// Resume an allocator seeded with existing occupied IDs and persisted `nid_collisions`.
    #[must_use]
    pub fn with_state(
        namespace: IdNamespace,
        occupied: HashSet<u32>,
        collisions: HashMap<[u8; 16], NodeId>,
    ) -> Self {
        let mut occ = occupied;
        for &nid in collisions.values() {
            occ.insert(nid.0);
        }
        let assigned = collisions.clone();
        Self {
            namespace,
            occupied: occ,
            assigned,
            collisions,
        }
    }

    /// Return the allocator's namespace partition.
    #[must_use]
    pub const fn namespace(&self) -> IdNamespace {
        self.namespace
    }

    /// Allocate (or return the previously assigned) deterministic [`NodeId`] for a symbol.
    pub fn allocate(
        &mut self,
        file_id: FileId,
        kind: NodeKind,
        qualified_name: &str,
        arity: u8,
    ) -> AllocatedNodeId {
        let raw_hash128 = semantic_hash_128(file_id, kind, qualified_name, arity);
        self.allocate_from_hash(raw_hash128)
    }

    /// Allocate a [`NodeId`] directly from a precomputed 128-bit semantic hash.
    ///
    /// Useful for incremental collision replay and deterministic collision testing.
    pub fn allocate_from_hash(&mut self, raw_hash128: [u8; 16]) -> AllocatedNodeId {
        if let Some(&existing) = self.assigned.get(&raw_hash128) {
            let primary = candidate_node_id(&raw_hash128, self.namespace);
            return AllocatedNodeId {
                id: existing,
                raw_hash128,
                collided: existing != primary,
            };
        }

        let primary = candidate_node_id(&raw_hash128, self.namespace);
        let mut cand = primary.0;
        let mut collided = false;

        while self.occupied.contains(&cand) {
            collided = true;
            cand = next_probe(cand, self.namespace);
        }

        let id = NodeId(cand);
        self.occupied.insert(cand);
        self.assigned.insert(raw_hash128, id);
        if collided {
            self.collisions.insert(raw_hash128, id);
        }

        AllocatedNodeId {
            id,
            raw_hash128,
            collided,
        }
    }

    /// Deterministically allocate a batch of symbols, sorting by
    /// `(file_path, kind, qualified_name, arity, start_line)` before probing so collision
    /// resolution is independent of input order.
    ///
    /// Returns allocated IDs aligned with the original input slice indices.
    pub fn allocate_batch(&mut self, inputs: &[BatchNodeInput<'_>]) -> Vec<AllocatedNodeId> {
        let mut order: Vec<usize> = (0..inputs.len()).collect();
        order.sort_by(|&a, &b| {
            let ia = &inputs[a];
            let ib = &inputs[b];
            (
                ia.file_path,
                ia.kind,
                ia.qualified_name,
                ia.arity,
                ia.start_line,
            )
                .cmp(&(
                    ib.file_path,
                    ib.kind,
                    ib.qualified_name,
                    ib.arity,
                    ib.start_line,
                ))
        });

        let mut results = vec![
            AllocatedNodeId {
                id: NodeId::INVALID,
                raw_hash128: [0u8; 16],
                collided: false,
            };
            inputs.len()
        ];

        for idx in order {
            let item = &inputs[idx];
            results[idx] = self.allocate(item.file_id, item.kind, item.qualified_name, item.arity);
        }

        results
    }

    /// Inspect the occupied `u32` ID set.
    #[must_use]
    pub fn occupied(&self) -> &HashSet<u32> {
        &self.occupied
    }

    /// Inspect the recorded collision log (`raw_hash128 -> NodeId`) for persistence in `nid_collisions`.
    #[must_use]
    pub fn collisions(&self) -> &HashMap<[u8; 16], NodeId> {
        &self.collisions
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn semantic_hash_is_deterministic_and_sensitive_to_all_inputs() {
        let h1 = semantic_hash_128(FileId(7), NodeKind::Function, "auth::verify_jwt", 2);
        let h2 = semantic_hash_128(FileId(7), NodeKind::Function, "auth::verify_jwt", 2);
        assert_eq!(h1, h2);

        assert_ne!(
            h1,
            semantic_hash_128(FileId(8), NodeKind::Function, "auth::verify_jwt", 2)
        );
        assert_ne!(
            h1,
            semantic_hash_128(FileId(7), NodeKind::Method, "auth::verify_jwt", 2)
        );
        assert_ne!(
            h1,
            semantic_hash_128(FileId(7), NodeKind::Function, "auth::verify_token", 2)
        );
        assert_ne!(
            h1,
            semantic_hash_128(FileId(7), NodeKind::Function, "auth::verify_jwt", 3)
        );
    }

    #[test]
    fn linear_probe_collision_resolution_and_wraparound() {
        // Base namespace wraparound from BASE_MAX -> 1.
        let mut base = NodeIdAllocator::new_base();
        let mut h_a = [0u8; 16];
        h_a[0..4].copy_from_slice(&NodeId::BASE_MAX.to_le_bytes());
        h_a[4] = 1;

        let mut h_b = h_a;
        h_b[4] = 2;

        let mut h_c = h_a;
        h_c[4] = 3;

        let a = base.allocate_from_hash(h_a);
        let b = base.allocate_from_hash(h_b);
        let c = base.allocate_from_hash(h_c);

        assert_eq!(a.id, NodeId(NodeId::BASE_MAX));
        assert!(!a.collided);
        assert_eq!(b.id, NodeId(1));
        assert!(b.collided);
        assert_eq!(c.id, NodeId(2));
        assert!(c.collided);
        assert_eq!(base.collisions().len(), 2);

        // Idempotent re-allocation returns exact same IDs.
        assert_eq!(base.allocate_from_hash(h_b).id, NodeId(1));

        // Overlay namespace wraparound from OVERLAY_MAX -> OVERLAY_BIT (never INVALID).
        let mut overlay = NodeIdAllocator::new_overlay();
        let mut ov_a = [0u8; 16];
        ov_a[0..4].copy_from_slice(&(NodeId::BASE_MAX - 1).to_le_bytes());
        ov_a[4] = 10;

        let mut ov_b = ov_a;
        ov_b[4] = 11;

        let r1 = overlay.allocate_from_hash(ov_a);
        let r2 = overlay.allocate_from_hash(ov_b);
        assert_eq!(r1.id, NodeId(NodeId::OVERLAY_MAX));
        assert!(r1.id.is_overlay());
        assert_eq!(r2.id, NodeId(NodeId::OVERLAY_BIT));
        assert!(r2.id.is_overlay());
        assert_ne!(r2.id, NodeId::INVALID);
    }

    #[test]
    fn zero_hash_maps_to_valid_non_zero_id() {
        let zero = [0u8; 16];
        assert_eq!(candidate_node_id(&zero, IdNamespace::Base), NodeId(1));
        assert_eq!(
            candidate_node_id(&zero, IdNamespace::Overlay),
            NodeId(NodeId::OVERLAY_BIT)
        );

        let all_ff = [0xFFu8; 16];
        assert_eq!(
            candidate_node_id(&all_ff, IdNamespace::Base),
            NodeId(NodeId::BASE_MAX)
        );
        assert_eq!(
            candidate_node_id(&all_ff, IdNamespace::Overlay),
            NodeId(NodeId::OVERLAY_BIT)
        );
    }

    #[test]
    fn batch_allocation_is_order_independent() {
        let items_a = vec![
            BatchNodeInput {
                file_path: "src/b.rs",
                file_id: FileId(2),
                kind: NodeKind::Function,
                qualified_name: "b::run",
                arity: 1,
                start_line: 10,
            },
            BatchNodeInput {
                file_path: "src/a.rs",
                file_id: FileId(1),
                kind: NodeKind::Function,
                qualified_name: "a::run",
                arity: 0,
                start_line: 5,
            },
        ];
        let items_b = vec![items_a[1].clone(), items_a[0].clone()];

        let mut alloc_a = NodeIdAllocator::new_base();
        let res_a = alloc_a.allocate_batch(&items_a);

        let mut alloc_b = NodeIdAllocator::new_base();
        let res_b = alloc_b.allocate_batch(&items_b);

        assert_eq!(res_a[0].id, res_b[1].id);
        assert_eq!(res_a[1].id, res_b[0].id);
    }

    proptest! {
        #[test]
        fn prop_allocator_always_respects_namespace_invariants(
            hashes in proptest::collection::vec(any::<[u8; 16]>(), 1..64)
        ) {
            let mut base = NodeIdAllocator::new_base();
            let mut overlay = NodeIdAllocator::new_overlay();
            let mut seen_base = HashSet::new();
            let mut seen_overlay = HashSet::new();
            let mut unique_hashes = HashSet::new();

            for h in hashes {
                let is_new = unique_hashes.insert(h);
                let b = base.allocate_from_hash(h);
                let o = overlay.allocate_from_hash(h);

                prop_assert!(b.id.is_valid() && b.id.is_base() && !b.id.is_overlay());
                prop_assert!(o.id.is_valid() && o.id.is_overlay() && !o.id.is_base());
                if is_new {
                    prop_assert!(seen_base.insert(b.id));
                    prop_assert!(seen_overlay.insert(o.id));
                }
            }
        }
    }
}
