//! Strictly time-bounded (`<=25 ms`) demand-driven query-time slicer (`pano-resolve::slicer`).
//!
//! Invoked when `explore` or graph queries encounter a dynamic dispatch boundary
//! (`EdgeFlags::DYNAMIC`, interface/trait method call, or DI-bound target). Traces
//! forward/backward subtypes, DI bindings, and receiver instantiations over [`StackedGraph`]
//! without ever exceeding the caller's time budget (clamped to [`MAX_SLICE_BUDGET`]).

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use pano_core::{EdgeFlags, EdgeKind, NodeId, NodeKind};
use pano_storage::StackedGraph;
use serde::{Deserialize, Serialize};

/// Hard architectural ceiling on demand-driven query-time slicing (`25 ms`).
pub const MAX_SLICE_BUDGET: Duration = Duration::from_millis(25);

/// Default budget when callers do not request a tighter bound (`25 ms`).
pub const DEFAULT_SLICE_BUDGET: Duration = MAX_SLICE_BUDGET;

/// Maximum subtype-hierarchy hop depth explored during a demand slice.
const MAX_SUBTYPE_DEPTH: u8 = 6;

/// Maximum number of candidates collected per slice call.
const MAX_CANDIDATES: usize = 64;

/// Maximum subtype-hierarchy candidates collected per expansion so a huge
/// interface fan-out never starves explicit DI bindings or receiver slices.
const MAX_SUBTYPE_CANDIDATES: usize = 48;

/// Provenance explaining why the slicer surfaced a dynamic candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SliceProvenance {
    /// Concrete subtype or overriding implementation of an interface/trait/base type.
    SubtypeDispatch {
        interface_nid: NodeId,
        impl_type_nid: NodeId,
        depth: u8,
    },
    /// Dependency-injection provider bound via cross-tier or dynamic synthesized edge.
    DiBinding {
        contract_nid: NodeId,
        provider_nid: NodeId,
    },
    /// Concrete type instantiated inside a caller scope matching the seed's dispatch surface.
    ReceiverInstantiation {
        caller_nid: NodeId,
        concrete_type_nid: NodeId,
    },
    /// Direct target reached along an edge flagged with [`EdgeFlags::DYNAMIC`].
    DynamicEdgeTarget {
        via_edge_kind: EdgeKind,
        depth: u8,
    },
}

/// Ranked dynamic dispatch candidate returned by [`demand_slice`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SliceCandidate {
    pub nid: NodeId,
    pub seed: NodeId,
    /// Confidence score in `0..=100` (higher is more specific).
    pub confidence: u8,
    pub name: String,
    pub qualified_name: String,
    pub provenance: SliceProvenance,
}

/// Output of a bounded [`demand_slice`] query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SliceResult {
    pub candidates: Vec<SliceCandidate>,
    pub visited_nodes: usize,
    pub elapsed: Duration,
    pub budget_exhausted: bool,
}

/// Run a strictly time-bounded (`<=25 ms`) forward/backward subtype + DI-binding + receiver
/// instantiation slice over [`StackedGraph`] from `seeds`.
#[must_use]
pub fn demand_slice(graph: &StackedGraph, seeds: &[NodeId], budget: Duration) -> SliceResult {
    let start = Instant::now();
    let effective_budget = budget.min(MAX_SLICE_BUDGET);
    // Keep a small scheduling safety margin so returned `elapsed` never overshoots `effective_budget`.
    let soft_limit = if effective_budget >= Duration::from_millis(2) {
        effective_budget.saturating_sub(Duration::from_micros(600))
    } else {
        effective_budget / 2
    };

    let mut visited_nodes: usize = 0;
    let mut budget_exhausted = false;
    let mut best_by_key: BTreeMap<(NodeId, NodeId), SliceCandidate> = BTreeMap::new();

    if effective_budget.is_zero() || seeds.is_empty() {
        return SliceResult {
            candidates: Vec::new(),
            visited_nodes: 0,
            elapsed: start.elapsed(),
            budget_exhausted: effective_budget.is_zero() && !seeds.is_empty(),
        };
    }

    let check_budget = |exhausted: &mut bool| -> bool {
        if start.elapsed() >= soft_limit {
            *exhausted = true;
            true
        } else {
            false
        }
    };

    for &seed in seeds {
        if check_budget(&mut budget_exhausted) {
            break;
        }
        let Some(seed_node) = graph.get_node(seed) else {
            continue;
        };
        visited_nodes += 1;

        // 1. Inspect direct dynamic edges and interface/trait call targets from `seed`.
        let fwd = graph.forward_neighbors(seed);
        for edge in &fwd {
            if check_budget(&mut budget_exhausted) {
                break;
            }
            visited_nodes += 1;
            let peer = edge.peer;
            if peer == seed {
                continue;
            }

            if edge.flags.contains(EdgeFlags::DYNAMIC) {
                let is_di = edge.flags.contains(EdgeFlags::CROSS_TIER)
                    || edge.flags.contains(EdgeFlags::SYNTHESIZED);
                let provenance = if is_di {
                    SliceProvenance::DiBinding {
                        contract_nid: seed,
                        provider_nid: peer,
                    }
                } else {
                    SliceProvenance::DynamicEdgeTarget {
                        via_edge_kind: edge.kind,
                        depth: 1,
                    }
                };
                let conf = if is_di { 92 } else { 88 };
                record_candidate(graph, &mut best_by_key, seed, peer, conf, provenance);

                // If the dynamic target is a method on an interface/trait/class, expand subtypes!
                if let Some(peer_node) = graph.get_node(peer) {
                    expand_subtype_dispatch(
                        graph,
                        seed,
                        peer,
                        &peer_node.name,
                        peer_node.kind,
                        &mut visited_nodes,
                        &mut best_by_key,
                        &start,
                        soft_limit,
                        &mut budget_exhausted,
                    );
                }
            }
        }
        if budget_exhausted {
            break;
        }

        // 2. DI-binding reverse/forward trace: find explicit DI providers bound to `seed` or
        //    its enclosing type BEFORE broad subtype fan-out so DI bindings are never starved.
        let owner_opt = find_enclosing_type(graph, seed);
        let di_anchors: Vec<NodeId> = match owner_opt {
            Some(owner) if owner != seed => vec![seed, owner],
            _ => vec![seed],
        };
        for anchor in di_anchors {
            if check_budget(&mut budget_exhausted) {
                break;
            }
            for rev_edge in graph.reverse_neighbors(anchor) {
                if check_budget(&mut budget_exhausted) {
                    break;
                }
                visited_nodes += 1;
                if rev_edge.flags.contains(EdgeFlags::DYNAMIC)
                    && rev_edge.flags.contains(EdgeFlags::SYNTHESIZED)
                    && rev_edge.peer != seed
                {
                    record_candidate(
                        graph,
                        &mut best_by_key,
                        seed,
                        rev_edge.peer,
                        94,
                        SliceProvenance::DiBinding {
                            contract_nid: anchor,
                            provider_nid: rev_edge.peer,
                        },
                    );
                }
            }
        }
        if budget_exhausted {
            break;
        }

        // 3. If the seed itself is an Interface/Trait/Protocol/Class or a Method on one,
        //    trace concrete implementing/extending subtypes and matching methods.
        expand_subtype_dispatch(
            graph,
            seed,
            seed,
            &seed_node.name,
            seed_node.kind,
            &mut visited_nodes,
            &mut best_by_key,
            &start,
            soft_limit,
            &mut budget_exhausted,
        );
        if budget_exhausted {
            break;
        }

        // 4. Backward receiver-instantiation slice: check callers of `seed` (or of `seed`'s owner)
        //    for `Instantiates` edges to concrete classes that define `seed_node.name` or implement owner.
        let rev_callers = graph.reverse_neighbors(seed);
        for caller_edge in rev_callers.iter().take(32) {
            if check_budget(&mut budget_exhausted) {
                break;
            }
            if !matches!(caller_edge.kind, EdgeKind::Calls | EdgeKind::References) {
                continue;
            }
            let caller = caller_edge.peer;
            visited_nodes += 1;

            for sibling in graph.forward_neighbors(caller) {
                if check_budget(&mut budget_exhausted) {
                    break;
                }
                if !matches!(sibling.kind, EdgeKind::Instantiates | EdgeKind::TypeOf) {
                    continue;
                }
                let concrete_type = sibling.peer;
                visited_nodes += 1;
                if concrete_type == seed {
                    continue;
                }

                if matches!(seed_node.kind, NodeKind::Method | NodeKind::Function) {
                    if let Some(member_nid) =
                        find_member_by_name(graph, concrete_type, &seed_node.name)
                        && member_nid != seed
                    {
                        record_candidate(
                            graph,
                            &mut best_by_key,
                            seed,
                            member_nid,
                            85,
                            SliceProvenance::ReceiverInstantiation {
                                caller_nid: caller,
                                concrete_type_nid: concrete_type,
                            },
                        );
                    }
                } else if is_type_kind(seed_node.kind)
                    && is_subtype_of(graph, concrete_type, seed, 3)
                {
                    record_candidate(
                        graph,
                        &mut best_by_key,
                        seed,
                        concrete_type,
                        86,
                        SliceProvenance::ReceiverInstantiation {
                            caller_nid: caller,
                            concrete_type_nid: concrete_type,
                        },
                    );
                }
            }
        }

        if best_by_key.len() >= MAX_CANDIDATES {
            break;
        }
    }

    let mut candidates: Vec<SliceCandidate> = best_by_key.into_values().collect();
    candidates.sort_by_key(|c| (Reverse(c.confidence), c.nid, c.seed));
    candidates.truncate(MAX_CANDIDATES);

    SliceResult {
        candidates,
        visited_nodes,
        elapsed: start.elapsed(),
        budget_exhausted,
    }
}

#[allow(clippy::too_many_arguments)]
fn expand_subtype_dispatch(
    graph: &StackedGraph,
    seed: NodeId,
    target_nid: NodeId,
    target_name: &str,
    target_kind: NodeKind,
    visited_nodes: &mut usize,
    best_by_key: &mut BTreeMap<(NodeId, NodeId), SliceCandidate>,
    start: &Instant,
    soft_limit: Duration,
    budget_exhausted: &mut bool,
) {
    let (base_type_nid, looking_for_method) = if is_type_kind(target_kind) {
        (target_nid, false)
    } else if matches!(target_kind, NodeKind::Method | NodeKind::Function) {
        match find_enclosing_type(graph, target_nid) {
            Some(owner) => (owner, true),
            None => return,
        }
    } else {
        return;
    };

    // Direct `Overrides` reverse edges to `target_nid` when it is a method.
    if looking_for_method {
        for rev in graph.reverse_neighbors(target_nid) {
            if start.elapsed() >= soft_limit {
                *budget_exhausted = true;
                return;
            }
            if rev.kind == EdgeKind::Overrides && rev.peer != seed {
                *visited_nodes += 1;
                let impl_type = find_enclosing_type(graph, rev.peer).unwrap_or(rev.peer);
                record_candidate(
                    graph,
                    best_by_key,
                    seed,
                    rev.peer,
                    96,
                    SliceProvenance::SubtypeDispatch {
                        interface_nid: base_type_nid,
                        impl_type_nid: impl_type,
                        depth: 1,
                    },
                );
            }
        }
    }

    // BFS along reverse `Implements` and `Extends` edges from `base_type_nid`.
    let mut seen: HashSet<NodeId> = HashSet::new();
    let mut queue: VecDeque<(NodeId, u8)> = VecDeque::new();
    let mut emitted_subtypes: usize = 0;
    seen.insert(base_type_nid);
    queue.push_back((base_type_nid, 0));

    while let Some((curr, depth)) = queue.pop_front() {
        if start.elapsed() >= soft_limit {
            *budget_exhausted = true;
            return;
        }
        if depth >= MAX_SUBTYPE_DEPTH || emitted_subtypes >= MAX_SUBTYPE_CANDIDATES {
            continue;
        }
        for rev in graph.reverse_neighbors(curr) {
            if start.elapsed() >= soft_limit {
                *budget_exhausted = true;
                return;
            }
            if emitted_subtypes >= MAX_SUBTYPE_CANDIDATES {
                break;
            }
            if !matches!(rev.kind, EdgeKind::Implements | EdgeKind::Extends) {
                continue;
            }
            let sub_type = rev.peer;
            if !seen.insert(sub_type) {
                continue;
            }
            *visited_nodes += 1;
            let next_depth = depth + 1;
            let conf = if looking_for_method {
                93u8.saturating_sub(next_depth.saturating_mul(4))
            } else {
                91u8.saturating_sub(next_depth.saturating_mul(4))
            };

            if looking_for_method {
                if let Some(member_nid) = find_member_by_name(graph, sub_type, target_name)
                    && member_nid != seed
                {
                    record_candidate(
                        graph,
                        best_by_key,
                        seed,
                        member_nid,
                        conf,
                        SliceProvenance::SubtypeDispatch {
                            interface_nid: base_type_nid,
                            impl_type_nid: sub_type,
                            depth: next_depth,
                        },
                    );
                    emitted_subtypes += 1;
                }
            } else if sub_type != seed {
                record_candidate(
                    graph,
                    best_by_key,
                    seed,
                    sub_type,
                    conf,
                    SliceProvenance::SubtypeDispatch {
                        interface_nid: base_type_nid,
                        impl_type_nid: sub_type,
                        depth: next_depth,
                    },
                );
                emitted_subtypes += 1;
            }

            queue.push_back((sub_type, next_depth));
        }
    }
}

fn find_enclosing_type(graph: &StackedGraph, nid: NodeId) -> Option<NodeId> {
    for rev in graph.reverse_neighbors(nid) {
        if rev.kind == EdgeKind::Contains
            && let Some(parent) = graph.get_node(rev.peer)
            && is_type_kind(parent.kind)
        {
            return Some(parent.nid);
        }
    }
    None
}

fn find_member_by_name(graph: &StackedGraph, type_nid: NodeId, name: &str) -> Option<NodeId> {
    for fwd in graph.forward_neighbors(type_nid) {
        if fwd.kind == EdgeKind::Contains
            && let Some(child) = graph.get_node(fwd.peer)
            && child.name == name
        {
            return Some(child.nid);
        }
    }
    None
}

fn is_subtype_of(graph: &StackedGraph, candidate: NodeId, target_base: NodeId, max_depth: u8) -> bool {
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert(candidate);
    queue.push_back((candidate, 0u8));
    while let Some((curr, depth)) = queue.pop_front() {
        if depth >= max_depth {
            continue;
        }
        for fwd in graph.forward_neighbors(curr) {
            if matches!(fwd.kind, EdgeKind::Implements | EdgeKind::Extends) {
                if fwd.peer == target_base {
                    return true;
                }
                if visited.insert(fwd.peer) {
                    queue.push_back((fwd.peer, depth + 1));
                }
            }
        }
    }
    false
}

const fn is_type_kind(kind: NodeKind) -> bool {
    matches!(
        kind,
        NodeKind::Class
            | NodeKind::Struct
            | NodeKind::Interface
            | NodeKind::Trait
            | NodeKind::Protocol
            | NodeKind::Enum
    )
}

fn record_candidate(
    graph: &StackedGraph,
    best_by_key: &mut BTreeMap<(NodeId, NodeId), SliceCandidate>,
    seed: NodeId,
    nid: NodeId,
    confidence: u8,
    provenance: SliceProvenance,
) {
    let Some(node) = graph.get_node(nid) else {
        return;
    };
    let key = (nid, seed);
    let replace = best_by_key
        .get(&key)
        .is_none_or(|existing| confidence > existing.confidence);
    if replace {
        best_by_key.insert(
            key,
            SliceCandidate {
                nid,
                seed,
                confidence,
                name: node.name,
                qualified_name: node.qualified_name,
                provenance,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pano_core::{FileId, PackageId};
    use pano_storage::{CgSnapshot, CgSnapshotBuilder, CsrEdgeInput, NodeRecord, SnapshotBuildInput};
    use tempfile::TempDir;

    #[test]
    fn slicer_zero_budget_and_receiver_instantiation() {
        let tmp = TempDir::new().unwrap();
        let snap_path = tmp.path().join("graph.1.cg");
        let mk = |nid: u32, kind: NodeKind, name: &str| NodeRecord {
            nid: NodeId(nid),
            file_id: FileId(1),
            pkg_id: PackageId::ROOT,
            kind,
            lang: 1,
            flags: 1,
            arity: 0,
            start_line: nid,
            end_line: nid + 1,
            name: name.to_owned(),
            qualified_name: name.to_owned(),
        };
        let input = SnapshotBuildInput {
            epoch: 1,
            nonce: 7,
            repo_fingerprint: [2u8; 32],
            base_commit_oid: [0u8; 20],
            pkg_count: 1,
            files: vec![(FileId(1), "src/a.ts".to_owned())],
            nodes: vec![
                mk(1, NodeKind::Function, "caller"),
                mk(2, NodeKind::Method, "run"),
                mk(3, NodeKind::Class, "ConcreteRunner"),
                mk(4, NodeKind::Method, "run"),
            ],
            edges: vec![
                CsrEdgeInput {
                    src: NodeId(1),
                    dst: NodeId(2),
                    kind: EdgeKind::Calls,
                    flags: EdgeFlags::DYNAMIC,
                    callsite_line: 10,
                    confidence: 20,
                },
                CsrEdgeInput {
                    src: NodeId(1),
                    dst: NodeId(3),
                    kind: EdgeKind::Instantiates,
                    flags: EdgeFlags::NONE,
                    callsite_line: 9,
                    confidence: 100,
                },
                CsrEdgeInput {
                    src: NodeId(3),
                    dst: NodeId(4),
                    kind: EdgeKind::Contains,
                    flags: EdgeFlags::NONE,
                    callsite_line: 20,
                    confidence: 100,
                },
            ],
            contracts: Vec::new(),
            is_portable: true,
        };
        CgSnapshotBuilder::write_atomic(&input, &snap_path).unwrap();
        let stacked = StackedGraph::new(CgSnapshot::open(&snap_path).unwrap(), None, None).unwrap();

        let zero = demand_slice(&stacked, &[NodeId(2)], Duration::ZERO);
        assert!(zero.budget_exhausted);
        assert!(zero.candidates.is_empty());

        let res = demand_slice(&stacked, &[NodeId(2)], MAX_SLICE_BUDGET);
        assert!(res.elapsed <= MAX_SLICE_BUDGET);
        assert!(res.candidates.iter().any(|c| {
            c.nid == NodeId(4)
                && matches!(c.provenance, SliceProvenance::ReceiverInstantiation { .. })
        }));
    }
}
