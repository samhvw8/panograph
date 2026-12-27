//! Lazy on-demand graph topology audits for Panograph (`pano-query::topology`).
//!
//! Strictly lazy (zero cost on `index`, `sync`, `find`, or `blast`), zero new external
//! crate dependencies, and strictly zero `tokio`/`hyper`/`axum`.
//!
//! Algorithms implemented:
//! - File-level directed weighted projection from CSR (`StackedGraph` / `QueryEngine`)
//!   with degree-0 isolate filtering and barrel re-export hub exclusion.
//! - Seeded deterministic 3-phase CSR Leiden (`SplitMix64`, CPM fast local moving,
//!   connected well-separated refinement, super-node aggregation, and recursive splitting
//!   of oversized communities).
//! - Exact `MoJoFM` (Wen & Tzerpos 2004, maximum bipartite tag matching) and Adjusted Rand
//!   Index (`ARI`, Hubert & Arabie 1985) against parent-directory ground truth.
//! - `O(E alpha(V))` Lengauer-Tarjan immediate dominators (`idom`) and dominated subtree
//!   sizes for architectural chokepoints, pruning unreachable islands first.
//! - `O(V + E)` iterative Tarjan DFS for articulation points (`components_split`) and
//!   bridge edges using the strict back-edge rule `low[u] = low[u].min(disc[v])`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use pano_core::{EdgeKind, FileId, NodeKind};
use pano_storage::StackedGraph;
use pano_storage::cg_format::NODE_FLAG_ENTRYPOINT;
use serde::{Deserialize, Serialize};

use crate::engine::QueryEngine;

/// Default Leiden resolution parameter (`gamma`), empirically calibrated (`MoJoFM >= 60%`).
pub const DEFAULT_LEIDEN_GAMMA: f64 = 0.25;
/// Minimum valid Leiden resolution parameter (`gamma`).
pub const MIN_LEIDEN_GAMMA: f64 = 0.05;
/// Maximum valid Leiden resolution parameter (`gamma`).
pub const MAX_LEIDEN_GAMMA: f64 = 2.0;

/// Fixed SplitMix64 seed (`"PANOLEID"`) for bit-identical deterministic Leiden runs.
const LEIDEN_SEED: u64 = 0x5041_4E4F_4C45_4944;
/// Floating-point gain convergence tolerance.
const LEIDEN_EPS: f64 = 1e-10;
/// Maximum recursive split depth for oversized communities.
const MAX_SPLIT_DEPTH: usize = 3;
/// Maximum aggregation levels in a single Leiden invocation.
const MAX_LEIDEN_LEVELS: usize = 64;
/// Minimum outgoing re-export edge ratio to classify a file as a barrel hub.
const BARREL_REEXPORT_RATIO: f64 = 0.8;
/// Minimum incoming file degree to classify a file as a barrel hub.
const BARREL_MIN_IN_DEG: usize = 5;

/// Validate a user-supplied Leiden resolution parameter `gamma` (`0.05..=2.0`, finite).
pub fn validate_leiden_gamma(gamma: f64) -> Result<f64, String> {
    if !gamma.is_finite() || !(MIN_LEIDEN_GAMMA..=MAX_LEIDEN_GAMMA).contains(&gamma) {
        return Err(format!(
            "invalid gamma={gamma}: must be a finite number in {MIN_LEIDEN_GAMMA}..={MAX_LEIDEN_GAMMA}"
        ));
    }
    Ok(gamma)
}

/// Clamp `gamma` to `[MIN_LEIDEN_GAMMA, MAX_LEIDEN_GAMMA]`, falling back to
/// [`DEFAULT_LEIDEN_GAMMA`] if non-finite.
#[must_use]
pub fn clamp_leiden_gamma(gamma: f64) -> f64 {
    if !gamma.is_finite() {
        DEFAULT_LEIDEN_GAMMA
    } else {
        gamma.clamp(MIN_LEIDEN_GAMMA, MAX_LEIDEN_GAMMA)
    }
}

/// Deterministic `SplitMix64` PRNG for reproducible node visitation orders.
#[derive(Debug, Clone)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = (self.next_u64() as usize) % (i + 1);
            slice.swap(i, j);
        }
    }
}

/// Directed weighted file-level topology graph projected from symbol CSR edges.
#[derive(Debug, Clone)]
pub struct FileTopologyGraph {
    /// Repo-relative POSIX paths sorted deterministically by `(path, file_id)`.
    pub paths: Vec<String>,
    /// Corresponding `FileId` for each vertex `0..paths.len()`.
    pub file_ids: Vec<FileId>,
    /// Directed outgoing adjacency list `(dst_idx, weight)` sorted by `dst_idx`.
    pub dir_edges: Vec<Vec<(usize, f64)>>,
    /// Number of distinct incoming neighbor files per vertex.
    pub in_deg: Vec<usize>,
    /// Number of distinct outgoing neighbor files per vertex.
    pub out_deg: Vec<usize>,
    /// Total outgoing cross-file projected edge count (raw symbol edges).
    pub out_total_edges: Vec<usize>,
    /// Outgoing cross-file re-export edge count (`EdgeKind::Exports` + pure-barrel `Imports`).
    pub out_reexport_edges: Vec<usize>,
    /// True if the file contains an explicit entrypoint symbol (`NODE_FLAG_ENTRYPOINT`,
    /// `NodeKind::Route`, or `Function` named `"main"`).
    pub is_entrypoint: Vec<bool>,
}

/// A single architectural community detected by 3-phase CSR Leiden.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommunityCluster {
    pub id: usize,
    pub label: String,
    pub size: usize,
    pub internal_weight: f64,
    pub external_weight: f64,
    pub cohesion: f64,
    pub dominant_dir: String,
    pub files: Vec<String>,
}

/// Report returned by [`detect_communities`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommunityReport {
    pub gamma: f64,
    pub active_files: usize,
    pub isolates_filtered: usize,
    pub barrels_excluded: Vec<String>,
    pub oversized_splits: usize,
    pub modularity: f64,
    pub mojofm_vs_dirs: f64,
    pub ari_vs_dirs: f64,
    pub communities: Vec<CommunityCluster>,
}

/// A single architectural chokepoint node from Lengauer-Tarjan dominators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChokepointNode {
    pub file: String,
    pub idom: Option<String>,
    pub dominated_count: usize,
    pub direct_children: usize,
    pub in_degree: usize,
    pub out_degree: usize,
}

/// Report returned by [`detect_chokepoints`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChokepointReport {
    pub active_files: usize,
    pub reachable_files: usize,
    pub unreachable_pruned: usize,
    pub roots: Vec<String>,
    pub chokepoints: Vec<ChokepointNode>,
}

/// A single articulation point (cut vertex) in the undirected file graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArticulationPoint {
    pub file: String,
    pub components_split: usize,
    pub degree: usize,
}

/// Report returned by [`detect_bridges`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeReport {
    pub active_files: usize,
    pub isolates_filtered: usize,
    pub connected_components: usize,
    pub articulation_points: Vec<ArticulationPoint>,
    pub bridges: Vec<(String, String)>,
}

#[inline]
const fn is_topology_edge(kind: EdgeKind) -> bool {
    matches!(
        kind,
        EdgeKind::Imports
            | EdgeKind::Exports
            | EdgeKind::Calls
            | EdgeKind::References
            | EdgeKind::Extends
            | EdgeKind::Implements
            | EdgeKind::TypeOf
            | EdgeKind::Instantiates
    )
}

#[inline]
const fn is_logic_symbol_kind(kind: NodeKind) -> bool {
    matches!(
        kind,
        NodeKind::Class
            | NodeKind::Struct
            | NodeKind::Interface
            | NodeKind::Trait
            | NodeKind::Protocol
            | NodeKind::Function
            | NodeKind::Method
            | NodeKind::Enum
            | NodeKind::Route
            | NodeKind::Component
            | NodeKind::Union
    )
}

fn is_barrel_filename(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    matches!(
        base,
        "index.ts"
            | "index.tsx"
            | "index.js"
            | "index.jsx"
            | "index.mjs"
            | "index.cjs"
            | "__init__.py"
            | "mod.rs"
            | "lib.rs"
    )
}

/// Ground-truth directory label using the first 1-2 parent directory segments.
///
/// Examples:
/// - `"src/auth/login.ts"` -> `"src/auth"`
/// - `"src/auth/oauth/google.ts"` -> `"src/auth"`
/// - `"auth/login.ts"` -> `"auth"`
/// - `"main.rs"` -> `"."`
#[must_use]
pub fn dir_ground_truth_label(path: &str) -> String {
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.len() <= 1 {
        return ".".to_string();
    }
    let dir_parts = &parts[..parts.len() - 1];
    if dir_parts.len() == 1 {
        dir_parts[0].to_string()
    } else {
        format!("{}/{}", dir_parts[0], dir_parts[1])
    }
}

impl FileTopologyGraph {
    /// Project the live symbol CSR graph from a [`QueryEngine`] to a deterministic
    /// file-level directed weighted graph.
    #[must_use]
    pub fn from_engine(engine: &QueryEngine) -> Self {
        let mut files: Vec<(String, FileId)> = engine
            .all_files()
            .into_iter()
            .map(|fe| (fe.path.clone(), fe.file_id))
            .collect();
        files.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let n = files.len();
        let mut paths = Vec::with_capacity(n);
        let mut file_ids = Vec::with_capacity(n);
        let mut fid_to_idx: BTreeMap<FileId, usize> = BTreeMap::new();
        for (idx, (path, fid)) in files.into_iter().enumerate() {
            paths.push(path);
            file_ids.push(fid);
            fid_to_idx.insert(fid, idx);
        }

        let mut is_entrypoint = vec![false; n];
        let mut has_logic_symbol = vec![false; n];
        let mut raw_edges: Vec<BTreeMap<usize, f64>> = vec![BTreeMap::new(); n];
        let mut out_total_edges = vec![0usize; n];
        let mut out_export_edges = vec![0usize; n];
        let mut out_import_edges = vec![0usize; n];

        let live_nids = engine.all_live_node_ids();
        let mut nid_to_file: BTreeMap<u32, usize> = BTreeMap::new();
        let mut live_recs = Vec::with_capacity(live_nids.len());
        for nid in live_nids {
            let Some(rec) = engine.get_node(nid) else {
                continue;
            };
            let Some(&fidx) = fid_to_idx.get(&rec.file_id) else {
                continue;
            };
            nid_to_file.insert(nid.raw(), fidx);
            if (rec.flags & NODE_FLAG_ENTRYPOINT) != 0
                || rec.kind == NodeKind::Route
                || (rec.kind == NodeKind::Function && rec.name == "main")
            {
                is_entrypoint[fidx] = true;
            }
            if is_logic_symbol_kind(rec.kind) {
                has_logic_symbol[fidx] = true;
            }
            live_recs.push((nid, fidx));
        }

        for (nid, src_idx) in live_recs {
            for edge in engine.forward_neighbors(nid) {
                if !is_topology_edge(edge.kind) {
                    continue;
                }
                let Some(&dst_idx) = nid_to_file.get(&edge.peer.raw()) else {
                    continue;
                };
                if src_idx == dst_idx {
                    continue;
                }
                *raw_edges[src_idx].entry(dst_idx).or_insert(0.0) += 1.0;
                out_total_edges[src_idx] += 1;
                match edge.kind {
                    EdgeKind::Exports => out_export_edges[src_idx] += 1,
                    EdgeKind::Imports => out_import_edges[src_idx] += 1,
                    _ => {}
                }
            }
        }

        let mut out_reexport_edges = vec![0usize; n];
        for idx in 0..n {
            let pure_barrel = is_barrel_filename(&paths[idx]) && !has_logic_symbol[idx];
            out_reexport_edges[idx] = if pure_barrel {
                out_export_edges[idx] + out_import_edges[idx]
            } else {
                out_export_edges[idx]
            };
        }

        Self::finalize(
            paths,
            file_ids,
            raw_edges,
            out_total_edges,
            out_reexport_edges,
            is_entrypoint,
        )
    }

    /// Project a [`StackedGraph`] and file table directly to a deterministic file-level
    /// directed weighted graph.
    #[must_use]
    pub fn from_stacked_graph(stacked: &StackedGraph, files: &[(FileId, String)]) -> Self {
        let mut sorted: Vec<(String, FileId)> = files
            .iter()
            .map(|(fid, p)| (p.clone(), *fid))
            .collect();
        sorted.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let n = sorted.len();
        let mut paths = Vec::with_capacity(n);
        let mut file_ids = Vec::with_capacity(n);
        let mut fid_to_idx: BTreeMap<FileId, usize> = BTreeMap::new();
        for (idx, (path, fid)) in sorted.into_iter().enumerate() {
            paths.push(path);
            file_ids.push(fid);
            fid_to_idx.insert(fid, idx);
        }

        let mut is_entrypoint = vec![false; n];
        let mut has_logic_symbol = vec![false; n];
        let mut raw_edges: Vec<BTreeMap<usize, f64>> = vec![BTreeMap::new(); n];
        let mut out_total_edges = vec![0usize; n];
        let mut out_export_edges = vec![0usize; n];
        let mut out_import_edges = vec![0usize; n];

        let live_nids = stacked.all_live_node_ids();
        let mut nid_to_file: BTreeMap<u32, usize> = BTreeMap::new();
        let mut live_recs = Vec::with_capacity(live_nids.len());
        for nid in live_nids {
            let Some(rec) = stacked.get_node(nid) else {
                continue;
            };
            let Some(&fidx) = fid_to_idx.get(&rec.file_id) else {
                continue;
            };
            nid_to_file.insert(nid.raw(), fidx);
            if (rec.flags & NODE_FLAG_ENTRYPOINT) != 0
                || rec.kind == NodeKind::Route
                || (rec.kind == NodeKind::Function && rec.name == "main")
            {
                is_entrypoint[fidx] = true;
            }
            if is_logic_symbol_kind(rec.kind) {
                has_logic_symbol[fidx] = true;
            }
            live_recs.push((nid, fidx));
        }

        for (nid, src_idx) in live_recs {
            for edge in stacked.forward_neighbors(nid) {
                if !is_topology_edge(edge.kind) {
                    continue;
                }
                let Some(&dst_idx) = nid_to_file.get(&edge.peer.raw()) else {
                    continue;
                };
                if src_idx == dst_idx {
                    continue;
                }
                *raw_edges[src_idx].entry(dst_idx).or_insert(0.0) += 1.0;
                out_total_edges[src_idx] += 1;
                match edge.kind {
                    EdgeKind::Exports => out_export_edges[src_idx] += 1,
                    EdgeKind::Imports => out_import_edges[src_idx] += 1,
                    _ => {}
                }
            }
        }

        let mut out_reexport_edges = vec![0usize; n];
        for idx in 0..n {
            let pure_barrel = is_barrel_filename(&paths[idx]) && !has_logic_symbol[idx];
            out_reexport_edges[idx] = if pure_barrel {
                out_export_edges[idx] + out_import_edges[idx]
            } else {
                out_export_edges[idx]
            };
        }

        Self::finalize(
            paths,
            file_ids,
            raw_edges,
            out_total_edges,
            out_reexport_edges,
            is_entrypoint,
        )
    }

    /// Construct a deterministic file topology graph from explicit directed weighted edges
    /// `(src_path, dst_path, weight, is_reexport)`.
    #[must_use]
    pub fn from_weighted_edges(
        files: &[&str],
        edges: &[(&str, &str, f64, bool)],
        entrypoints: &[&str],
    ) -> Self {
        let mut sorted: Vec<String> = files.iter().map(|s| (*s).to_string()).collect();
        sorted.sort();
        sorted.dedup();

        let n = sorted.len();
        let file_ids: Vec<FileId> = (0..n).map(|i| FileId(i as u32 + 1)).collect();
        let mut path_to_idx: BTreeMap<&str, usize> = BTreeMap::new();
        for (i, p) in sorted.iter().enumerate() {
            path_to_idx.insert(p.as_str(), i);
        }

        let entry_set: BTreeSet<&str> = entrypoints.iter().copied().collect();
        let is_entrypoint: Vec<bool> = sorted
            .iter()
            .map(|p| entry_set.contains(p.as_str()))
            .collect();

        let mut raw_edges: Vec<BTreeMap<usize, f64>> = vec![BTreeMap::new(); n];
        let mut out_total_edges = vec![0usize; n];
        let mut out_reexport_edges = vec![0usize; n];

        for &(src, dst, weight, is_reexport) in edges {
            if !weight.is_finite() || weight <= 0.0 {
                continue;
            }
            let (Some(&su), Some(&dv)) = (path_to_idx.get(src), path_to_idx.get(dst)) else {
                continue;
            };
            if su == dv {
                continue;
            }
            *raw_edges[su].entry(dv).or_insert(0.0) += weight;
            out_total_edges[su] += 1;
            if is_reexport {
                out_reexport_edges[su] += 1;
            }
        }

        Self::finalize(
            sorted,
            file_ids,
            raw_edges,
            out_total_edges,
            out_reexport_edges,
            is_entrypoint,
        )
    }

    fn finalize(
        paths: Vec<String>,
        file_ids: Vec<FileId>,
        raw_edges: Vec<BTreeMap<usize, f64>>,
        out_total_edges: Vec<usize>,
        out_reexport_edges: Vec<usize>,
        is_entrypoint: Vec<bool>,
    ) -> Self {
        let n = paths.len();
        let mut dir_edges: Vec<Vec<(usize, f64)>> = Vec::with_capacity(n);
        let mut in_deg = vec![0usize; n];
        let mut out_deg = vec![0usize; n];

        for (u, map) in raw_edges.into_iter().enumerate() {
            out_deg[u] = map.len();
            let mut adj = Vec::with_capacity(map.len());
            for (v, w) in map {
                if w > 0.0 {
                    in_deg[v] += 1;
                    adj.push((v, w));
                }
            }
            dir_edges.push(adj);
        }

        Self {
            paths,
            file_ids,
            dir_edges,
            in_deg,
            out_deg,
            out_total_edges,
            out_reexport_edges,
            is_entrypoint,
        }
    }

    /// Number of files in this topology graph.
    #[must_use]
    pub fn len(&self) -> usize {
        self.paths.len()
    }

    /// True if there are no files in this topology graph.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    /// True if file `u` has degree 0 (neither incoming nor outgoing cross-file edges).
    #[inline]
    #[must_use]
    pub fn is_isolate(&self, u: usize) -> bool {
        self.in_deg[u] == 0 && self.out_deg[u] == 0
    }

    /// True if file `u` qualifies as a barrel re-export hub
    /// (`out_reexport_ratio >= 0.8 && in_deg >= 5`).
    #[inline]
    #[must_use]
    pub fn is_barrel_hub(&self, u: usize) -> bool {
        if self.in_deg[u] < BARREL_MIN_IN_DEG || self.out_total_edges[u] == 0 {
            return false;
        }
        let ratio = self.out_reexport_edges[u] as f64 / self.out_total_edges[u] as f64;
        ratio >= BARREL_REEXPORT_RATIO
    }
}

// =============================================================================
// 1. Seeded Deterministic 3-Phase CSR Leiden (`detect_communities`)
// =============================================================================

/// Internal undirected weighted CSR-style graph used by the 3-phase Leiden engine.
#[derive(Debug, Clone)]
struct WeightedUndirGraph {
    /// Vertex weights (`1.0` for original files, sum of original file counts for super-nodes).
    node_sizes: Vec<f64>,
    /// Sorted neighbor lists `(neighbor_idx, weight)` with `neighbor_idx != u`.
    adj: Vec<Vec<(usize, f64)>>,
}

impl WeightedUndirGraph {
    fn num_nodes(&self) -> usize {
        self.node_sizes.len()
    }

    fn induced_subgraph(&self, nodes: &[usize]) -> Self {
        let m = nodes.len();
        let mut global_to_local: BTreeMap<usize, usize> = BTreeMap::new();
        for (li, &gi) in nodes.iter().enumerate() {
            global_to_local.insert(gi, li);
        }
        let mut node_sizes = Vec::with_capacity(m);
        let mut adj = vec![Vec::new(); m];
        for (li, &gi) in nodes.iter().enumerate() {
            node_sizes.push(self.node_sizes[gi]);
            for &(gn, w) in &self.adj[gi] {
                if let Some(&ln) = global_to_local.get(&gn)
                    && ln != li
                {
                    adj[li].push((ln, w));
                }
            }
            adj[li].sort_by_key(|&(ln, _)| ln);
        }
        Self { node_sizes, adj }
    }
}

/// Detect architectural communities lazily from a [`QueryEngine`] via seeded 3-phase
/// CSR Leiden with resolution parameter `gamma` (clamped to `[0.05, 2.0]`).
#[must_use]
pub fn detect_communities(engine: &QueryEngine, gamma: f64) -> CommunityReport {
    let graph = FileTopologyGraph::from_engine(engine);
    detect_communities_on_graph(&graph, gamma)
}

/// Run seeded 3-phase CSR Leiden on a pre-projected [`FileTopologyGraph`].
#[must_use]
pub fn detect_communities_on_graph(graph: &FileTopologyGraph, gamma: f64) -> CommunityReport {
    let gamma = clamp_leiden_gamma(gamma);
    let total = graph.len();

    let mut isolates_filtered = 0usize;
    let mut barrels_excluded = Vec::new();
    let mut active_orig_indices = Vec::new();

    for u in 0..total {
        if graph.is_isolate(u) {
            isolates_filtered += 1;
        } else if graph.is_barrel_hub(u) {
            barrels_excluded.push(graph.paths[u].clone());
        } else {
            active_orig_indices.push(u);
        }
    }
    barrels_excluded.sort();

    let active_n = active_orig_indices.len();
    if active_n == 0 {
        return CommunityReport {
            gamma,
            active_files: 0,
            isolates_filtered,
            barrels_excluded,
            oversized_splits: 0,
            modularity: 0.0,
            mojofm_vs_dirs: 100.0,
            ari_vs_dirs: 1.0,
            communities: Vec::new(),
        };
    }

    // Build dense mapping from original file index -> active vertex index `0..active_n`.
    let mut orig_to_active = vec![usize::MAX; total];
    for (ai, &orig) in active_orig_indices.iter().enumerate() {
        orig_to_active[orig] = ai;
    }

    // Build undirected weighted graph over active vertices.
    let mut undir_maps: Vec<BTreeMap<usize, f64>> = vec![BTreeMap::new(); active_n];
    for (au, &orig_u) in active_orig_indices.iter().enumerate() {
        for &(orig_v, w) in &graph.dir_edges[orig_u] {
            let av = orig_to_active[orig_v];
            if av == usize::MAX || av == au {
                continue;
            }
            *undir_maps[au].entry(av).or_insert(0.0) += w;
            *undir_maps[av].entry(au).or_insert(0.0) += w;
        }
    }

    let undir = WeightedUndirGraph {
        node_sizes: vec![1.0; active_n],
        adj: undir_maps
            .into_iter()
            .map(|m| m.into_iter().collect())
            .collect(),
    };

    let mut rng = SplitMix64::new(LEIDEN_SEED);
    let initial_comm = run_leiden_cpm(&undir, gamma, &mut rng);

    // Group vertices by initial community (deterministically sorted).
    let mut initial_groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (v, &c) in initial_comm.iter().enumerate() {
        initial_groups.entry(c).or_default().push(v);
    }

    // Recursive split for oversized communities: size > active_n * 0.25 && size >= 10.
    let mut final_groups: Vec<Vec<usize>> = Vec::new();
    let mut oversized_splits = 0usize;
    let size_threshold = active_n as f64 * 0.25;

    for (_, members) in initial_groups {
        recursive_split_cluster(
            &undir,
            members,
            gamma,
            size_threshold,
            0,
            &mut rng,
            &mut oversized_splits,
            &mut final_groups,
        );
    }

    // Map each active vertex to its final community id after sorting clusters deterministically.
    // First compute per-cluster metadata and sort by (-size, first_file_path).
    let mut cluster_drafts: Vec<(Vec<usize>, Vec<String>)> = final_groups
        .into_iter()
        .map(|mut members| {
            members.sort_unstable();
            let mut files: Vec<String> = members
                .iter()
                .map(|&ai| graph.paths[active_orig_indices[ai]].clone())
                .collect();
            files.sort();
            (members, files)
        })
        .collect();

    cluster_drafts.sort_by(|a, b| {
        b.1.len()
            .cmp(&a.1.len())
            .then_with(|| a.1.first().cmp(&b.1.first()))
    });

    let mut final_comm = vec![0usize; active_n];
    for (cid, (members, _)) in cluster_drafts.iter().enumerate() {
        for &ai in members {
            final_comm[ai] = cid;
        }
    }

    let modularity = compute_modularity(&undir, &final_comm);

    // Evaluate MoJoFM and ARI against parent-directory ground-truth partition.
    let mut dir_to_id: BTreeMap<String, usize> = BTreeMap::new();
    let mut truth_labels = Vec::with_capacity(active_n);
    for &orig in &active_orig_indices {
        let dir = dir_ground_truth_label(&graph.paths[orig]);
        let next_id = dir_to_id.len();
        let did = *dir_to_id.entry(dir).or_insert(next_id);
        truth_labels.push(did);
    }
    let mojofm_vs_dirs = mojofm(&final_comm, &truth_labels);
    let ari_vs_dirs = adjusted_rand_index(&final_comm, &truth_labels);

    // Build final `CommunityCluster` structs with internal/external weight & cohesion.
    let mut communities = Vec::with_capacity(cluster_drafts.len());
    for (cid, (members, files)) in cluster_drafts.into_iter().enumerate() {
        let mut internal_double = 0.0f64;
        let mut external_weight = 0.0f64;
        for &u in &members {
            for &(v, w) in &undir.adj[u] {
                if final_comm[v] == cid {
                    internal_double += w;
                } else {
                    external_weight += w;
                }
            }
        }
        let internal_weight = internal_double * 0.5;
        let total_w = internal_weight + external_weight;
        let cohesion = if total_w > 0.0 {
            internal_weight / total_w
        } else {
            1.0
        };

        let mut dir_counts: BTreeMap<String, usize> = BTreeMap::new();
        for f in &files {
            *dir_counts.entry(dir_ground_truth_label(f)).or_insert(0) += 1;
        }
        let dominant_dir = dir_counts
            .into_iter()
            .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
            .map(|(d, _)| d)
            .unwrap_or_else(|| ".".to_string());

        let label = if dominant_dir == "." {
            files.first().cloned().unwrap_or_else(|| format!("c{cid}"))
        } else {
            dominant_dir.clone()
        };

        communities.push(CommunityCluster {
            id: cid,
            label,
            size: files.len(),
            internal_weight,
            external_weight,
            cohesion,
            dominant_dir,
            files,
        });
    }

    CommunityReport {
        gamma,
        active_files: active_n,
        isolates_filtered,
        barrels_excluded,
        oversized_splits,
        modularity,
        mojofm_vs_dirs,
        ari_vs_dirs,
        communities,
    }
}

#[allow(clippy::too_many_arguments)]
fn recursive_split_cluster(
    undir: &WeightedUndirGraph,
    members: Vec<usize>,
    cur_gamma: f64,
    size_threshold: f64,
    depth: usize,
    rng: &mut SplitMix64,
    oversized_splits: &mut usize,
    out: &mut Vec<Vec<usize>>,
) {
    let is_oversized = (members.len() as f64) > size_threshold && members.len() >= 10;
    if !is_oversized || depth >= MAX_SPLIT_DEPTH {
        out.push(members);
        return;
    }

    let next_gamma = cur_gamma * 2.0;
    let sub = undir.induced_subgraph(&members);
    let sub_comm = run_leiden_cpm(&sub, next_gamma, rng);

    let mut sub_groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (local_idx, &c) in sub_comm.iter().enumerate() {
        sub_groups.entry(c).or_default().push(members[local_idx]);
    }

    if sub_groups.len() <= 1 {
        // Retry deeper with another 2x resolution bump if depth budget remains;
        // otherwise keep the indivisible cluster intact.
        if depth + 1 < MAX_SPLIT_DEPTH {
            recursive_split_cluster(
                undir,
                members,
                next_gamma,
                size_threshold,
                depth + 1,
                rng,
                oversized_splits,
                out,
            );
        } else {
            out.push(members);
        }
        return;
    }

    *oversized_splits += 1;
    for (_, child) in sub_groups {
        recursive_split_cluster(
            undir,
            child,
            next_gamma,
            size_threshold,
            depth + 1,
            rng,
            oversized_splits,
            out,
        );
    }
}

/// Core 3-phase Leiden algorithm (Traag, Waltman & van Eck 2019) under CPM objective.
fn run_leiden_cpm(graph: &WeightedUndirGraph, gamma: f64, rng: &mut SplitMix64) -> Vec<usize> {
    let orig_n = graph.num_nodes();
    if orig_n <= 1 {
        return vec![0; orig_n];
    }

    let mut cur_graph = graph.clone();
    let mut cur_comm: Vec<usize> = (0..orig_n).collect();
    let mut orig_to_cur: Vec<usize> = (0..orig_n).collect();

    for _level in 0..MAX_LEIDEN_LEVELS {
        let cur_n = cur_graph.num_nodes();

        // Phase 1: Fast local moving (queue-based node relocation maximizing CPM gain).
        move_nodes_fast(&cur_graph, &mut cur_comm, gamma, rng);
        let p1_count = compact_partition(&mut cur_comm);

        // Termination check: every super-node is in its own Phase-1 community.
        if p1_count == cur_n {
            break;
        }

        // Phase 2: Leiden refinement within each Phase-1 partition, guaranteeing
        // every refined subcluster is internally connected and well-connected.
        let mut refined_comm = refine_partition(&cur_graph, &cur_comm, gamma, rng);
        let refined_count = compact_partition(&mut refined_comm);

        // If refinement left every node as a singleton (cannot coarsen further),
        // adopt the connected refined partition and terminate.
        if refined_count == cur_n {
            cur_comm = refined_comm;
            break;
        }

        // Phase 3: Aggregation — collapse refined subclusters into super-nodes while
        // preserving Phase-1 partition assignment as initial super-node partition.
        let (agg_graph, agg_init_comm) =
            aggregate_graph(&cur_graph, &cur_comm, &refined_comm, refined_count);

        for slot in &mut orig_to_cur {
            *slot = refined_comm[*slot];
        }
        cur_graph = agg_graph;
        cur_comm = agg_init_comm;
    }

    let mut final_comm = vec![0usize; orig_n];
    for i in 0..orig_n {
        final_comm[i] = cur_comm[orig_to_cur[i]];
    }
    compact_partition(&mut final_comm);
    final_comm
}

/// Phase 1: Queue-based fast local moving maximizing CPM gain `delta_q > LEIDEN_EPS`.
fn move_nodes_fast(
    graph: &WeightedUndirGraph,
    comm: &mut [usize],
    gamma: f64,
    rng: &mut SplitMix64,
) {
    let n = graph.num_nodes();
    if n <= 1 {
        return;
    }

    let max_c = comm.iter().copied().max().unwrap_or(0);
    let cap = n.max(max_c + 1);
    let mut comm_size = vec![0.0f64; cap];
    let mut comm_count = vec![0usize; cap];
    for v in 0..n {
        let c = comm[v];
        comm_size[c] += graph.node_sizes[v];
        comm_count[c] += 1;
    }

    let mut empty_comms: Vec<usize> = (0..cap).rev().filter(|&c| comm_count[c] == 0).collect();

    let mut order: Vec<usize> = (0..n).collect();
    rng.shuffle(&mut order);

    let mut queue: VecDeque<usize> = order.into_iter().collect();
    let mut in_queue = vec![true; n];

    let mut comm_weights = vec![0.0f64; cap];
    let mut touched = Vec::with_capacity(32);

    let max_moves = n.saturating_mul(64).max(1024);
    let mut moves = 0usize;

    while let Some(v) = queue.pop_front() {
        in_queue[v] = false;
        let old_c = comm[v];
        let nv = graph.node_sizes[v];

        for &(u, w) in &graph.adj[v] {
            let cu = comm[u];
            if comm_weights[cu] == 0.0 {
                touched.push(cu);
            }
            comm_weights[cu] += w;
        }
        touched.sort_unstable();

        let k_old = comm_weights[old_c];
        let old_rem_size = comm_size[old_c] - nv;
        let remove_loss = k_old - gamma * nv * old_rem_size;

        let mut best_c = old_c;
        let mut best_delta = 0.0f64;
        let mut move_to_empty = false;

        // Evaluate moving `v` into a fresh singleton community (if not already alone).
        if comm_count[old_c] > 1 {
            let delta_empty = -remove_loss;
            if delta_empty > best_delta + LEIDEN_EPS {
                best_delta = delta_empty;
                move_to_empty = true;
            }
        }

        // Evaluate moving `v` into each neighboring community in sorted order.
        for &c in &touched {
            if c == old_c {
                continue;
            }
            let delta = (comm_weights[c] - gamma * nv * comm_size[c]) - remove_loss;
            if delta > best_delta + LEIDEN_EPS {
                best_delta = delta;
                best_c = c;
                move_to_empty = false;
            }
        }

        for &c in &touched {
            comm_weights[c] = 0.0;
        }
        touched.clear();

        if move_to_empty || best_c != old_c {
            let new_c = if move_to_empty {
                if let Some(ec) = empty_comms.pop() {
                    ec
                } else {
                    let nc = comm_size.len();
                    comm_size.push(0.0);
                    comm_count.push(0);
                    comm_weights.push(0.0);
                    nc
                }
            } else {
                best_c
            };

            comm[v] = new_c;
            comm_size[old_c] -= nv;
            comm_count[old_c] -= 1;
            if comm_count[old_c] == 0 {
                comm_size[old_c] = 0.0;
                empty_comms.push(old_c);
            }
            comm_size[new_c] += nv;
            comm_count[new_c] += 1;

            for &(u, _) in &graph.adj[v] {
                if comm[u] != new_c && !in_queue[u] {
                    in_queue[u] = true;
                    queue.push_back(u);
                }
            }

            moves += 1;
            if moves >= max_moves {
                break;
            }
        }
    }
}

/// Phase 2: Leiden refinement within each Phase-1 community.
///
/// Resets nodes inside each Phase-1 community `p` to singletons and merges only
/// well-connected subclusters satisfying
/// `edge_weight >= gamma * size_s * (size_p - size_s)`.
/// Every resulting refined subcluster is guaranteed to be internally connected.
fn refine_partition(
    graph: &WeightedUndirGraph,
    p1_comm: &[usize],
    gamma: f64,
    rng: &mut SplitMix64,
) -> Vec<usize> {
    let n = graph.num_nodes();
    let mut refined = vec![0usize; n];
    for (v, slot) in refined.iter_mut().enumerate() {
        *slot = v;
    }

    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (v, &c) in p1_comm.iter().enumerate() {
        groups.entry(c).or_default().push(v);
    }

    let mut sub_size: Vec<f64> = graph.node_sizes.clone();
    let mut sub_count: Vec<usize> = vec![1usize; n];
    let mut sub_ext_in_p: Vec<f64> = vec![0.0; n];
    let mut node_in_p_weight: Vec<f64> = vec![0.0; n];

    let mut sub_weights = vec![0.0f64; n];
    let mut touched_subs = Vec::with_capacity(32);

    for (p_id, mut members) in groups {
        if members.len() <= 1 {
            continue;
        }
        members.sort_unstable();

        let size_p: f64 = members.iter().map(|&v| graph.node_sizes[v]).sum();

        // Precompute initial within-partition degree for each singleton in `p`.
        for &v in &members {
            let mut w_in_p = 0.0f64;
            for &(u, w) in &graph.adj[v] {
                if p1_comm[u] == p_id {
                    w_in_p += w;
                }
            }
            node_in_p_weight[v] = w_in_p;
            sub_ext_in_p[v] = w_in_p;
        }

        // Seeded deterministic visit order inside `p`.
        rng.shuffle(&mut members);

        for &v in &members {
            let cur_s = refined[v];
            if sub_count[cur_s] != 1 {
                continue;
            }
            let nv = graph.node_sizes[v];
            let k_v_in_p = node_in_p_weight[v];
            // Only well-connected singletons initiate merges.
            if k_v_in_p + LEIDEN_EPS < gamma * nv * (size_p - nv) {
                continue;
            }

            for &(u, w) in &graph.adj[v] {
                if p1_comm[u] != p_id {
                    continue;
                }
                let su = refined[u];
                if su == cur_s {
                    continue;
                }
                if sub_weights[su] == 0.0 {
                    touched_subs.push(su);
                }
                sub_weights[su] += w;
            }
            touched_subs.sort_unstable();

            let mut best_s = None;
            let mut best_delta = f64::NEG_INFINITY;

            for &s in &touched_subs {
                let w_to_s = sub_weights[s];
                if w_to_s <= 0.0 {
                    continue;
                }
                let ss = sub_size[s];
                // Candidate subcluster `s` must be well-connected to `p \ s`.
                if sub_ext_in_p[s] + LEIDEN_EPS < gamma * ss * (size_p - ss) {
                    continue;
                }
                let delta = w_to_s - gamma * nv * ss;
                if delta >= -LEIDEN_EPS && delta > best_delta + LEIDEN_EPS {
                    best_delta = delta;
                    best_s = Some(s);
                }
            }

            if let Some(target_s) = best_s {
                let w_to_s = sub_weights[target_s];
                refined[v] = target_s;
                sub_count[cur_s] -= 1;
                sub_size[cur_s] = 0.0;
                sub_ext_in_p[cur_s] = 0.0;

                sub_count[target_s] += 1;
                sub_size[target_s] += nv;
                sub_ext_in_p[target_s] = (sub_ext_in_p[target_s] + k_v_in_p - 2.0 * w_to_s).max(0.0);
            }

            for &s in &touched_subs {
                sub_weights[s] = 0.0;
            }
            touched_subs.clear();
        }
    }

    refined
}

/// Phase 3: Collapse refined subclusters into super-nodes, preserving Phase-1
/// partition assignment as the initial super-node partition.
fn aggregate_graph(
    graph: &WeightedUndirGraph,
    p1_comm: &[usize],
    refined_comm: &[usize],
    refined_count: usize,
) -> (WeightedUndirGraph, Vec<usize>) {
    let n = graph.num_nodes();
    let mut node_sizes = vec![0.0f64; refined_count];
    let mut init_comm = vec![0usize; refined_count];
    let mut seen_super = vec![false; refined_count];

    for v in 0..n {
        let s = refined_comm[v];
        node_sizes[s] += graph.node_sizes[v];
        if !seen_super[s] {
            init_comm[s] = p1_comm[v];
            seen_super[s] = true;
        }
    }

    let mut edge_maps: Vec<BTreeMap<usize, f64>> = vec![BTreeMap::new(); refined_count];
    for u in 0..n {
        let su = refined_comm[u];
        for &(v, w) in &graph.adj[u] {
            let sv = refined_comm[v];
            if su != sv {
                *edge_maps[su].entry(sv).or_insert(0.0) += w;
            }
        }
    }

    let adj = edge_maps
        .into_iter()
        .map(|m| m.into_iter().collect())
        .collect();
    compact_partition(&mut init_comm);

    (WeightedUndirGraph { node_sizes, adj }, init_comm)
}

/// Compact community IDs deterministically to `0..k` by first occurrence in node order.
fn compact_partition(comm: &mut [usize]) -> usize {
    let mut remap: BTreeMap<usize, usize> = BTreeMap::new();
    for slot in comm.iter_mut() {
        let next = remap.len();
        let mapped = *remap.entry(*slot).or_insert(next);
        *slot = mapped;
    }
    remap.len()
}

/// Compute Newman-Girvan modularity `Q` on an undirected weighted graph.
fn compute_modularity(graph: &WeightedUndirGraph, comm: &[usize]) -> f64 {
    let n = graph.num_nodes();
    if n == 0 {
        return 0.0;
    }
    let mut two_m = 0.0f64;
    let mut comm_deg: BTreeMap<usize, f64> = BTreeMap::new();
    let mut comm_in_double: BTreeMap<usize, f64> = BTreeMap::new();

    for u in 0..n {
        let cu = comm[u];
        let mut ku = 0.0f64;
        for &(v, w) in &graph.adj[u] {
            ku += w;
            if comm[v] == cu {
                *comm_in_double.entry(cu).or_insert(0.0) += w;
            }
        }
        two_m += ku;
        *comm_deg.entry(cu).or_insert(0.0) += ku;
    }

    if two_m <= 0.0 {
        return 0.0;
    }

    let mut q = 0.0f64;
    for (c, kc) in comm_deg {
        let two_ec = comm_in_double.get(&c).copied().unwrap_or(0.0);
        q += (two_ec / two_m) - (kc / two_m).powi(2);
    }
    q
}

// =============================================================================
// 2. Exact MoJoFM & Adjusted Rand Index Evaluators
// =============================================================================

/// Exact `MoJoFM` similarity (`0.0..=100.0`) between predicted cluster IDs and
/// ground-truth cluster IDs (Wen & Tzerpos 2004).
///
/// Uses maximum bipartite matching over tied maximum-overlap tags to compute the exact
/// minimum number of Move + Join operations `mno(pred, truth)`.
#[must_use]
pub fn mojofm(pred: &[usize], truth: &[usize]) -> f64 {
    assert_eq!(
        pred.len(),
        truth.len(),
        "mojofm requires equal-length partitions"
    );
    let n = pred.len();
    if n <= 1 {
        return 100.0;
    }

    let (pred_ids, ka) = compact_labels(pred);
    let (truth_ids, kb) = compact_labels(truth);

    // Contingency rows `row[a]` = map of `b -> count`.
    let mut rows: Vec<BTreeMap<usize, usize>> = vec![BTreeMap::new(); ka];
    let mut truth_sizes = vec![0usize; kb];
    for i in 0..n {
        *rows[pred_ids[i]].entry(truth_ids[i]).or_insert(0) += 1;
        truth_sizes[truth_ids[i]] += 1;
    }

    // For each predicted cluster `a`, find `max_j n_{a,j}` and all tied argmax tags.
    let mut sum_max_overlap = 0usize;
    let mut tag_edges: Vec<Vec<usize>> = Vec::with_capacity(ka);
    for row in &rows {
        let max_cnt = row.values().copied().max().unwrap_or(0);
        sum_max_overlap += max_cnt;
        let tags: Vec<usize> = row
            .iter()
            .filter_map(|(&b, &cnt)| (cnt == max_cnt && max_cnt > 0).then_some(b))
            .collect();
        tag_edges.push(tags);
    }

    // Maximum bipartite matching between `0..ka` and `0..kb` on `tag_edges`.
    let g_max = max_bipartite_matching(ka, kb, &tag_edges);

    // mno(A, B) = (n - sum_max_overlap) + (ka - g_max)
    let moves = n.saturating_sub(sum_max_overlap);
    let joins = ka.saturating_sub(g_max);
    let mno = moves + joins;

    // Exact maximum possible mno over all partitions A for this ground-truth B.
    let max_mno = max_possible_mno(n, &truth_sizes);
    if max_mno == 0 {
        return if mno == 0 { 100.0 } else { 0.0 };
    }

    ((1.0 - (mno as f64 / max_mno as f64)) * 100.0).clamp(0.0, 100.0)
}

fn compact_labels(labels: &[usize]) -> (Vec<usize>, usize) {
    let mut map: BTreeMap<usize, usize> = BTreeMap::new();
    let mut out = Vec::with_capacity(labels.len());
    for &l in labels {
        let next = map.len();
        let id = *map.entry(l).or_insert(next);
        out.push(id);
    }
    (out, map.len())
}

fn max_bipartite_matching(left_n: usize, right_n: usize, adj: &[Vec<usize>]) -> usize {
    let mut match_right: Vec<Option<usize>> = vec![None; right_n];
    let mut matched = 0usize;

    fn dfs_augment(
        u: usize,
        adj: &[Vec<usize>],
        visited: &mut [bool],
        match_right: &mut [Option<usize>],
    ) -> bool {
        for &v in &adj[u] {
            if visited[v] {
                continue;
            }
            visited[v] = true;
            if match_right[v].is_none()
                || dfs_augment(match_right[v].unwrap(), adj, visited, match_right)
            {
                match_right[v] = Some(u);
                return true;
            }
        }
        false
    }

    let mut visited = vec![false; right_n];
    for u in 0..left_n {
        visited.fill(false);
        if dfs_augment(u, adj, &mut visited, &mut match_right) {
            matched += 1;
        }
    }
    matched
}

fn max_possible_mno(n: usize, truth_sizes: &[usize]) -> usize {
    let mut sizes: Vec<usize> = truth_sizes.iter().copied().filter(|&s| s > 0).collect();
    let k = sizes.len();
    if n <= 1 || k == 0 {
        return 0;
    }
    sizes.sort_unstable_by(|a, b| b.cmp(a));
    // Minimize `f = g + sum_i (max_j n_{ij} - 1)` over all partitions A:
    // - 1 mega-cluster achieves `f = sizes[0]`
    // - all singletons achieves `f = k`
    // - keeping top `r` clusters as singleton tags and absorbing clusters `r..k`
    //   into a sink dominated by cluster 0 (requiring `sizes[r] + 1` items from cluster 0)
    //   achieves `f = r + sizes[r]` whenever `r >= 1 && sizes[0] > sizes[r]`.
    let mut min_f = sizes[0].min(k);
    for (r, &sr) in sizes.iter().enumerate().skip(1) {
        if sizes[0] > sr {
            min_f = min_f.min(r + sr);
        }
    }
    n.saturating_sub(min_f)
}

/// Exact Adjusted Rand Index (`-1.0..=1.0`, Hubert & Arabie 1985).
#[must_use]
pub fn adjusted_rand_index(pred: &[usize], truth: &[usize]) -> f64 {
    assert_eq!(
        pred.len(),
        truth.len(),
        "adjusted_rand_index requires equal-length partitions"
    );
    let n = pred.len();
    if n <= 1 {
        return 1.0;
    }

    let (pred_ids, ka) = compact_labels(pred);
    let (truth_ids, kb) = compact_labels(truth);

    let mut row_sums = vec![0usize; ka];
    let mut col_sums = vec![0usize; kb];
    let mut cell_counts: BTreeMap<(usize, usize), usize> = BTreeMap::new();

    for i in 0..n {
        let a = pred_ids[i];
        let b = truth_ids[i];
        row_sums[a] += 1;
        col_sums[b] += 1;
        *cell_counts.entry((a, b)).or_insert(0) += 1;
    }

    let choose2 = |x: usize| -> f64 {
        if x < 2 {
            0.0
        } else {
            (x as f64) * ((x - 1) as f64) * 0.5
        }
    };

    let sum_nij: f64 = cell_counts.values().map(|&c| choose2(c)).sum();
    let sum_ai: f64 = row_sums.iter().map(|&a| choose2(a)).sum();
    let sum_bj: f64 = col_sums.iter().map(|&b| choose2(b)).sum();
    let total_pairs = choose2(n);

    let expected = (sum_ai * sum_bj) / total_pairs;
    let max_idx = 0.5 * (sum_ai + sum_bj);
    let denom = max_idx - expected;

    if denom.abs() <= 1e-15 {
        // Both partitions are trivial (e.g. both 1 cluster or both all singletons).
        if (sum_nij - expected).abs() <= 1e-15 && ka == kb {
            return 1.0;
        }
        return 0.0;
    }

    ((sum_nij - expected) / denom).clamp(-1.0, 1.0)
}

// =============================================================================
// 3. O(E alpha(V)) Lengauer-Tarjan Dominators (`detect_chokepoints`)
// =============================================================================

/// Exact dominator output for all reachable vertices (used by [`detect_chokepoints`]
/// and verified directly in unit tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DominatorTree {
    /// Immediate dominator per original file index (`None` if unreachable or dominated
    /// directly by the virtual super-root).
    pub idom: Vec<Option<usize>>,
    /// Dominated subtree size per original file index (`0` if unreachable).
    pub dominated_count: Vec<usize>,
    /// Reachable active file indices.
    pub reachable: Vec<usize>,
    /// Active files pruned because they are unreachable from the chosen roots.
    pub unreachable_pruned: usize,
    /// Selected root file indices.
    pub roots: Vec<usize>,
}

/// Detect architectural chokepoints lazily from a [`QueryEngine`] via `O(E alpha(V))`
/// Lengauer-Tarjan dominators.
#[must_use]
pub fn detect_chokepoints(engine: &QueryEngine) -> ChokepointReport {
    let graph = FileTopologyGraph::from_engine(engine);
    detect_chokepoints_on_graph(&graph)
}

/// Run Lengauer-Tarjan dominators on a pre-projected [`FileTopologyGraph`].
#[must_use]
pub fn detect_chokepoints_on_graph(graph: &FileTopologyGraph) -> ChokepointReport {
    let active_nodes: Vec<usize> = (0..graph.len()).filter(|&u| !graph.is_isolate(u)).collect();
    let dom = compute_dominators(graph, &active_nodes, None);

    let mut direct_children = vec![0usize; graph.len()];
    for &u in &dom.reachable {
        if let Some(d) = dom.idom[u] {
            direct_children[d] += 1;
        }
    }

    let mut chokepoints = Vec::new();
    for &u in &dom.reachable {
        let count = dom.dominated_count[u];
        if count <= 1 {
            continue;
        }
        chokepoints.push(ChokepointNode {
            file: graph.paths[u].clone(),
            idom: dom.idom[u].map(|d| graph.paths[d].clone()),
            dominated_count: count,
            direct_children: direct_children[u],
            in_degree: graph.in_deg[u],
            out_degree: graph.out_deg[u],
        });
    }

    chokepoints.sort_by(|a, b| {
        b.dominated_count
            .cmp(&a.dominated_count)
            .then_with(|| a.file.cmp(&b.file))
    });

    let roots = dom.roots.iter().map(|&u| graph.paths[u].clone()).collect();

    ChokepointReport {
        active_files: active_nodes.len(),
        reachable_files: dom.reachable.len(),
        unreachable_pruned: dom.unreachable_pruned,
        roots,
        chokepoints,
    }
}

/// Compute exact Lengauer-Tarjan dominators on `active_nodes` of `graph`.
#[must_use]
pub fn compute_dominators(
    graph: &FileTopologyGraph,
    active_nodes: &[usize],
    explicit_roots: Option<&[usize]>,
) -> DominatorTree {
    let n = graph.len();
    let mut is_active = vec![false; n];
    for &u in active_nodes {
        is_active[u] = true;
    }

    let roots: Vec<usize> = if let Some(custom) = explicit_roots {
        let mut r: Vec<usize> = custom.iter().copied().filter(|&u| u < n && is_active[u]).collect();
        r.sort_unstable();
        r.dedup();
        r
    } else {
        select_dominator_roots(graph, active_nodes, &is_active)
    };

    if active_nodes.is_empty() || roots.is_empty() {
        return DominatorTree {
            idom: vec![None; n],
            dominated_count: vec![0; n],
            reachable: Vec::new(),
            unreachable_pruned: active_nodes.len(),
            roots,
        };
    }

    // Virtual super-root has node index `n`, with edges to all selected roots.
    let super_root = n;
    let total_v = n + 1;

    // Step 1: Iterative DFS from `super_root` to prune unreachable islands and build
    // DFS numbering `1..=k` (with `vertex[1] = super_root`).
    let mut dfn = vec![0usize; total_v];
    let mut vertex: Vec<usize> = vec![0]; // 1-indexed
    let mut parent: Vec<usize> = vec![0]; // 1-indexed (DFS numbers)

    let mut stack: Vec<(usize, usize)> = Vec::new();
    dfn[super_root] = 1;
    vertex.push(super_root);
    parent.push(0);
    stack.push((super_root, 0));

    while let Some((u, idx)) = stack.last_mut() {
        let u_val = *u;
        let next_neighbor = if u_val == super_root {
            if *idx < roots.len() {
                let r = roots[*idx];
                *idx += 1;
                Some(r)
            } else {
                None
            }
        } else {
            let edges = &graph.dir_edges[u_val];
            let mut found = None;
            while *idx < edges.len() {
                let v = edges[*idx].0;
                *idx += 1;
                if is_active[v] {
                    found = Some(v);
                    break;
                }
            }
            found
        };

        if let Some(v) = next_neighbor {
            if dfn[v] == 0 {
                let v_dfn = vertex.len();
                dfn[v] = v_dfn;
                vertex.push(v);
                parent.push(dfn[u_val]);
                stack.push((v, 0));
            }
        } else {
            stack.pop();
        }
    }

    let k = vertex.len() - 1; // Total reachable nodes including `super_root`.
    let reachable_real = k.saturating_sub(1);
    let unreachable_pruned = active_nodes.len().saturating_sub(reachable_real);

    // Build predecessor lists (in DFS numbers) over ONLY reachable vertices.
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); k + 1];
    for &r in &roots {
        if dfn[r] != 0 {
            preds[dfn[r]].push(1);
        }
    }
    for &u in &vertex[2..=k] {
        let u_dfn = dfn[u];
        for &(v, _) in &graph.dir_edges[u] {
            if is_active[v] && dfn[v] != 0 {
                preds[dfn[v]].push(u_dfn);
            }
        }
    }

    // Step 2: Balanced O(E alpha(V)) Lengauer-Tarjan state (1-indexed `1..=k`, 0 = sentinel).
    let mut lt = LtState::new(k);

    // Step 3: Reverse DFS-order pass computing semidominators and implicit idoms.
    for w in (2..=k).rev() {
        for &v in &preds[w] {
            let u = lt.eval(v);
            if lt.semi[u] < lt.semi[w] {
                lt.semi[w] = lt.semi[u];
            }
        }
        lt.bucket[lt.semi[w]].push(w);
        let p = parent[w];
        lt.link(p, w);
        while let Some(v) = lt.bucket[p].pop() {
            let u = lt.eval(v);
            lt.idom[v] = if lt.semi[u] < lt.semi[v] { u } else { p };
        }
    }

    // Step 4: Forward DFS-order pass resolving explicit immediate dominators.
    for w in 2..=k {
        if lt.idom[w] != lt.semi[w] {
            lt.idom[w] = lt.idom[lt.idom[w]];
        }
    }

    // Step 5: Reverse DFS-order subtree accumulation (`idom[w] < w` always).
    let mut dom_size_dfn = vec![1usize; k + 1];
    for w in (2..=k).rev() {
        let d = lt.idom[w];
        dom_size_dfn[d] += dom_size_dfn[w];
    }

    let mut idom = vec![None; n];
    let mut dominated_count = vec![0usize; n];
    let mut reachable = Vec::with_capacity(reachable_real);
    for w in 2..=k {
        let u = vertex[w];
        reachable.push(u);
        dominated_count[u] = dom_size_dfn[w];
        let d_dfn = lt.idom[w];
        idom[u] = if d_dfn > 1 { Some(vertex[d_dfn]) } else { None };
    }
    reachable.sort_unstable();

    DominatorTree {
        idom,
        dominated_count,
        reachable,
        unreachable_pruned,
        roots,
    }
}

/// Lengauer-Tarjan balanced link-eval forest (`O(E alpha(V))`, fully iterative).
struct LtState {
    semi: Vec<usize>,
    idom: Vec<usize>,
    ancestor: Vec<usize>,
    label: Vec<usize>,
    size: Vec<usize>,
    child: Vec<usize>,
    bucket: Vec<Vec<usize>>,
    compress_stack: Vec<usize>,
}

impl LtState {
    fn new(k: usize) -> Self {
        let mut semi = vec![0usize; k + 1];
        let mut label = vec![0usize; k + 1];
        let mut size = vec![1usize; k + 1];
        size[0] = 0;
        for i in 1..=k {
            semi[i] = i;
            label[i] = i;
        }
        Self {
            semi,
            idom: vec![0usize; k + 1],
            ancestor: vec![0usize; k + 1],
            label,
            size,
            child: vec![0usize; k + 1],
            bucket: vec![Vec::new(); k + 1],
            compress_stack: Vec::new(),
        }
    }

    fn compress(&mut self, v: usize) {
        self.compress_stack.clear();
        let mut cur = v;
        while self.ancestor[cur] != 0 && self.ancestor[self.ancestor[cur]] != 0 {
            self.compress_stack.push(cur);
            cur = self.ancestor[cur];
        }
        while let Some(u) = self.compress_stack.pop() {
            let a = self.ancestor[u];
            if self.semi[self.label[a]] < self.semi[self.label[u]] {
                self.label[u] = self.label[a];
            }
            self.ancestor[u] = self.ancestor[a];
        }
    }

    fn eval(&mut self, v: usize) -> usize {
        if self.ancestor[v] == 0 {
            self.label[v]
        } else {
            self.compress(v);
            if self.semi[self.label[self.ancestor[v]]] >= self.semi[self.label[v]] {
                self.label[v]
            } else {
                self.label[self.ancestor[v]]
            }
        }
    }

    fn link(&mut self, v: usize, w: usize) {
        let mut s = w;
        while self.semi[self.label[w]] < self.semi[self.label[self.child[s]]] {
            let cs = self.child[s];
            let ccs = self.child[cs];
            if self.size[s] + self.size[ccs] >= 2 * self.size[cs] {
                self.ancestor[cs] = s;
                self.child[s] = ccs;
            } else {
                self.size[cs] = self.size[s];
                self.ancestor[s] = cs;
                s = self.ancestor[s];
            }
        }
        self.label[s] = self.label[w];
        self.size[v] += self.size[w];
        if self.size[v] < 2 * self.size[w] {
            std::mem::swap(&mut s, &mut self.child[v]);
        }
        while s != 0 {
            self.ancestor[s] = v;
            s = self.child[s];
        }
    }
}

/// Select dominator roots: active files with `in_deg == 0` or entrypoint markers.
/// If the entire active graph is cyclic (no primary roots), fall back to the highest
/// out-degree node in each SCC (tie-broken lexicographically by path).
fn select_dominator_roots(
    graph: &FileTopologyGraph,
    active_nodes: &[usize],
    is_active: &[bool],
) -> Vec<usize> {
    let primary: Vec<usize> = active_nodes
        .iter()
        .copied()
        .filter(|&u| graph.in_deg[u] == 0 || graph.is_entrypoint[u])
        .collect();
    if !primary.is_empty() {
        return primary;
    }

    // Fallback for purely cyclic graphs: compute iterative Tarjan SCCs and pick the
    // highest out-degree node in each SCC (or each source SCC if condensation is a DAG).
    let sccs = iterative_tarjan_scc(graph, active_nodes, is_active);
    let mut comp_of = vec![usize::MAX; graph.len()];
    for (cid, members) in sccs.iter().enumerate() {
        for &u in members {
            comp_of[u] = cid;
        }
    }
    let mut comp_has_incoming = vec![false; sccs.len()];
    for &u in active_nodes {
        let cu = comp_of[u];
        for &(v, _) in &graph.dir_edges[u] {
            if is_active[v] && comp_of[v] != cu {
                comp_has_incoming[comp_of[v]] = true;
            }
        }
    }

    let mut roots = Vec::new();
    for (cid, members) in sccs.iter().enumerate() {
        if comp_has_incoming[cid] || members.is_empty() {
            continue;
        }
        if let Some(&best) = members.iter().max_by(|&&a, &&b| {
            graph.out_deg[a]
                .cmp(&graph.out_deg[b])
                .then_with(|| graph.paths[b].cmp(&graph.paths[a]))
        }) {
            roots.push(best);
        }
    }
    roots.sort_unstable();
    roots
}

/// Iterative Tarjan SCC over `active_nodes` (zero recursion).
fn iterative_tarjan_scc(
    graph: &FileTopologyGraph,
    active_nodes: &[usize],
    is_active: &[bool],
) -> Vec<Vec<usize>> {
    let n = graph.len();
    let mut index = vec![0usize; n];
    let mut lowlink = vec![0usize; n];
    let mut on_stack = vec![false; n];
    let mut tarjan_stack: Vec<usize> = Vec::new();
    let mut dfs_stack: Vec<(usize, usize)> = Vec::new();
    let mut timer = 0usize;
    let mut sccs = Vec::new();

    for &start in active_nodes {
        if index[start] != 0 {
            continue;
        }
        timer += 1;
        index[start] = timer;
        lowlink[start] = timer;
        on_stack[start] = true;
        tarjan_stack.push(start);
        dfs_stack.push((start, 0));

        while let Some((u, edge_idx)) = dfs_stack.last_mut() {
            let u_val = *u;
            let edges = &graph.dir_edges[u_val];
            if *edge_idx < edges.len() {
                let v = edges[*edge_idx].0;
                *edge_idx += 1;
                if !is_active[v] {
                    continue;
                }
                if index[v] == 0 {
                    timer += 1;
                    index[v] = timer;
                    lowlink[v] = timer;
                    on_stack[v] = true;
                    tarjan_stack.push(v);
                    dfs_stack.push((v, 0));
                } else if on_stack[v] {
                    lowlink[u_val] = lowlink[u_val].min(index[v]);
                }
            } else {
                dfs_stack.pop();
                if let Some(&(p, _)) = dfs_stack.last() {
                    lowlink[p] = lowlink[p].min(lowlink[u_val]);
                }
                if lowlink[u_val] == index[u_val] {
                    let mut comp = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w] = false;
                        comp.push(w);
                        if w == u_val {
                            break;
                        }
                    }
                    comp.sort_unstable();
                    sccs.push(comp);
                }
            }
        }
    }

    sccs
}

// =============================================================================
// 4. O(V + E) Iterative Tarjan Articulation Points & Bridges (`detect_bridges`)
// =============================================================================

/// Detect articulation points (cut vertices) and bridge edges lazily from a
/// [`QueryEngine`] via `O(V + E)` iterative Tarjan DFS.
#[must_use]
pub fn detect_bridges(engine: &QueryEngine) -> BridgeReport {
    let graph = FileTopologyGraph::from_engine(engine);
    detect_bridges_on_graph(&graph)
}

/// Run `O(V + E)` iterative Tarjan articulation-point and bridge detection on a
/// pre-projected [`FileTopologyGraph`].
#[must_use]
pub fn detect_bridges_on_graph(graph: &FileTopologyGraph) -> BridgeReport {
    let total = graph.len();
    let mut isolates_filtered = 0usize;
    let mut active_orig = Vec::new();
    for u in 0..total {
        if graph.is_isolate(u) {
            isolates_filtered += 1;
        } else {
            active_orig.push(u);
        }
    }

    let n = active_orig.len();
    if n == 0 {
        return BridgeReport {
            active_files: 0,
            isolates_filtered,
            connected_components: 0,
            articulation_points: Vec::new(),
            bridges: Vec::new(),
        };
    }

    let mut orig_to_active = vec![usize::MAX; total];
    for (ai, &orig) in active_orig.iter().enumerate() {
        orig_to_active[orig] = ai;
    }

    // Build deduplicated sorted undirected adjacency list over active vertices.
    let mut undir_adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (au, &orig_u) in active_orig.iter().enumerate() {
        for &(orig_v, _) in &graph.dir_edges[orig_u] {
            let av = orig_to_active[orig_v];
            if av == usize::MAX || av == au {
                continue;
            }
            undir_adj[au].push(av);
            undir_adj[av].push(au);
        }
    }
    for adj in &mut undir_adj {
        adj.sort_unstable();
        adj.dedup();
    }

    struct TarjanFrame {
        u: usize,
        next_idx: usize,
        root_children: usize,
    }

    let mut disc = vec![0usize; n];
    let mut low = vec![0usize; n];
    let mut parent: Vec<Option<usize>> = vec![None; n];
    let mut ap_extra = vec![0usize; n];
    let mut bridges: Vec<(String, String)> = Vec::new();

    let mut timer = 0usize;
    let mut connected_components = 0usize;
    let mut stack: Vec<TarjanFrame> = Vec::new();

    for start in 0..n {
        if disc[start] != 0 {
            continue;
        }
        connected_components += 1;
        timer += 1;
        disc[start] = timer;
        low[start] = timer;
        stack.push(TarjanFrame {
            u: start,
            next_idx: 0,
            root_children: 0,
        });

        while let Some(top) = stack.last_mut() {
            let u = top.u;
            if top.next_idx < undir_adj[u].len() {
                let v = undir_adj[u][top.next_idx];
                top.next_idx += 1;

                if disc[v] == 0 {
                    // Tree edge `u -> v`.
                    parent[v] = Some(u);
                    top.root_children += 1;
                    timer += 1;
                    disc[v] = timer;
                    low[v] = timer;
                    stack.push(TarjanFrame {
                        u: v,
                        next_idx: 0,
                        root_children: 0,
                    });
                } else if parent[u] != Some(v) {
                    // Back edge `u -> v`: strictly `disc[v]`, never `low[v]`.
                    low[u] = low[u].min(disc[v]);
                }
            } else {
                let finished = stack.pop().expect("stack non-empty");
                let u = finished.u;
                if let Some(p) = parent[u] {
                    low[p] = low[p].min(low[u]);
                    if low[u] >= disc[p] && parent[p].is_some() {
                        ap_extra[p] += 1;
                    }
                    if low[u] > disc[p] {
                        let pa = &graph.paths[active_orig[p]];
                        let pb = &graph.paths[active_orig[u]];
                        if pa <= pb {
                            bridges.push((pa.clone(), pb.clone()));
                        } else {
                            bridges.push((pb.clone(), pa.clone()));
                        }
                    }
                } else if finished.root_children > 1 {
                    ap_extra[u] = finished.root_children - 1;
                }
            }
        }
    }

    let mut articulation_points = Vec::new();
    for u in 0..n {
        if ap_extra[u] > 0 {
            articulation_points.push(ArticulationPoint {
                file: graph.paths[active_orig[u]].clone(),
                components_split: 1 + ap_extra[u],
                degree: undir_adj[u].len(),
            });
        }
    }
    articulation_points.sort_by(|a, b| {
        b.components_split
            .cmp(&a.components_split)
            .then_with(|| a.file.cmp(&b.file))
    });
    bridges.sort();
    bridges.dedup();

    BridgeReport {
        active_files: n,
        isolates_filtered,
        connected_components,
        articulation_points,
        bridges,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Helper: verify every cluster in `report` induces a connected subgraph of `graph`.
    fn assert_all_communities_connected(graph: &FileTopologyGraph, report: &CommunityReport) {
        let mut path_to_idx: BTreeMap<&str, usize> = BTreeMap::new();
        for (i, p) in graph.paths.iter().enumerate() {
            path_to_idx.insert(p.as_str(), i);
        }
        let mut undir: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); graph.len()];
        for (u, edges) in graph.dir_edges.iter().enumerate() {
            for &(v, _) in edges {
                undir[u].insert(v);
                undir[v].insert(u);
            }
        }

        for c in &report.communities {
            assert!(!c.files.is_empty());
            let members: BTreeSet<usize> = c
                .files
                .iter()
                .map(|p| *path_to_idx.get(p.as_str()).unwrap())
                .collect();
            let start = *members.iter().next().unwrap();
            let mut seen = BTreeSet::new();
            let mut q = VecDeque::new();
            seen.insert(start);
            q.push_back(start);
            while let Some(u) = q.pop_front() {
                for &v in &undir[u] {
                    if members.contains(&v) && seen.insert(v) {
                        q.push_back(v);
                    }
                }
            }
            assert_eq!(
                seen.len(),
                members.len(),
                "community '{}' is disconnected: {:?}",
                c.label,
                c.files
            );
        }
    }

    #[test]
    fn k5_ring_of_cliques_leiden_is_pure_connected_and_bit_identical() {
        // 4 K5 cliques arranged in a ring connected by single bridge edges, plus 2 isolates.
        let dirs = ["src/alpha", "src/beta", "src/gamma", "src/delta"];
        let mut owned_files = Vec::new();
        for d in dirs {
            for i in 0..5 {
                owned_files.push(format!("{d}/m{i}.rs"));
            }
        }
        owned_files.push("src/orphan1.rs".to_string());
        owned_files.push("src/orphan2.rs".to_string());
        let files_ref: Vec<&str> = owned_files.iter().map(String::as_str).collect();

        let mut edges: Vec<(String, String, f64, bool)> = Vec::new();
        // Intra-clique K5 edges (directed u < v, weight 1.0 -> undirected weight 1.0).
        for c in 0..4 {
            for i in 0..5 {
                for j in (i + 1)..5 {
                    edges.push((
                        owned_files[c * 5 + i].clone(),
                        owned_files[c * 5 + j].clone(),
                        1.0,
                        false,
                    ));
                }
            }
            // Single bridge edge to next clique in the ring.
            let next = (c + 1) % 4;
            edges.push((
                owned_files[c * 5 + 4].clone(),
                owned_files[next * 5].clone(),
                1.0,
                false,
            ));
        }
        let edges_ref: Vec<(&str, &str, f64, bool)> = edges
            .iter()
            .map(|(a, b, w, r)| (a.as_str(), b.as_str(), *w, *r))
            .collect();

        let graph = FileTopologyGraph::from_weighted_edges(&files_ref, &edges_ref, &[]);
        let r1 = detect_communities_on_graph(&graph, 0.50);
        let r2 = detect_communities_on_graph(&graph, 0.50);

        assert_eq!(r1, r2, "Leiden must be bit-identical across repeated runs");
        assert_eq!(r1.active_files, 20);
        assert_eq!(r1.isolates_filtered, 2);
        assert!(r1.barrels_excluded.is_empty());
        assert_eq!(r1.communities.len(), 4);
        assert!(
            (r1.mojofm_vs_dirs - 100.0).abs() < 1e-9,
            "expected MoJoFM == 100.0, got {}",
            r1.mojofm_vs_dirs
        );
        assert!(
            (r1.ari_vs_dirs - 1.0).abs() < 1e-9,
            "expected ARI == 1.0, got {}",
            r1.ari_vs_dirs
        );
        assert!(r1.modularity > 0.60, "expected high modularity, got {}", r1.modularity);
        assert_all_communities_connected(&graph, &r1);
    }

    #[test]
    fn k5_barrel_hub_exclusion_prevents_mega_cluster_collapse() {
        // 3 separate K4 modules (`src/a`, `src/b`, `src/c`) all imported by consumers
        // through a single barrel `src/index.ts` that re-exports every module (`in_deg >= 5`,
        // `out_reexport_ratio >= 0.8`).
        let mut owned_files = vec!["src/index.ts".to_string()];
        for d in ["src/a", "src/b", "src/c"] {
            for i in 0..4 {
                owned_files.push(format!("{d}/f{i}.ts"));
            }
        }
        let files_ref: Vec<&str> = owned_files.iter().map(String::as_str).collect();

        let mut edges: Vec<(String, String, f64, bool)> = Vec::new();
        // Intra-module cliques (K4).
        for m in 0..3 {
            let base = 1 + m * 4;
            for i in 0..4 {
                for j in (i + 1)..4 {
                    edges.push((
                        owned_files[base + i].clone(),
                        owned_files[base + j].clone(),
                        2.0,
                        false,
                    ));
                }
            }
        }
        // Barrel re-exports all 12 files (`is_reexport = true`), and 6 files import the barrel.
        for f in &owned_files[1..] {
            edges.push(("src/index.ts".to_string(), f.clone(), 5.0, true));
        }
        for idx in [1usize, 2, 5, 6, 9, 10] {
            edges.push((owned_files[idx].clone(), "src/index.ts".to_string(), 5.0, false));
        }

        let edges_ref: Vec<(&str, &str, f64, bool)> = edges
            .iter()
            .map(|(a, b, w, r)| (a.as_str(), b.as_str(), *w, *r))
            .collect();

        let graph = FileTopologyGraph::from_weighted_edges(&files_ref, &edges_ref, &[]);
        let report = detect_communities_on_graph(&graph, 0.50);

        assert_eq!(report.barrels_excluded, vec!["src/index.ts".to_string()]);
        assert_eq!(report.active_files, 12);
        assert_eq!(report.communities.len(), 3);
        assert!((report.mojofm_vs_dirs - 100.0).abs() < 1e-9);
        assert!((report.ari_vs_dirs - 1.0).abs() < 1e-9);
    }

    #[test]
    fn k5_oversized_cluster_triggers_recursive_split() {
        // One large 12-file module composed of two densely connected 6-file sub-cliques
        // linked by moderate cross-edges (weight 0.6), plus two smaller 4-file modules
        // (active_files = 20, so 12 > 20 * 0.25 = 5 && 12 >= 10).
        // At gamma = 0.20, the 12-file cluster merges first, then recursive split at 2*gamma
        // (and 4*gamma) separates the two 6-file sub-cliques.
        let mut owned_files = Vec::new();
        for i in 0..6 {
            owned_files.push(format!("src/core_a/f{i}.rs"));
        }
        for i in 0..6 {
            owned_files.push(format!("src/core_b/f{i}.rs"));
        }
        for i in 0..4 {
            owned_files.push(format!("src/aux1/f{i}.rs"));
        }
        for i in 0..4 {
            owned_files.push(format!("src/aux2/f{i}.rs"));
        }
        let files_ref: Vec<&str> = owned_files.iter().map(String::as_str).collect();

        let mut edges: Vec<(String, String, f64, bool)> = Vec::new();
        // Dense sub-cliques core_a (0..6) and core_b (6..12) with internal weight 2.0.
        for base in [0usize, 6usize] {
            for i in 0..6 {
                for j in (i + 1)..6 {
                    edges.push((
                        owned_files[base + i].clone(),
                        owned_files[base + j].clone(),
                        2.0,
                        false,
                    ));
                }
            }
        }
        // Cross edges between core_a and core_b with density ~0.25 (9 edges of weight 1.0
        // across 36 pairs -> average density 0.25 > 0.20, < 0.40!).
        for i in 0..3 {
            for j in 0..3 {
                edges.push((
                    owned_files[i].clone(),
                    owned_files[6 + j].clone(),
                    1.0,
                    false,
                ));
            }
        }
        // Two independent 4-file cliques (aux1 and aux2).
        for base in [12usize, 16usize] {
            for i in 0..4 {
                for j in (i + 1)..4 {
                    edges.push((
                        owned_files[base + i].clone(),
                        owned_files[base + j].clone(),
                        2.0,
                        false,
                    ));
                }
            }
        }
        let edges_ref: Vec<(&str, &str, f64, bool)> = edges
            .iter()
            .map(|(a, b, w, r)| (a.as_str(), b.as_str(), *w, *r))
            .collect();

        let graph = FileTopologyGraph::from_weighted_edges(&files_ref, &edges_ref, &[]);
        let report = detect_communities_on_graph(&graph, 0.20);

        assert!(
            report.oversized_splits >= 1,
            "expected oversized recursive split, got report: {report:#?}"
        );
        assert_eq!(report.communities.len(), 4);
        assert!((report.mojofm_vs_dirs - 100.0).abs() < 1e-9);
        assert_all_communities_connected(&graph, &report);
    }

    #[test]
    fn k5_lengauer_tarjan_diamond_chain_and_unreachable_island() {
        // Diamond + chain:
        //   entry -> left, entry -> right
        //   left -> join, right -> join
        //   join -> mid -> leaf
        // Unreachable cyclic island:
        //   iso_a -> iso_b -> iso_a (both have in_deg = 1, unreachable from entry)
        let files = [
            "src/entry.rs",
            "src/left.rs",
            "src/right.rs",
            "src/join.rs",
            "src/mid.rs",
            "src/leaf.rs",
            "src/iso_a.rs",
            "src/iso_b.rs",
        ];
        let edges = [
            ("src/entry.rs", "src/left.rs", 1.0, false),
            ("src/entry.rs", "src/right.rs", 1.0, false),
            ("src/left.rs", "src/join.rs", 1.0, false),
            ("src/right.rs", "src/join.rs", 1.0, false),
            ("src/join.rs", "src/mid.rs", 1.0, false),
            ("src/mid.rs", "src/leaf.rs", 1.0, false),
            ("src/iso_a.rs", "src/iso_b.rs", 1.0, false),
            ("src/iso_b.rs", "src/iso_a.rs", 1.0, false),
        ];

        let graph = FileTopologyGraph::from_weighted_edges(&files, &edges, &[]);
        let active: Vec<usize> = (0..graph.len()).collect();
        let dom = compute_dominators(&graph, &active, None);

        let idx = |name: &str| graph.paths.iter().position(|p| p == name).unwrap();
        assert_eq!(dom.unreachable_pruned, 2);
        assert_eq!(dom.reachable.len(), 6);
        // Exact immediate dominators:
        assert_eq!(dom.idom[idx("src/entry.rs")], None);
        assert_eq!(dom.idom[idx("src/left.rs")], Some(idx("src/entry.rs")));
        assert_eq!(dom.idom[idx("src/right.rs")], Some(idx("src/entry.rs")));
        assert_eq!(dom.idom[idx("src/join.rs")], Some(idx("src/entry.rs")));
        assert_eq!(dom.idom[idx("src/mid.rs")], Some(idx("src/join.rs")));
        assert_eq!(dom.idom[idx("src/leaf.rs")], Some(idx("src/mid.rs")));
        assert_eq!(dom.idom[idx("src/iso_a.rs")], None);
        assert_eq!(dom.dominated_count[idx("src/iso_a.rs")], 0);

        let report = detect_chokepoints_on_graph(&graph);
        assert_eq!(report.active_files, 8);
        assert_eq!(report.reachable_files, 6);
        assert_eq!(report.unreachable_pruned, 2);
        assert_eq!(report.roots, vec!["src/entry.rs".to_string()]);
        // Non-leaf chokepoints sorted by (-dominated_count, path):
        let summary: Vec<(&str, usize, Option<&str>)> = report
            .chokepoints
            .iter()
            .map(|c| (c.file.as_str(), c.dominated_count, c.idom.as_deref()))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("src/entry.rs", 6, None),
                ("src/join.rs", 3, Some("src/entry.rs")),
                ("src/mid.rs", 2, Some("src/join.rs")),
            ]
        );
    }

    #[test]
    fn k5_lengauer_tarjan_pure_cycle_fallback_selects_highest_out_degree() {
        let files = ["src/a.rs", "src/b.rs", "src/c.rs", "src/d.rs"];
        let edges = [
            ("src/a.rs", "src/b.rs", 1.0, false),
            ("src/b.rs", "src/c.rs", 1.0, false),
            ("src/c.rs", "src/a.rs", 1.0, false),
            ("src/b.rs", "src/d.rs", 1.0, false),
            ("src/d.rs", "src/a.rs", 1.0, false),
        ];
        let graph = FileTopologyGraph::from_weighted_edges(&files, &edges, &[]);
        let report = detect_chokepoints_on_graph(&graph);
        assert_eq!(report.roots, vec!["src/b.rs".to_string()]);
        assert_eq!(report.reachable_files, 4);
        assert_eq!(report.unreachable_pruned, 0);
        assert_eq!(report.chokepoints[0].file, "src/b.rs");
        assert_eq!(report.chokepoints[0].dominated_count, 4);
    }

    #[test]
    fn k5_iterative_tarjan_two_cliques_bridge_biconnected_cycle_and_bowtie() {
        // 1. Two K3 cliques joined by a single bridge (`src/a2.rs` -- `src/b0.rs`),
        //    plus an independent biconnected 4-cycle (`src/c0..c3`) with zero cuts.
        let files = [
            "src/a0.rs",
            "src/a1.rs",
            "src/a2.rs",
            "src/b0.rs",
            "src/b1.rs",
            "src/b2.rs",
            "src/c0.rs",
            "src/c1.rs",
            "src/c2.rs",
            "src/c3.rs",
            "src/alone.rs",
        ];
        let edges = [
            // Clique A
            ("src/a0.rs", "src/a1.rs", 1.0, false),
            ("src/a1.rs", "src/a2.rs", 1.0, false),
            ("src/a2.rs", "src/a0.rs", 1.0, false),
            // Single bridge
            ("src/a2.rs", "src/b0.rs", 1.0, false),
            // Clique B
            ("src/b0.rs", "src/b1.rs", 1.0, false),
            ("src/b1.rs", "src/b2.rs", 1.0, false),
            ("src/b2.rs", "src/b0.rs", 1.0, false),
            // Biconnected 4-cycle (zero articulation points, zero bridges)
            ("src/c0.rs", "src/c1.rs", 1.0, false),
            ("src/c1.rs", "src/c2.rs", 1.0, false),
            ("src/c2.rs", "src/c3.rs", 1.0, false),
            ("src/c3.rs", "src/c0.rs", 1.0, false),
        ];

        let graph = FileTopologyGraph::from_weighted_edges(&files, &edges, &[]);
        let report = detect_bridges_on_graph(&graph);

        assert_eq!(report.active_files, 10);
        assert_eq!(report.isolates_filtered, 1);
        assert_eq!(report.connected_components, 2);
        assert_eq!(
            report.bridges,
            vec![("src/a2.rs".to_string(), "src/b0.rs".to_string())]
        );
        let aps: Vec<(&str, usize)> = report
            .articulation_points
            .iter()
            .map(|a| (a.file.as_str(), a.components_split))
            .collect();
        assert_eq!(aps, vec![("src/a2.rs", 2), ("src/b0.rs", 2)]);

        // 2. Bowtie graph (two triangles sharing vertex `m`): proves back-edge uses `disc[v]`
        //    (using `low[v]` fails to detect `m` when DFS enters the second triangle after
        //    `low[m]` was already lowered to `disc[a]`).
        let bowtie_files = ["a.rs", "m.rs", "b.rs", "c.rs", "d.rs"];
        let bowtie_edges = [
            ("a.rs", "m.rs", 1.0, false),
            ("m.rs", "b.rs", 1.0, false),
            ("b.rs", "a.rs", 1.0, false),
            ("m.rs", "c.rs", 1.0, false),
            ("c.rs", "d.rs", 1.0, false),
            ("d.rs", "m.rs", 1.0, false),
        ];
        let bowtie = FileTopologyGraph::from_weighted_edges(&bowtie_files, &bowtie_edges, &[]);
        let bowtie_rep = detect_bridges_on_graph(&bowtie);
        assert!(bowtie_rep.bridges.is_empty());
        assert_eq!(bowtie_rep.articulation_points.len(), 1);
        assert_eq!(bowtie_rep.articulation_points[0].file, "m.rs");
        assert_eq!(bowtie_rep.articulation_points[0].components_split, 2);
    }

    #[test]
    fn mojofm_and_ari_exact_identities() {
        // Relabeled identical partitions must yield MoJoFM == 100.0 and ARI == 1.0.
        let truth = vec![0, 0, 0, 1, 1, 1, 2, 2, 2];
        let pred_relabelled = vec![7, 7, 7, 3, 3, 3, 9, 9, 9];
        assert!((mojofm(&pred_relabelled, &truth) - 100.0).abs() < 1e-9);
        assert!((adjusted_rand_index(&pred_relabelled, &truth) - 1.0).abs() < 1e-9);

        // Single mega-cluster on 3 balanced groups must score strictly < 100 and ARI == 0.
        let pred_one = vec![0; 9];
        let m_one = mojofm(&pred_one, &truth);
        assert!((0.0..50.0).contains(&m_one), "unexpected MoJoFM={m_one}");
        assert!(adjusted_rand_index(&pred_one, &truth).abs() < 1e-9);
    }

    #[test]
    fn deep_chain_iterative_algorithms_do_not_overflow_stack() {
        let len = 4_000usize;
        let owned_files: Vec<String> = (0..len).map(|i| format!("src/n{i:04}.rs")).collect();
        let files_ref: Vec<&str> = owned_files.iter().map(String::as_str).collect();
        let owned_edges: Vec<(String, String)> = (0..(len - 1))
            .map(|i| (owned_files[i].clone(), owned_files[i + 1].clone()))
            .collect();
        let edges_ref: Vec<(&str, &str, f64, bool)> = owned_edges
            .iter()
            .map(|(a, b)| (a.as_str(), b.as_str(), 1.0, false))
            .collect();

        let graph = FileTopologyGraph::from_weighted_edges(&files_ref, &edges_ref, &[]);
        let cp = detect_chokepoints_on_graph(&graph);
        assert_eq!(cp.reachable_files, len);
        assert_eq!(cp.unreachable_pruned, 0);
        assert_eq!(cp.chokepoints[0].file, "src/n0000.rs");
        assert_eq!(cp.chokepoints[0].dominated_count, len);

        let br = detect_bridges_on_graph(&graph);
        assert_eq!(br.bridges.len(), len - 1);
        assert_eq!(br.articulation_points.len(), len - 2);
    }

    #[test]
    fn gamma_validation_and_clamping_bounds() {
        assert!(validate_leiden_gamma(0.05).is_ok());
        assert!(validate_leiden_gamma(0.50).is_ok());
        assert!(validate_leiden_gamma(2.0).is_ok());
        assert!(validate_leiden_gamma(0.04).is_err());
        assert!(validate_leiden_gamma(2.01).is_err());
        assert!(validate_leiden_gamma(-0.5).is_err());
        assert!(validate_leiden_gamma(f64::NAN).is_err());
        assert!(validate_leiden_gamma(f64::INFINITY).is_err());

        assert!((clamp_leiden_gamma(f64::NAN) - DEFAULT_LEIDEN_GAMMA).abs() < 1e-12);
        assert!((clamp_leiden_gamma(-1.0) - MIN_LEIDEN_GAMMA).abs() < 1e-12);
        assert!((clamp_leiden_gamma(9.0) - MAX_LEIDEN_GAMMA).abs() < 1e-12);
    }

    #[test]
    fn stacked_graph_projection_reads_csr_directly() {
        use pano_core::{EdgeFlags, NodeId, PackageId};
        use pano_storage::{
            CgSnapshot, CgSnapshotBuilder, CsrEdgeInput, NodeRecord, SnapshotBuildInput,
        };
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let snap_path = tmp.path().join("graph.cg");
        let files = vec![
            (FileId(1), "src/entry.ts".to_string()),
            (FileId(2), "src/core.ts".to_string()),
            (FileId(3), "src/leaf.ts".to_string()),
        ];
        let mk_node = |id: u32, fid: u32, name: &str, flags: u32| NodeRecord {
            nid: NodeId(id),
            file_id: FileId(fid),
            pkg_id: PackageId(1),
            kind: NodeKind::Function,
            lang: 1,
            flags,
            arity: 0,
            start_line: 1,
            end_line: 3,
            name: name.to_string(),
            qualified_name: name.to_string(),
        };
        let nodes = vec![
            mk_node(1, 1, "main", NODE_FLAG_ENTRYPOINT),
            mk_node(2, 2, "core_fn", 0),
            mk_node(3, 3, "leaf_fn", 0),
        ];
        let edges = vec![
            CsrEdgeInput::new(NodeId(1), NodeId(2), EdgeKind::Calls, EdgeFlags::NONE, 2),
            CsrEdgeInput::new(NodeId(2), NodeId(3), EdgeKind::Calls, EdgeFlags::NONE, 2),
        ];
        let input = SnapshotBuildInput {
            epoch: 1,
            nonce: 42,
            repo_fingerprint: [7u8; 32],
            base_commit_oid: [0u8; 20],
            pkg_count: 1,
            files: files.clone(),
            nodes,
            edges,
            contracts: Vec::new(),
            is_portable: false,
        };
        CgSnapshotBuilder::write_atomic(&input, &snap_path).unwrap();
        let snap = CgSnapshot::open(&snap_path).unwrap();
        let stacked = StackedGraph::new(snap, None, None).unwrap();

        let topo = FileTopologyGraph::from_stacked_graph(&stacked, &files);
        let cp = detect_chokepoints_on_graph(&topo);
        assert_eq!(cp.roots, vec!["src/entry.ts".to_string()]);
        assert_eq!(cp.chokepoints.len(), 2);
        assert_eq!(cp.chokepoints[0].file, "src/entry.ts");
        assert_eq!(cp.chokepoints[0].dominated_count, 3);
        assert_eq!(cp.chokepoints[1].file, "src/core.ts");
        assert_eq!(cp.chokepoints[1].dominated_count, 2);

        let br = detect_bridges_on_graph(&topo);
        assert_eq!(br.bridges.len(), 2);
        assert_eq!(br.articulation_points.len(), 1);
        assert_eq!(br.articulation_points[0].file, "src/core.ts");
    }
}
