//! Shared fixture helpers for `pano-resolve` integration tests.
#![allow(dead_code)]

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use pano_core::{
    CliOverrides, EdgeFlags, EdgeKind, EffectiveConfig, EnvOverrides, NodeId, UserConfig,
};
use pano_resolve::{IndexOptions, index_project, open_stacked_graph};
use pano_storage::StackedGraph;

pub fn write_file(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&path, content).expect("write fixture file");
}

pub fn test_config() -> EffectiveConfig {
    let mut user = UserConfig::default();
    // Isolate tests from the machine-global ignore file.
    user.ignore.global_file = String::new();
    EffectiveConfig::resolve(&user, None, &EnvOverrides::default(), &CliOverrides::default())
        .expect("resolve test config")
}

pub fn index(root: &Path) -> StackedGraph {
    index_project(root, &test_config(), &IndexOptions::default()).expect("index fixture");
    open_stacked_graph(root).expect("open graph")
}

/// `NodeId`s whose qualified name is `qname` (optionally limited to one file).
pub fn find_nodes(graph: &StackedGraph, qname: &str) -> Vec<NodeId> {
    graph
        .all_live_node_ids()
        .iter()
        .copied()
        .filter(|&nid| {
            graph
                .get_node(nid)
                .is_some_and(|n| n.qualified_name == qname)
        })
        .collect()
}

pub fn only_node(graph: &StackedGraph, qname: &str) -> NodeId {
    let hits = find_nodes(graph, qname);
    assert_eq!(hits.len(), 1, "expected exactly one node named {qname}, got {hits:?}");
    hits[0]
}

/// `(caller qualified name, call line, flags)` for every `Calls` edge into `qname`.
pub fn callers_of(graph: &StackedGraph, qname: &str) -> BTreeSet<(String, u32, u16)> {
    let mut out = BTreeSet::new();
    for dst in find_nodes(graph, qname) {
        for e in graph.reverse_neighbors(dst) {
            if e.kind == EdgeKind::Calls {
                let src = graph.get_node(e.peer).expect("live caller");
                out.insert((src.qualified_name, e.callsite_line, e.flags.bits()));
            }
        }
    }
    out
}

pub fn caller_names(graph: &StackedGraph, qname: &str) -> BTreeSet<String> {
    callers_of(graph, qname).into_iter().map(|c| c.0).collect()
}

/// Qualified names of the symbols with a `References` edge into `qname` of the file `path`.
pub fn reader_names(graph: &StackedGraph, path: &str, qname: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let file = graph.get_node(only_node(graph, path)).expect("file node").file_id;
    for dst in find_nodes(graph, qname) {
        if graph.get_node(dst).expect("live node").file_id != file {
            continue;
        }
        for e in graph.reverse_neighbors(dst) {
            if e.kind == EdgeKind::References {
                out.insert(graph.get_node(e.peer).expect("live reader").qualified_name);
            }
        }
    }
    out
}

pub fn has_flags(bits: u16, flags: EdgeFlags) -> bool {
    bits & flags.bits() == flags.bits()
}
