//! A small change must re-resolve only the files it can affect, and must still end in the same
//! graph as a fresh index of the same tree.

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use common::{caller_names, index, test_config, write_file};
use pano_resolve::{
    IndexOptions, SyncMode, SyncOptions, SyncReport, index_project, open_stacked_graph,
    sync_project,
};
use pano_storage::StackedGraph;
use proptest::prelude::*;
use tempfile::TempDir;

fn sync(root: &Path) -> SyncReport {
    sync_project(root, &test_config(), &SyncOptions::default()).expect("sync")
}

/// Every edge as text, with end points named by id and qualified name.
fn edges(graph: &StackedGraph) -> BTreeSet<String> {
    let name = |nid| graph.get_node(nid).map(|n| n.qualified_name);
    let mut out = BTreeSet::new();
    for nid in graph.all_live_node_ids() {
        let src = name(nid).expect("live node");
        for e in graph.forward_neighbors(nid) {
            if let Some(dst) = name(e.peer) {
                out.insert(format!(
                    "{src}#{} -{:?}@{} {:?}-> {dst}#{}",
                    nid.raw(),
                    e.kind,
                    e.callsite_line,
                    e.flags,
                    e.peer.raw(),
                ));
            }
        }
    }
    out
}

/// A crate with `n` modules that share the names `new`, `run`, `map` and `tests`.
fn write_crate(root: &Path, n: usize) {
    write_file(root, "Cargo.toml", "[package]\nname = \"fx\"\nversion = \"0.1.0\"\n");
    let mods: String = (0..n).map(|i| format!("pub mod m{i};\n")).collect();
    write_file(root, "src/lib.rs", &mods);
    for i in 0..n {
        write_file(
            root,
            &format!("src/m{i}.rs"),
            &format!(
                "pub struct S{i} {{ v: Vec<u32> }}

impl S{i} {{
    pub fn new() -> Self {{ S{i} {{ v: Vec::new() }} }}
    pub fn run(&self) -> usize {{ self.v.iter().map(|x| x + 1).count() }}
}}

pub fn start{i}() -> usize {{ let s = S{i}::new(); s.run() }}

#[cfg(test)]
mod tests {{
    use super::*;
    #[test]
    fn works() {{ assert_eq!(S{i}::new().run(), 0); }}
}}
"
            ),
        );
    }
}

#[test]
fn adding_one_file_does_not_re_resolve_unrelated_files() {
    let dir = TempDir::new().expect("tempdir");
    write_crate(dir.path(), 60);
    index(dir.path());

    write_file(
        dir.path(),
        "src/added.rs",
        "pub struct Added { v: Vec<u32> }

impl Added {
    pub fn new() -> Self { Added { v: Vec::new() } }
    pub fn run(&self) -> usize { self.v.len() }
    pub fn map(&self) -> usize { self.run() }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn works() { assert_eq!(Added::new().map(), 0); }
}
",
    );
    let report = sync(dir.path());
    assert_eq!(report.added_files, 1);
    assert_eq!(report.mode, SyncMode::IncrementalDelta, "{report:?}");
    assert_eq!(report.re_resolved_files, 1, "{report:?}");
}

#[test]
fn an_added_file_reaches_the_files_that_were_waiting_for_it() {
    let dir = TempDir::new().expect("tempdir");
    write_crate(dir.path(), 40);
    write_file(
        dir.path(),
        "src/waiting.rs",
        "use crate::late::compute_late;\npub fn wait() -> u32 { compute_late() }\n",
    );
    index(dir.path());

    write_file(dir.path(), "src/late.rs", "pub fn compute_late() -> u32 { 1 }\n");
    let report = sync(dir.path());
    assert_eq!(report.mode, SyncMode::IncrementalDelta, "{report:?}");
    assert_eq!(report.re_resolved_files, 2, "{report:?}");
    let graph = open_stacked_graph(dir.path()).expect("graph");
    assert_eq!(caller_names(&graph, "compute_late"), BTreeSet::from(["wait".to_owned()]));
}

/// `(path, versions)`: each step of the property test writes one version or removes the file.
const FILES: &[(&str, &[&str])] = &[
    (
        "core/src/engine.rs",
        &[
            "pub struct Engine;\nimpl Engine {\n    pub fn new() -> Self { Engine }\n    pub fn map(&self) -> u32 { self.step() }\n    fn step(&self) -> u32 { 1 }\n}\n",
            "pub struct Engine;\nimpl Engine {\n    pub fn new() -> Self { Engine }\n    pub fn step(&self) -> u32 { helper() }\n}\nfn helper() -> u32 { 2 }\n",
            "pub struct QueryEngine;\nimpl QueryEngine {\n    pub fn map(&self) -> u32 { shared() }\n}\npub fn shared() -> u32 { 3 }\n",
        ],
    ),
    (
        "core/src/util.rs",
        &[
            "pub fn shared() -> u32 { 1 }\npub fn only_here() -> u32 { shared() }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn helper() { super::shared(); }\n}\n",
            "pub struct Engine;\nimpl Engine { pub fn map(&self) -> u32 { 9 } }\npub fn helper() -> u32 { 1 }\n",
        ],
    ),
    (
        "app/src/main.rs",
        &[
            "use core_lib::engine::Engine;\nfn main() { let engine = Engine::new(); engine.map(); engine.step(); }\nfn other(o: Option<u32>) { o.map(|x| x); shared(); }\n",
            "fn main() { shared(); only_here(); helper(); }\nstruct Local;\nimpl Local { fn run(&self) { self.step(); } }\nfn step() {}\n",
        ],
    ),
    (
        "app/src/walk.rs",
        &[
            "pub struct Walker;\nimpl Walker {\n    pub fn visit(&self) { self.emit(); shared(); }\n    fn emit(&self) {}\n}\n",
            "pub trait Visit { fn visit(&self); }\npub fn shared() {}\n",
        ],
    ),
    (
        "py/svc.py",
        &[
            "class Service:\n    def run(self):\n        return self.load()\n    def load(self):\n        return shared_py()\n\ndef shared_py():\n    return 1\n",
            "from base import Base\n\nclass Service(Base):\n    def run(self):\n        return self.load()\n",
        ],
    ),
    (
        "py/base.py",
        &[
            "class Base:\n    def load(self):\n        return 0\n",
            "def shared_py():\n    return 2\n\nclass Base:\n    def store(self):\n        return shared_py()\n",
        ],
    ),
    (
        "py/main.py",
        &[
            "from svc import Service\n\ndef main():\n    service = Service()\n    service.run()\n    service.load()\n",
            "def main():\n    shared_py()\n",
        ],
    ),
    (
        "web/src/api.ts",
        &[
            "export function fetchUser(id: string) { return id; }\nexport class Store { get(k: string) { return k; } save() { return this.get('a'); } }\n",
            "export { fetchUser } from './impl';\nexport const other = 1;\n",
        ],
    ),
    (
        "web/src/impl.ts",
        &[
            "export function fetchUser(id: string) { return format(id); }\nfunction format(s: string) { return s; }\n",
            "export class Store { save() { return 1; } }\n",
        ],
    ),
    (
        "web/src/page.ts",
        &[
            "import { fetchUser, Store } from './api';\nexport function page() { const store = new Store(); store.save(); store.get('x'); return fetchUser('1'); }\n",
            "import express from 'express';\nimport { fetchUser } from './impl';\nconst app = express();\napp.get('/users/:id', getUser);\nfunction getUser() { return fetchUser('1'); }\n",
        ],
    ),
    (
        "svc/store/a.go",
        &[
            "package store\n\ntype Repo struct{}\n\nfunc (r *Repo) Load() int { return helperGo() }\n\nfunc helperGo() int { return 1 }\n",
            "package store\n\nfunc Open() *Repo { return &Repo{} }\n",
        ],
    ),
    (
        "svc/store/b.go",
        &[
            "package store\n\nfunc Other() int { return helperGo() }\n",
            "package store\n\ntype Repo struct{}\n\nfunc (r *Repo) Load() int { return 2 }\n",
        ],
    ),
    (
        "svc/main.go",
        &[
            "package main\n\nimport \"example.com/svc/store\"\n\nfunc main() { r := store.Open(); r.Load(); store.Other() }\n",
        ],
    ),
];

fn write_workspace(root: &Path, versions: &[usize]) {
    write_file(root, "Cargo.toml", "[workspace]\nmembers = [\"core\", \"app\"]\n");
    write_file(root, "core/Cargo.toml", "[package]\nname = \"core-lib\"\nversion = \"0.1.0\"\n");
    write_file(
        root,
        "app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\ncore-lib = { path = \"../core\" }\n",
    );
    write_file(root, "web/package.json", "{\"name\": \"web\"}\n");
    write_file(root, "svc/go.mod", "module example.com/svc\n\ngo 1.22\n");
    for (slot, &version) in versions.iter().enumerate() {
        write_version(root, slot, version);
    }
}

/// Version 0 means that the file does not exist.
fn write_version(root: &Path, slot: usize, version: usize) {
    let (path, contents) = FILES[slot];
    match version.checked_sub(1).and_then(|v| contents.get(v)) {
        Some(text) => write_file(root, path, text),
        None => {
            // A missing file is the wanted state already.
            let _ = fs::remove_file(root.join(path));
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::with_cases(48)
    })]

    #[test]
    fn sync_ends_in_the_same_graph_as_a_fresh_index(
        start in prop::collection::vec(0usize..4, FILES.len()),
        steps in prop::collection::vec((0..FILES.len(), 0usize..4), 1..=6),
    ) {
        let synced = TempDir::new().expect("tempdir");
        write_workspace(synced.path(), &start);
        index_project(synced.path(), &test_config(), &IndexOptions::default()).expect("index");

        let mut versions = start;
        for (slot, version) in steps {
            write_version(synced.path(), slot, version);
            versions[slot] = version;
            sync(synced.path());

            let fresh = TempDir::new().expect("tempdir");
            write_workspace(fresh.path(), &versions);
            let want = edges(&index(fresh.path()));
            let got = edges(&open_stacked_graph(synced.path()).expect("graph"));
            let missing: Vec<_> = want.difference(&got).collect();
            let stale: Vec<_> = got.difference(&want).collect();
            prop_assert!(
                missing.is_empty() && stale.is_empty(),
                "after writing {} v{version} (versions {versions:?})\nmissing: {missing:#?}\nstale: {stale:#?}",
                FILES[slot].0,
            );
        }
    }
}
