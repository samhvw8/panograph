//! Regression tests for call-edge precision: a method that shares its name with a standard
//! library method (`map`, `get`, `new`, ...) must not collect callers that never touch it.

mod common;

use std::collections::BTreeSet;

use common::{caller_names, callers_of, find_nodes, index, only_node, write_file};
use pano_core::EdgeKind;
use proptest::prelude::*;
use tempfile::TempDir;

fn names(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

const ENGINE_RS: &str = "pub struct Engine { items: Vec<u32>, opt: Option<u32> }

impl Engine {
    pub fn open(n: u32) -> Self { Engine { items: vec![n], opt: Some(n) } }

    pub fn map(&self) -> u32 { self.items.len() as u32 }

    pub fn total(&self) -> u32 {
        self.map()
    }

    pub fn doubled(&self) -> Vec<u32> {
        self.items.iter().map(|x| x * 2).collect()
    }

    pub fn first(&self) -> Option<u32> {
        self.opt.map(|x| x + 1)
    }
}
";

/// 18 `Option::map` / `Iterator::map` calls in `uses.rs` plus the 2 in `engine.rs` = 20 decoys.
fn decoy_file() -> String {
    let mut src = String::from("use crate::engine::Engine;\n\nfn load() -> Option<u32> { Some(1) }\n\n");
    for i in 0..18 {
        let body = match i % 6 {
            0 => "let v: Option<u32> = Some(1); v.map(|x| x + 1);",
            1 => "let v = vec![1u32]; let _: Vec<u32> = v.iter().map(|x| x + 1).collect();",
            2 => "load().map(|x| x + 1);",
            3 => "let e = load(); e.map(|x| x + 1);",
            4 => "let _: Vec<u32> = (0..3).map(|x| x + 1).collect();",
            _ => "let s = \"a,b\"; let _: Vec<usize> = s.split(',').map(|x| x.len()).collect();",
        };
        src.push_str(&format!("pub fn decoy_{i}() {{ {body} }}\n"));
    }
    src.push_str("\npub fn real(engine: &Engine) -> u32 {\n    engine.map()\n}\n");
    src
}

#[test]
fn rust_engine_map_has_exactly_its_two_real_callers() {
    let dir = TempDir::new().expect("tempdir");
    write_file(dir.path(), "Cargo.toml", "[package]\nname = \"fx\"\nversion = \"0.1.0\"\n");
    write_file(dir.path(), "src/lib.rs", "pub mod engine;\npub mod uses;\n");
    write_file(dir.path(), "src/engine.rs", ENGINE_RS);
    write_file(dir.path(), "src/uses.rs", &decoy_file());

    let graph = index(dir.path());
    only_node(&graph, "Engine::map");
    let callers = callers_of(&graph, "Engine::map");
    assert_eq!(
        callers.iter().map(|c| c.0.clone()).collect::<BTreeSet<_>>(),
        names(&["Engine::total", "real"]),
        "callers: {callers:?}"
    );
    assert_eq!(callers.len(), 2, "callers: {callers:?}");
}

#[test]
fn a_known_receiver_type_keeps_the_edge_for_a_common_method_name() {
    let dir = TempDir::new().expect("tempdir");
    write_file(dir.path(), "Cargo.toml", "[package]\nname = \"fx\"\nversion = \"0.1.0\"\n");
    write_file(dir.path(), "src/lib.rs", "pub mod engine;\npub mod uses;\n");
    write_file(dir.path(), "src/engine.rs", ENGINE_RS);
    write_file(
        dir.path(),
        "src/uses.rs",
        "use std::sync::Arc;
use crate::engine::Engine;

pub struct App { inner: Arc<Engine>, cache: Option<u32> }

impl App {
    pub fn by_field(&self) -> u32 { self.inner.map() }
    pub fn by_option_field(&self) -> Option<u32> { self.cache.map(|x| x) }
}

pub fn by_param(e: &Engine) -> u32 { e.map() }
pub fn by_arc_param(shared: Arc<Engine>) -> u32 { shared.map() }
pub fn by_constructor() -> u32 { let e = Engine::open(1); e.map() }
pub fn by_option_param(e: Option<Engine>) { e.map(|x| x); }
",
    );

    let graph = index(dir.path());
    assert_eq!(
        caller_names(&graph, "Engine::map"),
        names(&["Engine::total", "App::by_field", "by_param", "by_arc_param", "by_constructor"])
    );
}

#[test]
fn a_distinctive_method_name_keeps_its_edge_without_a_receiver_type() {
    let dir = TempDir::new().expect("tempdir");
    write_file(
        dir.path(),
        "app.py",
        "class Context:
    def render_json(self, value):
        return value

    def get(self, key):
        return key


def handler(c, options):
    options.get('a')
    return c.render_json(1)
",
    );
    let graph = index(dir.path());
    assert_eq!(caller_names(&graph, "Context::render_json"), names(&["handler"]));
    assert_eq!(caller_names(&graph, "Context::get"), names(&[]));
}

#[test]
fn typescript_this_calls_bind_to_the_own_class_and_array_calls_do_not() {
    let dir = TempDir::new().expect("tempdir");
    write_file(
        dir.path(),
        "src/list.ts",
        "export class List {
  items: number[] = [];
  map(f: (n: number) => number): number[] { return this.items.map(f); }
  filter(): number[] { return this.map((n) => n); }
}

export function decoy(xs: number[]): number[] { return xs.map((x) => x); }
export function typed(list: List): number[] { return list.map((x) => x); }
",
    );
    write_file(
        dir.path(),
        "src/use.ts",
        "import { List } from './list';
export function other(rows: string[]): string[] { return rows.filter(Boolean).map((r) => r); }
export function real(l: List): number[] { return l.map((x) => x); }
",
    );
    let graph = index(dir.path());
    assert_eq!(caller_names(&graph, "List::map"), names(&["List::filter", "typed", "real"]));
    assert_eq!(caller_names(&graph, "List::filter"), names(&[]));
}

#[test]
fn self_calls_stay_in_the_own_type_when_many_files_reuse_the_type_name() {
    let dir = TempDir::new().expect("tempdir");
    write_file(dir.path(), "Cargo.toml", "[package]\nname = \"fx\"\nversion = \"0.1.0\"\n");
    write_file(dir.path(), "src/lib.rs", "pub mod go;\npub mod lua;\npub mod nix;\n");
    for lang in ["go", "lua", "nix"] {
        write_file(
            dir.path(),
            &format!("src/{lang}.rs"),
            "struct Walker { depth: u32 }

impl Walker {
    fn create_node(&mut self) { self.depth += 1; }
    fn walk(&mut self) { self.create_node(); }
}
",
        );
    }
    let graph = index(dir.path());
    let nodes = find_nodes(&graph, "Walker::create_node");
    assert_eq!(nodes.len(), 3);
    for nid in nodes {
        let file = graph.get_node(nid).expect("node").file_id;
        let callers: Vec<_> = graph
            .reverse_neighbors(nid)
            .into_iter()
            .filter(|e| e.kind == EdgeKind::Calls)
            .map(|e| graph.get_node(e.peer).expect("caller"))
            .collect();
        assert_eq!(callers.len(), 1, "one self call per file");
        assert_eq!(callers[0].file_id, file, "the caller is in the same file");
    }
}

#[test]
fn an_inline_test_module_does_not_hide_the_production_code_next_to_it() {
    let dir = TempDir::new().expect("tempdir");
    write_file(dir.path(), "Cargo.toml", "[workspace]\nmembers = [\"a\", \"b\"]\n");
    write_file(dir.path(), "a/Cargo.toml", "[package]\nname = \"a\"\nversion = \"0.1.0\"\n");
    write_file(dir.path(), "b/Cargo.toml", "[package]\nname = \"b\"\nversion = \"0.1.0\"\n[dependencies]\na = { path = \"../a\" }\n");
    write_file(
        dir.path(),
        "a/src/lib.rs",
        "pub fn compute_total() -> u32 { 1 }

#[cfg(test)]
mod tests {
    #[test]
    fn works() { assert_eq!(super::compute_total(), 1); }
}
",
    );
    write_file(dir.path(), "b/src/lib.rs", "use a::*;\npub fn report() -> u32 { compute_total() }\n");
    let graph = index(dir.path());
    assert!(caller_names(&graph, "compute_total").contains("report"));
}

#[test]
fn a_dropped_receiver_does_not_turn_a_method_call_into_a_free_function_call() {
    let dir = TempDir::new().expect("tempdir");
    write_file(dir.path(), "Cargo.toml", "[package]\nname = \"fx\"\nversion = \"0.1.0\"\n");
    write_file(
        dir.path(),
        "src/lib.rs",
        "fn find(xs: &[u8]) -> Option<usize> { xs.first().map(|_| 0) }

pub fn real(xs: &[u8]) { find(xs); }

pub fn range() -> Option<u32> {
    (0..3)
        .find(|x| *x == 2)
}

pub fn indexed(v: Vec<Vec<u8>>) { v[0].iter().find(|x| **x == 2); }
",
    );
    let graph = index(dir.path());
    assert_eq!(caller_names(&graph, "find"), names(&["real"]));
}

/// Method names that the standard libraries also use.
const COMMON: &[&str] = &["map", "filter", "get", "len", "push", "iter", "clone", "insert", "contains", "read"];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(12))]

    /// Whatever the mix of decoys, only calls with a receiver known to be `Engine` bind.
    #[test]
    fn untyped_receivers_never_bind_to_a_common_method(
        method in prop::sample::select(COMMON),
        decoys in prop::collection::vec(0u8..5, 1..12),
        typed in 0usize..4,
    ) {
        let dir = TempDir::new().expect("tempdir");
        write_file(dir.path(), "Cargo.toml", "[package]\nname = \"fx\"\nversion = \"0.1.0\"\n");
        write_file(dir.path(), "src/lib.rs", "pub mod engine;\npub mod uses;\n");
        write_file(
            dir.path(),
            "src/engine.rs",
            &format!("pub struct Engine;\nimpl Engine {{\n    pub fn {method}(&self) {{}}\n}}\n"),
        );
        let mut src = String::from("use crate::engine::Engine;\nfn load() -> Option<u32> { None }\n");
        for (i, kind) in decoys.iter().enumerate() {
            let call = match kind {
                0 => format!("v.{method}()"),
                1 => format!("load().{method}()"),
                2 => format!("v.inner.{method}()"),
                3 => format!("v.chars().{method}()"),
                _ => format!("v.engines[0].{method}()"),
            };
            src.push_str(&format!("pub fn decoy_{i}(v: Vec<u32>) {{ {call}; }}\n"));
        }
        for i in 0..typed {
            src.push_str(&format!("pub fn typed_{i}(e: &Engine) {{ e.{method}(); }}\n"));
        }
        write_file(dir.path(), "src/uses.rs", &src);

        let graph = index(dir.path());
        let want: BTreeSet<String> = (0..typed).map(|i| format!("typed_{i}")).collect();
        prop_assert_eq!(caller_names(&graph, &format!("Engine::{method}")), want);
    }
}

#[test]
fn python_self_calls_and_constructed_locals_keep_their_edges() {
    let dir = TempDir::new().expect("tempdir");
    write_file(
        dir.path(),
        "graph.py",
        "class Base:
    def flush(self):
        pass

class GraphStore(Base):
    def __exit__(self, *exc):
        self.close()
        self.flush()

    def close(self):
        pass
",
    );
    write_file(
        dir.path(),
        "other.py",
        "class EmbeddingStore:
    def close(self):
        pass
",
    );
    write_file(
        dir.path(),
        "main.py",
        "from graph import GraphStore

def assigned(db):
    store = GraphStore(db)
    store.close()

def managed(db):
    with GraphStore(db) as store:
        store.close()

def reopened(open_store):
    store = open_store()
    store.close()

def unknown(store_file):
    store_file.close()
    write('x')
",
    );
    write_file(dir.path(), "helpers.py", "def write(text):\n    pass\n");
    let graph = index(dir.path());
    assert_eq!(
        caller_names(&graph, "GraphStore::close"),
        BTreeSet::from(["GraphStore::__exit__", "assigned", "managed", "reopened"].map(str::to_owned)),
    );
    assert_eq!(
        caller_names(&graph, "Base::flush"),
        BTreeSet::from(["GraphStore::__exit__".to_owned()]),
    );
    assert!(caller_names(&graph, "EmbeddingStore::close").is_empty());
    assert!(caller_names(&graph, "write").is_empty(), "`write` is not imported");
}

#[test]
fn an_import_or_the_initials_of_a_mentioned_type_are_evidence() {
    let dir = TempDir::new().expect("tempdir");
    write_file(
        dir.path(),
        "graph.ts",
        "export class PanoGraph { static init() { return new PanoGraph(); } close() {} }\n",
    );
    write_file(dir.path(), "other.ts", "export class Socket { close() {} }\n");
    write_file(dir.path(), "kit.ts", "export function expect(x: unknown) {}\n");
    write_file(
        dir.path(),
        "a.ts",
        "import { PanoGraph } from './graph';
import { expect } from 'unknown-kit';
export function a() { const pg = PanoGraph.init(); pg.close(); expect(pg); }
",
    );
    write_file(dir.path(), "b.ts", "export function b(pg: any) { pg.close(); expect(pg); }\n");
    let graph = index(dir.path());
    assert_eq!(caller_names(&graph, "PanoGraph::close"), names(&["a"]));
    assert_eq!(caller_names(&graph, "expect"), names(&["a"]));
}

#[test]
fn split_impl_blocks_belong_to_the_nearest_type_of_that_name() {
    let dir = TempDir::new().expect("tempdir");
    write_file(dir.path(), "Cargo.toml", "[package]\nname = \"fx\"\nversion = \"0.1.0\"\n");
    write_file(dir.path(), "src/lib.rs", "mod walk;\nmod zeta;\npub fn go() { walk::run(); }\n");
    // Sorts after `walk/`, so it used to pick up the methods of `walk/more.rs`.
    write_file(
        dir.path(),
        "src/zeta.rs",
        "pub struct Walker;
impl Walker {
    pub fn zeta(&self) { self.more(); self.step(); }
    fn more(&self) {}
    fn step(&self) {}
}
fn is_hoc() {}
fn signal() {}
fn get() {}
",
    );
    write_file(
        dir.path(),
        "src/walk/mod.rs",
        "mod more;
pub struct Walker;
impl Walker { fn step(&self) {} }
fn is_hoc() {}
fn signal() {}
fn get() {}
pub fn run() {}
",
    );
    write_file(
        dir.path(),
        "src/walk/more.rs",
        "use super::{is_hoc, Walker};
impl Walker {
    pub fn more(&self) { self.step(); is_hoc(); super::signal(); super::get(); }
}
#[cfg(test)]
mod tests {
    use super::Walker;
    use super::*;
}
",
    );
    let graph = index(dir.path());
    let callers = |path: &str, name: &str| -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let file = graph.get_node(only_node(&graph, path)).expect("file node").file_id;
        for nid in graph.all_live_node_ids() {
            let node = graph.get_node(nid).expect("live node");
            if node.name == name && node.file_id == file {
                out.extend(
                    graph
                        .reverse_neighbors(nid)
                        .into_iter()
                        .filter(|e| e.kind == EdgeKind::Calls)
                        .map(|e| graph.get_node(e.peer).expect("caller").qualified_name),
                );
            }
        }
        out
    };
    assert_eq!(callers("src/zeta.rs", "more"), names(&["Walker::zeta"]));
    assert_eq!(callers("src/zeta.rs", "step"), names(&["Walker::zeta"]));
    assert_eq!(callers("src/walk/mod.rs", "step"), names(&["Walker::more"]));
    for name in ["is_hoc", "signal", "get"] {
        assert_eq!(callers("src/walk/mod.rs", name), names(&["Walker::more"]), "{name}");
        assert!(callers("src/zeta.rs", name).is_empty(), "{name}");
    }
}

#[test]
fn built_in_collections_are_not_workspace_classes() {
    let dir = TempDir::new().expect("tempdir");
    write_file(
        dir.path(),
        "set.ts",
        "export class Set { add(x: number) {} }\nexport function own() { const s = new Set(); s.add(1); }\n",
    );
    write_file(
        dir.path(),
        "use.ts",
        "export function use() { const names = new Set(); names.add('a'); }\n",
    );
    let graph = index(dir.path());
    assert!(!caller_names(&graph, "Set::add").contains("use"));
}

#[test]
fn go_types_of_one_name_belong_to_their_own_directory() {
    let dir = TempDir::new().expect("tempdir");
    write_file(dir.path(), "go.mod", "module example.com/x\n\ngo 1.22\n");
    // The line of `Close` tells the three apart.
    let packages = ["aaa", "sqlite", "savings"];
    for (blank, pkg) in packages.iter().enumerate() {
        let gap = "\n".repeat(blank);
        write_file(
            dir.path(),
            &format!("{pkg}/store.go"),
            &format!("package {pkg}\n{gap}type Store struct{{}}\nfunc (s *Store) Close() {{}}\n"),
        );
    }
    write_file(
        dir.path(),
        "sqlite/use.go",
        "package sqlite\n\nfunc local(s *Store) { s.Close() }\n",
    );
    write_file(
        dir.path(),
        "app/use.go",
        "package app\n\nimport \"example.com/x/savings\"\n\nfunc remote(s *savings.Store) { s.Close() }\n",
    );
    let graph = index(dir.path());
    let callers = |pkg: usize| -> BTreeSet<String> {
        find_nodes(&graph, "Store::Close")
            .into_iter()
            .filter(|&n| {
                graph.get_node(n).expect("node").start_line as usize == pkg + 3
            })
            .flat_map(|n| graph.reverse_neighbors(n))
            .filter(|e| e.kind == EdgeKind::Calls)
            .map(|e| graph.get_node(e.peer).expect("caller").qualified_name)
            .collect()
    };
    assert_eq!(callers(1), BTreeSet::from(["local".to_owned()]));
    assert_eq!(callers(2), BTreeSet::from(["remote".to_owned()]));
    assert!(callers(0).is_empty());
}

#[test]
fn a_rust_local_has_the_type_whose_constructor_made_it() {
    let dir = TempDir::new().expect("tempdir");
    write_file(
        dir.path(),
        "Cargo.toml",
        "[package]\nname = \"fx\"\nversion = \"0.1.0\"\n",
    );
    write_file(
        dir.path(),
        "src/lib.rs",
        "pub mod kinds;\npub mod other;\npub mod uses;\n",
    );
    write_file(
        dir.path(),
        "src/kinds.rs",
        "pub struct GraphBuilder;
impl GraphBuilder {
    pub fn new_overlay(n: u32) -> Self { Self }
    pub fn open_at(n: u32) -> Option<Self> { None }
    pub fn build(self) {}
    pub fn seal_all(&self) {}
}
pub struct PathIndex;
impl PathIndex {
    pub fn build() -> Self { Self }
    pub fn seal_all(&self) {}
}
",
    );
    write_file(
        dir.path(),
        "src/uses.rs",
        "use crate::kinds::{GraphBuilder, PathIndex};

pub fn by_path() { let index = PathIndex::build(); index.seal_all(); }
pub fn by_new() { let mut builder = GraphBuilder::new_overlay(1); builder.build(); }
pub fn by_chain() { let built = GraphBuilder::new_overlay(1).build(); }
pub fn by_long_path() { let mut b = crate::kinds::GraphBuilder::new_overlay(1); b.seal_all(); }
pub fn by_question() -> Option<()> { let b = GraphBuilder::open_at(1)?; b.seal_all(); None }
pub fn by_unwrap() { let b = GraphBuilder::open_at(1).unwrap(); b.seal_all(); }
pub fn of_a_container() { let b = Vec::with_capacity(1); b.build(); }
pub fn of_initials(pi: u32) { pi.build(); }
pub fn by_role() { let builder = pick(); builder.seal_all(); }
",
    );
    write_file(
        dir.path(),
        "src/other.rs",
        "pub fn of_a_name() { let builder = pick(); builder.build(); }
pub fn of_a_long_name() { let builder = pick(); builder.seal_all(); }
",
    );
    let graph = index(dir.path());
    assert_eq!(caller_names(&graph, "PathIndex::build"), names(&["by_path"]));
    assert_eq!(caller_names(&graph, "GraphBuilder::build"), names(&["by_chain", "by_new"]));
    assert_eq!(caller_names(&graph, "PathIndex::seal_all"), names(&["by_path"]));
    let sealed = caller_names(&graph, "GraphBuilder::seal_all");
    assert_eq!(
        sealed,
        names(&["by_long_path", "by_question", "by_role", "by_unwrap", "of_a_long_name"])
    );
}
