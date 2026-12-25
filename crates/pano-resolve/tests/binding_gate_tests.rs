//! A call binds to a symbol of the repository only when the caller can reach that symbol and the call
//! site points at it. Names of the standard library and of other packages stay unresolved.

mod common;

use std::collections::BTreeSet;

use common::{caller_names, find_nodes, index, reader_names, test_config, write_file};
use pano_core::EdgeKind;
use pano_resolve::{SyncMode, SyncOptions, sync_project};
use pano_storage::StackedGraph;
use tempfile::TempDir;

fn repo(files: &[(&str, &str)]) -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    for (path, text) in files {
        write_file(dir.path(), path, text);
    }
    dir
}

fn indexed(files: &[(&str, &str)]) -> StackedGraph {
    index(repo(files).path())
}

fn callers(graph: &StackedGraph, qname: &str) -> BTreeSet<String> {
    let callee = find_nodes(graph, qname)[0];
    let edges = graph.reverse_neighbors(callee).into_iter().filter(|e| e.kind == EdgeKind::Calls);
    edges.map(|e| graph.get_node(e.peer).expect("live node").qualified_name).collect()
}

fn names(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

const LIB: &str = "pub fn compute_score() {}
pub struct Basket;
impl Basket { pub fn holds_item(&self) {} }
";
const CALLER: &str = "use crate::*;
pub fn free() { compute_score(); }
pub fn method(basket: u32) { basket.holds_item(); }
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn in_a_test() { compute_score(); }
}
";

fn three_crates(app_deps: &str) -> TempDir {
    repo(&[
        ("Cargo.toml", "[workspace]\nmembers = [\"base\", \"mid\", \"app\"]\n[workspace.dependencies]\nmid = { path = \"mid\" }\n"),
        ("base/Cargo.toml", "[package]\nname = \"base\"\nversion = \"0.1.0\"\n"),
        ("base/src/lib.rs", LIB),
        ("mid/Cargo.toml", "[package]\nname = \"mid\"\nversion = \"0.1.0\"\n[dependencies]\nbase = { path = \"../base\" }\n"),
        ("mid/src/lib.rs", "pub use base::*;\n"),
        ("app/Cargo.toml", &format!("[package]\nname = \"app\"\nversion = \"0.1.0\"\n{app_deps}")),
        ("app/src/lib.rs", CALLER),
    ])
}

#[test]
fn a_rust_call_reaches_only_the_crates_that_its_manifest_links() {
    let unlinked = index(three_crates("").path());
    assert_eq!(caller_names(&unlinked, "compute_score"), names(&[]));
    assert_eq!(caller_names(&unlinked, "Basket::holds_item"), names(&[]));

    // Through `mid`, and with the path from the root manifest.
    let linked = index(three_crates("[dependencies]\nmid.workspace = true\n").path());
    assert_eq!(caller_names(&linked, "compute_score"), names(&["free", "in_a_test"]));
    assert_eq!(caller_names(&linked, "Basket::holds_item"), names(&["method"]));

    let dev = index(three_crates("[dev-dependencies]\nbase = { path = \"../base\" }\n").path());
    assert_eq!(caller_names(&dev, "compute_score"), names(&["in_a_test"]));
}

#[test]
fn a_new_dependency_changes_the_edges_of_unchanged_files() {
    let dir = three_crates("");
    index(dir.path());
    write_file(
        dir.path(),
        "app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\nbase = { path = \"../base\" }\n",
    );
    write_file(dir.path(), "mid/src/lib.rs", "pub use base::*;\npub fn extra() {}\n");
    let report =
        sync_project(dir.path(), &test_config(), &SyncOptions::default()).expect("sync");
    assert_eq!(report.mode, SyncMode::FullIndexFallback);
    let graph = pano_resolve::open_stacked_graph(dir.path()).expect("graph");
    assert_eq!(caller_names(&graph, "compute_score"), names(&["free", "in_a_test"]));
}

#[test]
fn a_typescript_call_reaches_only_the_packages_of_its_manifest() {
    let files = |deps: &str| {
        indexed(&[
            ("package.json", "{\"name\": \"root\", \"workspaces\": [\"packages/*\"]}"),
            ("packages/lib/package.json", "{\"name\": \"@x/lib\"}"),
            ("packages/lib/src/cart.ts", "export class Cart { addLine() {} }\n"),
            ("packages/app/package.json", &format!("{{\"name\": \"@x/app\"{deps}}}")),
            ("packages/app/src/a.ts", "export function buy(cart: any) { cart.addLine(); }\n"),
        ])
    };
    assert_eq!(caller_names(&files(""), "Cart::addLine"), names(&[]));
    let linked = files(", \"dependencies\": {\"@x/lib\": \"workspace:*\"}");
    assert_eq!(caller_names(&linked, "Cart::addLine"), names(&["buy"]));
}

#[test]
fn iterator_and_path_methods_do_not_bind_to_free_functions() {
    let graph = indexed(&[
        ("Cargo.toml", "[package]\nname = \"fx\"\nversion = \"0.1.0\"\n"),
        (
            "src/lib.rs",
            "pub mod parallel;
use crate::parallel as par;
pub fn parent(x: u32) -> u32 { x }
pub fn filter_map(x: u32) -> u32 { x }
pub fn user(p: &std::path::Path, v: Vec<u32>) -> usize {
    let _ = p.parent();
    v.iter().filter_map(|x| Some(*x)).count()
}
pub fn real() { parent(1); filter_map(2); par::spread(3); }
",
        ),
        ("src/parallel.rs", "pub fn spread(x: u32) -> u32 { x }\n"),
    ]);
    for name in ["parent", "filter_map", "spread"] {
        assert_eq!(caller_names(&graph, name), names(&["real"]), "{name}");
    }
}

#[test]
fn prelude_variants_and_names_inside_functions_stay_where_they_are() {
    let graph = indexed(&[
        ("Cargo.toml", "[package]\nname = \"fx\"\nversion = \"0.1.0\"\n"),
        (
            "src/lib.rs",
            "mod other;
pub fn index() -> Result<u32, String> {
    enum Outcome { Ok(u32), Skip }
    fn inner_step() -> Outcome { Outcome::Ok(1) }
    inner_step();
    Ok(1)
}
",
        ),
        (
            "src/other.rs",
            "use crate::*;
pub fn elsewhere() -> Result<u32, String> { inner_step(); Ok(2) }
",
        ),
    ]);
    let into_variant: Vec<_> = graph
        .all_live_node_ids()
        .iter()
        .filter(|&&n| graph.get_node(n).is_some_and(|s| s.name == "Ok"))
        .flat_map(|&n| graph.reverse_neighbors(n))
        .filter(|e| e.kind != EdgeKind::Contains)
        .filter_map(|e| graph.get_node(e.peer))
        .map(|s| s.name)
        .filter(|n| n != "inner_step")
        .collect();
    assert!(into_variant.is_empty(), "{into_variant:?}");
    let inner = graph
        .all_live_node_ids()
        .iter()
        .copied()
        .find(|&n| graph.get_node(n).is_some_and(|s| s.name == "inner_step"))
        .expect("nested function");
    let callers: BTreeSet<String> = graph
        .reverse_neighbors(inner)
        .into_iter()
        .filter(|e| e.kind == EdgeKind::Calls)
        .filter_map(|e| graph.get_node(e.peer))
        .map(|s| s.qualified_name)
        .collect();
    assert_eq!(callers, names(&["index"]));
}

#[test]
fn a_go_standard_package_is_not_a_receiver_of_repository_methods() {
    let graph = indexed(&[
        ("go.mod", "module example.com/app\n\ngo 1.22\n"),
        (
            "main.go",
            "package main

import \"strings\"

type Set struct{ m map[string]bool }

func (s *Set) Contains(k string) bool { return s.m[k] }

func (s *Set) TrimSpace(k string) string { return k }

func user(a string) bool { return strings.Contains(strings.TrimSpace(a), \"x\") }

func typed(s *Set) bool { return s.Contains(s.TrimSpace(\"a\")) }
",
        ),
    ]);
    assert_eq!(caller_names(&graph, "Set::Contains"), names(&["typed"]));
    assert_eq!(caller_names(&graph, "Set::TrimSpace"), names(&["typed"]));
}

#[test]
fn a_python_decorator_call_does_not_reach_a_view_method() {
    let graph = indexed(&[
        (
            "views.py",
            "from django.views import View

class InvoiceView(View):
    def post(self, request):
        return 1
    def getLogger(self, name):
        return 2

def direct():
    view = InvoiceView()
    view.post(None)
",
        ),
        (
            "routes.py",
            "import os, logging
from fastapi import APIRouter

router = APIRouter()
logger = logging.getLogger('x')

@router.post('')
def create():
    logging.getLogger('y')
",
        ),
    ]);
    // The class calls its own method for the verb of the request.
    assert_eq!(caller_names(&graph, "InvoiceView::post"), names(&["InvoiceView", "direct"]));
    assert_eq!(caller_names(&graph, "InvoiceView::getLogger"), names(&[]));
}

#[test]
fn an_untyped_receiver_needs_a_sign_of_the_type_in_the_file() {
    let graph = indexed(&[
        ("ledger.py", "class Ledger:\n    def post_entry(self):\n        pass\n"),
        ("blind.py", "def blind(x):\n    x.post_entry()\n"),
        ("named.py", "def named(ledger):\n    ledger.post_entry()\n"),
        (
            "imported.py",
            "from ledger import Ledger\ndef imported(x):\n    x.post_entry()\ndef typed(x: Ledger):\n    x.post_entry()\n",
        ),
    ]);
    assert_eq!(
        caller_names(&graph, "Ledger::post_entry"),
        names(&["named", "imported", "typed"])
    );
}

#[test]
fn a_keyword_of_one_language_is_a_name_in_another() {
    let graph = indexed(&[
        (
            "a.py",
            "def go():\n    pass\ndef select():\n    pass\ndef main():\n    go()\n    select()\n",
        ),
        (
            "b.ts",
            "function go() {}\nfunction loop() {}\nfunction pass() {}\nexport function run() { go(); loop(); pass(); }\n",
        ),
        ("c.go", "package main\n\nfunc loop() {}\n\nfunc def() {}\n\nfunc start() { loop(); def() }\n"),
    ]);
    assert_eq!(caller_names(&graph, "go"), names(&["main", "run"]));
    assert_eq!(caller_names(&graph, "select"), names(&["main"]));
    assert_eq!(caller_names(&graph, "loop"), names(&["run", "start"]));
    assert_eq!(caller_names(&graph, "pass"), names(&["run"]));
    assert_eq!(caller_names(&graph, "def"), names(&["start"]));
}

#[test]
fn a_parameter_hides_the_function_of_the_same_name() {
    let graph = indexed(&[
        ("Cargo.toml", "[package]\nname = \"fx\"\nversion = \"0.1.0\"\n"),
        (
            "src/lib.rs",
            "fn step() {}
pub fn show<T>(_: T) {}
pub fn hidden(step: u8) { show(step) }
pub fn passed() { show(step) }
",
        ),
        (
            "a.py",
            "def tick():\n    pass\ndef apply(f):\n    pass\ndef inner(tick):\n    apply(tick)\ndef default(cb=tick):\n    apply(tick)\n",
        ),
    ]);
    assert_eq!(reader_names(&graph, "src/lib.rs", "step"), names(&["passed"]));
    assert_eq!(reader_names(&graph, "a.py", "tick"), names(&["default"]));
}

#[test]
fn importing_a_python_module_also_imports_the_packages_above_it() {
    let graph = indexed(&[
        ("pkg/__init__.py", ""),
        ("pkg/sub/__init__.py", "VERSION = 1\n"),
        ("pkg/sub/bar.py", "def bar():\n    pass\n"),
        ("pkg/lonely/__init__.py", ""),
        ("main.py", "from pkg.sub.bar import bar\nbar()\n"),
    ]);
    let importers = |path: &str| -> BTreeSet<String> {
        find_nodes(&graph, path)
            .into_iter()
            .flat_map(|n| graph.reverse_neighbors(n))
            .filter(|e| e.kind == EdgeKind::Imports)
            .filter_map(|e| graph.get_node(e.peer))
            .map(|n| n.qualified_name)
            .collect()
    };
    assert_eq!(importers("pkg/__init__.py"), names(&["main.py"]));
    assert_eq!(importers("pkg/sub/__init__.py"), names(&["main.py"]));
    assert_eq!(importers("pkg/lonely/__init__.py"), names(&[]));
}

/// The view sits in the file that creates the router, so the file itself is no evidence.
#[test]
fn a_router_from_another_package_has_no_methods_of_the_file_around_it() {
    let graph = indexed(&[(
        "app.py",
        "from fastapi import APIRouter, FastAPI
from flask import Blueprint
from ledger import Ledger as Book

app = FastAPI()
router = APIRouter(prefix='/x')
bp = Blueprint('b', __name__)

class InvoiceView:
    def post(self, request):
        return 1
    def include_router(self, r):
        return 2
    def route(self, r):
        return 3

view = InvoiceView()
book = Book()

def closing():
    book.post(1)

@router.post('/a')
def create():
    return 1

@bp.route('/b')
def listing():
    view.route(1)

def setup():
    app.include_router(router)

def by_parameter(router: InvoiceView):
    router.post(1)

app.include_router(router)
",
    ), ("ledger.py", "class Ledger:\n    def post(self, entry):\n        return 1\n")]);
    assert_eq!(caller_names(&graph, "Ledger::post"), names(&["closing"]));
    assert_eq!(caller_names(&graph, "InvoiceView::include_router"), names(&[]));
    assert_eq!(caller_names(&graph, "InvoiceView::route"), names(&["listing"]));
    let post = caller_names(&graph, "InvoiceView::post");
    assert!(post.contains("by_parameter"), "{post:?}");
    assert!(post.is_disjoint(&names(&["create", "app.py"])), "{post:?}");
}

#[test]
fn a_standard_trait_is_not_a_variant_or_a_namesake_of_the_workspace() {
    let graph = indexed(&[
        ("Cargo.toml", "[package]\nname = \"fx\"\nversion = \"0.1.0\"\n"),
        ("src/lib.rs", "pub mod kinds;\npub mod far;\npub mod near;\npub mod glob;\n"),
        (
            "src/kinds.rs",
            "pub enum SchemaName { Default, Named }
pub enum PartErrors { Drop, Keep }
pub struct Hash;
pub trait Display { fn show(&self); }
pub trait Shape { fn area(&self); }
pub struct Here;
impl Default for Here { fn default() -> Self { Here } }
impl Drop for Here { fn drop(&mut self) {} }
impl Display for Here { fn show(&self) {} }
",
        ),
        (
            "src/far.rs",
            "use std::fmt::Display;
pub struct Far;
impl Default for Far { fn default() -> Self { Far } }
impl Drop for Far { fn drop(&mut self) {} }
impl Hash for Far {}
impl Display for Far {}
impl Iterator for Far {}
",
        ),
        (
            "src/near.rs",
            "use crate::kinds::{Display, Shape};
pub struct Near;
impl Display for Near { fn show(&self) {} }
impl Shape for Near { fn area(&self) {} }
",
        ),
        (
            "src/glob.rs",
            "use crate::kinds::*;
use crate::kinds::SchemaName::*;
pub struct Glob;
impl Default for Glob { fn default() -> Self { Glob } }
",
        ),
    ]);
    let implementors = |qname: &str| -> BTreeSet<String> {
        find_nodes(&graph, qname)
            .into_iter()
            .flat_map(|n| graph.reverse_neighbors(n))
            .filter(|e| matches!(e.kind, EdgeKind::Implements | EdgeKind::Extends))
            .map(|e| graph.get_node(e.peer).expect("live node").qualified_name)
            .collect()
    };
    for variant in ["SchemaName::Default", "PartErrors::Drop", "Hash"] {
        assert_eq!(find_nodes(&graph, variant).len(), 1, "{variant}");
        assert_eq!(implementors(variant), names(&[]), "{variant}");
    }
    assert_eq!(implementors("Display"), names(&["Here", "Near"]));
    assert_eq!(implementors("Shape"), names(&["Near"]));
}

#[test]
fn a_variant_is_built_only_by_code_that_names_its_enum() {
    let graph = indexed(&[
        ("Cargo.toml", "[package]\nname = \"fx\"\nversion = \"0.1.0\"\n"),
        ("src/lib.rs", "pub mod kinds;\npub mod uses;\npub mod other;\n"),
        (
            "src/kinds.rs",
            "pub enum Edit { Rename { to: String }, Remove }
pub fn here() -> Edit { Edit::Rename { to: String::new() } }
",
        ),
        (
            "src/uses.rs",
            "use crate::kinds::{Edit, here};
pub fn by_import() -> Edit { Edit::Rename { to: String::new() } }
",
        ),
        (
            "src/other.rs",
            "pub fn by_path() { let _ = crate::kinds::Edit::Rename { to: String::new() }; }
pub fn of_another_type() { let _ = serde::Rename { to: String::new() }; }
",
        ),
    ]);
    let variant = find_nodes(&graph, "Edit::Rename")[0];
    let builders: BTreeSet<String> = graph
        .reverse_neighbors(variant)
        .into_iter()
        .filter(|e| e.kind == EdgeKind::Instantiates)
        .map(|e| graph.get_node(e.peer).expect("live node").qualified_name)
        .collect();
    assert!(builders.is_superset(&names(&["by_import", "here"])), "{builders:?}");
}

#[test]
fn a_generic_noun_names_its_type_unless_the_method_is_a_common_one() {
    let graph = indexed(&[
        ("Cargo.toml", "[package]\nname = \"fx\"\nversion = \"0.1.0\"\n"),
        ("src/lib.rs", "pub mod tree;\npub mod uses;\n"),
        (
            "src/tree.rs",
            "pub struct Tree;
impl Tree { pub fn root_node(&self) {} pub fn len(&self) -> usize { 0 } }
pub fn parse() -> Tree { Tree }
",
        ),
        (
            "src/uses.rs",
            "pub fn walk() { let tree = crate::tree::parse(); tree.root_node(); }
pub fn count() { let tree = words(); tree.len(); }
",
        ),
    ]);
    assert_eq!(callers(&graph, "Tree::root_node"), names(&["walk"]));
    assert_eq!(callers(&graph, "Tree::len"), names(&[]));
}
