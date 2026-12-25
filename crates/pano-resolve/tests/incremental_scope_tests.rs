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
type Slots = &'static [(&'static str, &'static [&'static str])];

const FILES: Slots = &[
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
        "core/src/walk/mod.rs",
        &[
            "mod more;\npub struct Walker;\nimpl Walker { fn emit(&self) {} }\nfn is_hoc() {}\n",
            "mod more;\nfn is_hoc() {}\nfn get() {}\npub fn deep() { more::deep(); }\n",
            "mod more;\npub struct Walker;\n",
        ],
    ),
    (
        "core/src/walk/more.rs",
        &[
            "use super::{is_hoc, Walker};\nimpl Walker { pub fn more(&self) { self.emit(); is_hoc(); } }\npub fn deep() {}\n",
            "use super::is_hoc;\nimpl super::Walker { pub fn emit(&self) { self.more(); super::get(); super::deep(); crate::util::shared(); } }\n#[cfg(test)]\nmod tests { use super::*; use super::deep; }\n",
        ],
    ),
    (
        "core/src/zeta.rs",
        &[
            "pub struct Walker;\nimpl Walker { pub fn zeta(&self) { self.emit(); self.more(); } fn more(&self) {} }\nfn is_hoc() {}\n",
            "impl Walker { pub fn zeta(&self) { self.emit(); self.more(); } }\n",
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
            "package main\n\nimport (\n\t\"example.com/svc/other\"\n\t\"example.com/svc/store\"\n)\n\nfunc use(r *other.Repo, s *store.Repo) { r.Load(); s.Close() }\n",
        ],
    ),
    (
        "svc/other/repo.go",
        &[
            "package other\n\ntype Repo struct{}\n\nfunc (r *Repo) Load() int { return 3 }\n\nfunc (r *Repo) Close() {}\n\nfunc open(r *Repo) { r.Close() }\n",
            "package other\n\nfunc open(r *Repo) { r.Close() }\n",
        ],
    ),
    (
        "py/store.py",
        &[
            "from base import Base\n\nclass Store(Base):\n    def close(self):\n        self.load()\n\ndef use():\n    store = Store()\n    store.close()\n",
            "from svc import Service\n\nclass Other(Service):\n    def close(self):\n        self.run()\n        self.store()\n",
        ],
    ),
];

/// Fixtures whose edges come from the synthesizers, with both ends in different files.
const SYNTH_FILES: Slots = &[
    (
        "web/src/bus.ts",
        &[
            "import { EventEmitter } from 'events';\nexport const bus = new EventEmitter();\nexport const useCart = defineStore('cart', { actions: { addItem(x) { return x; }, wipe() {} } });\n",
            "import { EventEmitter } from 'events';\nexport const bus = new EventEmitter();\nexport const useCart = defineStore('cart', { actions: { addItem(x) { return x; } } });\nexport function onSaved() {}\nbus.on('saved', onSaved);\n",
            "export const useCart = create((set, get) => ({ wipe: () => set({}), addItem() { get().wipe(); } }));\n",
        ],
    ),
    (
        "web/src/listen.ts",
        &[
            "import { bus } from './bus';\nfunction onSaved() {}\nfunction onGone() {}\nbus.on('saved', onSaved);\nbus.on('gone', onGone);\n",
            "import { bus } from './bus';\nexport class Listener { onSaved() {} start() { bus.on('gone', this.onSaved); } }\n",
        ],
    ),
    (
        "web/src/user.ts",
        &[
            "import { bus, useCart } from './bus';\nexport function save() { bus.emit('saved'); const cart = useCart(); cart.addItem(1); cart.wipe(); }\n",
            "import { bus, useCart } from './bus';\nexport function save() { bus.emit('gone'); }\nexport function clear() { useCart.getState().wipe(); }\nexport class Other { addItem() {} wipe() {} }\n",
        ],
    ),
    (
        "web/src/proto.js",
        &[
            "var app = module.exports = {};\napp.init = function init() {};\napp.handle = function handle() {};\n",
            "exports.handle = function handle() {};\nclass X { init() {} }\n",
        ],
    ),
    (
        "web/src/express.js",
        &[
            "var proto = require('./proto');\nfunction createApp() { var app = {}; mixin(app, proto); app.init(); app.handle(); return app; }\n",
        ],
    ),
    (
        "svc/srv/server.go",
        &[
            "package srv\n\ntype Server struct {\n\tHandler func(string) error\n}\n\nfunc (s *Server) Run() { s.Handler(\"x\") }\n",
            "package srv\n\ntype Server struct {\n\tHandler string\n}\n",
            "package srv\n\ntype Server struct {\n\tHandler func(string) error\n\tClose func()\n}\n\nfunc (s *Server) Run() { s.Handler(\"x\"); s.Close() }\n",
        ],
    ),
    (
        "svc/main.go",
        &[
            "package main\n\nimport \"example.com/svc/srv\"\n\nfunc hello(s string) error { return nil }\n\nfunc main() { s := &srv.Server{Handler: hello}; s.Run() }\n",
            "package main\n\nimport \"example.com/svc/srv\"\n\nfunc bye() {}\n\nfunc other(s string) error { return nil }\n\nfunc main() { s := &srv.Server{Handler: other, Close: bye}; s.Run() }\n",
        ],
    ),
    (
        "native/box.hpp",
        &[
            "template <typename T> class Box { public: void go(T& t) { T::make(); t.wipe(); } };\ntemplate <typename U> void drain(U& u) { u.wipe(); }\n",
            "template <typename A, typename T> class Box { public: void go(T& t) { t.wipe(); } };\n",
        ],
    ),
    (
        "native/foo.hpp",
        &[
            "class Foo { public: static void make() {} void wipe() {} };\n",
            "class Base { public: void wipe() {} };\nclass Foo : public Base { public: static void make() {} };\n",
        ],
    ),
    (
        "native/use.cpp",
        &[
            "#include \"box.hpp\"\n#include \"foo.hpp\"\nvoid use() { Box<Foo> b; Foo f; drain(f); }\n",
            "#include \"box.hpp\"\nclass Foo { public: void wipe() {} };\nvoid use() { Box<int, Foo> b; }\n",
        ],
    ),
    (
        "py/notify.py",
        &[
            "def notify(channel):\n    channel.deliver()\n",
            "def notify(level, channel):\n    channel.deliver()\n    level.raise_it()\n",
        ],
    ),
    (
        "py/mailer.py",
        &[
            "class Mailer:\n    def deliver(self):\n        pass\n",
            "class Mailer:\n    def raise_it(self):\n        pass\n\nclass Pager:\n    def deliver(self):\n        pass\n",
        ],
    ),
    (
        "py/send.py",
        &[
            "from notify import notify\nfrom mailer import Mailer\n\ndef main():\n    notify(Mailer())\n",
            "from notify import notify\nfrom mailer import Mailer, Pager\n\ndef main():\n    notify(Mailer(), Pager())\n",
            "from notify import notify\n\ndef main(x):\n    notify(x)\n",
        ],
    ),
    (
        "ios/Player.swift",
        &[
            "import Foundation\n@objc class Player: NSObject {\n  @objc func play(song: String, at time: Int) {}\n}\nfunc boot(rec: Recorder) { rec.record(withName: \"x\") }\n",
            "import Foundation\n@objcMembers class Player: NSObject {\n  func play(song: String) {}\n  func halt() {}\n}\n",
        ],
    ),
    (
        "ios/Ctl.m",
        &[
            "@implementation Recorder\n- (void)recordWithName:(NSString *)name {}\n@end\n@implementation Ctl\n- (void)go { Player *p = x; [p playWithSong:@\"x\" at:3]; [p halt]; }\n@end\n",
            "@implementation Ctl\n- (void)go { Player *p = x; [p playWithSong:@\"x\"]; [p halt]; }\n@end\n",
        ],
    ),
];

/// Fixtures whose edges depend on module-level variables, on what a package can link, on names
/// from outside the repository, and on the functions that hold a definition.
const GATE_FILES: Slots = &[
    (
        "py/pkg/__init__.py",
        &["", "from pkg.conf import LIMIT\n"],
    ),
    (
        "py/pkg/conf.py",
        &[
            "import logging\nlogger = logging.getLogger(__name__)\nLIMIT = 3\nSETTINGS = {'a': 1}\ndef f():\n    logger.info(LIMIT)\n    return SETTINGS['a']\n",
            "LIMIT = 3\ndef logger():\n    pass\ndef g(SETTINGS):\n    return SETTINGS\n",
        ],
    ),
    (
        "py/pkg/use.py",
        &[
            "import pkg.conf as conf\nfrom pkg.conf import LIMIT, SETTINGS\ndef h():\n    return conf.LIMIT + LIMIT + SETTINGS['a']\n",
            "from pkg.conf import *\nimport strings\ndef h():\n    strings.fetch_it()\n    return LIMIT\n",
        ],
    ),
    (
        "py/pkg/strings.py",
        &["def fetch_it():\n    pass\n", "class Strings:\n    def fetch_it(self):\n        pass\n"],
    ),
    (
        "py/run.py",
        &["from pkg.conf import LIMIT as top\ndef main():\n    return top\n", "import pkg.use\n"],
    ),
    (
        "svc/lim/a.go",
        &["package lim\n\nvar limit = 3\n", "package lim\n\nfunc limit() int { return 1 }\n\nvar Max = 2\n"],
    ),
    (
        "svc/lim/b.go",
        &[
            "package lim\n\nimport \"strings\"\n\nfunc Use(s string) int { if strings.Contains(s, \"x\") { return limit }; return Max }\n",
            "package lim\n\nvar limit = 9\n\ntype Set struct{}\n\nfunc (s *Set) Contains(a string) bool { return limit > 0 }\n",
        ],
    ),
    (
        "svc/lim2/c.go",
        &["package lim2\n\nimport \"example.com/svc/lim\"\n\nfunc Go() int { return lim.Max + lim.Use(\"a\") }\n"],
    ),
    (
        "web/src/state.ts",
        &[
            "export const store = new Map();\nlet count = 0;\nexport function bump() { count += 1; store.set('a', count); }\n",
            "export function store() {}\n",
        ],
    ),
    (
        "web/src/reader.ts",
        &[
            "import { store as cache } from './state';\nexport function read() { return cache.get('a'); }\n",
            "import * as state from './state';\nexport function read() { state.bump(); return state.store; }\n",
        ],
    ),
    (
        "core/src/parallel.rs",
        &[
            "pub fn filter_them() {}\npub fn parent() {}\nfn outer() { fn inner_step() {} inner_step(); }\n",
            "pub enum Outcome { Ok(u32), Skip }\npub fn filter_them() -> Outcome { Outcome::Ok(1) }\n",
        ],
    ),
    (
        "core/src/caller.rs",
        &[
            "pub fn a(v: &[u32], p: &Path) { v.iter().filter_them(); p.parent(); inner_step(); only_app(); }\n",
            "use crate::parallel as par;\npub fn a() -> Result<u32, u32> { par::filter_them(); Ok(1) }\n",
        ],
    ),
    (
        "app/src/tool.rs",
        &[
            "pub fn only_app() {}\npub fn b() { filter_them(); parent(); }\npub struct Basket;\nimpl Basket { pub fn holds_it(&self) {} }\n",
            "pub fn filter_them() {}\npub fn c(x: Vec<u32>, basket: &Basket) { x.holds_it(); basket.holds_it(); }\n",
        ],
    ),
];

fn write_workspace(root: &Path, files: Slots, versions: &[usize]) {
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
        write_version(root, files, slot, version);
    }
}

/// Version 0 means that the file does not exist.
fn write_version(root: &Path, files: Slots, slot: usize, version: usize) {
    let (path, contents) = files[slot];
    match version.checked_sub(1).and_then(|v| contents.get(v)) {
        Some(text) => write_file(root, path, text),
        None => {
            // A missing file is the wanted state already.
            let _ = fs::remove_file(root.join(path));
        }
    }
}

/// Sync after every step and compare with a fresh index of the same tree.
fn check_steps(
    files: Slots,
    start: Vec<usize>,
    steps: Vec<(usize, usize)>,
) -> Result<(), TestCaseError> {
    let synced = TempDir::new().expect("tempdir");
    write_workspace(synced.path(), files, &start);
    index_project(synced.path(), &test_config(), &IndexOptions::default()).expect("index");

    let mut versions = start;
    for (slot, version) in steps {
        write_version(synced.path(), files, slot, version);
        versions[slot] = version;
        sync(synced.path());

        let fresh = TempDir::new().expect("tempdir");
        write_workspace(fresh.path(), files, &versions);
        let want = edges(&index(fresh.path()));
        let got = edges(&open_stacked_graph(synced.path()).expect("graph"));
        let missing: Vec<_> = want.difference(&got).collect();
        let stale: Vec<_> = got.difference(&want).collect();
        prop_assert!(
            missing.is_empty() && stale.is_empty(),
            "after writing {} v{version} (versions {versions:?})\nmissing: {missing:#?}\nstale: {stale:#?}",
            files[slot].0,
        );
    }
    Ok(())
}

fn steps_of(files: Slots) -> impl Strategy<Value = (Vec<usize>, Vec<(usize, usize)>)> {
    (
        prop::collection::vec(0usize..4, files.len()),
        prop::collection::vec((0..files.len(), 0usize..4), 1..=6),
    )
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::with_cases(48) })]

    #[test]
    fn sync_ends_in_the_same_graph_as_a_fresh_index((start, steps) in steps_of(FILES)) {
        check_steps(FILES, start, steps)?;
    }

    #[test]
    fn gated_edges_and_variable_reads_survive_a_sync((start, steps) in steps_of(GATE_FILES)) {
        check_steps(GATE_FILES, start, steps)?;
    }

    #[test]
    fn synthesized_edges_survive_a_sync_unchanged((start, steps) in steps_of(SYNTH_FILES)) {
        check_steps(SYNTH_FILES, start, steps)?;
    }
}
