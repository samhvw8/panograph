//! Pillar 4: 220-seed stateful polyglot differential `proptest` asserting exact equivalence:
//! `incremental sync == sync --force-compact == linked git worktree overlay == fresh index`
//! across canonical `(Nodes, SemanticEdges, Contracts)` with `0` diffs.
//!
//! Exercises TypeScript/JS/JSX (barrels, 3-hop inheritance, CJS `require('express')` + late
//! handler, wrapper default method, sibling-block `await import()`, stem-twin `.ts` vs `/index.ts`,
//! repo-local `.panograph/frameworks/team-overlay.toml` `flow`/`guard`/`orm`/`env`/`inject`),
//! Python (FastAPI mounts, `__all__`, `from mod import *`, `conftest.py` `autouse`, multi-hop
//! inheritance, cross-language same-name handler isolation), Go (multi-file package peers),
//! Rust (`crate::` + split `impl`), and Java (explicit + wildcard `.*` imports & `extends`).

mod common;

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::Path;
use std::process::Command;

use common::{test_config, write_file};
use pano_core::{EdgeKind, FileId, NodeKind};
use pano_resolve::{
    IndexOptions, SyncOptions, index_project, open_stacked_graph, sync_project,
    sync_worktree_overlay,
};
use pano_storage::{RoOpenOptions, open_db_ro};
use proptest::prelude::*;
use tempfile::TempDir;

type Slots = &'static [(&'static str, &'static [&'static str])];

const TEAM_OVERLAY: &str = r##"
schema_version = 1
id = "team-diff"
name = "Team Differential Overlay"
languages = ["typescript"]

[[rules]]
id = "team-flow"
primitive = "ts_query"
emit = "flow"
query = '''(call_expression
  function: (identifier) @_f
  arguments: (arguments . (string) @flow.to)
  (#eq? @_f "teamRpc"))'''

[[rules]]
id = "team-guard"
primitive = "ts_query"
emit = "guard"
query = '''(call_expression
  function: (identifier) @_g
  arguments: (arguments . (identifier) @guard.middleware . (identifier) @guard.target)
  (#eq? @_g "guardWith"))'''

[[rules]]
id = "team-orm"
primitive = "ts_query"
emit = "orm"
role = "schema"
query = '''(call_expression
  function: (identifier) @schema.op
  arguments: (arguments . (string) @schema.table)
  (#eq? @schema.op "defineTable"))'''

[[rules]]
id = "team-sql"
primitive = "ts_query"
emit = "inject"
inject_language = "sql"
query = '''(call_expression
  function: (identifier) @_q
  arguments: (template_string) @inject.content
  (#eq? @_q "rawSql"))'''

[[rules]]
id = "team-gql"
primitive = "ts_query"
emit = "inject"
inject_language = "graphql"
query = '''(call_expression
  function: (identifier) @_g
  arguments: (template_string) @inject.content
  (#eq? @_g "teamGql"))'''
"##;

const POLYGLOT_SLOTS: Slots = &[
    // 0: TS 3-hop base + barrel leaf
    (
        "web/src/base.ts",
        &[
            "export class GrandBase { ping(): number { return 1; } }\nexport function leafFn(): number { return 10; }\n",
            "// comment shift\nexport class GrandBase { ping(): number { return 2; } pong(): number { return 3; } }\nexport function leafFn(): number { return 20; }\n",
            "export class GrandBase { pong(): number { return 4; } }\nexport function leafFn(x: number): number { return x; }\n",
        ],
    ),
    // 1: TS barrel re-export + mid-hierarchy class
    (
        "web/src/mid.ts",
        &[
            "import { GrandBase } from './base';\nexport { leafFn as renamedLeaf } from './base';\nexport class MidBase extends GrandBase {}\n",
            "import { GrandBase } from './base';\nexport * from './base';\nexport class MidBase extends GrandBase { mid(): number { return this.ping(); } }\n",
            "export * from './base';\nexport class MidBase { mid(): number { return 0; } }\n",
        ],
    ),
    // 2: TS leaf caller + sibling-block await import + team-overlay (flow/guard/orm/sql/gql)
    (
        "web/src/consumer.ts",
        &[
            "import { MidBase } from './mid';\nimport { requireAuth, chargeCard } from './auth';\nclass Sub extends MidBase { go() { return this.ping(); } }\nexport async function run(id: string) {\n  { const m = await import('./mid'); m.leafFn(); }\n  const q = rawSql`SELECT id FROM orders WHERE id = ${id}`;\n  const g = teamGql`query Q { orderById { id } }`;\n  return [new Sub().go(), q, g];\n}\ndefineTable('orders');\nguardWith(requireAuth, run);\n",
            "// body + overlay mutation\nimport { MidBase } from './mid';\nimport { requireAuth, chargeCard } from './auth';\nclass Sub extends MidBase { go() { return this.pong(); } }\nexport async function run(id: string) {\n  teamRpc('chargeCard');\n  const q = rawSql`SELECT id FROM ledger_rows WHERE id = ${id}`;\n  const g = teamGql`mutation M { postLedger { id } }`;\n  return [new Sub().go(), q, g];\n}\ndefineTable('ledger_rows');\nguardWith(requireAuth, run);\n",
        ],
    ),
    // 3: TS auth/flow targets + HTTP wrapper with destructured default method
    (
        "web/src/auth.ts",
        &[
            "export function requireAuth() { return true; }\nexport function chargeCard() { return 1; }\nexport function apiCall({ path, method = 'POST' }: { path: string; method?: string }) { return fetch('/api' + path, { method }); }\n",
            "// comment only\nexport function requireAuth() { return true; }\nexport function chargeCard() { return 2; }\nexport function apiCall({ path, method = 'PUT' }: { path: string; method?: string }) { return fetch('/v2' + path, { method }); }\n",
        ],
    ),
    // 4: JS Express CJS route + client wrapper caller
    (
        "web/src/routes.js",
        &[
            "const express = require('express');\nconst { gamma } = require('./handlers');\nconst { apiCall } = require('./auth');\nconst app = express();\napp.post('/api/items', gamma);\nfunction sendItem() { return apiCall({ path: '/items' }); }\nmodule.exports = { app, sendItem };\n",
            "const express = require('express');\nconst { gamma } = require('./handlers');\nconst { apiCall } = require('./auth');\nconst app = express();\napp.put('/v2/items', gamma);\nfunction sendItem() { return apiCall({ path: '/items' }); }\nmodule.exports = { app, sendItem };\n",
        ],
    ),
    // 5: JS Express late handler `gamma` (must NEVER link to Python `gamma`!)
    (
        "web/src/handlers.js",
        &[
            "function gamma(req, res) { return res.json({ ok: true }); }\nmodule.exports = { gamma };\n",
            "function gamma(req, res) { return res.json({ ok: 2 }); }\nfunction extra() { return 1; }\nmodule.exports = { gamma, extra };\n",
        ],
    ),
    // 6: Stem-twin shadow (`web/src/twin.ts` vs `web/src/twin/index.ts`)
    (
        "web/src/twin.ts",
        &[
            "export function twinVal() { return 1; }\n",
            "export function twinVal() { return 2; }\n",
        ],
    ),
    (
        "web/src/twin/index.ts",
        &[
            "export function twinVal() { return 99; }\n",
            "export function twinVal() { return 100; }\n",
        ],
    ),
    // 8: Python same-name `gamma` + `__all__` export control + FastAPI router
    (
        "py/app/handlers.py",
        &[
            "__all__ = ['py_only']\ndef gamma():\n    return 'py'\ndef py_only():\n    return 1\n",
            "__all__ = ['gamma', 'py_only']\ndef gamma():\n    return 'py2'\ndef py_only():\n    return 2\n",
        ],
    ),
    // 9: Python wildcard importer + FastAPI mount prefix
    (
        "py/app/router.py",
        &[
            "from fastapi import APIRouter\nfrom app.handlers import *\nrouter = APIRouter()\n@router.get('/items')\ndef list_items():\n    return py_only()\n",
            "from fastapi import APIRouter\nfrom app.handlers import *\nrouter = APIRouter()\n@router.post('/items')\ndef list_items():\n    return gamma()\n",
        ],
    ),
    // 10: Python `conftest.py` fixture + `autouse=True` toggle
    (
        "py/tests/conftest.py",
        &[
            "import pytest\nfrom app.handlers import py_only\n@pytest.fixture(autouse=True)\ndef boot_env():\n    return py_only()\n",
            "import pytest\nfrom app.handlers import py_only\n@pytest.fixture\ndef boot_env():\n    return py_only()\n",
        ],
    ),
    // 11: Python test depending on `conftest.py`
    (
        "py/tests/test_app.py",
        &[
            "def test_basic():\n    assert True\n",
            "def test_basic(boot_env):\n    assert boot_env == 1\n",
        ],
    ),
    // 12: Go multi-file package peers (`svc/store/a.go` + `svc/store/b.go`)
    (
        "svc/store/a.go",
        &[
            "package store\n\ntype Repo struct{}\nfunc (r *Repo) Save() int { return helperGo() }\nfunc helperGo() int { return 1 }\n",
            "package store\n\ntype Repo struct{}\nfunc (r *Repo) Save() int { return 2 }\n",
        ],
    ),
    (
        "svc/store/b.go",
        &[
            "package store\n\nfunc Touch(r *Repo) int { return r.Save() + helperGo() }\n",
            "package store\n\nfunc helperGo() int { return 7 }\nfunc Touch(r *Repo) int { return r.Save() }\n",
        ],
    ),
    // 14: Rust split `impl` + `crate::` import
    (
        "rs/src/model.rs",
        &[
            "pub struct Item;\nimpl Item { pub fn weight(&self) -> u32 { 1 } }\n",
            "pub struct Item;\nimpl Item { pub fn weight(&self) -> u32 { 2 } pub fn tag(&self) -> u32 { 3 } }\n",
        ],
    ),
    (
        "rs/src/use_model.rs",
        &[
            "use crate::model::Item;\npub fn measure(it: &Item) -> u32 { it.weight() }\n",
            "use crate::model::Item;\npub fn measure(it: &Item) -> u32 { it.weight() + it.tag() }\n",
        ],
    ),
    // 16: Java cross-package `extends` + wildcard `.*`
    (
        "jvm/p/Base.java",
        &[
            "package p;\npublic class Base { public int val() { return 1; } }\n",
            "package p;\npublic class Base { public int val() { return 2; } public int extra() { return 3; } }\n",
        ],
    ),
    (
        "jvm/q/Sub.java",
        &[
            "package q;\nimport p.*;\npublic class Sub extends Base { public int run() { return this.val(); } }\n",
            "package q;\nimport p.Base;\npublic class Sub extends Base { public int run() { return this.val() + this.extra(); } }\n",
        ],
    ),
    // 18: QA v21 P0-1 unimported Express route + pure handler (zero unresolved refs)
    (
        "web/src/unimp_routes.ts",
        &[
            "import express from 'express';\nconst app = express();\napp.post('/unimp', unimpCreate);\n",
            "import express from 'express';\nconst app = express();\napp.post('/unimp', unimpCreate);\n// comment only\n",
        ],
    ),
    (
        "web/src/unimp_create.ts",
        &[
            "export function unimpCreate(req, res) { return { ok: true }; }\n",
            "export function unimpCreate(req, res) { return { ok: false }; }\n",
        ],
    ),
    // 20: QA v21 P0-2 FastAPI `add_api_route` + handler edit in linked worktree + TS client
    (
        "py/app/wt_hp.py",
        &[
            "def wt_handler():\n    return 1\n",
            "def wt_handler():\n    return 2\n",
        ],
    ),
    (
        "py/app/wt_srv.py",
        &[
            "from fastapi import FastAPI\nfrom app.wt_hp import wt_handler\napp = FastAPI()\napp.add_api_route('/wtc', wt_handler, methods=['GET'])\n",
            "from fastapi import FastAPI\nfrom app.wt_hp import wt_handler\napp = FastAPI()\napp.add_api_route('/wtc', wt_handler, methods=['GET'])\n# comment only\n",
        ],
    ),
    (
        "web/src/wt_client.ts",
        &[
            "export const callWt = () => fetch('/wtc');\n",
            "export const callWt = () => fetch('/wtc');\n// client comment\n",
        ],
    ),
];

type ContractRecord = (u8, String, u8, String, u32, String, Option<(String, String)>);

#[derive(Debug, PartialEq, Eq)]
struct CanonicalSnapshot {
    nodes: BTreeSet<(String, u8, String, String, u32, u8)>,
    edges: BTreeSet<(String, String, String, String, u8, u16)>,
    contracts: BTreeSet<ContractRecord>,
}

fn write_scaffold(root: &Path) {
    write_file(root, ".panograph/frameworks/team-overlay.toml", TEAM_OVERLAY);
    write_file(root, "web/package.json", "{\"name\": \"web\", \"dependencies\": {\"express\": \"^4.18.0\"}}\n");
    write_file(root, "py/pyproject.toml", "[project]\nname = \"pyapp\"\ndependencies = [\"fastapi\"]\n");
    write_file(root, "svc/go.mod", "module example.com/svc\n\ngo 1.22\n");
    write_file(root, "rs/Cargo.toml", "[package]\nname = \"rsapp\"\nversion = \"0.1.0\"\n");
    write_file(root, "rs/src/lib.rs", "pub mod model;\npub mod use_model;\n");
    write_file(
        root,
        "web/src/twin_use.ts",
        "import { twinVal } from './twin';\nexport function readTwin() { return twinVal(); }\n",
    );
    write_file(root, ".env", "API_TOKEN=super_secret_value\n");
}

fn apply_slot(root: &Path, slot: usize, version: usize) {
    let (path, versions) = POLYGLOT_SLOTS[slot];
    match version.checked_sub(1).and_then(|v| versions.get(v)) {
        Some(text) => write_file(root, path, text),
        None => {
            let _ = fs::remove_file(root.join(path));
        }
    }
}

fn write_state(root: &Path, versions: &[usize]) {
    write_scaffold(root);
    for (slot, &v) in versions.iter().enumerate() {
        apply_slot(root, slot, v);
    }
}

fn snapshot(root: &Path, fallback_db_root: Option<&Path>) -> CanonicalSnapshot {
    let graph = open_stacked_graph(root).expect("open_stacked_graph");
    let db_path = if root.join(".panograph/overlay.db").exists() {
        root.join(".panograph/overlay.db")
    } else if root.join(".panograph/panograph.db").exists() {
        root.join(".panograph/panograph.db")
    } else if let Some(base) = fallback_db_root {
        base.join(".panograph/panograph.db")
    } else {
        root.join(".panograph/panograph.db")
    };
    let db = open_db_ro(&db_path, &RoOpenOptions::default()).expect("open db");

    let mut path_by_fid: HashMap<FileId, String> = HashMap::new();
    {
        let mut stmt = db
            .conn()
            .prepare("SELECT file_id, path FROM files")
            .expect("prep files");
        let rows = stmt
            .query_map([], |r| Ok((FileId(r.get(0)?), r.get::<_, String>(1)?)))
            .expect("query files");
        for row in rows {
            let (fid, path) = row.expect("file row");
            path_by_fid.insert(fid, path);
        }
    }

    let mut node_meta: HashMap<pano_core::NodeId, (String, String)> = HashMap::new();
    let mut nodes = BTreeSet::new();
    for nid in graph.all_live_node_ids() {
        let Some(n) = graph.get_node(nid) else {
            continue;
        };
        let rel = path_by_fid
            .get(&n.file_id)
            .cloned()
            .unwrap_or_else(|| format!("fid:{}", n.file_id.raw()));
        node_meta.insert(nid, (rel.clone(), n.qualified_name.clone()));
        // Skip internal synthetic File/Import nodes' raw flags if needed? Keep ALL live nodes!
        let _ = NodeKind::File;
        nodes.insert((
            rel,
            n.kind as u8,
            n.name,
            n.qualified_name,
            n.flags,
            n.arity,
        ));
    }

    let mut edges = BTreeSet::new();
    for nid in graph.all_live_node_ids() {
        let Some((src_path, src_qname)) = node_meta.get(&nid) else {
            continue;
        };
        for e in graph.forward_neighbors(nid) {
            if let Some((dst_path, dst_qname)) = node_meta.get(&e.peer) {
                let _ = EdgeKind::Calls;
                edges.insert((
                    src_path.clone(),
                    src_qname.clone(),
                    dst_path.clone(),
                    dst_qname.clone(),
                    e.kind as u8,
                    e.flags.bits(),
                ));
            }
        }
    }

    let mut contracts = BTreeSet::new();
    {
        let mut stmt = db
            .conn()
            .prepare("SELECT contract_type, key, role, file_id, line, COALESCE(meta_json, ''), nid FROM contracts")
            .expect("prep contracts");
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, u8>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, u8>(2)?,
                    FileId(r.get(3)?),
                    r.get::<_, u32>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<u32>>(6)?,
                ))
            })
            .expect("query contracts");
        for row in rows {
            let (ct, key, role, fid, line, meta_json, opt_nid) = row.expect("contract row");
            let rel = path_by_fid
                .get(&fid)
                .cloned()
                .unwrap_or_else(|| format!("fid:{}", fid.raw()));
            let endpoint = opt_nid.and_then(|raw| node_meta.get(&pano_core::NodeId(raw)).cloned());
            contracts.insert((ct, key, role, rel, line, meta_json, endpoint));
        }
    }

    CanonicalSnapshot {
        nodes,
        edges,
        contracts,
    }
}

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-c")
        .arg("core.excludesFile=/dev/null")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn diff_summary(label: &str, got: &CanonicalSnapshot, want: &CanonicalSnapshot) -> String {
    let mut parts = Vec::new();
    let miss_n: Vec<_> = want.nodes.difference(&got.nodes).collect();
    let extra_n: Vec<_> = got.nodes.difference(&want.nodes).collect();
    if !miss_n.is_empty() || !extra_n.is_empty() {
        parts.push(format!("{label} NODES missing={miss_n:#?} extra={extra_n:#?}"));
    }
    let miss_e: Vec<_> = want.edges.difference(&got.edges).collect();
    let extra_e: Vec<_> = got.edges.difference(&want.edges).collect();
    if !miss_e.is_empty() || !extra_e.is_empty() {
        parts.push(format!("{label} EDGES missing={miss_e:#?} extra={extra_e:#?}"));
    }
    let miss_c: Vec<_> = want.contracts.difference(&got.contracts).collect();
    let extra_c: Vec<_> = got.contracts.difference(&want.contracts).collect();
    if !miss_c.is_empty() || !extra_c.is_empty() {
        parts.push(format!(
            "{label} CONTRACTS missing={miss_c:#?} extra={extra_c:#?}"
        ));
    }
    parts.join("\n")
}

fn mutation_strategy() -> impl Strategy<Value = (Vec<usize>, Vec<(usize, usize)>)> {
    let n = POLYGLOT_SLOTS.len();
    // Start with every slot populated (v1..=len) or absent (0), then apply 3..=5 stateful edits.
    let start: Vec<BoxedStrategy<usize>> = POLYGLOT_SLOTS
        .iter()
        .map(|(_, vs)| (0usize..=vs.len()).boxed())
        .collect();
    let step = (0usize..n).prop_flat_map(|slot| {
        let max_v = POLYGLOT_SLOTS[slot].1.len();
        (Just(slot), 0usize..=max_v)
    });
    (start, prop::collection::vec(step, 3..=5))
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 220,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_220_seed_polyglot_sync_compact_worktree_equals_fresh_index(
        (start, steps) in mutation_strategy()
    ) {
        let cfg = test_config();
        let tmp = TempDir::new().expect("tempdir");
        let base_main = tmp.path().join("base_main");
        let wt = tmp.path().join("wt");
        let stateful = tmp.path().join("stateful");
        let fresh = tmp.path().join("fresh");

        // 1. Initialize real git repo at `start` state and index both `base_main` and `stateful`.
        write_state(&base_main, &start);
        run_git(&base_main, &["init", "-q"]);
        run_git(&base_main, &["config", "user.email", "test@panograph.dev"]);
        run_git(&base_main, &["config", "user.name", "Panograph Proptest"]);
        run_git(&base_main, &["add", "."]);
        run_git(&base_main, &["commit", "-q", "-m", "base"]);
        index_project(&base_main, &cfg, &IndexOptions::default()).expect("index base_main");
        run_git(
            &base_main,
            &["worktree", "add", "-q", "-b", "feat/diff", wt.to_str().expect("utf8")],
        );

        write_state(&stateful, &start);
        index_project(&stateful, &cfg, &IndexOptions::default()).expect("index stateful");

        // 2. Apply 3..=5 stateful mutations, running incremental `sync_project` after EVERY step.
        let mut cur = start;
        for &(slot, ver) in &steps {
            cur[slot] = ver;
            apply_slot(&stateful, slot, ver);
            sync_project(&stateful, &cfg, &SyncOptions::default()).expect("incremental sync");
            apply_slot(&wt, slot, ver);
        }

        // Snapshot 1: Incremental delta sync
        let inc_snap = snapshot(&stateful, None);

        // Snapshot 2: `--force-compact` sync
        sync_project(
            &stateful,
            &cfg,
            &SyncOptions {
                force_compact: true,
                ..SyncOptions::default()
            },
        )
        .expect("force-compact sync");
        let compact_snap = snapshot(&stateful, None);

        // Snapshot 3: Linked git worktree overlay against untouched `base_main`
        sync_worktree_overlay(&wt, &base_main, &cfg).expect("worktree overlay sync");
        let wt_snap = snapshot(&wt, Some(&base_main));

        // Snapshot 4: Completely fresh `index_project` on clean directory
        write_state(&fresh, &cur);
        index_project(&fresh, &cfg, &IndexOptions::default()).expect("fresh index");
        let fresh_snap = snapshot(&fresh, None);

        prop_assert_eq!(
            &inc_snap,
            &fresh_snap,
            "INCREMENTAL SYNC != FRESH INDEX (steps={:?}):\n{}",
            steps,
            diff_summary("INC", &inc_snap, &fresh_snap)
        );
        prop_assert_eq!(
            &compact_snap,
            &fresh_snap,
            "FORCE-COMPACT != FRESH INDEX (steps={:?}):\n{}",
            steps,
            diff_summary("COMPACT", &compact_snap, &fresh_snap)
        );
        prop_assert_eq!(
            &wt_snap,
            &fresh_snap,
            "WORKTREE OVERLAY != FRESH INDEX (steps={:?}):\n{}",
            steps,
            diff_summary("WORKTREE", &wt_snap, &fresh_snap)
        );
    }
}
