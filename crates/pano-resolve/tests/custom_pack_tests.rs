//! `ts_query` rules of repo-local `.panograph/frameworks/*.toml` packs, on every path that reads source:
//! full index, incremental sync, files read again because of a change elsewhere, worktree overlay.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

use pano_core::{EdgeKind, NodeKind};
use pano_resolve::{
    IndexOptions, SyncMode, SyncOptions, index_project, open_stacked_graph, sync_project,
    sync_worktree_overlay,
};
use pano_storage::{RoOpenOptions, open_db_ro};
use tempfile::TempDir;

mod common;
use common::{caller_names, index, test_config, write_file};

const PACK: &str = r##"
schema_version = 1
id = "acme-gate"
name = "Acme internal gateway"
languages = ["typescript"]

[[rules]]
id = "acme-routes"
primitive = "ts_query"
emit = "route"
default_method = "POST"
query = '''(call_expression
  function: (member_expression object: (identifier) @_g property: (property_identifier) @_e)
  arguments: (arguments . (string) @route.path . (identifier) @route.handler)
  (#eq? @_g "gate") (#eq? @_e "expose"))'''

[[rules]]
id = "acme-dispatch"
primitive = "ts_query"
emit = "edge"
label = "call"
query = '''(call_expression function: (identifier) @_d arguments: (arguments . (string) @edge.to)
  (#eq? @_d "dispatch"))'''
"##;

const LIB: &str = "export function persistOrder(id: string): string {\n  return id;\n}\n";

fn app(routes: &[&str]) -> String {
    let mut src = String::from(
        "import { gate, dispatch } from 'acme';\nimport { persistOrder } from './lib';\n\nexport function createOrder(id: string) {\n  dispatch('persistOrder');\n}\n\n",
    );
    for path in routes {
        src.push_str(&format!("gate.expose('{path}', createOrder);\n"));
    }
    src
}

fn write_repo(root: &Path) {
    write_file(root, ".panograph/frameworks/custom.toml", PACK);
    write_file(root, "src/lib.ts", LIB);
    write_file(root, "src/app.ts", &app(&["/orders"]));
}

/// `route -> handler` for every route node of the live graph.
fn routes(root: &Path) -> BTreeSet<String> {
    let graph = open_stacked_graph(root).expect("open graph");
    let mut out = BTreeSet::new();
    for nid in graph.all_live_node_ids() {
        let Some(node) = graph.get_node(nid).filter(|n| n.kind == NodeKind::Route) else {
            continue;
        };
        for e in graph.forward_neighbors(nid) {
            if e.kind == EdgeKind::Calls {
                let handler = graph.get_node(e.peer).expect("live handler");
                out.insert(format!("{} -> {}", node.name, handler.name));
            }
        }
    }
    out
}

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn a_repo_local_ts_query_pack_emits_contracts_and_edges() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    write_repo(root);
    let graph = index(root);

    assert_eq!(routes(root), set(&["POST /orders -> createOrder"]));
    assert_eq!(caller_names(&graph, "persistOrder"), set(&["createOrder"]));

    let db = open_db_ro(&root.join(".panograph/panograph.db"), &RoOpenOptions::default())
        .expect("open db");
    let contracts: i64 = db
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM contracts WHERE key LIKE '%POST%/orders' AND role = 0",
            [],
            |r| r.get(0),
        )
        .expect("count contracts");
    assert_eq!(contracts, 1);
}

#[test]
fn incremental_sync_keeps_and_adds_facts_of_a_repo_local_pack() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    write_repo(root);
    index(root);

    let sync = || {
        let report = sync_project(root, &test_config(), &SyncOptions::default()).expect("sync");
        assert_eq!(report.mode, SyncMode::IncrementalDelta);
        open_stacked_graph(root).expect("open graph")
    };

    // One changed file.
    write_file(root, "src/app.ts", &app(&["/orders", "/refunds"]));
    let graph = sync();
    let both = set(&["POST /orders -> createOrder", "POST /refunds -> createOrder"]);
    assert_eq!(routes(root), both);
    assert_eq!(caller_names(&graph, "persistOrder"), set(&["createOrder"]));

    // Only the interface of `lib.ts` changes; `app.ts` is read again as its importer.
    write_file(
        root,
        "src/lib.ts",
        "export function persistOrder(id: string, force: boolean): string {\n  return id;\n}\n",
    );
    let graph = sync();
    assert_eq!(routes(root), both);
    assert_eq!(caller_names(&graph, "persistOrder"), set(&["createOrder"]));

    // Two changed files take the batch path.
    write_file(root, "src/app.ts", &app(&["/refunds"]));
    write_file(
        root,
        "src/more.ts",
        "import { gate } from 'acme';\nexport function more() {}\ngate.expose('/more', more);\n",
    );
    sync();
    assert_eq!(
        routes(root),
        set(&["POST /refunds -> createOrder", "POST /more -> more"])
    );
}

#[test]
fn a_worktree_overlay_runs_the_packs_of_its_checkout() {
    let dir = TempDir::new().expect("tempdir");
    let main = dir.path().join("main");
    let wt = dir.path().join("wt");
    write_repo(&main);
    let git = |args: &[&str]| {
        let out = Command::new("git").arg("-C").arg(&main).args(args).output().expect("run git");
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    };
    git(&["init", "-q"]);
    git(&["config", "user.email", "test@panograph.dev"]);
    git(&["config", "user.name", "Panograph Test"]);
    git(&["add", "."]);
    git(&["add", "-f", ".panograph/frameworks/custom.toml"]);
    git(&["commit", "-q", "-m", "initial"]);
    index_project(&main, &test_config(), &IndexOptions::default()).expect("index main");
    git(&["worktree", "add", "-q", "-b", "feat/routes", wt.to_str().expect("utf-8 path")]);

    write_file(&wt, "src/app.ts", &app(&["/orders", "/refunds"]));
    sync_worktree_overlay(&wt, &main, &test_config()).expect("overlay");
    assert_eq!(
        routes(&wt),
        set(&["POST /orders -> createOrder", "POST /refunds -> createOrder"])
    );
    assert_eq!(routes(&main), set(&["POST /orders -> createOrder"]));
}

#[test]
fn a_repo_local_query_that_does_not_compile_stops_the_index() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    write_repo(root);
    write_file(
        root,
        ".panograph/frameworks/custom.toml",
        &PACK.replace("(call_expression", "(call_expresion"),
    );
    let err = index_project(root, &test_config(), &IndexOptions::default())
        .expect_err("an invalid query must not be skipped")
        .to_string();
    assert!(
        err.contains("acme-gate/acme-routes") && err.contains("call_expresion"),
        "{err}"
    );
}

#[test]
fn team_overlay_toml_flow_guard_orm_env_inject_parity_across_all_sync_modes() {
    const OVERLAY_PACK: &str = r##"
schema_version = 1
id = "team-overlay"
name = "Team Overlay Pack"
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
id = "team-env"
primitive = "ts_query"
emit = "env"
role = "consumer"
query = '''(call_expression
  function: (identifier) @_e
  arguments: (arguments . (string) @env.key)
  (#eq? @_e "readSecretKey"))'''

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

    fn snapshot_edges_and_contracts(root: &Path) -> (BTreeSet<String>, BTreeSet<String>) {
        let graph = open_stacked_graph(root).expect("open graph");
        let mut edges = BTreeSet::new();
        for nid in graph.all_live_node_ids() {
            let Some(src) = graph.get_node(nid) else { continue };
            for e in graph.forward_neighbors(nid) {
                if let Some(dst) = graph.get_node(e.peer) {
                    edges.insert(format!("{} -{:?}-> {}", src.name, e.kind, dst.name));
                }
            }
        }
        let db_path = if root.join(".panograph/overlay.db").exists() {
            root.join(".panograph/overlay.db")
        } else {
            root.join(".panograph/panograph.db")
        };
        let db = open_db_ro(&db_path, &RoOpenOptions::default()).expect("open db");
        let mut stmt = db
            .conn()
            .prepare("SELECT contract_type, key, role, line FROM contracts ORDER BY contract_type, key, role, line")
            .expect("prep contracts");
        let contracts: BTreeSet<String> = stmt
            .query_map([], |r| {
                Ok(format!(
                    "{}|{}|{}|{}",
                    r.get::<_, u8>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, u8>(2)?,
                    r.get::<_, u32>(3)?
                ))
            })
            .expect("query")
            .map(|r| r.expect("row"))
            .collect();
        (edges, contracts)
    }

    let dir = TempDir::new().expect("tempdir");
    let main = dir.path().join("main");
    let wt = dir.path().join("wt");
    let fresh = dir.path().join("fresh");

    let write_base = |root: &Path, include_v2: bool| {
        write_file(root, ".panograph/frameworks/team-overlay.toml", OVERLAY_PACK);
        write_file(root, ".env", "BILLING_KEY=topsecret_must_never_appear\n");
        write_file(
            root,
            "src/auth.ts",
            "export function requireAuth() { return true; }\nexport function chargeCard() { return 1; }\n",
        );
        let extra = if include_v2 {
            "\n  teamRpc('chargeCard');\n  const q2 = rawSql`\n    SELECT id FROM ledger_entries WHERE id = ${id}\n  `;\n  const g2 = teamGql`\n    mutation PostLedger { postLedger { id } }\n  `;\n  return [k, q, g, q2, g2];\n"
        } else {
            "\n  return [k, q, g];\n"
        };
        write_file(
            root,
            "src/orders.ts",
            &format!(
                "import {{ requireAuth, chargeCard }} from './auth';\n// teamRpc('chargeCard');\n/* rawSql`SELECT * FROM decoy_table` */\nexport function handleOrder(id: string) {{\n  const k = readSecretKey('BILLING_KEY');\n  const q = rawSql`\n    SELECT id\n    FROM billing_orders\n    WHERE id = ${{id}}\n  `;\n  const g = teamGql`\n    query GetOrder {{ orderById {{ id }} }}\n  `;{extra}}}\ndefineTable('billing_orders');\nguardWith(requireAuth, handleOrder);\n"
            ),
        );
    };

    write_base(&main, false);
    let git = |args: &[&str]| {
        let out = Command::new("git").arg("-C").arg(&main).args(args).output().expect("git");
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    };
    git(&["init", "-q"]);
    git(&["config", "user.email", "test@panograph.dev"]);
    git(&["config", "user.name", "Panograph Test"]);
    git(&["add", "."]);
    git(&["add", "-f", ".panograph/frameworks/team-overlay.toml"]);
    git(&["commit", "-q", "-m", "initial"]);

    index_project(&main, &test_config(), &IndexOptions::default()).expect("index main");
    git(&["worktree", "add", "-q", "-b", "feat/overlay-v2", wt.to_str().expect("utf-8")]);

    // Apply v2 edit in linked worktree, then in main (incremental sync), then --force-compact,
    // and compare every single one against a completely fresh index!
    write_base(&wt, true);
    sync_worktree_overlay(&wt, &main, &test_config()).expect("wt overlay");
    let wt_snap = snapshot_edges_and_contracts(&wt);

    write_base(&main, true);
    let inc_rep = sync_project(&main, &test_config(), &SyncOptions::default()).expect("inc sync");
    assert_eq!(inc_rep.mode, SyncMode::IncrementalDelta);
    let inc_snap = snapshot_edges_and_contracts(&main);

    sync_project(
        &main,
        &test_config(),
        &SyncOptions {
            force_compact: true,
            ..SyncOptions::default()
        },
    )
    .expect("compact sync");
    let compact_snap = snapshot_edges_and_contracts(&main);

    write_base(&fresh, true);
    index_project(&fresh, &test_config(), &IndexOptions::default()).expect("fresh index");
    let fresh_snap = snapshot_edges_and_contracts(&fresh);

    assert_eq!(inc_snap, fresh_snap, "incremental sync must match fresh index");
    assert_eq!(compact_snap, fresh_snap, "force-compact sync must match fresh index");
    assert_eq!(wt_snap, fresh_snap, "worktree overlay must match fresh index");

    // Verify exact overlay semantics + zero comment false positives + zero secrets.
    let (edges, contracts) = fresh_snap;
    assert!(edges.contains("handleOrder -Calls-> requireAuth"), "{edges:?}");
    assert!(edges.contains("handleOrder -Calls-> chargeCard"), "{edges:?}");
    assert!(contracts.iter().any(|c| c.contains("table::billing_orders")), "{contracts:?}");
    assert!(contracts.iter().any(|c| c.contains("table::ledger_entries")), "{contracts:?}");
    assert!(contracts.iter().any(|c| c.contains("graphql::Query::orderById")), "{contracts:?}");
    assert!(contracts.iter().any(|c| c.contains("graphql::Mutation::postLedger")), "{contracts:?}");
    assert!(contracts.iter().any(|c| c.contains("env::BILLING_KEY")), "{contracts:?}");
    assert!(!contracts.iter().any(|c| c.contains("decoy_table")), "{contracts:?}");
    assert!(!contracts.iter().any(|c| c.contains("topsecret")), "{contracts:?}");
}
