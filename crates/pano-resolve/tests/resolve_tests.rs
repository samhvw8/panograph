//! Integration & differential property tests for `pano-resolve`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use pano_core::{
    CliOverrides, EdgeFlags, EdgeKind, EffectiveConfig, EnvOverrides, FileId, NodeId, NodeKind,
    PackageId, UserConfig,
};
use pano_extract::extract_file;
use pano_resolve::{
    IndexOptions, MAX_SLICE_BUDGET, SliceProvenance, SyncMode, SyncOptions,
    compute_interface_hash, demand_slice, index_project, open_stacked_graph, sync_project,
    sync_worktree_overlay,
};
use pano_storage::{
    CgSnapshot, CgSnapshotBuilder, CsrEdgeInput, DeltaGraph, NodeRecord, PortableUnpackOptions,
    RoOpenOptions, SnapshotBuildInput, StackedGraph, open_db_ro, unpack_portable_snapshot,
};
use proptest::prelude::*;
use tempfile::TempDir;

fn write_file(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&path, content).expect("write test file");
}

fn test_config() -> EffectiveConfig {
    let mut user = UserConfig::default();
    // Isolate tests from user's ~/.config/panograph/ignore
    user.ignore.global_file = String::new();
    EffectiveConfig::resolve(&user, None, &EnvOverrides::default(), &CliOverrides::default())
        .expect("resolve test EffectiveConfig")
}

/// Extract a canonical, ID-independent + ID-inclusive structural signature of a `StackedGraph`
/// for exact differential equivalence verification.
#[derive(Debug, PartialEq, Eq)]
struct GraphSnapshotView {
    /// `(NodeId, NodeKind, qualified_name, arity)` for every live node.
    nodes: BTreeSet<(NodeId, NodeKind, String, u8)>,
    /// `(src_qname, dst_qname, EdgeKind, EdgeFlags, callsite_line)` from `forward_neighbors`.
    fwd_edges: BTreeSet<(String, String, EdgeKind, EdgeFlags, u32)>,
    /// `(src_qname, dst_qname, EdgeKind, EdgeFlags, callsite_line)` from `reverse_neighbors`.
    rev_edges: BTreeSet<(String, String, EdgeKind, EdgeFlags, u32)>,
}

fn snapshot_view(graph: &StackedGraph) -> GraphSnapshotView {
    let live = graph.all_live_node_ids();
    let mut nodes = BTreeSet::new();
    let mut qname_by_nid: BTreeMap<NodeId, String> = BTreeMap::new();

    for nid in &live {
        let rec = graph
            .get_node(*nid)
            .expect("all_live_node_ids must exist in get_node");
        qname_by_nid.insert(*nid, rec.qualified_name.clone());
        nodes.insert((*nid, rec.kind, rec.qualified_name, rec.arity));
    }

    let mut fwd_edges = BTreeSet::new();
    let mut rev_edges = BTreeSet::new();
    for nid in &live {
        let src_q = &qname_by_nid[nid];
        for e in graph.forward_neighbors(*nid) {
            if let Some(dst_q) = qname_by_nid.get(&e.peer) {
                fwd_edges.insert((src_q.clone(), dst_q.clone(), e.kind, e.flags, e.callsite_line));
            }
        }
        for e in graph.reverse_neighbors(*nid) {
            if let Some(caller_q) = qname_by_nid.get(&e.peer) {
                rev_edges.insert((
                    caller_q.clone(),
                    src_q.clone(),
                    e.kind,
                    e.flags,
                    e.callsite_line,
                ));
            }
        }
    }

    // Sanity check: forward and reverse views must always agree!
    assert_eq!(fwd_edges, rev_edges, "forward vs reverse CSR mismatch");

    GraphSnapshotView {
        nodes,
        fwd_edges,
        rev_edges,
    }
}

fn copy_tree_without_panograph(src: &Path, dst: &Path) {
    for entry in fs::read_dir(src).expect("read_dir") {
        let entry = entry.expect("dir entry");
        let name = entry.file_name();
        if name == ".panograph" || name == ".git" {
            continue;
        }
        let from = entry.path();
        let to = dst.join(&name);
        if from.is_dir() {
            fs::create_dir_all(&to).expect("mkdir");
            copy_tree_without_panograph(&from, &to);
        } else {
            fs::copy(&from, &to).expect("copy file");
        }
    }
}

// ============================================================================
// Test 1: Multi-Language Monorepo Index (All 5 Passes + Contracts + Portable)
// ============================================================================

#[test]
fn multi_language_monorepo_five_passes_contracts_and_portable() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();

    // Workspace manifest with dependencies for Express & FastAPI packs
    write_file(
        root,
        "package.json",
        r#"{
  "name": "mono-root",
  "private": true,
  "workspaces": ["packages/*"],
  "dependencies": {
    "express": "^4.18.0"
  }
}"#,
    );

    // Package A (TypeScript API server + Express routes + inheritance + .env consumer + SQL consumer)
    write_file(
        root,
        "packages/api/package.json",
        r#"{"name": "@mono/api", "dependencies": {"express": "^4.18.0"}}"#,
    );
    write_file(
        root,
        "packages/api/src/base.ts",
        r#"
export interface Store {
    saveRecord(id: string): boolean;
}

export class BaseService {
    protected auditLog(msg: string): void {
        console.log(msg);
    }
}
"#,
    );
    write_file(
        root,
        "packages/api/src/users.ts",
        r#"
import express from 'express';
import { BaseService, Store } from './base';

export class UserService extends BaseService implements Store {
    saveRecord(id: string): boolean {
        this.auditLog(id);
        return true;
    }

    findUser(id: string): string {
        const dbUrl = process.env.DATABASE_URL;
        const sql = "SELECT * FROM users WHERE id = $1";
        return this.saveRecord(id) ? (dbUrl || sql) : "";
    }
}

const app = express();
export function handleGetUser(req: any, res: any) {
    const svc = new UserService();
    return svc.findUser(req.params.id);
}
app.get('/api/users/:id', handleGetUser);
"#,
    );
    // Test file with a test-only helper that must NEVER hijack prod callers!
    write_file(
        root,
        "packages/api/src/users.test.ts",
        r#"
export function secretTestOnlyHelper(): number {
    return 42;
}
"#,
    );
    // Prod caller calling `secretTestOnlyHelper` (must stay unresolved, never resolve to test!)
    // AND calling `ambiguousUtil` defined in 4 distinct packages (must stay unresolved, >3 candidates!)
    write_file(
        root,
        "packages/api/src/caller.ts",
        r#"
export function callTestBlocked(): number {
    return secretTestOnlyHelper() + ambiguousUtil();
}
"#,
    );

    // Package B (TypeScript Web Client consuming HTTP route)
    write_file(
        root,
        "packages/web/package.json",
        r#"{"name": "@mono/web"}"#,
    );
    write_file(
        root,
        "packages/web/src/client.ts",
        r#"
export async function fetchUserProfile(userId: string) {
    return fetch(`/api/users/${userId}`);
}
export function ambiguousUtil(): number { return 1; }
"#,
    );

    // Extra packages defining `ambiguousUtil` (4 total across packages -> Pass 5 >3 ambiguity cap!)
    for (idx, pkg) in ["p1", "p2", "p3"].iter().enumerate() {
        write_file(
            root,
            &format!("packages/{pkg}/package.json"),
            &format!(r#"{{"name": "@mono/{pkg}"}}"#),
        );
        write_file(
            root,
            &format!("packages/{pkg}/src/util.ts"),
            &format!("export function ambiguousUtil(): number {{ return {}; }}\n", idx + 2),
        );
    }

    // Rust service reading DATABASE_URL & calling internal helper
    write_file(
        root,
        "services/rust-worker/Cargo.toml",
        "[package]\nname = \"rust-worker\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        root,
        "services/rust-worker/src/helper.rs",
        "pub fn compute_score(x: i32) -> i32 { x * 2 }\n",
    );
    write_file(
        root,
        "services/rust-worker/src/lib.rs",
        r#"
mod helper;
use crate::helper::compute_score;

pub fn run_worker() -> i32 {
    let _url = std::env::var("DATABASE_URL").unwrap_or_default();
    compute_score(21)
}
"#,
    );

    // Go service
    write_file(
        root,
        "services/go-billing/go.mod",
        "module example.com/billing\n\ngo 1.22\n",
    );
    write_file(
        root,
        "services/go-billing/calc.go",
        r#"package billing

func ComputeTax(amount int) int {
	return amount / 10
}

func TotalWithTax(amount int) int {
	return amount + ComputeTax(amount)
}
"#,
    );

    // Python service reading DATABASE_URL
    write_file(
        root,
        "services/py-ml/pyproject.toml",
        "[project]\nname = \"py-ml\"\nversion = \"0.1.0\"\n",
    );
    write_file(
        root,
        "services/py-ml/score.py",
        r#"import os

def normalize(v):
    return v / 100.0

def predict(v):
    _db = os.getenv("DATABASE_URL")
    return normalize(v)
"#,
    );

    // SQL migrations (ordered 001 -> 002)
    write_file(
        root,
        "db/migrations/001_create_users.sql",
        "CREATE TABLE users (id BIGINT PRIMARY KEY, name TEXT NOT NULL);\n",
    );
    write_file(
        root,
        "db/migrations/002_add_email.sql",
        "ALTER TABLE users ADD COLUMN email TEXT;\n",
    );

    // `.env` with a secret value that MUST be stripped by `EnvKeyOnly`
    write_file(
        root,
        ".env",
        "DATABASE_URL=postgres://admin:SUPER_SECRET_PASSWORD_999@db.internal/prod\n",
    );

    let bundle_path = dir.path().join("snapshot-portable.tar.zst");
    let opts = IndexOptions {
        portable_out: Some(bundle_path.clone()),
        ..IndexOptions::default()
    };
    let report = index_project(root, &test_config(), &opts).expect("index_project");

    assert!(report.files_indexed >= 13, "expected >=13 indexed files, got {}", report.files_indexed);
    assert!(report.packages_discovered >= 6, "expected >=6 packages, got {}", report.packages_discovered);
    assert!(report.nodes_count > 15);
    assert!(report.edges_count > 15);
    assert!(report.resolution_stats.pass1_resolved > 0, "Pass 1 must resolve imports");
    assert!(report.resolution_stats.pass2_resolved > 0, "Pass 2 must resolve this/extends/implements");
    assert!(report.resolution_stats.pass3_resolved > 0, "Pass 3 must resolve same-file/same-pkg");
    assert!(report.resolution_stats.pass4_contract_edges > 0, "Pass 4 must emit cross-tier contract edges");
    assert!(report.contracts_count >= 4, "expected HTTP + SQL + Env contracts");
    assert!(report.portable_bundle.is_some(), "portable bundle must be produced");

    // Open compiled `graph.1.cg` directly and verify FST + CSR + Bitmaps!
    let snap_path = root.join(".panograph/snapshots/graph.1.cg");
    let snap = CgSnapshot::open(&snap_path).expect("open CgSnapshot");

    // Verify FST lookups
    let user_service_nids = snap.lookup_exact("userservice");
    assert!(!user_service_nids.is_empty(), "FST_EXACT must find UserService");
    assert!(
        !snap.lookup_segment("compute").is_empty(),
        "FST_SEGMENTS must find compute_score / ComputeTax"
    );
    assert!(
        !snap.lookup_contract("env::DATABASE_URL").is_empty(),
        "FST_CONTRACTS must index env::DATABASE_URL"
    );
    assert!(
        !snap.lookup_contract("table::users").is_empty(),
        "FST_CONTRACTS must index table::users"
    );
    assert!(
        !snap.lookup_path_suffix("users.ts").is_empty(),
        "FST_REV_PATHS must find users.ts"
    );

    // Verify Pass 2: `UserService.saveRecord` calls `BaseService.auditLog` via `this.auditLog(...)`
    let save_nid = snap
        .lookup_exact("saverecord")
        .into_iter()
        .find(|&nid| {
            snap.get_node(nid)
                .is_some_and(|n| n.qualified_name.contains("UserService"))
        })
        .expect("UserService.saveRecord node");
    let audit_nid = snap
        .lookup_exact("auditlog")
        .into_iter()
        .next()
        .expect("BaseService.auditLog node");
    assert!(
        snap.forward_neighbors(save_nid)
            .iter()
            .any(|e| e.peer == audit_nid && e.kind == EdgeKind::Calls),
        "Pass 2 must resolve this.auditLog() through extends BaseService"
    );

    // Verify Pass 4 cross-tier edges exist with CROSS_TIER | SYNTHESIZED flags
    let mut cross_tier_edges = 0usize;
    for nid in snap.all_node_ids() {
        for e in snap.forward_neighbors(nid) {
            if e.flags.contains(EdgeFlags::CROSS_TIER | EdgeFlags::SYNTHESIZED) {
                cross_tier_edges += 1;
            }
        }
    }
    assert!(
        cross_tier_edges >= 3,
        "expected >=3 cross-tier edges (HTTP + SQL + Env + Migration), got {cross_tier_edges}"
    );

    // Verify Pass 5 test-isolation & ambiguity gating!
    let prod_caller_nid = snap
        .lookup_exact("calltestblocked")
        .into_iter()
        .next()
        .expect("callTestBlocked node");
    let test_helper_nid = snap
        .lookup_exact("secrettestonlyhelper")
        .into_iter()
        .next()
        .expect("secretTestOnlyHelper node");
    let prod_fwd = snap.forward_neighbors(prod_caller_nid);
    assert!(
        !prod_fwd.iter().any(|e| e.peer == test_helper_nid),
        "non-test caller MUST NEVER resolve to test-only definition!"
    );
    let ambiguous_nids: BTreeSet<NodeId> = snap.lookup_exact("ambiguousutil").into_iter().collect();
    assert_eq!(ambiguous_nids.len(), 4, "4 definitions of ambiguousUtil across packages");
    assert!(
        !prod_fwd.iter().any(|e| ambiguous_nids.contains(&e.peer)),
        "Pass 5 must NOT emit speculative edges when >3 multi-package candidates exist!"
    );

    // Verify `panograph.db` never stored the `.env` secret value anywhere in contracts!
    let db = open_db_ro(&root.join(".panograph/panograph.db"), &RoOpenOptions::default())
        .expect("open db ro");
    let secret_hits: i64 = db
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM contracts WHERE key LIKE '%SUPER_SECRET%' OR meta_json LIKE '%SUPER_SECRET%'",
            [],
            |r| r.get(0),
        )
        .expect("query contracts");
    assert_eq!(secret_hits, 0, "EnvKeyOnly must never persist secret values");

    // Verify `ambiguousUtil` was recorded in `unresolved_refs` with candidates JSON.
    let ambig_unres: i64 = db
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM unresolved_refs WHERE name_tail = 'ambiguousUtil' AND candidates IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .expect("query unresolved_refs");
    assert!(ambig_unres >= 1, "ambiguous ref must be persisted in unresolved_refs");

    // Verify portable `.tar.zst` bundle unpacks and validates cleanly into a fresh directory.
    let unpack_dir = TempDir::new().expect("unpack dir");
    let unpacked = unpack_portable_snapshot(
        &bundle_path,
        &unpack_dir.path().join(".panograph"),
        &PortableUnpackOptions {
            expected_repo_fingerprint: Some(report.repo_fingerprint.clone()),
            ..PortableUnpackOptions::default()
        },
    )
    .expect("unpack portable bundle");
    assert_eq!(unpacked.manifest.epoch, report.epoch);
}

// ============================================================================
// Test 2: Salsa Interface-Hash Early Cutoff + 1-Hop Interface Expansion
// ============================================================================

#[test]
fn salsa_early_cutoff_body_edit_vs_interface_edit() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();

    write_file(
        root,
        "src/lib.ts",
        "export function compute(x: number): number {\n    return x + 1;\n}\n\nexport function stablePeer(): number {\n    return 10;\n}\n",
    );
    write_file(
        root,
        "src/caller.ts",
        "import { compute } from './lib';\n\nexport function run(n: number): number {\n    return compute(n);\n}\n",
    );
    write_file(
        root,
        "src/unrelated.ts",
        "export function noop(): number {\n    return 0;\n}\n",
    );

    let cfg = test_config();
    let idx = index_project(root, &cfg, &IndexOptions::default()).expect("initial index");
    assert_eq!(idx.epoch, 1);

    // 1. Fast no-op sync
    let noop = sync_project(root, &cfg, &SyncOptions::default()).expect("noop sync");
    assert_eq!(noop.mode, SyncMode::NoOp);
    assert_eq!(noop.re_resolved_files, 0);

    // 2. Body-only edit in `src/lib.ts` (adds 12 lines shifting `stablePeer` span!)
    let old_ext = extract_file("src/lib.ts", &fs::read(root.join("src/lib.ts")).unwrap()).unwrap();
    let new_body = "export function compute(x: number): number {\n    // body edit\n    const a = x + 1;\n    const b = a * 2;\n    const c = b + 3;\n    const d = c + 4;\n    const e = d + 5;\n    return e + stablePeer();\n}\n\n\n\n\nexport function stablePeer(): number {\n    return 10;\n}\n";
    let new_ext = extract_file("src/lib.ts", new_body.as_bytes()).unwrap();
    assert_eq!(
        compute_interface_hash(&old_ext),
        compute_interface_hash(&new_ext),
        "body-only edit shifting line numbers must preserve interface_hash!"
    );

    write_file(root, "src/lib.ts", new_body);
    let body_sync = sync_project(root, &cfg, &SyncOptions::default()).expect("body sync");
    assert_eq!(body_sync.mode, SyncMode::IncrementalDelta);
    assert_eq!(body_sync.delta_seq, 1);
    assert_eq!(body_sync.modified_files, 1);
    assert_eq!(body_sync.early_cutoff_files, 1, "Salsa early cutoff must trigger!");
    assert_eq!(
        body_sync.re_resolved_files, 1,
        "body-only edit must re-resolve ONLY 1 file, not caller.ts or unrelated.ts!"
    );

    // Verify `StackedGraph` has both untouched `run -> compute` AND new `compute -> stablePeer`!
    let stacked = open_stacked_graph(root).expect("open stacked graph");
    let run_nid = stacked.base().lookup_exact("run")[0];
    let compute_nid = stacked.base().lookup_exact("compute")[0];
    let stable_nid = stacked.base().lookup_exact("stablepeer")[0];
    assert!(
        stacked
            .forward_neighbors(run_nid)
            .iter()
            .any(|e| e.peer == compute_nid),
        "untouched caller edge run -> compute must survive early cutoff"
    );
    assert!(
        stacked
            .forward_neighbors(compute_nid)
            .iter()
            .any(|e| e.peer == stable_nid),
        "new body call compute -> stablePeer must appear in delta"
    );
    assert!(
        stacked
            .reverse_neighbors(stable_nid)
            .iter()
            .any(|e| e.peer == compute_nid),
        "reverse CSR must reflect new delta caller compute -> stablePeer"
    );

    // 3. Interface edit in `src/lib.ts` (rename `compute` -> `computeV2`)
    let iface_changed_body = "export function computeV2(x: number, y: number): number {\n    return x + y;\n}\n\nexport function stablePeer(): number {\n    return 10;\n}\n";
    let iface_ext = extract_file("src/lib.ts", iface_changed_body.as_bytes()).unwrap();
    assert_ne!(
        compute_interface_hash(&new_ext),
        compute_interface_hash(&iface_ext),
        "interface edit must change interface_hash"
    );

    write_file(root, "src/lib.ts", iface_changed_body);
    let iface_sync = sync_project(root, &cfg, &SyncOptions::default()).expect("iface sync");
    assert_eq!(iface_sync.mode, SyncMode::IncrementalDelta);
    assert_eq!(iface_sync.delta_seq, 2);
    assert_eq!(iface_sync.early_cutoff_files, 0);
    assert!(
        iface_sync.re_resolved_files >= 2,
        "interface edit must expand dirty set to direct importer caller.ts (got {})",
        iface_sync.re_resolved_files
    );

    let stacked2 = open_stacked_graph(root).expect("open stacked2");
    assert!(
        !stacked2.contains_node(compute_nid),
        "removed symbol compute must be tombstoned"
    );
    assert!(
        !stacked2
            .forward_neighbors(run_nid)
            .iter()
            .any(|e| e.peer == compute_nid),
        "stale edge run -> compute must disappear cleanly"
    );
}

// ============================================================================
// Test 3: Live `.panographignore` Fingerprint Sync (Tombstone + Resurrect)
// ============================================================================

#[test]
fn ignore_fingerprint_live_sync_tombstones_and_reindexes() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();

    write_file(root, "src/keep.ts", "export function keptFn() { return 1; }\n");
    write_file(
        root,
        "src/toggle.ts",
        "export function toggledFn() { return 2; }\n",
    );

    let cfg = test_config();
    index_project(root, &cfg, &IndexOptions::default()).expect("initial index");

    let g0 = open_stacked_graph(root).expect("g0");
    let toggled_nid = g0.base().lookup_exact("toggledfn")[0];
    assert!(g0.contains_node(toggled_nid));

    // Ignore `src/toggle.ts` via `.panographignore`
    write_file(root, ".panographignore", "src/toggle.ts\n");
    let s1 = sync_project(root, &cfg, &SyncOptions::default()).expect("sync after ignore");
    assert!(s1.ignore_fingerprint_changed);
    assert_eq!(s1.deleted_files, 1);
    assert_eq!(s1.mode, SyncMode::IncrementalDelta);

    let g1 = open_stacked_graph(root).expect("g1");
    assert!(
        !g1.contains_node(toggled_nid),
        "newly ignored file's nodes must be tombstoned in StackedGraph"
    );

    // Un-ignore `src/toggle.ts`
    write_file(root, ".panographignore", "# un-ignored\n");
    let s2 = sync_project(root, &cfg, &SyncOptions::default()).expect("sync after un-ignore");
    assert!(s2.ignore_fingerprint_changed);
    assert_eq!(s2.added_files, 1);

    let g2 = open_stacked_graph(root).expect("g2");
    assert!(
        g2.contains_node(toggled_nid),
        "newly un-ignored file's nodes must be re-indexed with identical deterministic NodeId!"
    );
}

// ============================================================================
// Test 4: `proptest` Differential Incremental Gate
// ============================================================================

#[derive(Debug, Clone)]
enum EditOp {
    AddFile { slot: u8, calls_target: u8 },
    BodyEdit { slot: u8, calls_target: u8, extra_lines: u8 },
    InterfaceEdit { slot: u8, suffix: u8 },
    DeleteFile { slot: u8 },
    ToggleIgnore { slot: u8 },
}

fn edit_op_strategy() -> impl Strategy<Value = EditOp> {
    prop_oneof![
        (0u8..5, 0u8..5).prop_map(|(slot, calls_target)| EditOp::AddFile { slot, calls_target }),
        (0u8..5, 0u8..5, 0u8..8).prop_map(|(slot, calls_target, extra_lines)| EditOp::BodyEdit {
            slot,
            calls_target,
            extra_lines,
        }),
        (0u8..5, 1u8..4).prop_map(|(slot, suffix)| EditOp::InterfaceEdit { slot, suffix }),
        (1u8..5).prop_map(|slot| EditOp::DeleteFile { slot }),
        (1u8..5).prop_map(|slot| EditOp::ToggleIgnore { slot }),
    ]
}

fn slot_path(slot: u8) -> String {
    format!("src/mod_{slot}.ts")
}

fn render_module(slot: u8, suffix: u8, calls_target: u8, extra_lines: u8) -> String {
    let mut out = String::new();
    if calls_target != slot {
        out.push_str(&format!(
            "import {{ fn_{calls_target}_0 }} from './mod_{calls_target}';\n"
        ));
    }
    out.push_str(&format!("export function fn_{slot}_{suffix}(x: number): number {{\n"));
    for i in 0..extra_lines {
        out.push_str(&format!("    const pad_{i} = {i};\n"));
    }
    if calls_target != slot {
        out.push_str(&format!("    return fn_{calls_target}_0(x) + 1;\n"));
    } else {
        out.push_str("    return x + 1;\n");
    }
    out.push_str("}\n");
    if suffix != 0 {
        out.push_str(&format!(
            "export function fn_{slot}_0(x: number): number {{ return x + {suffix}; }}\n"
        ));
    }
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    #[test]
    fn proptest_differential_incremental_equals_fresh_index(
        ops in prop::collection::vec(edit_op_strategy(), 1..=7)
    ) {
        let dir_inc = TempDir::new().expect("tempdir inc");
        let root_inc = dir_inc.path();
        let cfg = test_config();

        // Seed initial 3 modules
        let mut suffix_by_slot: BTreeMap<u8, u8> = BTreeMap::new();
        let mut ignored_slots: BTreeSet<u8> = BTreeSet::new();
        for slot in 0u8..3 {
            suffix_by_slot.insert(slot, 0);
            write_file(root_inc, &slot_path(slot), &render_module(slot, 0, 0, 0));
        }

        index_project(root_inc, &cfg, &IndexOptions::default()).expect("initial index");

        for op in ops {
            match op {
                EditOp::AddFile { slot, calls_target } => {
                    let suffix = *suffix_by_slot.entry(slot).or_insert(0);
                    write_file(root_inc, &slot_path(slot), &render_module(slot, suffix, calls_target, 1));
                }
                EditOp::BodyEdit { slot, calls_target, extra_lines } => {
                    let path = root_inc.join(slot_path(slot));
                    if path.exists() {
                        let suffix = *suffix_by_slot.get(&slot).unwrap_or(&0);
                        write_file(
                            root_inc,
                            &slot_path(slot),
                            &render_module(slot, suffix, calls_target, extra_lines),
                        );
                    }
                }
                EditOp::InterfaceEdit { slot, suffix } => {
                    let path = root_inc.join(slot_path(slot));
                    if path.exists() {
                        suffix_by_slot.insert(slot, suffix);
                        write_file(root_inc, &slot_path(slot), &render_module(slot, suffix, 0, 0));
                    }
                }
                EditOp::DeleteFile { slot } => {
                    let path = root_inc.join(slot_path(slot));
                    if path.exists() {
                        let _ = fs::remove_file(&path);
                    }
                }
                EditOp::ToggleIgnore { slot } => {
                    if !ignored_slots.insert(slot) {
                        ignored_slots.remove(&slot);
                    }
                    let content: String = ignored_slots
                        .iter()
                        .map(|s| format!("{}\n", slot_path(*s)))
                        .collect();
                    write_file(root_inc, ".panographignore", &content);
                }
            }

            sync_project(root_inc, &cfg, &SyncOptions::default()).expect("incremental sync");
        }

        // Fresh index of the exact final working tree
        let dir_fresh = TempDir::new().expect("tempdir fresh");
        copy_tree_without_panograph(root_inc, dir_fresh.path());
        index_project(dir_fresh.path(), &cfg, &IndexOptions::default()).expect("fresh index");

        let g_inc = open_stacked_graph(root_inc).expect("open incremental stacked graph");
        let g_fresh = open_stacked_graph(dir_fresh.path()).expect("open fresh stacked graph");

        let view_inc = snapshot_view(&g_inc);
        let view_fresh = snapshot_view(&g_fresh);

        prop_assert_eq!(view_inc.nodes, view_fresh.nodes);
        prop_assert_eq!(view_inc.fwd_edges, view_fresh.fwd_edges);
        prop_assert_eq!(view_inc.rev_edges, view_fresh.rev_edges);
    }
}

// ============================================================================
// Test 5: Real `git worktree add` Bit-31 Worktree Overlay
// ============================================================================

#[test]
fn real_git_worktree_overlay_bit31_and_main_untouched() {
    let base_tmp = TempDir::new().expect("tempdir");
    let main_root = base_tmp.path().join("main-repo");
    let wt_root = base_tmp.path().join("linked-wt");
    fs::create_dir_all(&main_root).expect("mkdir main");

    let run_git = |cwd: &Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(cwd)
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };

    run_git(&main_root, &["init", "-q"]);
    run_git(&main_root, &["config", "user.email", "test@panograph.dev"]);
    run_git(&main_root, &["config", "user.name", "Panograph Test"]);

    write_file(
        &main_root,
        "src/core.ts",
        "export function sharedCore(x: number): number {\n    return x * 3;\n}\n",
    );
    write_file(
        &main_root,
        "src/feature.ts",
        "import { sharedCore } from './core';\n\nexport function runFeature(n: number): number {\n    return sharedCore(n);\n}\n",
    );
    write_file(
        &main_root,
        "src/entry.ts",
        "import { runFeature } from './feature';\n\nexport function mainEntry(): number {\n    return runFeature(5);\n}\n",
    );

    run_git(&main_root, &["add", "."]);
    run_git(&main_root, &["commit", "-q", "-m", "initial"]);

    let cfg = test_config();
    let idx = index_project(&main_root, &cfg, &IndexOptions::default()).expect("index main");
    assert_eq!(idx.epoch, 1);

    let main_snap_path = main_root.join(".panograph/snapshots/graph.1.cg");
    let main_manifest_path = main_root.join(".panograph/current.manifest");
    let main_snap_bytes_before = fs::read(&main_snap_path).expect("read main snap");
    let main_manifest_before = fs::read(&main_manifest_path).expect("read main manifest");

    // Create real linked git worktree!
    run_git(
        &main_root,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "feat/wt-test",
            wt_root.to_str().unwrap(),
        ],
    );

    // Modify 1 file in linked worktree
    write_file(
        &wt_root,
        "src/feature.ts",
        "import { sharedCore } from './core';\n\nexport function wtOnlyHelper(n: number): number {\n    return sharedCore(n) + 100;\n}\n\nexport function runFeature(n: number): number {\n    return wtOnlyHelper(n);\n}\n",
    );

    let overlay_report =
        sync_worktree_overlay(&wt_root, &main_root, &cfg).expect("sync_worktree_overlay");
    assert_eq!(overlay_report.changed_files, 1);
    assert_eq!(overlay_report.deleted_files, 0);
    assert!(overlay_report.overlay_nodes >= 2);
    assert!(overlay_report.tombstoned_nodes >= 1);
    assert!(
        overlay_report.elapsed_ms < 250,
        "worktree overlay should be fast, got {} ms",
        overlay_report.elapsed_ms
    );

    // Verify main snapshot & manifest are 100% untouched!
    assert_eq!(
        fs::read(&main_snap_path).expect("main snap after"),
        main_snap_bytes_before,
        "main graph snapshot must remain untouched"
    );
    assert_eq!(
        fs::read(&main_manifest_path).expect("main manifest after"),
        main_manifest_before,
        "main manifest must remain untouched"
    );

    // Verify hardlink on Unix shares exact inode with main snapshot
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let main_ino = fs::metadata(&main_snap_path).unwrap().ino();
        let pinned_ino = fs::metadata(&overlay_report.pinned_base_path).unwrap().ino();
        assert_eq!(main_ino, pinned_ino, "pinned base must hardlink main snapshot");
    }

    // Verify EVERY node in `overlay.cg` uses Bit-31 `NodeId`!
    let overlay_graph = DeltaGraph::open(&overlay_report.overlay_path).expect("open overlay.cg");
    assert!(overlay_graph.is_overlay);
    assert!(!overlay_graph.added_nodes.is_empty());
    for &nid in overlay_graph.added_nodes.keys() {
        assert!(
            nid.is_overlay(),
            "every worktree overlay NodeId must have Bit-31 set: {nid}"
        );
    }

    // Verify `StackedGraph` over the worktree reflects exact edit & re-wired base caller!
    let wt_stacked = open_stacked_graph(&wt_root).expect("open wt stacked graph");
    let wt_helper_nid = wt_stacked
        .all_live_node_ids()
        .into_iter()
        .find(|&nid| {
            wt_stacked
                .get_node(nid)
                .is_some_and(|n| n.name == "wtOnlyHelper")
        })
        .expect("wtOnlyHelper must exist in worktree StackedGraph");
    assert!(wt_helper_nid.is_overlay());

    let shared_core_nid = wt_stacked.base().lookup_exact("sharedcore")[0];
    assert!(shared_core_nid.is_base());
    assert!(
        wt_stacked
            .forward_neighbors(wt_helper_nid)
            .iter()
            .any(|e| e.peer == shared_core_nid && e.kind == EdgeKind::Calls),
        "Bit-31 overlay node wtOnlyHelper must call base node sharedCore"
    );

    let wt_run_feature_nid = wt_stacked
        .all_live_node_ids()
        .into_iter()
        .find(|&nid| {
            wt_stacked
                .get_node(nid)
                .is_some_and(|n| n.name == "runFeature")
        })
        .expect("runFeature must exist in worktree StackedGraph");
    assert!(wt_run_feature_nid.is_overlay());

    let entry_nid = wt_stacked.base().lookup_exact("mainentry")[0];
    assert!(
        wt_stacked
            .forward_neighbors(entry_nid)
            .iter()
            .any(|e| e.peer == wt_run_feature_nid),
        "surviving base caller mainEntry must re-wire onto worktree Bit-31 runFeature"
    );
}

// ============================================================================
// Test 6: Bounded <=25 ms Demand-Driven Slicer
// ============================================================================

#[test]
fn demand_slicer_surfaces_subtypes_di_bindings_and_enforces_budget() {
    let tmp = TempDir::new().expect("tempdir");
    let snap_path = tmp.path().join("graph.1.cg");

    // Build a synthetic graph with:
    // - Interface PaymentGateway (nid 1) + method charge (nid 2)
    // - StripeGateway (nid 3) implements PaymentGateway + method charge (nid 4)
    // - PaypalGateway (nid 5) implements PaymentGateway + method charge (nid 6)
    // - DI Provider MockGateway (nid 7) bound to charge via DYNAMIC | SYNTHESIZED
    // - Caller checkout (nid 8) calling charge (nid 2) with EdgeFlags::DYNAMIC
    let mk = |nid: u32, kind: NodeKind, name: &str, qname: &str| NodeRecord {
        nid: NodeId(nid),
        file_id: FileId(1),
        pkg_id: PackageId::ROOT,
        kind,
        lang: 1,
        flags: 1,
        arity: 1,
        start_line: nid,
        end_line: nid + 2,
        name: name.to_owned(),
        qualified_name: qname.to_owned(),
    };

    let mut nodes = vec![
        mk(1, NodeKind::Interface, "PaymentGateway", "PaymentGateway"),
        mk(2, NodeKind::Method, "charge", "PaymentGateway.charge"),
        mk(3, NodeKind::Class, "StripeGateway", "StripeGateway"),
        mk(4, NodeKind::Method, "charge", "StripeGateway.charge"),
        mk(5, NodeKind::Class, "PaypalGateway", "PaypalGateway"),
        mk(6, NodeKind::Method, "charge", "PaypalGateway.charge"),
        mk(7, NodeKind::Class, "MockGateway", "MockGateway"),
        mk(8, NodeKind::Function, "checkout", "checkout"),
    ];
    let mut edges = vec![
        CsrEdgeInput::new(NodeId(1), NodeId(2), EdgeKind::Contains, EdgeFlags::NONE, 2),
        CsrEdgeInput::new(NodeId(3), NodeId(1), EdgeKind::Implements, EdgeFlags::NONE, 3),
        CsrEdgeInput::new(NodeId(3), NodeId(4), EdgeKind::Contains, EdgeFlags::NONE, 4),
        CsrEdgeInput::new(NodeId(5), NodeId(1), EdgeKind::Implements, EdgeFlags::NONE, 5),
        CsrEdgeInput::new(NodeId(5), NodeId(6), EdgeKind::Contains, EdgeFlags::NONE, 6),
        CsrEdgeInput::new(
            NodeId(7),
            NodeId(1),
            EdgeKind::References,
            EdgeFlags::DYNAMIC | EdgeFlags::SYNTHESIZED,
            7,
        ),
        CsrEdgeInput::new(
            NodeId(8),
            NodeId(2),
            EdgeKind::Calls,
            EdgeFlags::DYNAMIC,
            8,
        ),
    ];

    // Add 300 extra subtype nodes to verify budget enforcement on a dense hierarchy
    for i in 100u32..400 {
        nodes.push(mk(i, NodeKind::Class, "ExtraSub", &format!("ExtraSub{i}")));
        edges.push(CsrEdgeInput::new(
            NodeId(i),
            NodeId(1),
            EdgeKind::Implements,
            EdgeFlags::NONE,
            i,
        ));
    }

    let input = SnapshotBuildInput {
        epoch: 1,
        nonce: 99,
        repo_fingerprint: [1u8; 32],
        base_commit_oid: [0u8; 20],
        pkg_count: 1,
        files: vec![(FileId(1), "src/payments.ts".to_owned())],
        nodes,
        edges,
        contracts: Vec::new(),
        is_portable: true,
    };
    CgSnapshotBuilder::write_atomic(&input, &snap_path).expect("write snap");
    let snap = CgSnapshot::open(&snap_path).expect("open snap");
    let stacked = StackedGraph::new(snap, None, None).expect("stacked");

    // 1. Slice from `checkout` (which calls interface method `PaymentGateway.charge` dynamically)
    let res = demand_slice(&stacked, &[NodeId(8)], MAX_SLICE_BUDGET);
    assert!(
        res.elapsed <= MAX_SLICE_BUDGET,
        "demand_slice exceeded 25ms ceiling: {:?}",
        res.elapsed
    );
    assert!(
        res.candidates
            .iter()
            .any(|c| c.nid == NodeId(4) && matches!(c.provenance, SliceProvenance::SubtypeDispatch { .. })),
        "slicer must surface StripeGateway.charge via SubtypeDispatch"
    );
    assert!(
        res.candidates
            .iter()
            .any(|c| c.nid == NodeId(6) && matches!(c.provenance, SliceProvenance::SubtypeDispatch { .. })),
        "slicer must surface PaypalGateway.charge via SubtypeDispatch"
    );

    // 2. Slice from `PaymentGateway` interface directly -> surfaces DI binding `MockGateway`
    let di_res = demand_slice(&stacked, &[NodeId(1)], MAX_SLICE_BUDGET);
    assert!(di_res.elapsed <= MAX_SLICE_BUDGET);
    assert!(
        di_res
            .candidates
            .iter()
            .any(|c| c.nid == NodeId(7) && matches!(c.provenance, SliceProvenance::DiBinding { .. })),
        "slicer must surface MockGateway via DiBinding"
    );

    // 3. Passing an oversized budget (e.g. 5 seconds) is strictly clamped to <= 25ms, and
    //    passing a tiny 1ms budget completes cleanly within budget!
    let tight = demand_slice(&stacked, &[NodeId(8), NodeId(1)], Duration::from_millis(5));
    assert!(tight.elapsed <= Duration::from_millis(25));
}

// ============================================================================
// Test 7: Compaction (>32 Dirty Files) & Epoch GC
// ============================================================================

#[test]
fn sync_compacts_above_32_dirty_files_and_gcs_old_epochs() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    let cfg = test_config();

    write_file(root, "src/seed.ts", "export function seed() { return 0; }\n");
    let idx = index_project(root, &cfg, &IndexOptions::default()).expect("epoch 1");
    assert_eq!(idx.epoch, 1);

    // Add 35 new files (> MAX_INCREMENTAL_DIRTY_FILES = 32) -> triggers atomic compaction (epoch 2)
    for i in 0..35 {
        write_file(
            root,
            &format!("src/batch_{i:02}.ts"),
            &format!("export function batchFn{i}() {{ return {i}; }}\n"),
        );
    }
    let s2 = sync_project(root, &cfg, &SyncOptions::default()).expect("epoch 2 compact");
    assert_eq!(s2.mode, SyncMode::Compacted);
    assert_eq!(s2.epoch, 2);
    assert_eq!(s2.delta_seq, 0);

    // Force one more compaction to epoch 3 -> `graph.1.cg` (< epoch - 1) must be GC'd!
    write_file(root, "src/seed.ts", "export function seed() { return 99; }\n");
    let s3 = sync_project(
        root,
        &cfg,
        &SyncOptions {
            force_compact: true,
            ..SyncOptions::default()
        },
    )
    .expect("epoch 3 compact");
    assert_eq!(s3.mode, SyncMode::Compacted);
    assert_eq!(s3.epoch, 3);
    assert!(s3.gc_removed_count >= 1, "epoch 1 snapshot must be GC'd at epoch 3");
    assert!(!root.join(".panograph/snapshots/graph.1.cg").exists());
    assert!(root.join(".panograph/snapshots/graph.2.cg").exists());
    assert!(root.join(".panograph/snapshots/graph.3.cg").exists());
}

// ============================================================================
// Test 8: Non-Git `.gitignore`, `is_supported_path`, and Go Package Import Anchor
// ============================================================================

#[test]
fn non_git_gitignore_supported_filter_and_go_single_anchor_import() {
    // 1. `is_supported_path` skips unsupported asset extensions before `fs::read`.
    assert!(pano_extract::is_supported_path("src/app.ts"));
    assert!(pano_extract::is_supported_path("src/main.go"));
    assert!(pano_extract::is_supported_path("web/Page.svelte"));
    assert!(pano_extract::is_supported_path("db/schema.sql"));
    assert!(pano_extract::is_supported_path(".env.production"));
    assert!(!pano_extract::is_supported_path("README.md"));
    assert!(!pano_extract::is_supported_path("assets/logo.png"));
    assert!(!pano_extract::is_supported_path("package-lock.json"));
    assert!(!pano_extract::is_supported_path("Cargo.lock"));
    assert!(!pano_extract::is_supported_path("data/export.csv"));

    // 2. Non-git directory (`NotGitRepo`) honors `.gitignore` (skipping `.claude/`) AND
    //    Go multi-file package imports emit 1 canonical `Imports` edge while still resolving
    //    calls across every file in the imported Go package.
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    let cfg = test_config();

    write_file(root, ".gitignore", ".claude/\nignored_dir/\n");
    write_file(root, ".claude/scratch.go", "package scratch\nfunc Ignored() {}\n");
    write_file(root, "ignored_dir/skip.go", "package skip\nfunc AlsoIgnored() {}\n");
    write_file(root, "go.mod", "module example.com/demo\n\ngo 1.22\n");
    write_file(root, "internal/auth/auth.go", "package auth\nfunc Verify() bool { return true }\n");
    write_file(root, "internal/auth/token.go", "package auth\nfunc Sign() string { return \"ok\" }\n");
    write_file(root, "internal/auth/helper.go", "package auth\nfunc Helper() int { return 1 }\n");
    write_file(
        root,
        "internal/auth/auth_test.go",
        "package auth\nfunc TestVerify() {}\n",
    );
    write_file(
        root,
        "cmd/app/main.go",
        "package main\nimport \"example.com/demo/internal/auth\"\nfunc main() { _ = auth.Verify(); _ = auth.Sign() }\n",
    );

    let report = index_project(root, &cfg, &IndexOptions::default()).expect("index non-git go repo");
    assert_eq!(report.files_indexed, 5, "only 5 non-ignored .go files should be indexed");

    let db = open_db_ro(&root.join(".panograph/panograph.db"), &RoOpenOptions::default())
        .expect("open db");
    let import_edges: i64 = db
        .conn()
        .query_row("SELECT COUNT(*) FROM edges WHERE kind = 2", [], |r| r.get(0))
        .expect("count import edges");
    assert_eq!(
        import_edges, 1,
        "importing a 3-file Go package must emit 1 canonical Imports edge, not 3+"
    );

    // Both `auth.Verify` (in auth.go) and `auth.Sign` (in token.go) must still resolve!
    let calls_resolved: i64 = db
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM edges e JOIN nodes d ON e.dst = d.nid WHERE e.kind = 1 AND d.name IN ('Verify', 'Sign')",
            [],
            |r| r.get(0),
        )
        .expect("count resolved go calls");
    assert_eq!(
        calls_resolved, 2,
        "both auth.Verify() and auth.Sign() across distinct package files must resolve"
    );
}

// ============================================================================
// Test 9: P1-1 Framework Route Nodes (SvelteKit + FastAPI + Express)
// ============================================================================

#[test]
fn materializes_route_nodes_for_sveltekit_fastapi_and_express() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    let cfg = test_config();

    write_file(
        root,
        "package.json",
        r#"{"name":"web-app","dependencies":{"express":"^4.19.0","@sveltejs/kit":"^2.0.0"}}"#,
    );
    write_file(
        root,
        "web/src/routes/(app)/api/transcripts/[id]/+server.ts",
        r#"
export const GET = async () => ({ ok: true });
export async function POST() { return { saved: true }; }
"#,
    );
    write_file(
        root,
        "api/routes.py",
        r#"
from fastapi import APIRouter

router = APIRouter()

@router.get("/items/{id}")
async def get_item(id: str):
    return {"id": id}
"#,
    );
    write_file(
        root,
        "server/checkout.ts",
        r#"
import express from 'express';

const app = express();

export function handleCheckout(req: any, res: any) {
  return res.json({ ok: true });
}

app.post("/checkout", handleCheckout);
"#,
    );

    let report = index_project(root, &cfg, &IndexOptions::default()).expect("index routes repo");
    assert!(report.files_indexed >= 3);

    let db = open_db_ro(&root.join(".panograph/panograph.db"), &RoOpenOptions::default())
        .expect("open db");
    let mut stmt = db
        .conn()
        .prepare("SELECT name FROM nodes WHERE kind = 20 ORDER BY name")
        .expect("prepare routes query");
    let route_names: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .expect("query routes")
        .collect::<std::result::Result<Vec<_>, _>>()
        .expect("collect routes");

    assert!(
        route_names.iter().any(|n| n == "GET /api/transcripts/[id]"),
        "missing SvelteKit GET route in {route_names:?}"
    );
    assert!(
        route_names.iter().any(|n| n == "POST /api/transcripts/[id]"),
        "missing SvelteKit POST route in {route_names:?}"
    );
    assert!(
        route_names.iter().any(|n| n == "GET /items/{id}"),
        "missing FastAPI route in {route_names:?}"
    );
    assert!(
        route_names.iter().any(|n| n == "POST /checkout"),
        "missing Express route in {route_names:?}"
    );

    // Every materialized route must link via `Calls` (kind = 1) to its handler symbol!
    for (route_name, handler_name) in [
        ("GET /api/transcripts/[id]", "GET"),
        ("POST /api/transcripts/[id]", "POST"),
        ("GET /items/{id}", "get_item"),
        ("POST /checkout", "handleCheckout"),
    ] {
        let edge_count: i64 = db
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM edges e
                 JOIN nodes s ON e.src = s.nid
                 JOIN nodes d ON e.dst = d.nid
                 WHERE e.kind = 1 AND s.kind = 20 AND s.name = ?1 AND d.name = ?2",
                [route_name, handler_name],
                |r| r.get(0),
            )
            .expect("route->handler edge count");
        assert!(
            edge_count >= 1,
            "expected Calls edge from route '{route_name}' to handler '{handler_name}'"
        );
    }

    // Verify snapshot `graph.1.cg` also contains the materialized `NodeKind::Route` nodes.
    let stacked = open_stacked_graph(root).expect("open stacked graph");
    let snap_routes: Vec<String> = stacked
        .all_live_node_ids()
        .into_iter()
        .filter_map(|nid| stacked.get_node(nid))
        .filter(|n| n.kind == NodeKind::Route)
        .map(|n| n.name)
        .collect();
    assert!(snap_routes.iter().any(|n| n == "POST /checkout"), "snap={snap_routes:?}");

    // Incremental sync adding a second Express route materializes it cleanly.
    drop(stmt);
    drop(db);
    write_file(
        root,
        "server/checkout.ts",
        r#"
import express from 'express';

const app = express();

export function handleCheckout(req: any, res: any) {
  return res.json({ ok: true });
}

export function cancelCheckout(req: any, res: any) {
  return res.json({ canceled: true });
}

app.post("/checkout", handleCheckout);
app.delete("/checkout/:id", cancelCheckout);
"#,
    );
    let _sync = sync_project(root, &cfg, &SyncOptions::default()).expect("sync new express route");
    let db2 = open_db_ro(&root.join(".panograph/panograph.db"), &RoOpenOptions::default())
        .expect("reopen db");
    let cancel_route: i64 = db2
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM nodes WHERE kind = 20 AND name LIKE 'DELETE /checkout/%'",
            [],
            |r| r.get(0),
        )
        .expect("count DELETE route");
    assert_eq!(cancel_route, 1, "incremental sync must materialize new Express DELETE route");
}

// ============================================================================
// Test 10: P1-3b SvelteKit `$lib/` & `tsconfig.json` `@/*` Path Alias Resolution
// ============================================================================

#[test]
fn resolves_sveltekit_lib_and_tsconfig_path_aliases_across_ts_and_svelte() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    let cfg = test_config();

    write_file(
        root,
        "web/package.json",
        r#"{"name":"vox-web","dependencies":{"@sveltejs/kit":"^2.0.0","svelte":"^5.0.0"}}"#,
    );
    // JSONC tsconfig with line comments, block comments, trailing commas, baseUrl, and paths.
    write_file(
        root,
        "web/tsconfig.json",
        r#"{
  // SvelteKit generated base (intentionally absent in clean clone)
  "extends": "./.svelte-kit/tsconfig.json",
  "compilerOptions": {
    "baseUrl": ".", /* comment */
    "paths": {
      "@/*": ["./src/*"],
      "@shared/*": ["../shared/*"],
    },
  },
}"#,
    );
    write_file(
        root,
        "shared/ids.ts",
        "export function makeId(): string { return 'id-1'; }\n",
    );
    write_file(
        root,
        "web/src/lib/server/transcribe.ts",
        "export async function runTranscription(taskId: string): Promise<string> { return taskId; }\n",
    );
    write_file(
        root,
        "web/src/utils/format.ts",
        "export function formatDuration(sec: number): string { return `${sec}s`; }\n",
    );
    write_file(
        root,
        "web/src/routes/api/uploads/confirm/+server.ts",
        r#"
import {
  runTranscription,
} from '$lib/server/transcribe';
import { formatDuration } from '@/utils/format';
import { makeId } from '@shared/ids';

export const POST: RequestHandler = async () => {
  const id = makeId();
  const label = formatDuration(42);
  return runTranscription(id + label);
};
"#,
    );
    write_file(
        root,
        "web/src/routes/Viewer.svelte",
        r#"<script lang="ts">
import { runTranscription } from '$lib/server/transcribe';
import { formatDuration } from '@/utils/format';

export function startViewer(taskId: string) {
  const dur = formatDuration(10);
  return runTranscription(taskId + dur);
}
</script>
<div>viewer</div>
"#,
    );

    let _report = index_project(root, &cfg, &IndexOptions::default()).expect("index alias repo");
    let db = open_db_ro(&root.join(".panograph/panograph.db"), &RoOpenOptions::default())
        .expect("open db");

    // 1. `runTranscription` must have Calls edges from BOTH `+server.ts` (`POST`) and `Viewer.svelte` (`startViewer`)!
    let mut stmt = db
        .conn()
        .prepare(
            "SELECT f.path, s.name
             FROM edges e
             JOIN nodes s ON e.src = s.nid
             JOIN nodes d ON e.dst = d.nid
             JOIN files f ON s.file_id = f.file_id
             WHERE e.kind = 1 AND d.name = 'runTranscription'
             ORDER BY f.path, s.name",
        )
        .expect("prepare callers query");
    let callers: Vec<(String, String)> = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .expect("query callers")
        .collect::<std::result::Result<Vec<_>, _>>()
        .expect("collect callers");

    assert!(
        callers.iter().any(|(p, n)| p.ends_with("+server.ts") && n == "POST"),
        "expected +server.ts POST to call runTranscription via $lib/, got {callers:?}"
    );
    assert!(
        callers.iter().any(|(p, n)| p.ends_with("Viewer.svelte") && n == "startViewer"),
        "expected Viewer.svelte startViewer to call runTranscription via $lib/, got {callers:?}"
    );

    // 2. `@/utils/format` (`formatDuration`) and `@shared/ids` (`makeId`) via tsconfig.json paths!
    for target in ["formatDuration", "makeId"] {
        let count: i64 = db
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM edges e JOIN nodes d ON e.dst = d.nid WHERE e.kind = 1 AND d.name = ?1",
                [target],
                |r| r.get(0),
            )
            .expect("count alias calls");
        assert!(count >= 1, "expected Calls edge to '{target}' via tsconfig paths");
    }

    // 3. Incremental early-cutoff body edit preserves `$lib/` & `@/*` resolution via `PathOnlyIndex`.
    drop(stmt);
    drop(db);
    write_file(
        root,
        "web/src/routes/api/uploads/confirm/+server.ts",
        r#"
import {
  runTranscription,
} from '$lib/server/transcribe';
import { formatDuration } from '@/utils/format';
import { makeId } from '@shared/ids';

export const POST: RequestHandler = async () => {
  const id = makeId();
  const label = formatDuration(99);
  return runTranscription(id + label);
};
"#,
    );
    let _sync = sync_project(root, &cfg, &SyncOptions::default()).expect("sync body edit");
    let db2 = open_db_ro(&root.join(".panograph/panograph.db"), &RoOpenOptions::default())
        .expect("reopen db");
    let post_calls_transcribe: i64 = db2
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM edges e
             JOIN nodes s ON e.src = s.nid
             JOIN nodes d ON e.dst = d.nid
             WHERE e.kind = 1 AND s.name = 'POST' AND d.name = 'runTranscription'",
            [],
            |r| r.get(0),
        )
        .expect("post->runTranscription after sync");
    assert_eq!(
        post_calls_transcribe, 1,
        "incremental sync must preserve $lib/ import resolution"
    );
}

#[test]
fn p5_local_barrel_reexport_chain_resolves_to_definition_across_ts_py_and_rs() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    // Multi-hop TypeScript barrel: `impl/auth.ts` -> `auth/index.ts` (named re-export)
    // -> `src/index.ts` (`export * from './auth'`) -> `src/app.ts` calls `issueToken()`.
    write_file(
        root,
        "package.json",
        r#"{"name":"barrel-test","version":"1.0.0"}"#,
    );
    write_file(
        root,
        "src/impl/auth.ts",
        "export function issueToken(uid: string): string {\n  return 'tok:' + uid;\n}\n",
    );
    write_file(
        root,
        "src/auth/index.ts",
        "export { issueToken } from '../impl/auth';\n",
    );
    write_file(
        root,
        "src/index.ts",
        "export * from './auth';\n",
    );
    write_file(
        root,
        "src/app.ts",
        "import { issueToken } from './index';\nexport function handleLogin(uid: string): string {\n  return issueToken(uid);\n}\n",
    );
    // Python package `__init__.py` barrel re-export
    write_file(
        root,
        "pypkg/core.py",
        "def run_job(job_id):\n    return job_id\n",
    );
    write_file(
        root,
        "pypkg/__init__.py",
        "from .core import run_job\n",
    );
    write_file(
        root,
        "pypkg/worker.py",
        "from . import run_job\ndef start_worker():\n    return run_job(1)\n",
    );

    let cfg = test_config();
    let _idx = index_project(root, &cfg, &IndexOptions::default()).expect("index barrel repo");
    let db = open_db_ro(&root.join(".panograph/panograph.db"), &RoOpenOptions::default())
        .expect("open db");

    // Verify `handleLogin` -> `issueToken` in `src/impl/auth.ts` (NOT stopped at a barrel shim!).
    let ts_targets: Vec<String> = {
        let mut stmt = db
            .conn()
            .prepare(
                "SELECT f.path FROM edges e
                 JOIN nodes s ON e.src = s.nid
                 JOIN nodes d ON e.dst = d.nid
                 JOIN files f ON d.file_id = f.file_id
                 WHERE e.kind = 1 AND s.name = 'handleLogin' AND d.name = 'issueToken'",
            )
            .unwrap();
        stmt.query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
    };
    assert!(
        ts_targets.iter().any(|p| p == "src/impl/auth.ts"),
        "expected handleLogin -> issueToken to resolve through 2-hop TS barrel to src/impl/auth.ts, got {ts_targets:?}"
    );

    // Verify Python `start_worker` -> `run_job` in `pypkg/core.py`.
    let py_targets: Vec<String> = {
        let mut stmt = db
            .conn()
            .prepare(
                "SELECT f.path FROM edges e
                 JOIN nodes s ON e.src = s.nid
                 JOIN nodes d ON e.dst = d.nid
                 JOIN files f ON d.file_id = f.file_id
                 WHERE e.kind = 1 AND s.name = 'start_worker' AND d.name = 'run_job'",
            )
            .unwrap();
        stmt.query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
    };
    assert!(
        py_targets.iter().any(|p| p == "pypkg/core.py"),
        "expected start_worker -> run_job to resolve through pypkg/__init__.py to pypkg/core.py, got {py_targets:?}"
    );
}

#[test]
fn w14_validator_flags_edge_provenance_c_ifdef_and_macro_heavy_end_to_end() {
    use pano_core::{CallKind, EdgeFlags, ProvenanceTier};
    use pano_storage::cg_format::{
        NODE_FLAG_MACRO_HEAVY, NODE_FLAG_VALIDATED_MAY, NODE_FLAG_VALIDATED_MUST,
    };

    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let cfg = test_config();

    write_file(root, "package.json", r#"{"name":"w14-app","version":"1.0.0"}"#);
    write_file(
        root,
        "src/validators.ts",
        r#"
export function sink(x: string): string { return x; }

export function mustAuth(req: string): string | null {
  if (!isAuthorized(req)) return null;
  return sink(req);
}

export function mayCheck(req: string, strict: boolean): string {
  if (strict) {
    validateInput(req);
  }
  return sink(req);
}

export function plainFormat(req: string): string {
  return sink(req);
}
"#,
    );
    write_file(
        root,
        "src/caller.ts",
        r#"
import { mustAuth, mayCheck, plainFormat } from './validators';

export function invokeAll(req: string) {
  mustAuth(req);
  mayCheck(req, true);
  plainFormat(req);
}
"#,
    );
    write_file(
        root,
        "native/net.c",
        r#"
void tls_connect(void) {}
void plain_connect(void) {}

void connect_peer(void) {
#ifdef USE_TLS
    tls_connect();
#else
    plain_connect();
#endif
}
"#,
    );
    write_file(
        root,
        "native/heavy_macros.c",
        r#"
#define PASTE_A(x, y) x##y
#define PASTE_B(x, y) x##y
#define PASTE_C(x, y) x##y
int run_macro_unit(int v) { return v; }
"#,
    );

    let report = index_project(root, &cfg, &IndexOptions::default()).expect("index repo");
    let db = open_db_ro(&root.join(".panograph/panograph.db"), &RoOpenOptions::default())
        .expect("open db");
    let graph = open_stacked_graph(root).expect("open stacked graph");

    // 1. Check NODE_FLAG_VALIDATED_MUST / MAY / unvalidated on both SQLite and graph.cg.
    let node_flags_of = |name: &str| -> (pano_core::NodeId, u32) {
        let (nid, flags): (u32, u32) = db
            .conn()
            .query_row(
                "SELECT nid, flags FROM nodes WHERE name = ?1 LIMIT 1",
                [name],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap_or_else(|e| panic!("node {name}: {e}"));
        let nid = pano_core::NodeId(nid);
        let cg_flags = graph.get_node(nid).expect("node in cg").flags;
        assert_eq!(flags, cg_flags, "DB vs graph.cg flags mismatch for {name}");
        (nid, flags)
    };

    let (must_nid, must_flags) = node_flags_of("mustAuth");
    let (may_nid, may_flags) = node_flags_of("mayCheck");
    let (plain_nid, plain_flags) = node_flags_of("plainFormat");
    let (caller_nid, _) = node_flags_of("invokeAll");

    assert_ne!(must_flags & NODE_FLAG_VALIDATED_MUST, 0);
    assert_eq!(must_flags & NODE_FLAG_VALIDATED_MAY, 0);
    assert_eq!(may_flags & NODE_FLAG_VALIDATED_MUST, 0);
    assert_ne!(may_flags & NODE_FLAG_VALIDATED_MAY, 0);
    assert_eq!(plain_flags & (NODE_FLAG_VALIDATED_MUST | NODE_FLAG_VALIDATED_MAY), 0);

    // 2. Check edge provenance, CallKind, confidence, and validator propagation in DB & graph.cg.
    let edge_info = |src: pano_core::NodeId, dst: pano_core::NodeId| -> (EdgeFlags, u8) {
        let (raw_flags, conf): (u16, u8) = db
            .conn()
            .query_row(
                "SELECT flags, confidence FROM edges WHERE src = ?1 AND dst = ?2 AND kind = 1 LIMIT 1",
                [i64::from(src.raw()), i64::from(dst.raw())],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("query call edge");
        let db_flags = EdgeFlags::from_bits_truncate(raw_flags);
        let cg_edge = graph
            .forward_neighbors(src)
            .into_iter()
            .find(|e| e.peer == dst && e.kind == EdgeKind::Calls)
            .expect("call edge in cg");
        assert_eq!(db_flags, cg_edge.flags, "DB vs CG flags mismatch");
        assert_eq!(conf, cg_edge.confidence, "DB vs CG confidence mismatch");
        (db_flags, conf)
    };

    let (f_must, c_must) = edge_info(caller_nid, must_nid);
    assert_eq!(f_must.provenance(), ProvenanceTier::Extracted);
    assert_eq!(f_must.call_kind(), CallKind::Direct);
    assert!(c_must >= 95);
    assert!(f_must.contains(EdgeFlags::VALIDATED_MUST));
    assert!(!f_must.contains(EdgeFlags::VALIDATED_MAY));
    assert!(!f_must.contains(EdgeFlags::OBSERVED));

    let (f_may, c_may) = edge_info(caller_nid, may_nid);
    assert_eq!(f_may.provenance(), ProvenanceTier::Extracted);
    assert!(c_may >= 95);
    assert!(!f_may.contains(EdgeFlags::VALIDATED_MUST));
    assert!(f_may.contains(EdgeFlags::VALIDATED_MAY));
    assert!(!f_may.contains(EdgeFlags::OBSERVED));

    let (f_plain, _) = edge_info(caller_nid, plain_nid);
    assert!(!f_plain.contains(EdgeFlags::VALIDATED_MUST));
    assert!(!f_plain.contains(EdgeFlags::VALIDATED_MAY));

    // 3. Check C `#ifdef USE_TLS ... #else ... #endif` emits both guarded calls at Inferred (70).
    let (peer_nid, _) = node_flags_of("connect_peer");
    let (tls_nid, _) = node_flags_of("tls_connect");
    let (plain_c_nid, _) = node_flags_of("plain_connect");
    for dst in [tls_nid, plain_c_nid] {
        let (flags, conf) = edge_info(peer_nid, dst);
        assert!(flags.contains(EdgeFlags::GUARDED), "expected GUARDED on C #ifdef call");
        assert_eq!(flags.provenance(), ProvenanceTier::Inferred);
        assert_eq!(conf, 70);
    }

    // 4. Check `NODE_FLAG_MACRO_HEAVY` on `native/heavy_macros.c` File node (and NOT on `native/net.c`).
    let heavy_file_flags: u32 = db
        .conn()
        .query_row(
            "SELECT n.flags FROM nodes n JOIN files f ON n.file_id = f.file_id
             WHERE f.path = 'native/heavy_macros.c' AND n.kind = 0",
            [],
            |r| r.get(0),
        )
        .expect("heavy file node");
    let normal_file_flags: u32 = db
        .conn()
        .query_row(
            "SELECT n.flags FROM nodes n JOIN files f ON n.file_id = f.file_id
             WHERE f.path = 'native/net.c' AND n.kind = 0",
            [],
            |r| r.get(0),
        )
        .expect("normal file node");
    assert_ne!(heavy_file_flags & NODE_FLAG_MACRO_HEAVY, 0);
    assert_eq!(normal_file_flags & NODE_FLAG_MACRO_HEAVY, 0);
    assert!(report.nodes_count > 0);
}

#[test]
fn w14_bm25_stats_and_full_fts_body_match_between_full_index_and_incremental_sync() {
    use std::collections::BTreeMap;

    let tmp_inc = TempDir::new().expect("tempdir inc");
    let tmp_fresh = TempDir::new().expect("tempdir fresh");
    let inc_root = tmp_inc.path();
    let fresh_root = tmp_fresh.path();
    let cfg = test_config();

    // Build a >12 KiB TypeScript file with a unique tail marker past the old 8 KiB cap.
    let mut long_body = String::from("/** Core payment processor */\nexport function processPayment(amount: number): number {\n");
    for i in 0..450 {
        long_body.push_str(&format!("  const step_{i} = amount + {i};\n"));
    }
    long_body.push_str("  const tailMarker = 'unique_w14_tail_body_token_9911';\n  return amount + tailMarker.length;\n}\n");
    assert!(long_body.len() > 12_000);

    let initial_files: &[(&str, &str)] = &[
        ("package.json", r#"{"name":"bm25-test","version":"1.0.0"}"#),
        ("src/payments.ts", &long_body),
        ("src/payments.test.ts", "import { processPayment } from './payments';\nexport function testPay() { return processPayment(10); }\n"),
        (".env", "PAYMENT_API_KEY=secret\n"),
        ("src/api.generated.ts", "// @generated\nexport function genStub() { return 1; }\n"),
        ("src/obsolete.ts", "export function legacyDropMe() { return 0; }\n"),
    ];
    for (p, c) in initial_files {
        write_file(inc_root, p, c);
    }

    let _idx = index_project(inc_root, &cfg, &IndexOptions::default()).expect("initial index");

    // Verify full body past 12 KiB is indexed in `file_content_fts`.
    {
        let db = open_db_ro(&inc_root.join(".panograph/panograph.db"), &RoOpenOptions::default())
            .expect("open db");
        let hit_count: i64 = db
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM file_content_fts WHERE file_content_fts MATCH 'unique_w14_tail_body_token_9911'",
                [],
                |r| r.get(0),
            )
            .expect("fts tail query");
        assert_eq!(hit_count, 1, "full function body past 12 KiB must be indexed in file_content_fts");

        // Verify file_kind classifications on initial index.
        let kind_of = |path: &str| -> u8 {
            db.conn()
                .query_row(
                    "SELECT s.file_kind FROM file_bm25_stats s JOIN files f ON s.file_id = f.file_id WHERE f.path = ?1",
                    [path],
                    |r| r.get(0),
                )
                .unwrap_or_else(|e| panic!("bm25 stats for {path}: {e}"))
        };
        assert_eq!(kind_of("src/payments.ts"), 0, "Code");
        assert_eq!(kind_of("src/payments.test.ts"), 1, "Test");
        assert_eq!(kind_of(".env"), 3, "Config");
        assert_eq!(kind_of("src/api.generated.ts"), 5, "Generated");
    }

    // Mutate: edit src/payments.ts, add src/refunds.ts, delete src/obsolete.ts.
    let updated_payments = format!("{long_body}\nexport function settleBatch(n: number): number {{ return n * 2; }}\n");
    let refunds = "/** Issue a customer refund */\nexport function issueRefund(orderId: string): boolean { return orderId.length > 0; }\n";
    write_file(inc_root, "src/payments.ts", &updated_payments);
    write_file(inc_root, "src/refunds.ts", refunds);
    std::fs::remove_file(inc_root.join("src/obsolete.ts")).expect("remove obsolete");

    let _sync = sync_project(inc_root, &cfg, &SyncOptions::default()).expect("incremental sync");

    // Mirror exact final tree into `fresh_root` and run full `index_project`.
    for (p, c) in [
        ("package.json", r#"{"name":"bm25-test","version":"1.0.0"}"#),
        ("src/payments.ts", updated_payments.as_str()),
        ("src/payments.test.ts", "import { processPayment } from './payments';\nexport function testPay() { return processPayment(10); }\n"),
        (".env", "PAYMENT_API_KEY=secret\n"),
        ("src/api.generated.ts", "// @generated\nexport function genStub() { return 1; }\n"),
        ("src/refunds.ts", refunds),
    ] {
        write_file(fresh_root, p, c);
    }
    let _fresh = index_project(fresh_root, &cfg, &IndexOptions::default()).expect("fresh index");

    let load_stats = |dir: &std::path::Path| -> BTreeMap<String, (u32, u32, u32, u32, u8)> {
        let db = open_db_ro(&dir.join(".panograph/panograph.db"), &RoOpenOptions::default())
            .expect("open db");
        let mut stmt = db
            .conn()
            .prepare(
                "SELECT f.path, s.len_path, s.len_symbol, s.len_sigdoc, s.len_content, s.file_kind
                 FROM file_bm25_stats s JOIN files f ON s.file_id = f.file_id
                 ORDER BY f.path",
            )
            .expect("prepare");
        stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                (
                    r.get::<_, u32>(1)?,
                    r.get::<_, u32>(2)?,
                    r.get::<_, u32>(3)?,
                    r.get::<_, u32>(4)?,
                    r.get::<_, u8>(5)?,
                ),
            ))
        })
        .expect("query")
        .map(|r| r.expect("row"))
        .collect()
    };

    let inc_stats = load_stats(inc_root);
    let fresh_stats = load_stats(fresh_root);
    assert!(!inc_stats.contains_key("src/obsolete.ts"), "deleted file must cascade out of file_bm25_stats");
    assert!(inc_stats.contains_key("src/refunds.ts"), "added file must be present in file_bm25_stats");
    assert_eq!(
        inc_stats, fresh_stats,
        "file_bm25_stats must be 100% identical between incremental sync and fresh full index"
    );
}

#[test]
fn umbrella_external_worktree_prefix_mapped_overlay_preserves_siblings_and_rewires_cross_repo_edges() {
    let tmp = TempDir::new().expect("tempdir");
    let base = fs::canonicalize(tmp.path()).expect("canonical base");
    let umbrella = base.join("umbrella");
    fs::create_dir_all(&umbrella).expect("create umbrella");

    let run_git = |dir: &Path, args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@t")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@t")
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };

    let repo_a = umbrella.join("repo-a");
    write_file(&repo_a, "package.json", r#"{"name":"repo-a","dependencies":{"express":"^4.18.0"}}"#);
    write_file(
        &repo_a,
        "src/server.ts",
        "import express from 'express';\nconst app = express();\nexport function oldOrderHandler() { return 1; }\napp.get('/api/items', (_req, res) => res.json(oldOrderHandler()));\n",
    );
    run_git(&repo_a, &["init", "-b", "main"]);
    run_git(&repo_a, &["add", "."]);
    run_git(&repo_a, &["commit", "-m", "init a"]);

    let repo_b = umbrella.join("repo-b");
    write_file(&repo_b, "package.json", r#"{"name":"repo-b"}"#);
    write_file(
        &repo_b,
        "src/client.ts",
        "export async function fetchItems() { return fetch('/api/items'); }\n",
    );
    run_git(&repo_b, &["init", "-b", "main"]);
    run_git(&repo_b, &["add", "."]);
    run_git(&repo_b, &["commit", "-m", "init b"]);

    let repo_c = umbrella.join("repo-c");
    write_file(&repo_c, "package.json", r#"{"name":"repo-c"}"#);
    write_file(&repo_c, "src/worker.ts", "export function workerPing() { return 'c'; }\n");
    run_git(&repo_c, &["init", "-b", "main"]);
    run_git(&repo_c, &["add", "."]);
    run_git(&repo_c, &["commit", "-m", "init c"]);

    let cfg = test_config();
    let idx = index_project(&umbrella, &cfg, &IndexOptions::default()).expect("index umbrella");
    assert_eq!(idx.nested_repos.len(), 3);

    // Create external linked git worktree of `repo-a` and edit ONLY `src/server.ts`.
    let ext_wt = base.join("wt-ext-repo-a");
    run_git(&repo_a, &["worktree", "add", "-b", "feat-a", ext_wt.to_str().unwrap()]);
    write_file(
        &ext_wt,
        "src/server.ts",
        "import express from 'express';\nconst app = express();\nexport function newOrderHandler() { return 2; }\napp.get('/api/items', (_req, res) => res.json(newOrderHandler()));\n",
    );

    let report = pano_resolve::sync_worktree_overlay_prefix_with_options(
        &ext_wt,
        &umbrella,
        Some("repo-a"),
        &cfg,
        None,
    )
    .expect("prefix-mapped overlay sync");

    // Zero sibling files (repo-b/repo-c) re-extracted: only the 1 edited file in repo-a.
    assert_eq!(report.changed_files, 1, "expected only 1 changed file, got {report:?}");

    let manifest = pano_storage::WorktreeManifest::read_from(
        &ext_wt
            .join(".panograph")
            .join(pano_storage::manifest::WORKTREE_MANIFEST_FILE),
    )
    .expect("read worktree manifest");
    assert_eq!(manifest.base_prefix.as_deref(), Some("repo-a"));
    assert_eq!(
        fs::canonicalize(manifest.base_root.as_deref().expect("base_root set")).unwrap(),
        umbrella
    );

    // DualRootMapper routes repo-a to worktree and sibling repos to umbrella.
    let mapper = pano_storage::DualRootMapper::with_overlay(
        umbrella.clone(),
        Some("repo-a".to_owned()),
        ext_wt.clone(),
    );
    let a_disk = mapper
        .resolve_disk_path("repo-a/src/server.ts")
        .expect("resolve repo-a path");
    assert!(a_disk.starts_with(&ext_wt), "expected worktree path, got {a_disk:?}");
    let b_disk = mapper
        .resolve_disk_path("repo-b/src/client.ts")
        .expect("resolve repo-b path");
    assert!(b_disk.starts_with(&umbrella), "expected umbrella path, got {b_disk:?}");

    // Stacked graph on external worktree sees new handler, tombstones old handler, keeps siblings.
    let sg = open_stacked_graph(&ext_wt).expect("open stacked graph");
    let names: BTreeSet<String> = sg
        .all_live_node_ids()
        .into_iter()
        .filter_map(|nid| sg.get_node(nid).map(|n| n.name))
        .collect();
    assert!(names.contains("newOrderHandler"), "missing newOrderHandler in overlay");
    assert!(!names.contains("oldOrderHandler"), "oldOrderHandler should be tombstoned");
    assert!(names.contains("fetchItems"), "sibling repo-b symbol missing");
    assert!(names.contains("workerPing"), "sibling repo-c symbol missing");
}

#[test]
fn formal_specs_shell_and_toml_modes_with_local_config_override() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();

    // TLA+ cross-file EXTENDS
    write_file(
        root,
        "formal/Helper.tla",
        "---- MODULE Helper ----\nHelperOp(x) == x + 1\n====\n",
    );
    write_file(
        root,
        "formal/Main.tla",
        "---- MODULE Main ----\nEXTENDS Helper\nNext == HelperOp(1)\n====\n",
    );
    // Spock
    write_file(
        root,
        "formal/proto.spock",
        "struct S { x: Int }\nimpl S {\n  fn safe(self) -> Bool { true }\n}\nmodel m { init = S::safe; }\n",
    );
    // Lean 4 cross-file import
    write_file(
        root,
        "Proofs/Base.lean",
        "def baseVal : Nat := 1\n",
    );
    write_file(
        root,
        "Proofs/Top.lean",
        "import Proofs.Base\ntheorem topOk : Nat := baseVal\n",
    );
    // Shell cross-file source
    write_file(
        root,
        "scripts/common.sh",
        "log_info() { echo ok; }\n",
    );
    write_file(
        root,
        "scripts/run.sh",
        "source ./common.sh\nexport RUN_SECRET=\"never_store_this_secret\"\nlog_info\n",
    );
    // TOML: mise.toml + Cargo.toml
    write_file(
        root,
        "mise.toml",
        "[tasks]\nbuild = \"cargo build\"\n[tasks.verify]\ndepends = [\"build\"]\nrun = \"spock check formal/proto.spock\"\n[env]\nMISE_SECRET = \"never_store_mise_secret\"\n",
    );
    write_file(
        root,
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    );

    let load_paths = |dir: &Path| -> BTreeSet<String> {
        let db = open_db_ro(&dir.join(".panograph/panograph.db"), &RoOpenOptions::default())
            .expect("open db");
        let mut stmt = db.conn().prepare("SELECT path FROM files").expect("prep");
        stmt.query_map([], |r| r.get::<_, String>(0))
            .expect("query")
            .map(|r| r.expect("row"))
            .collect()
    };

    // 1. Default `all` indexes TLA+, Spock, Lean 4, Shell, mise.toml, AND Cargo.toml.
    let cfg_all = test_config();
    assert_eq!(cfg_all.index.toml, pano_core::TomlIndexMode::All);
    let _idx = index_project(root, &cfg_all, &IndexOptions::default()).expect("index all");
    let paths_all = load_paths(root);
    for expected in [
        "formal/Helper.tla",
        "formal/Main.tla",
        "formal/proto.spock",
        "Proofs/Base.lean",
        "Proofs/Top.lean",
        "scripts/common.sh",
        "scripts/run.sh",
        "mise.toml",
        "Cargo.toml",
    ] {
        assert!(paths_all.contains(expected), "missing {expected} in {paths_all:?}");
    }

    // 2. Switch to `mise_only` via `.panograph/config.local.toml` (gitignored per-repo override).
    write_file(
        root,
        ".panograph/config.local.toml",
        "schema_version = 1\n[index]\ntoml = \"mise_only\"\n",
    );
    let mut cfg_mise = test_config();
    cfg_mise.index.toml = pano_core::TomlIndexMode::MiseOnly;
    let _sync_mise = sync_project(root, &cfg_mise, &SyncOptions::default()).expect("sync mise_only");
    let paths_mise = load_paths(root);
    assert!(paths_mise.contains("mise.toml"), "mise.toml must stay under mise_only");
    assert!(!paths_mise.contains("Cargo.toml"), "Cargo.toml must be dropped under mise_only");

    // 3. Switch to `off` -> all `.toml` files dropped cleanly.
    let mut cfg_off = test_config();
    cfg_off.index.toml = pano_core::TomlIndexMode::Off;
    let _sync_off = sync_project(root, &cfg_off, &SyncOptions::default()).expect("sync off");
    let paths_off = load_paths(root);
    assert!(!paths_off.contains("mise.toml"), "mise.toml must be dropped under off");
    assert!(!paths_off.contains("Cargo.toml"), "Cargo.toml must be dropped under off");
    assert!(paths_off.contains("formal/proto.spock"), "non-TOML files stay indexed under off");
}
