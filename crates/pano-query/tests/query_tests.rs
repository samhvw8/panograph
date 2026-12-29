//! Comprehensive verification suite for `pano-query` (Phase 2 Wave 2A).
//!
//! Covers:
//! 1. All 14 selector predicates, operators, precedence, shell-safe modifiers, and rustc-style spans.
//! 2. Hybrid FST + FTS5 ranking, PascalCase overload disambiguation, literal/error search, test penalty.
//! 3. Guarded `flow` (`via`/`when`/`[OBS]`/cross-tier) + named-symbol flow + `<=25 ms` dynamic boundaries.
//! 4. Transitive `blast` (prod callers, cross-tier contract consumers, static + `[OBS]` tests).
//! 5. `map` topology, `R` direct-dependents, and Tarjan SCC circular import cycles (`cycles:`).
//! 6. Zero-disk-scan persisted `contracts` (HTTP/SQL/migrations/queue/env + matched/orphan/drift/undef).
//! 7. 4-tier Body-First knapsack (`<=22K`, 100% primary target body, >120-line callsite slicing,
//!    `@1=` legend, raw markdown, TTY OSC-8/ANSI, and `@seen` epoch dedup).
//! 8. 18-bucket honest `dead_code` + standalone `unreachable_files` (`orphans:`).
//! 9. `<10 ms` `simulate_edit` across all 5 `VirtualEdit` variants without touching disk.
//! 10. Passive V8 / Go coverprofile / coverage.py / LCOV ingestion + TIA (`[OBS]` + static).
//! 11. Strict read-only `0444`/`0555` legacy `v18` `.codegraph/codegraph.db` fallback (SHA-256 unchanged).

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use pano_contracts::ContractRole;
use pano_core::{
    ContractKind, EdgeFlags, EdgeKind, FileId, NodeId, NodeKind, PackageId, VersionEnvelope,
};
use pano_query::{
    BreakSeverity, ContractQuery, ContractStatus, CoverageFormat, DeadMode, ExclusionBucket,
    FindOptions, FlowOptions, KnapsackOptions, OrphanMode, QueryEngine, SeenSession,
    SelectorExpr, TestEvidence, TraversalDir, TtyStyle, VirtualEdit, WireFormat,
    analyze_dead_code, detect_coverage_format, find_unreachable_files, import_coverage_into_db,
    pack_find_result, parse_selector, parse_selector_lenient, simulate_edit, tia_for_symbols,
};
use pano_storage::cg_format::{
    NODE_FLAG_ABSTRACT, NODE_FLAG_ENTRYPOINT, NODE_FLAG_EXPORTED, NODE_FLAG_GENERATED,
    NODE_FLAG_TEST,
};
use pano_storage::manifest::CURRENT_MANIFEST_FILE;
use pano_storage::{
    CgSnapshotBuilder, ContractPostingInput, ContractRecord, CsrEdgeInput, CurrentManifest,
    EdgeMetaRecord, EdgeRow, FileRecord, NodeRecord, NodeRow, PackageRecord, SnapshotBuildInput,
    open_db_rw,
};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

// ============================================================================
// Rich Deterministic D1 Monorepo Fixture
// ============================================================================

struct TestFixture {
    dir: TempDir,
    nids: HashMap<&'static str, NodeId>,
}

impl TestFixture {
    fn root(&self) -> &Path {
        self.dir.path()
    }

    fn db_path(&self) -> std::path::PathBuf {
        self.dir.path().join(".panograph").join("panograph.db")
    }
}

fn build_rich_d1_fixture() -> TestFixture {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();

    // Write real source files on disk so Tier 1 Body-First knapsack reads verbatim bodies!
    let mut huge_fn_lines = String::from("pub fn huge_pipeline(input: &str) -> bool {\n");
    for i in 2..=230 {
        if i == 80 {
            huge_fn_lines.push_str("    let ok = issue_jwt(input); // CALLSITE_TARGET\n");
        } else {
            huge_fn_lines.push_str(&format!("    let step_{i} = {i};\n"));
        }
    }
    huge_fn_lines.push_str("    true\n}\n");

    write_file(
        root,
        "packages/auth/src/service.rs",
        "pub fn main() { login(); }\n\
         pub fn login() {\n\
             let _ = verify_password();\n\
             let _ = issue_jwt(\"u1\");\n\
         }\n\
         fn verify_password() -> bool {\n\
             let err = \"RATE_LIMIT_EXCEEDED\";\n\
             !err.is_empty()\n\
         }\n\
         fn dead_private_helper() -> i32 { 42 }\n\
         pub fn unused_exported_api() -> i32 { 7 }\n\
         pub extern \"C\" fn ffi_export_hook() {}\n\
         impl AuthService { pub fn new() -> Self { Self } }\n",
    );
    write_file(
        root,
        "packages/auth/src/tokens.rs",
        "pub fn issue_jwt(user: &str) -> String {\n\
             let secret = std::env::var(\"STRIPE_WEBHOOK_SECRET\").unwrap_or_default();\n\
             format!(\"{user}:{secret}\")\n\
         }\n\
         pub fn refresh_session() { let _ = issue_jwt(\"refresh\"); }\n",
    );
    write_file(
        root,
        "packages/auth/src/huge.rs",
        &huge_fn_lines,
    );
    write_file(
        root,
        "packages/api/src/routes.rs",
        "pub fn post_login_route() { login(); }\n\
         pub fn call_login_client() { fetch(\"/v1/login\"); }\n\
         pub fn query_users_token() { sql(\"SELECT legacy_token FROM users\"); }\n",
    );
    write_file(
        root,
        "packages/api/src/requests.rs",
        "pub trait Request { fn task(&self); }\n\
         pub struct DataRequest;\n\
         impl Request for DataRequest { fn task(&self) {} }\n\
         pub trait PaymentGateway { fn charge(&self); }\n\
         pub struct StripeGateway;\n\
         impl PaymentGateway for StripeGateway { fn charge(&self) {} }\n",
    );
    // 3-file import cycle: cycle_a -> cycle_b -> cycle_c -> cycle_a
    write_file(root, "packages/core/src/cycle_a.rs", "use cycle_b;\npub fn ca() {}\n");
    write_file(root, "packages/core/src/cycle_b.rs", "use cycle_c;\npub fn cb() {}\n");
    write_file(root, "packages/core/src/cycle_c.rs", "use cycle_a;\npub fn cc() {}\n");
    // Unreachable standalone orphan file
    write_file(
        root,
        "packages/core/src/orphan_dead.rs",
        "fn completely_isolated_fn() -> i32 { 0 }\n",
    );
    // Generated file
    write_file(
        root,
        "packages/core/src/generated/proto.pb.rs",
        "pub fn generated_stub() {}\n",
    );
    // Test file
    write_file(
        root,
        "packages/auth/tests/auth_test.rs",
        "#[test]\n\
         fn test_login_flow() { login(); }\n\
         #[test]\n\
         fn test_verify_password() { verify_password(); }\n",
    );
    // SQL migration files
    write_file(
        root,
        "migrations/001_create_users.sql",
        "CREATE TABLE users (id INT, legacy_token TEXT);\n",
    );
    write_file(
        root,
        "migrations/002_drop_legacy_token.sql",
        "ALTER TABLE users DROP COLUMN legacy_token;\n",
    );

    let pano_dir = root.join(".panograph");
    let snap_dir = pano_dir.join("snapshots");
    fs::create_dir_all(&snap_dir).unwrap();
    let db_path = pano_dir.join("panograph.db");
    let db = open_db_rw(&db_path).expect("open_db_rw");

    let pkg_root = PackageId(0);
    let pkg_auth = PackageId(1);
    let pkg_api = PackageId(2);
    let pkg_core = PackageId(3);

    for pkg in [
        PackageRecord {
            pkg_id: pkg_root,
            name: "workspace".to_string(),
            root_path: String::new(),
            ecosystem: "cargo".to_string(),
            manifest_rel: "Cargo.toml".to_string(),
            flags: 0,
        },
        PackageRecord {
            pkg_id: pkg_auth,
            name: "auth".to_string(),
            root_path: "packages/auth".to_string(),
            ecosystem: "cargo".to_string(),
            manifest_rel: "packages/auth/Cargo.toml".to_string(),
            flags: 0,
        },
        PackageRecord {
            pkg_id: pkg_api,
            name: "api".to_string(),
            root_path: "packages/api".to_string(),
            ecosystem: "cargo".to_string(),
            manifest_rel: "packages/api/Cargo.toml".to_string(),
            flags: 0,
        },
        PackageRecord {
            pkg_id: pkg_core,
            name: "core".to_string(),
            root_path: "packages/core".to_string(),
            ecosystem: "cargo".to_string(),
            manifest_rel: "packages/core/Cargo.toml".to_string(),
            flags: 0,
        },
    ] {
        db.upsert_package(&pkg).unwrap();
    }

    let rust_lang = pano_resolve::language_to_u8("rust");
    let sql_lang = pano_resolve::language_to_u8("sql");

    let file_specs: &[(u32, &str, PackageId, u8, u32)] = &[
        (1, "packages/auth/src/service.rs", pkg_auth, rust_lang, 0),
        (2, "packages/auth/src/tokens.rs", pkg_auth, rust_lang, 0),
        (3, "packages/auth/src/huge.rs", pkg_auth, rust_lang, 0),
        (4, "packages/api/src/routes.rs", pkg_api, rust_lang, 0),
        (5, "packages/api/src/requests.rs", pkg_api, rust_lang, 0),
        (6, "packages/core/src/cycle_a.rs", pkg_core, rust_lang, 0),
        (7, "packages/core/src/cycle_b.rs", pkg_core, rust_lang, 0),
        (8, "packages/core/src/cycle_c.rs", pkg_core, rust_lang, 0),
        (9, "packages/core/src/orphan_dead.rs", pkg_core, rust_lang, 0),
        (10, "packages/core/src/generated/proto.pb.rs", pkg_core, rust_lang, 1), // generated
        (11, "packages/auth/tests/auth_test.rs", pkg_auth, rust_lang, 2),       // test
        (12, "migrations/001_create_users.sql", pkg_root, sql_lang, 0),
        (13, "migrations/002_drop_legacy_token.sql", pkg_root, sql_lang, 0),
    ];

    let mut snap_files = Vec::new();
    for &(fid_u, path, pkg_id, lang, flags) in file_specs {
        let fid = FileId(fid_u);
        let content = fs::read_to_string(root.join(path)).unwrap_or_default();
        db.upsert_file(&FileRecord {
            file_id: fid,
            path: path.to_string(),
            pkg_id,
            content_hash: blake3::hash(content.as_bytes()).as_bytes().to_vec(),
            git_blob_oid: None,
            language: lang,
            size: content.len() as i64,
            modified_at: 1000,
            indexed_at: 1000,
            node_count: 1,
            flags,
            errors: None,
            scip_doc_hash: None,
        })
        .unwrap();
        snap_files.push((fid, path.to_string()));
    }

    // Index file_content_fts for error/config literal search!
    db.insert_file_content_fts_with_id(
        FileId(1),
        "packages/auth/src/service.rs",
        "",
        "login verify password",
        "verify_password RATE_LIMIT_EXCEEDED",
        "RATE_LIMIT_EXCEEDED",
    )
    .unwrap();
    db.insert_file_content_fts_with_id(
        FileId(2),
        "packages/auth/src/tokens.rs",
        "",
        "issue jwt refresh session",
        "issue_jwt STRIPE_WEBHOOK_SECRET",
        "STRIPE_WEBHOOK_SECRET",
    )
    .unwrap();

    // Define nodes with deterministic NodeIds.
    let mut nids: HashMap<&'static str, NodeId> = HashMap::new();
    let mut snap_nodes: Vec<NodeRecord> = Vec::new();
    let mut next_id = 1u32;

    #[allow(clippy::too_many_arguments)]
    let mut add_node = |key: &'static str,
                        file_id: u32,
                        pkg_id: PackageId,
                        kind: NodeKind,
                        flags: u32,
                        arity: u8,
                        start: u32,
                        end: u32,
                        name: &str,
                        qname: &str,
                        sig: Option<&str>,
                        decorators: Option<&str>| {
        let nid = NodeId(next_id);
        next_id += 1;
        nids.insert(key, nid);
        let hash = *blake3::hash(qname.as_bytes()).as_bytes();
        let mut sh = [0u8; 16];
        sh.copy_from_slice(&hash[..16]);
        db.upsert_node(&NodeRow {
            nid,
            semantic_hash: sh,
            file_id: FileId(file_id),
            pkg_id,
            kind,
            language: rust_lang,
            flags,
            arity,
            start_line: start,
            end_line: end,
            start_col: 0,
            end_col: 0,
            sig_hash: 0,
            name: name.to_string(),
            qualified_name: qname.to_string(),
            docstring: None,
            signature: sig.map(str::to_string),
            decorators: decorators.map(str::to_string),
            type_params: None,
            return_type: None,
        })
        .unwrap();
        snap_nodes.push(NodeRecord {
            nid,
            file_id: FileId(file_id),
            pkg_id,
            kind,
            lang: rust_lang,
            flags,
            arity,
            start_line: start,
            end_line: end,
            name: name.to_string(),
            qualified_name: qname.to_string(),
        });
        nid
    };

    let n_main = add_node("main", 1, pkg_auth, NodeKind::Function, NODE_FLAG_EXPORTED | NODE_FLAG_ENTRYPOINT, 0, 1, 1, "main", "auth::main", Some("pub fn main()"), None);
    let n_login = add_node("login", 1, pkg_auth, NodeKind::Function, NODE_FLAG_EXPORTED, 0, 2, 5, "login", "AuthService.login", Some("pub fn login()"), None);
    let n_verify = add_node("verify_password", 1, pkg_auth, NodeKind::Function, 0, 0, 6, 9, "verify_password", "AuthService.verify_password", Some("fn verify_password() -> bool"), None);
    let _n_dead_priv = add_node("dead_private_helper", 1, pkg_auth, NodeKind::Function, 0, 0, 10, 10, "dead_private_helper", "auth::dead_private_helper", Some("fn dead_private_helper() -> i32"), None);
    let _n_dead_exp = add_node("unused_exported_api", 1, pkg_auth, NodeKind::Function, NODE_FLAG_EXPORTED, 0, 11, 11, "unused_exported_api", "auth::unused_exported_api", Some("pub fn unused_exported_api() -> i32"), None);
    let _n_ffi = add_node("ffi_export_hook", 1, pkg_auth, NodeKind::Function, NODE_FLAG_EXPORTED, 0, 12, 12, "ffi_export_hook", "auth::ffi_export_hook", Some("pub extern \"C\" fn ffi_export_hook()"), Some("#[no_mangle]"));
    let _n_ctor = add_node("new", 1, pkg_auth, NodeKind::Method, NODE_FLAG_EXPORTED, 0, 13, 13, "new", "AuthService::new", Some("pub fn new() -> Self"), None);

    let n_jwt = add_node("issue_jwt", 2, pkg_auth, NodeKind::Function, NODE_FLAG_EXPORTED, 1, 1, 4, "issue_jwt", "issueJwt", Some("pub fn issue_jwt(user: &str) -> String"), None);
    let n_refresh = add_node("refresh_session", 2, pkg_auth, NodeKind::Function, NODE_FLAG_EXPORTED, 0, 5, 5, "refresh_session", "refreshSession", Some("pub fn refresh_session()"), None);
    let n_huge = add_node("huge_pipeline", 3, pkg_auth, NodeKind::Function, NODE_FLAG_EXPORTED, 1, 1, 232, "huge_pipeline", "huge_pipeline", Some("pub fn huge_pipeline(input: &str) -> bool"), None);

    let n_route_login = add_node("post_login_route", 4, pkg_api, NodeKind::Route, NODE_FLAG_EXPORTED | NODE_FLAG_ENTRYPOINT, 0, 1, 1, "post_login_route", "POST /v1/login", Some("pub fn post_login_route()"), None);
    let n_client_login = add_node("call_login_client", 4, pkg_api, NodeKind::Function, NODE_FLAG_EXPORTED, 0, 2, 2, "call_login_client", "api::call_login_client", Some("pub fn call_login_client()"), None);
    let n_sql_query = add_node("query_users_token", 4, pkg_api, NodeKind::Function, NODE_FLAG_EXPORTED, 0, 3, 3, "query_users_token", "api::query_users_token", Some("pub fn query_users_token()"), None);

    // Overload disambiguation fixture: `Request` (abstract) vs `DataRequest` (concrete) both have `task`!
    let n_req_trait = add_node("Request", 5, pkg_api, NodeKind::Trait, NODE_FLAG_EXPORTED | NODE_FLAG_ABSTRACT, 255, 1, 1, "Request", "Request", None, None);
    let _n_req_task = add_node("Request.task", 5, pkg_api, NodeKind::Method, NODE_FLAG_ABSTRACT, 0, 1, 1, "task", "Request.task", Some("fn task(&self)"), None);
    let n_data_req = add_node("DataRequest", 5, pkg_api, NodeKind::Struct, NODE_FLAG_EXPORTED, 255, 2, 3, "DataRequest", "DataRequest", None, None);
    let _n_data_task = add_node("DataRequest.task", 5, pkg_api, NodeKind::Method, NODE_FLAG_EXPORTED, 0, 3, 3, "task", "DataRequest.task", Some("fn task(&self)"), None);

    // Dynamic boundary / type hierarchy fixture: PaymentGateway <- StripeGateway
    let n_pay_gw = add_node("PaymentGateway", 5, pkg_api, NodeKind::Trait, NODE_FLAG_EXPORTED | NODE_FLAG_ABSTRACT, 255, 4, 4, "PaymentGateway", "PaymentGateway", None, None);
    let n_stripe_gw = add_node("StripeGateway", 5, pkg_api, NodeKind::Struct, NODE_FLAG_EXPORTED, 255, 5, 6, "StripeGateway", "StripeGateway", None, None);

    // 3-file cycle nodes
    let n_ca = add_node("ca", 6, pkg_core, NodeKind::Function, NODE_FLAG_EXPORTED, 0, 2, 2, "ca", "core::ca", None, None);
    let n_cb = add_node("cb", 7, pkg_core, NodeKind::Function, NODE_FLAG_EXPORTED, 0, 2, 2, "cb", "core::cb", None, None);
    let n_cc = add_node("cc", 8, pkg_core, NodeKind::Function, NODE_FLAG_EXPORTED, 0, 2, 2, "cc", "core::cc", None, None);

    // Orphan file node
    let _n_orphan_fn = add_node("completely_isolated_fn", 9, pkg_core, NodeKind::Function, 0, 0, 1, 1, "completely_isolated_fn", "core::completely_isolated_fn", None, None);

    // Generated node
    let _n_gen = add_node("generated_stub", 10, pkg_core, NodeKind::Function, NODE_FLAG_EXPORTED | NODE_FLAG_GENERATED, 0, 1, 1, "generated_stub", "proto::generated_stub", None, None);

    // Test nodes
    let n_test_login = add_node("test_login_flow", 11, pkg_auth, NodeKind::Function, NODE_FLAG_TEST, 0, 1, 2, "test_login_flow", "auth_test::test_login_flow", Some("fn test_login_flow()"), Some("#[test]"));
    let n_test_verify = add_node("test_verify_password", 11, pkg_auth, NodeKind::Function, NODE_FLAG_TEST, 0, 3, 4, "test_verify_password", "auth_test::test_verify_password", Some("fn test_verify_password()"), Some("#[test]"));

    // Guarded synthesized edge metadata
    let meta_guard_id = db
        .intern_edge_meta(&EdgeMetaRecord {
            metadata_json: r#"{"when":"mfaEnabled","channel":"callback"}"#.to_string(),
            synth_by: Some("callback".to_string()),
            registered_at: Some(FileId(1)),
        })
        .unwrap();

    let mut snap_edges: Vec<CsrEdgeInput> = Vec::new();
    let mut add_edge = |src: NodeId,
                        dst: NodeId,
                        kind: EdgeKind,
                        flags: EdgeFlags,
                        line: u32,
                        meta_id: Option<i64>| {
        db.upsert_edge(&EdgeRow {
            src,
            dst,
            kind,
            callsite_line: line,
            col: 0,
            flags,
            meta_id,
            confidence: flags.provenance().default_confidence_u8(),
        })
        .unwrap();
        snap_edges.push(CsrEdgeInput::new(src, dst, kind, flags, line));
    };

    // Call flow: main -> login -> verify_password -[via:callback when:mfaEnabled]-> issue_jwt
    add_edge(n_main, n_login, EdgeKind::Calls, EdgeFlags::NONE, 1, None);
    add_edge(n_route_login, n_login, EdgeKind::Calls, EdgeFlags::NONE, 1, None);
    add_edge(n_login, n_verify, EdgeKind::Calls, EdgeFlags::NONE, 3, None);
    add_edge(
        n_verify,
        n_jwt,
        EdgeKind::Calls,
        EdgeFlags::SYNTHESIZED.union(EdgeFlags::GUARDED),
        4,
        Some(meta_guard_id),
    );
    add_edge(n_refresh, n_jwt, EdgeKind::Calls, EdgeFlags::NONE, 5, None);
    add_edge(n_huge, n_jwt, EdgeKind::Calls, EdgeFlags::NONE, 80, None);
    // Cross-tier HTTP call from client to route
    add_edge(
        n_client_login,
        n_route_login,
        EdgeKind::Calls,
        EdgeFlags::CROSS_TIER,
        2,
        None,
    );
    // Dynamic dispatch edge from login -> PaymentGateway
    add_edge(
        n_login,
        n_pay_gw,
        EdgeKind::Calls,
        EdgeFlags::DYNAMIC,
        4,
        None,
    );
    // Type hierarchy: DataRequest implements Request; StripeGateway implements PaymentGateway
    add_edge(n_data_req, n_req_trait, EdgeKind::Implements, EdgeFlags::NONE, 3, None);
    add_edge(n_stripe_gw, n_pay_gw, EdgeKind::Implements, EdgeFlags::NONE, 6, None);
    // 3-file import cycle: cycle_a -> cycle_b -> cycle_c -> cycle_a
    add_edge(n_ca, n_cb, EdgeKind::Imports, EdgeFlags::NONE, 1, None);
    add_edge(n_cb, n_cc, EdgeKind::Imports, EdgeFlags::NONE, 1, None);
    add_edge(n_cc, n_ca, EdgeKind::Imports, EdgeFlags::NONE, 1, None);
    // Static test calls
    add_edge(n_test_login, n_login, EdgeKind::Calls, EdgeFlags::NONE, 2, None);
    add_edge(n_test_verify, n_verify, EdgeKind::Calls, EdgeFlags::NONE, 4, None);

    // Persisted contracts (zero disk scans):
    // 1. Matched HTTP contract (`POST /v1/login`)
    db.insert_contract(&ContractRecord {
        file_id: FileId(4),
        contract_type: ContractKind::Http,
        key: "POST /v1/login".to_string(),
        role: ContractRole::Producer as u8,
        seq_order: None,
        line: 1,
        pkg_id: pkg_api,
        nid: Some(n_route_login),
        confidence: 100,
        flags: 0,
        source_tag: Some("axum".to_string()),
        meta_json: None,
    })
    .unwrap();
    db.insert_contract(&ContractRecord {
        file_id: FileId(4),
        contract_type: ContractKind::Http,
        key: "POST /v1/login".to_string(),
        role: ContractRole::Consumer as u8,
        seq_order: None,
        line: 2,
        pkg_id: pkg_api,
        nid: Some(n_client_login),
        confidence: 95,
        flags: 0,
        source_tag: Some("fetch".to_string()),
        meta_json: None,
    })
    .unwrap();
    // 2. Orphan HTTP route
    db.insert_contract(&ContractRecord {
        file_id: FileId(4),
        contract_type: ContractKind::Http,
        key: "GET /v1/unused-admin".to_string(),
        role: ContractRole::Producer as u8,
        seq_order: None,
        line: 1,
        pkg_id: pkg_api,
        nid: None,
        confidence: 100,
        flags: 0,
        source_tag: Some("axum".to_string()),
        meta_json: None,
    })
    .unwrap();
    // 3. SQL table + ordered migrations causing Drift (DROP COLUMN while consumer exists)
    db.insert_contract(&ContractRecord {
        file_id: FileId(12),
        contract_type: ContractKind::Table,
        key: "users".to_string(),
        role: ContractRole::Migration as u8,
        seq_order: Some(1),
        line: 1,
        pkg_id: pkg_root,
        nid: None,
        confidence: 100,
        flags: 0,
        source_tag: Some("sql".to_string()),
        meta_json: Some(r#"{"op":"create_table","columns":["id","legacy_token"]}"#.to_string()),
    })
    .unwrap();
    db.insert_contract(&ContractRecord {
        file_id: FileId(13),
        contract_type: ContractKind::Table,
        key: "users".to_string(),
        role: ContractRole::Migration as u8,
        seq_order: Some(2),
        line: 1,
        pkg_id: pkg_root,
        nid: None,
        confidence: 100,
        flags: 0,
        source_tag: Some("sql".to_string()),
        meta_json: Some(r#"{"op":"drop_column","column":"legacy_token"}"#.to_string()),
    })
    .unwrap();
    db.insert_contract(&ContractRecord {
        file_id: FileId(4),
        contract_type: ContractKind::Table,
        key: "users".to_string(),
        role: ContractRole::Consumer as u8,
        seq_order: None,
        line: 3,
        pkg_id: pkg_api,
        nid: Some(n_sql_query),
        confidence: 95,
        flags: 0,
        source_tag: Some("sql-select".to_string()),
        meta_json: Some(r#"{"columns":["legacy_token"]}"#.to_string()),
    })
    .unwrap();
    // 4. Undefined env key consumer
    db.insert_contract(&ContractRecord {
        file_id: FileId(2),
        contract_type: ContractKind::Env,
        key: "STRIPE_WEBHOOK_SECRET".to_string(),
        role: ContractRole::Consumer as u8,
        seq_order: None,
        line: 2,
        pkg_id: pkg_auth,
        nid: Some(n_jwt),
        confidence: 95,
        flags: 0,
        source_tag: Some("env::var".to_string()),
        meta_json: None,
    })
    .unwrap();

    // Build immutable `graph.1.cg` + `current.manifest`
    let snap_input = SnapshotBuildInput {
        epoch: 7,
        nonce: 99,
        repo_fingerprint: [0xAB; 32],
        base_commit_oid: [0x11; 20],
        pkg_count: 4,
        files: snap_files,
        nodes: snap_nodes,
        edges: snap_edges,
        contracts: vec![ContractPostingInput {
            contract_key: "POST /v1/login".to_string(),
            nid: n_route_login,
        }],
        is_portable: false,
    };
    CgSnapshotBuilder::write_atomic(&snap_input, &snap_dir.join("graph.7.cg")).unwrap();
    let manifest = CurrentManifest {
        version_envelope: VersionEnvelope::current(),
        repo_fingerprint: "ab".repeat(32),
        base_commit_oid: "11".repeat(20),
        epoch: 7,
        nonce: 99,
        delta_seq: 0,
        db_wal_gen: 1,
    };
    manifest
        .write_atomic(&pano_dir.join(CURRENT_MANIFEST_FILE))
        .unwrap();

    TestFixture { dir, nids }
}

fn write_file(root: &Path, rel: &str, content: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(full, content).unwrap();
}

// ============================================================================
// 1. Selector Algebra Tests (All 14 Predicates + Operators + Span Diagnostics)
// ============================================================================

#[test]
fn selector_parses_all_14_predicates_and_precedence() {
    let cases = [
        "sym:AuthService",
        "pkg:auth",
        "pkg:",
        "file:packages/auth/**",
        "kind:fn,method,route",
        "diff:",
        "diff:main..HEAD",
        "dead:",
        "dead:exported",
        "orphans:",
        "orphans:all",
        "contract:http,sql,drift",
        "test:",
        "test:*_test.rs",
        "observed:",
        "observed:coverage",
        "cycles:",
        "impl:PaymentGateway",
        "lit:\"RATE_LIMIT_EXCEEDED\"",
        "gen:",
        "billing-core",
        "std::io::Error",
        "(AuthService.login ~> issueJwt) & ~test:",
        "diff:main..HEAD <-2 & test:",
        "pkg:auth | pkg:api - test:",
        "pkg:auth + pkg:api \\ test:",
        "AuthService <->* and not gen:",
    ];
    for c in cases {
        parse_selector(c).unwrap_or_else(|e| panic!("failed to parse `{c}`:\n{e}"));
    }

    // Precedence check: `a | b & c` => `a | (b & c)`
    let ast = parse_selector("a | b & c").unwrap();
    assert!(matches!(
        ast,
        SelectorExpr::Or { rhs, .. } if matches!(*rhs, SelectorExpr::And { .. })
    ));

    // Precedence check: `a <-2 ~> b` => `(a <-2) ~> b`
    let flow_ast = parse_selector("a <-2 ~> b").unwrap();
    assert!(matches!(
        flow_ast,
        SelectorExpr::Flow { from, .. }
            if matches!(*from, SelectorExpr::Traverse { dir: TraversalDir::Callers, depth: 2, .. })
    ));

    // Shell-safe CLI modifiers match symbolic AST
    let base = parse_selector("diff:main..HEAD").unwrap();
    let cli_ast = base
        .apply_cli_modifiers(Some(2), None, None, None, &["test:".to_string()])
        .unwrap();
    let sym_ast = parse_selector("diff:main..HEAD <-2 & test:").unwrap();
    assert_eq!(cli_ast, sym_ast);
}

#[test]
fn selector_reports_rustc_style_span_errors() {
    // E101 unknown predicate with Levenshtein suggestion
    let e101 = parse_selector("contrct:http & orphans:").unwrap_err();
    assert_eq!(e101.code, "E101");
    assert!(e101.message.contains("contract:"));
    let formatted = e101.format_rustc();
    assert!(formatted.contains("error[E101]"));
    assert!(formatted.contains("^^^^^^^^"));

    // E104 depth > 10
    let e104 = parse_selector("AuthService <-99").unwrap_err();
    assert_eq!(e104.code, "E104");
    assert!(e104.span.0 < e104.span.1);

    // E105 unclosed paren & unclosed quote
    assert_eq!(parse_selector("(pkg:auth & test:").unwrap_err().code, "E105");
    assert_eq!(parse_selector("lit:\"unterminated").unwrap_err().code, "E105");

    // E102 missing required arg
    assert_eq!(parse_selector("sym:").unwrap_err().code, "E102");

    // E107 shell-consumed redirection hint
    assert_eq!(parse_selector("<-2").unwrap_err().code, "E107");
    assert_eq!(parse_selector("AuthService > 2").unwrap_err().code, "E107");
}

// ============================================================================
// 2. Hybrid Ranking, PascalCase Overload Disambiguation, Literals & Test Penalty
// ============================================================================

#[test]
fn hybrid_find_disambiguates_pascal_case_overloads_literals_and_test_penalty() {
    let fx = build_rich_d1_fixture();
    let engine = QueryEngine::open(fx.root()).unwrap();

    // PascalCase overload bias: `DataRequest task` -> `DataRequest.task` #1 above `Request.task`!
    let res = engine.find("DataRequest task", &FindOptions::default()).unwrap();
    assert!(!res.matches.is_empty());
    assert_eq!(
        res.matches[0].detail.qualified_name, "DataRequest.task",
        "expected DataRequest.task #1, got: {:?}",
        res.matches.iter().map(|m| (&m.detail.qualified_name, m.score)).collect::<Vec<_>>()
    );

    // Error literal & env key lookup via `lit:` (`file_content_fts` + `contracts`)
    let err_lit = engine
        .find("lit:\"RATE_LIMIT_EXCEEDED\"", &FindOptions::default())
        .unwrap();
    assert!(!err_lit.literal_hits.is_empty());
    assert!(err_lit
        .literal_hits
        .iter()
        .any(|h| h.file_path.ends_with("service.rs")));

    let env_lit = engine
        .find("lit:\"STRIPE_WEBHOOK_SECRET\"", &FindOptions::default())
        .unwrap();
    assert!(!env_lit.literal_hits.is_empty());

    // Test-isolation penalty: prod `verify_password` ranks strictly above `test_verify_password`
    let prod_q = engine.find("verify_password", &FindOptions::default()).unwrap();
    assert!(!prod_q.matches.is_empty());
    assert!(!prod_q.matches[0].detail.is_test);
    assert_eq!(prod_q.matches[0].detail.name, "verify_password");

    // Explicit `test:` selector returns test symbols
    let test_eval = engine
        .eval_selector(&parse_selector("test: & pkg:auth").unwrap())
        .unwrap();
    assert!(test_eval.node_ids.contains(&fx.nids["test_login_flow"]));
    assert!(!test_eval.node_ids.contains(&fx.nids["login"]));
}

// ============================================================================
// 3. Guarded Flow, Dynamic Boundaries (`<=25 ms`), Blast, Map Cycles, Contracts
// ============================================================================

#[test]
fn guarded_flow_dynamic_boundaries_blast_map_cycles_and_contracts() {
    let fx = build_rich_d1_fixture();
    let engine = QueryEngine::open(fx.root()).unwrap();

    // Guarded flow: AuthService.login ~> issueJwt
    let flow = engine
        .flow("AuthService.login", "issueJwt", &FlowOptions::default())
        .unwrap();
    assert!(!flow.paths.is_empty(), "expected flow path from login to issueJwt");
    let first = &flow.paths[0];
    assert_eq!(first.nodes.len(), 3); // login -> verify_password -> issue_jwt
    assert!(first.hops.iter().any(|h| {
        h.via.as_deref() == Some("callback") && h.when_guard.as_deref() == Some("mfaEnabled")
    }));

    // Dynamic boundary slicing (`<=25 ms`): PaymentGateway -> StripeGateway
    let boundaries = engine.demand_slice_boundaries(&[fx.nids["login"]], Duration::from_millis(25));
    assert!(!boundaries.is_empty());
    assert!(boundaries[0].elapsed_us <= 25_000);
    let gw_bounds = engine.demand_slice_boundaries(&[fx.nids["PaymentGateway"]], Duration::from_millis(25));
    assert!(!gw_bounds.is_empty());
    assert!(gw_bounds[0]
        .candidates
        .iter()
        .any(|c| c.name == "StripeGateway"));

    // Type hierarchy (`implementations`)
    let impls = engine.implementations("PaymentGateway").unwrap();
    assert_eq!(impls.implementation_count, 1);
    assert_eq!(impls.subtypes[0].name, "StripeGateway");

    // Blast radius on `login`: direct callers (`main`, `post_login_route`), transitive (`call_login_client`), tests (`test_login_flow`)
    let blast = engine.blast("AuthService.login", 2).unwrap();
    assert!(blast.direct_callers.iter().any(|c| c.name == "main"));
    assert!(blast.direct_callers.iter().any(|c| c.name == "post_login_route"));
    assert!(blast.transitive_callers.iter().any(|c| c.name == "call_login_client"));
    assert!(blast
        .affected_tests
        .iter()
        .any(|t| t.test_name.contains("test_login_flow")));

    // Blast on `post_login_route` surfaces cross-tier HTTP contract consumer!
    let route_blast = engine.blast("post_login_route", 2).unwrap();
    assert!(route_blast
        .contract_consumers
        .iter()
        .any(|c| c.key == "POST /v1/login" && c.consumer_name.as_deref() == Some("api::call_login_client")));

    // Map & Tarjan SCC circular import detector (`cycles:`)
    let map = engine.map(None).unwrap();
    assert_eq!(map.cycles.len(), 1, "expected exactly 1 3-file import cycle");
    assert_eq!(
        map.cycles[0].files,
        vec![
            "packages/core/src/cycle_a.rs",
            "packages/core/src/cycle_b.rs",
            "packages/core/src/cycle_c.rs",
        ]
    );
    let cyc_eval = engine.eval_selector(&parse_selector("cycles:").unwrap()).unwrap();
    assert_eq!(cyc_eval.file_ids.len(), 3);

    // Persisted contracts (zero disk scans): matched HTTP, orphan HTTP, drifted SQL migration, undef Env
    let all_c = engine.contracts(&ContractQuery::default()).unwrap();
    assert_eq!(all_c.matched_count, 1);
    assert_eq!(all_c.orphan_count, 1);
    assert_eq!(all_c.drift_count, 1);
    assert_eq!(all_c.undef_count, 1);

    let drift_c = engine
        .contracts(&ContractQuery {
            statuses: vec![ContractStatus::Drift],
            ..ContractQuery::default()
        })
        .unwrap();
    assert_eq!(drift_c.groups.len(), 1);
    assert_eq!(drift_c.groups[0].key, "users");
    assert!(drift_c.groups[0].drift_reason.is_some());
}

// ============================================================================
// 4. 4-Tier Body-First Knapsack, Callsite Slicing, Formats & `@seen` Dedup
// ============================================================================

#[test]
fn knapsack_enforces_budget_body_first_slicing_formats_and_seen_dedup() {
    let fx = build_rich_d1_fixture();
    let engine = QueryEngine::open(fx.root()).unwrap();

    // Query huge >200-line function + flow spine (rank #1 stays whole up to 200 lines)
    let find_huge = engine
        .find("huge_pipeline issueJwt", &FindOptions::default())
        .unwrap();
    let mut sess = SeenSession::new(engine.snapshot_epoch());

    // Tree format (default 22K budget)
    let out1 = pack_find_result(&engine, &find_huge, &KnapsackOptions::default(), Some(&mut sess));
    assert!(out1.total_chars <= 22_000);
    assert!(out1.bodies_included >= 1, "primary target body must always be included");
    assert!(out1.bodies_sliced >= 1, "huge >200-line function must be callsite-sliced");
    assert!(out1.text.contains("PATHS: @1="));
    assert!(out1.text.contains("FLOW:"));
    assert!(out1.text.contains("SRC:"));
    assert!(out1.text.contains("CALLSITE_TARGET"), "callsite hunk must preserve matched callsite");
    assert!(out1.text.contains("omitted — pano find"));

    // Second call with same epoch compresses already-transmitted bodies into `@seen`!
    let out2 = pack_find_result(&engine, &find_huge, &KnapsackOptions::default(), Some(&mut sess));
    assert!(out2.bodies_seen_deduped >= 1);
    assert!(out2.text.contains("@seen"));
    assert!(out2.total_chars < out1.total_chars);

    // Tight budget (2,000 chars) STILL obeys `<= max_chars` and preserves primary target body!
    let tight_opts = KnapsackOptions {
        max_chars: 2_000,
        ..KnapsackOptions::default()
    };
    let out_tight = pack_find_result(&engine, &find_huge, &tight_opts, None);
    assert!(out_tight.total_chars <= 2_000);
    assert!(out_tight.bodies_included >= 1);

    // Raw Markdown format (no `@1=` legend, fenced code blocks)
    let raw_opts = KnapsackOptions {
        format: WireFormat::Raw,
        ..KnapsackOptions::default()
    };
    let out_raw = pack_find_result(&engine, &find_huge, &raw_opts, None);
    assert!(!out_raw.text.contains("PATHS: @1="));
    assert!(out_raw.text.contains("```"));

    // TTY format emits OSC-8 hyperlinks and ANSI color escapes
    let tty_opts = KnapsackOptions {
        format: WireFormat::Tty,
        tty: TtyStyle {
            color: true,
            osc8: true,
        },
        ..KnapsackOptions::default()
    };
    let out_tty = pack_find_result(&engine, &find_huge, &tty_opts, None);
    assert!(out_tty.text.contains("\x1b]8;;file://"));
    assert!(out_tty.text.contains("\x1b["));
}

// ============================================================================
// 5. 18-Bucket Honest `dead_code` + Standalone `unreachable_files` (`orphans:`)
// ============================================================================

#[test]
fn hygiene_18_bucket_dead_code_and_unreachable_orphan_files() {
    let fx = build_rich_d1_fixture();
    let engine = QueryEngine::open(fx.root()).unwrap();

    // 18-bucket dead_code in default Private mode
    let dead_priv = analyze_dead_code(&engine, DeadMode::Private);
    assert_eq!(ExclusionBucket::COUNT, 18);
    assert_eq!(dead_priv.exclusions.len(), 18);

    let dead_names: Vec<&str> = dead_priv
        .dead_symbols
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    assert!(dead_names.contains(&"dead_private_helper"));
    assert!(dead_names.contains(&"completely_isolated_fn"));
    // Honest exclusions: exported, main, route, tests, FFI, constructors, generated are NOT claimed dead!
    assert!(!dead_names.contains(&"unused_exported_api"));
    assert!(!dead_names.contains(&"main"));
    assert!(!dead_names.contains(&"post_login_route"));
    assert!(!dead_names.contains(&"test_login_flow"));
    assert!(!dead_names.contains(&"ffi_export_hook"));
    assert!(!dead_names.contains(&"new"));
    assert!(!dead_names.contains(&"generated_stub"));

    assert!(dead_priv.exclusions[&ExclusionBucket::ExportedPublicApi] >= 1);
    assert!(dead_priv.exclusions[&ExclusionBucket::Tests] >= 2);
    assert!(dead_priv.exclusions[&ExclusionBucket::FfiAndExternBindings] >= 1);
    assert!(dead_priv.exclusions[&ExclusionBucket::ConstructorsAndDestructors] >= 1);
    assert!(dead_priv.exclusions[&ExclusionBucket::GeneratedAndVendored] >= 1);

    // `dead:exported` surfaces unused exported APIs
    let dead_exp = analyze_dead_code(&engine, DeadMode::Exported);
    assert!(dead_exp
        .dead_symbols
        .iter()
        .any(|s| s.name == "unused_exported_api"));

    // Standalone unreachable files (`orphans:`)
    let orphans = find_unreachable_files(&engine, OrphanMode::Src);
    let orphan_paths: Vec<&str> = orphans.orphans.iter().map(|o| o.path.as_str()).collect();
    assert!(orphan_paths.contains(&"packages/core/src/orphan_dead.rs"));
    assert!(!orphan_paths.contains(&"packages/auth/src/service.rs"));
    assert!(!orphan_paths.contains(&"packages/auth/src/tokens.rs"));
    assert!(!orphan_paths.contains(&"packages/auth/tests/auth_test.rs"));
    assert!(!orphan_paths.contains(&"packages/core/src/generated/proto.pb.rs"));
}

// ============================================================================
// 6. `<10 ms` Pre-Edit Virtual Blast Simulator (All 5 VirtualEdit Variants)
// ============================================================================

#[test]
fn simulate_all_five_virtual_edits_under_10ms_without_disk_writes() {
    let fx = build_rich_d1_fixture();
    let engine = QueryEngine::open(fx.root()).unwrap();

    // 1. Rename with collision + broken callers
    let r_rename = simulate_edit(
        &engine,
        VirtualEdit::Rename {
            symbol: "AuthService.login".to_string(),
            new_name: "verify_password".to_string(),
        },
    )
    .unwrap();
    assert!(r_rename.is_breaking);
    assert!(r_rename.elapsed_us < 10_000, "took {}us", r_rename.elapsed_us);
    assert!(!r_rename.broken_callers.is_empty());
    assert_eq!(r_rename.name_collisions.len(), 1);

    // 2. Remove breaks callers + tests
    let r_remove = simulate_edit(
        &engine,
        VirtualEdit::Remove {
            symbol: "issueJwt".to_string(),
        },
    )
    .unwrap();
    assert!(r_remove.is_breaking);
    assert!(r_remove.elapsed_us < 10_000);
    assert!(r_remove
        .broken_callers
        .iter()
        .any(|c| c.name == "refresh_session"));

    // 3. ChangeSig arity mismatch breaks callers
    let r_sig = simulate_edit(
        &engine,
        VirtualEdit::ChangeSig {
            symbol: "issueJwt".to_string(),
            new_sig: "pub fn issue_jwt(user: &str, ttl_secs: u64) -> String".to_string(),
        },
    )
    .unwrap();
    assert!(r_sig.is_breaking);
    assert!(r_sig.elapsed_us < 10_000);
    assert!(r_sig
        .broken_callers
        .iter()
        .any(|c| c.severity == BreakSeverity::Breaking && c.reason.contains("arity change")));

    // 4. DropColumn detects SQL consumer drift
    let r_col = simulate_edit(
        &engine,
        VirtualEdit::DropColumn {
            table: "users".to_string(),
            column: "legacy_token".to_string(),
        },
    )
    .unwrap();
    assert!(r_col.is_breaking);
    assert!(r_col.elapsed_us < 10_000);
    assert!(r_col
        .drifted_contracts
        .iter()
        .any(|d| d.consumer_file == "packages/api/src/routes.rs"));
    // One site is one entry, never a broken caller and a drifted contract.
    assert!(r_col.broken_callers.is_empty());

    // 5. ChangeRoute detects HTTP client consumer drift
    let r_route = simulate_edit(
        &engine,
        VirtualEdit::ChangeRoute {
            old_route: "POST /v1/login".to_string(),
            new_route: "POST /v2/auth/login".to_string(),
        },
    )
    .unwrap();
    assert!(r_route.is_breaking);
    assert!(r_route.elapsed_us < 10_000);
    assert!(r_route
        .drifted_contracts
        .iter()
        .any(|d| d.consumer_symbol.as_deref() == Some("api::call_login_client")));
}

// ============================================================================
// 7. Passive Runtime/Test Coverage Importer (V8, Go, coverage.py, LCOV) + TIA
// ============================================================================

#[test]
fn passive_coverage_ingestion_all_formats_and_tia() {
    let fx = build_rich_d1_fixture();
    let engine = QueryEngine::open(fx.root()).unwrap();
    let rw_db = open_db_rw(&fx.db_path()).unwrap();

    // 1. NODE_V8_COVERAGE JSON
    let v8_json = r#"{
        "result": [{
            "scriptId": "1",
            "url": "file:///packages/auth/src/tokens.rs",
            "functions": [{
                "functionName": "issue_jwt",
                "ranges": [{ "startOffset": 0, "endOffset": 80, "count": 5 }]
            }]
        }]
    }"#;
    assert_eq!(detect_coverage_format(v8_json).unwrap(), CoverageFormat::NodeV8);
    let rep_v8 = import_coverage_into_db(
        &rw_db,
        &engine,
        v8_json,
        CoverageFormat::Auto,
        Some("test_login_flow"),
    )
    .unwrap();
    assert_eq!(rep_v8.edges_written, 1);

    // 2. Go -coverprofile
    let go_cov = "mode: count\n\
                  github.com/org/repo/packages/auth/src/tokens.rs:5.1,5.60 1 3\n";
    assert_eq!(
        detect_coverage_format(go_cov).unwrap(),
        CoverageFormat::GoCoverProfile
    );
    let rep_go = import_coverage_into_db(
        &rw_db,
        &engine,
        go_cov,
        CoverageFormat::Auto,
        Some("test_verify_password"),
    )
    .unwrap();
    assert_eq!(rep_go.edges_written, 1);

    // 3. coverage.py JSON
    let py_cov = r#"{
        "files": {
            "packages/auth/src/service.rs": {
                "executed_lines": [6, 7, 8]
            }
        }
    }"#;
    assert_eq!(
        detect_coverage_format(py_cov).unwrap(),
        CoverageFormat::CoveragePyJson
    );
    let rep_py = import_coverage_into_db(
        &rw_db,
        &engine,
        py_cov,
        CoverageFormat::Auto,
        Some("test_verify_password"),
    )
    .unwrap();
    assert_eq!(rep_py.edges_written, 1);

    // 4. LCOV
    let lcov = "TN:test_login_flow\n\
                SF:packages/auth/src/huge.rs\n\
                FN:1,huge_pipeline\n\
                FNDA:2,huge_pipeline\n\
                DA:80,2\n\
                end_of_record\n";
    assert_eq!(detect_coverage_format(lcov).unwrap(), CoverageFormat::Lcov);
    let rep_lcov =
        import_coverage_into_db(&rw_db, &engine, lcov, CoverageFormat::Auto, None).unwrap();
    assert_eq!(rep_lcov.edges_written, 1);

    drop(rw_db);

    // Reopen QueryEngine and verify TIA + `observed:` selector + dead_code Bucket 11!
    let engine2 = QueryEngine::open(fx.root()).unwrap();
    let tia = tia_for_symbols(&engine2, &[fx.nids["issue_jwt"]], 1);
    assert!(tia.observed_test_count >= 1);
    assert!(tia.affected_tests.iter().any(|t| {
        t.test_name.contains("test_login_flow")
            && matches!(t.evidence, TestEvidence::Observed | TestEvidence::Both)
    }));

    let obs_eval = engine2
        .eval_selector(&parse_selector("observed:coverage").unwrap())
        .unwrap();
    assert!(obs_eval.node_ids.contains(&fx.nids["issue_jwt"]));
    assert!(obs_eval.node_ids.contains(&fx.nids["huge_pipeline"]));
}

// ============================================================================
// 8. Strict Read-Only `0444`/`0555` Legacy `v18` `.codegraph/codegraph.db` Fallback
// ============================================================================

#[test]
fn legacy_v18_read_only_0444_db_queries_with_zero_writes_and_identical_sha256() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let cg_dir = root.join(".codegraph");
    fs::create_dir_all(&cg_dir).unwrap();
    write_file(
        root,
        "src/app.ts",
        "export function startApp() { return runWorker(); }\n\
         export function runWorker() { return 42; }\n",
    );
    write_file(
        root,
        "src/app.test.ts",
        "test('runs', () => { startApp(); });\n",
    );

    let db_path = cg_dir.join("codegraph.db");
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE schema_versions (version INTEGER PRIMARY KEY, applied_at INTEGER, description TEXT);
             INSERT INTO schema_versions VALUES (18, 1000, 'v18 legacy');
             CREATE TABLE files (
                path TEXT PRIMARY KEY,
                content_hash TEXT,
                language TEXT,
                size INTEGER,
                modified_at INTEGER,
                indexed_at INTEGER
             );
             CREATE TABLE nodes (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                name TEXT NOT NULL,
                qualified_name TEXT NOT NULL,
                file_path TEXT NOT NULL,
                language TEXT NOT NULL,
                start_line INTEGER NOT NULL,
                end_line INTEGER NOT NULL,
                start_column INTEGER DEFAULT 0,
                end_column INTEGER DEFAULT 0,
                docstring TEXT,
                signature TEXT,
                is_exported INTEGER DEFAULT 0,
                is_async INTEGER DEFAULT 0,
                is_static INTEGER DEFAULT 0
             );
             CREATE TABLE edges (
                source TEXT NOT NULL,
                target TEXT NOT NULL,
                kind TEXT NOT NULL,
                line INTEGER DEFAULT 0,
                metadata TEXT
             );
             INSERT INTO files VALUES ('src/app.ts', 'h1', 'typescript', 90, 1000, 1000);
             INSERT INTO files VALUES ('src/app.test.ts', 'h2', 'typescript', 40, 1000, 1000);
             INSERT INTO nodes VALUES ('n1', 'function', 'startApp', 'startApp', 'src/app.ts', 'typescript', 1, 1, 0, 0, NULL, 'function startApp()', 1, 0, 0);
             INSERT INTO nodes VALUES ('n2', 'function', 'runWorker', 'runWorker', 'src/app.ts', 'typescript', 2, 2, 0, 0, NULL, 'function runWorker()', 1, 0, 0);
             INSERT INTO nodes VALUES ('n3', 'function', 'test_runs', 'test_runs', 'src/app.test.ts', 'typescript', 1, 1, 0, 0, NULL, 'function test_runs()', 0, 0, 0);
             INSERT INTO edges VALUES ('n1', 'n2', 'calls', 1, NULL);
             INSERT INTO edges VALUES ('n3', 'n1', 'calls', 1, NULL);",
        )
        .unwrap();
    }

    let sha_before = sha256_file(&db_path);

    // Lock DB file to 0444 and `.codegraph/` directory to 0555!
    fs::set_permissions(&db_path, fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(&cg_dir, fs::Permissions::from_mode(0o555)).unwrap();

    let engine = QueryEngine::open(root).expect("must open 0444 legacy v18 RO");
    assert!(engine.is_legacy_v18());
    assert!(engine.is_read_only());
    assert_eq!(engine.legacy_schema_version(), Some(18));

    // Verify find, flow, blast, map, hygiene, knapsack, and simulate all work over RO legacy v18!
    let found = engine.find("startApp", &FindOptions::default()).unwrap();
    assert_eq!(found.matches.len(), 1);
    assert_eq!(found.matches[0].detail.name, "startApp");

    let flow = engine
        .flow("startApp", "runWorker", &FlowOptions::default())
        .unwrap();
    assert_eq!(flow.paths.len(), 1);

    let blast = engine.blast("runWorker", 2).unwrap();
    assert!(blast.direct_callers.iter().any(|c| c.name == "startApp"));
    assert!(blast
        .affected_tests
        .iter()
        .any(|t| t.test_name == "test_runs"));

    let map = engine.map(None).unwrap();
    assert_eq!(map.files.len(), 2);

    let packed = pack_find_result(&engine, &found, &KnapsackOptions::default(), None);
    assert!(packed.text.contains("startApp"));
    assert!(packed.bodies_included >= 1);

    let sim = simulate_edit(
        &engine,
        VirtualEdit::Remove {
            symbol: "runWorker".to_string(),
        },
    )
    .unwrap();
    assert!(sim.is_breaking);
    assert!(sim.elapsed_us < 10_000);

    // Restore permissions for TempDir cleanup AFTER verifying SHA-256 & zero sidecar files!
    assert!(!cg_dir.join("codegraph.db-wal").exists());
    assert!(!cg_dir.join("codegraph.db-shm").exists());
    let sha_after = sha256_file(&db_path);
    assert_eq!(sha_before, sha_after, "legacy v18 DB SHA-256 must be unchanged");

    fs::set_permissions(&cg_dir, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&db_path, fs::Permissions::from_mode(0o644)).unwrap();
}

fn sha256_file(path: &Path) -> [u8; 32] {
    let bytes = fs::read(path).unwrap();
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

// ============================================================================
// 9. End-to-End Evaluation of All Remaining Selector Predicates & Operators
// ============================================================================

#[test]
fn selector_evaluator_executes_all_14_predicates_and_set_operators() {
    let fx = build_rich_d1_fixture();
    let engine = QueryEngine::open(fx.root()).unwrap();

    // `kind:route`
    let routes = engine
        .eval_selector(&parse_selector("kind:route").unwrap())
        .unwrap();
    assert_eq!(routes.node_ids, vec![fx.nids["post_login_route"]]);

    // `file:packages/auth/src/tokens.rs`
    let file_nodes = engine
        .eval_selector(&parse_selector("file:packages/auth/src/tokens.rs").unwrap())
        .unwrap();
    assert!(file_nodes.node_ids.contains(&fx.nids["issue_jwt"]));
    assert!(file_nodes.node_ids.contains(&fx.nids["refresh_session"]));

    // `gen:` and `~gen:`
    let gen_nodes = engine
        .eval_selector(&parse_selector("gen:").unwrap())
        .unwrap();
    assert_eq!(gen_nodes.node_ids, vec![fx.nids["generated_stub"]]);
    let non_gen = engine
        .eval_selector(&parse_selector("pkg:core & ~gen:").unwrap())
        .unwrap();
    assert!(!non_gen.node_ids.contains(&fx.nids["generated_stub"]));
    assert!(non_gen.node_ids.contains(&fx.nids["ca"]));

    // Set difference (` - ` and `\`) + union (`|` and `+`)
    let diff_set = engine
        .eval_selector(&parse_selector("(pkg:auth | pkg:api) - test:").unwrap())
        .unwrap();
    assert!(diff_set.node_ids.contains(&fx.nids["login"]));
    assert!(diff_set.node_ids.contains(&fx.nids["post_login_route"]));
    assert!(!diff_set.node_ids.contains(&fx.nids["test_login_flow"]));

    // Traversal operators: `<-1`, `->1`, `<->1`, `~>`
    let callers = engine
        .eval_selector(&parse_selector("sym:issue_jwt <-1").unwrap())
        .unwrap();
    assert!(callers.node_ids.contains(&fx.nids["verify_password"]));
    assert!(callers.node_ids.contains(&fx.nids["refresh_session"]));

    let callees = engine
        .eval_selector(&parse_selector("sym:login ->1").unwrap())
        .unwrap();
    assert!(callees.node_ids.contains(&fx.nids["verify_password"]));

    let flow_eval = engine
        .eval_selector(&parse_selector("AuthService.login ~> issueJwt").unwrap())
        .unwrap();
    assert_eq!(flow_eval.flows.len(), 1);
    assert!(flow_eval.node_ids.contains(&fx.nids["verify_password"]));

    // `impl:PaymentGateway`
    let impl_eval = engine
        .eval_selector(&parse_selector("impl:PaymentGateway").unwrap())
        .unwrap();
    assert_eq!(impl_eval.node_ids, vec![fx.nids["StripeGateway"]]);

    // `dead:`, `orphans:`, `contract:http,drift`, `diff:` (W201 empty working tree warning)
    let dead_eval = engine
        .eval_selector(&parse_selector("dead:").unwrap())
        .unwrap();
    assert!(dead_eval.dead_code.is_some());
    assert!(dead_eval.node_ids.contains(&fx.nids["dead_private_helper"]));

    let orphan_eval = engine
        .eval_selector(&parse_selector("orphans:").unwrap())
        .unwrap();
    assert!(orphan_eval.orphans.is_some());
    assert!(orphan_eval.node_ids.contains(&fx.nids["completely_isolated_fn"]));

    let contract_eval = engine
        .eval_selector(&parse_selector("contract:sql,drift").unwrap())
        .unwrap();
    assert!(contract_eval.contracts.as_ref().is_some_and(|r| r.drift_count == 1));

    let diff_empty = engine
        .eval_selector(&parse_selector("diff:").unwrap())
        .unwrap();
    assert!(diff_empty.warnings.iter().any(|w| w.contains("W201")));
}

// ============================================================================
// Benchmark Gap Regression Tests (P0-1, P0-2, P1-2b, P1-3a, Knapsack, P2-1)
// ============================================================================

#[test]
fn p0_1_lenient_nl_punctuation_fallback_and_strict_selector_mode() {
    // NL queries with `?`, `()`, `:`, `,`, `'s`, `/api/...` must never abort with E101-E107.
    let e1 = parse_selector_lenient("How does FastAPI resolve Depends()?").unwrap();
    assert_eq!(
        e1.as_bare_symbol_bag(),
        Some(vec!["FastAPI", "resolve", "Depends"])
    );

    let e2 = parse_selector_lenient("notification bell component: unread count").unwrap();
    assert_eq!(
        e2.as_bare_symbol_bag(),
        Some(vec!["notification", "bell", "component", "unread", "count"])
    );

    let e3 = parse_selector_lenient("How does Flask's url_for() handle /api/v1/users, Router.GET?").unwrap();
    assert_eq!(
        e3.as_bare_symbol_bag(),
        Some(vec!["Flask", "url_for", "handle", "/api/v1/users", "Router.GET"])
    );

    let e4 = parse_selector_lenient("watch.go runWatch xcheck.go").unwrap();
    assert_eq!(
        e4.as_bare_symbol_bag(),
        Some(vec!["watch.go", "runWatch", "xcheck.go"])
    );

    // Explicit Selector Algebra still parses into structured ASTs under lenient mode!
    let sel_flow = parse_selector_lenient("AuthService.login ~> issueJwt").unwrap();
    assert!(matches!(sel_flow, SelectorExpr::Flow { .. }));
    let sel_lit = parse_selector_lenient("lit:\"RATE_LIMIT_EXCEEDED\"").unwrap();
    assert!(sel_lit.as_bare_symbol_bag().is_none());
    let sel_trav = parse_selector_lenient("processOrder ->1").unwrap();
    assert!(matches!(sel_trav, SelectorExpr::Traverse { .. }));
    let sel_bool = parse_selector_lenient("pkg:auth & ~test:").unwrap();
    assert!(sel_bool.as_bare_symbol_bag().is_none());

    // End-to-end `QueryEngine::find` succeeds on NL questions by default and rejects under strict.
    let fx = build_rich_d1_fixture();
    let engine = QueryEngine::open(fx.dir.path()).unwrap();

    let nl_res = engine
        .find("How does AuthService.login() call verify_password?", &FindOptions::default())
        .expect("lenient default find must not fail on NL punctuation");
    assert!(
        nl_res
            .matches
            .iter()
            .any(|m| m.detail.name == "verify_password" || m.detail.name == "login"),
        "expected verify_password/login in NL query results, got: {:?}",
        nl_res.matches.iter().map(|m| &m.detail.name).collect::<Vec<_>>()
    );

    let strict_err = engine
        .find(
            "How does FastAPI resolve Depends()?",
            &FindOptions {
                strict_selector: true,
                ..FindOptions::default()
            },
        )
        .unwrap_err();
    assert!(
        strict_err.to_string().contains("E106"),
        "strict_selector must preserve E106 diagnostic, got: {strict_err}"
    );
}

#[test]
fn p0_2_p1_2b_p1_3a_weighted_or_cross_case_filename_boost_ranking_and_4sym_src() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let pano = root.join(".panograph");
    let snaps = pano.join("snapshots");
    fs::create_dir_all(&snaps).unwrap();

    // Write realistic source files on disk so knapsack emits verbatim `SRC:` bodies.
    let files_disk = [
        (
            "internal/watch/watch.go",
            "package watch\n\nfunc runWatch(dir string) error {\n\treturn watchLoop(dir)\n}\n\nfunc watchLoop(dir string) error {\n\treturn nil\n}\n",
        ),
        (
            "internal/types/session.go",
            "package types\n\ntype Session struct {\n\tDurationSeconds int64 `json:\"duration_seconds\"`\n\tIsBot bool `json:\"is_bot\"`\n\tExpiresAt int64 `json:\"expires_at\"`\n}\n",
        ),
        (
            "fastapi/applications.py",
            "class FastAPI:\n    def __init__(self):\n        self.routes = []\n",
        ),
        (
            "docs_src/first_steps/tutorial001.py",
            "from fastapi import FastAPI\napp = FastAPI()\n",
        ),
        (
            "examples/quickstart.py",
            "from fastapi import FastAPI\ndemo = FastAPI()\n",
        ),
        (
            "tests/test_fastapi.py",
            "class FastAPI:\n    pass\n",
        ),
        (
            "src/pipeline/stages.ts",
            "export function alphaHandler() { return 'alpha'; }\nexport function betaRouter() { return 'beta'; }\nexport function gammaStore() { return 'gamma'; }\nexport function deltaMetrics() { return 'delta'; }\n",
        ),
    ];
    for (rel, body) in files_disk {
        let abs = root.join(rel);
        fs::create_dir_all(abs.parent().unwrap()).unwrap();
        fs::write(&abs, body).unwrap();
    }

    let db = open_db_rw(&pano.join("panograph.db")).unwrap();
    db.conn()
        .execute(
            "INSERT OR REPLACE INTO packages (pkg_id, name, root_path, ecosystem, manifest_rel, flags)
             VALUES (0, 'root', '', 'multi', '', 0)",
            [],
        )
        .unwrap();

    let file_rows = [
        (1u32, "internal/watch/watch.go", 4u8, 0u32),
        (2, "internal/types/session.go", 4, 0),
        (3, "fastapi/applications.py", 2, 0),
        (4, "docs_src/first_steps/tutorial001.py", 2, 0),
        (5, "examples/quickstart.py", 2, 0),
        (6, "tests/test_fastapi.py", 2, 2),
        (7, "src/pipeline/stages.ts", 1, 0),
    ];
    for (fid, path, lang, flags) in file_rows {
        db.conn()
            .execute(
                "INSERT INTO files (file_id, path, pkg_id, content_hash, language, size, modified_at, indexed_at, node_count, flags)
                 VALUES (?1, ?2, 0, X'01020304', ?3, 100, 1, 1, 1, ?4)",
                rusqlite::params![fid, path, lang, flags],
            )
            .unwrap();
    }

    let nodes = vec![
        NodeRecord {
            nid: NodeId(1),
            file_id: FileId(1),
            pkg_id: PackageId::ROOT,
            kind: NodeKind::Function,
            lang: 4,
            flags: NODE_FLAG_EXPORTED,
            arity: 1,
            start_line: 3,
            end_line: 5,
            name: "runWatch".into(),
            qualified_name: "watch.runWatch".into(),
        },
        NodeRecord {
            nid: NodeId(2),
            file_id: FileId(1),
            pkg_id: PackageId::ROOT,
            kind: NodeKind::Function,
            lang: 4,
            flags: 0,
            arity: 1,
            start_line: 7,
            end_line: 9,
            name: "watchLoop".into(),
            qualified_name: "watch.watchLoop".into(),
        },
        NodeRecord {
            nid: NodeId(3),
            file_id: FileId(2),
            pkg_id: PackageId::ROOT,
            kind: NodeKind::Field,
            lang: 4,
            flags: NODE_FLAG_EXPORTED,
            arity: 0,
            start_line: 4,
            end_line: 4,
            name: "DurationSeconds".into(),
            qualified_name: "Session.DurationSeconds".into(),
        },
        NodeRecord {
            nid: NodeId(4),
            file_id: FileId(2),
            pkg_id: PackageId::ROOT,
            kind: NodeKind::Field,
            lang: 4,
            flags: NODE_FLAG_EXPORTED,
            arity: 0,
            start_line: 5,
            end_line: 5,
            name: "IsBot".into(),
            qualified_name: "Session.IsBot".into(),
        },
        NodeRecord {
            nid: NodeId(5),
            file_id: FileId(2),
            pkg_id: PackageId::ROOT,
            kind: NodeKind::Field,
            lang: 4,
            flags: NODE_FLAG_EXPORTED,
            arity: 0,
            start_line: 6,
            end_line: 6,
            name: "ExpiresAt".into(),
            qualified_name: "Session.ExpiresAt".into(),
        },
        NodeRecord {
            nid: NodeId(6),
            file_id: FileId(3),
            pkg_id: PackageId::ROOT,
            kind: NodeKind::Class,
            lang: 2,
            flags: NODE_FLAG_EXPORTED,
            arity: 0,
            start_line: 1,
            end_line: 3,
            name: "FastAPI".into(),
            qualified_name: "fastapi.applications.FastAPI".into(),
        },
        NodeRecord {
            nid: NodeId(7),
            file_id: FileId(4),
            pkg_id: PackageId::ROOT,
            kind: NodeKind::Import,
            lang: 2,
            flags: 0,
            arity: 0,
            start_line: 1,
            end_line: 1,
            name: "FastAPI".into(),
            qualified_name: "docs_src.tutorial001.FastAPI".into(),
        },
        NodeRecord {
            nid: NodeId(8),
            file_id: FileId(5),
            pkg_id: PackageId::ROOT,
            kind: NodeKind::Import,
            lang: 2,
            flags: 0,
            arity: 0,
            start_line: 1,
            end_line: 1,
            name: "FastAPI".into(),
            qualified_name: "examples.quickstart.FastAPI".into(),
        },
        NodeRecord {
            nid: NodeId(9),
            file_id: FileId(6),
            pkg_id: PackageId::ROOT,
            kind: NodeKind::Class,
            lang: 2,
            flags: NODE_FLAG_TEST,
            arity: 0,
            start_line: 1,
            end_line: 2,
            name: "FastAPI".into(),
            qualified_name: "tests.FastAPI".into(),
        },
        NodeRecord {
            nid: NodeId(10),
            file_id: FileId(7),
            pkg_id: PackageId::ROOT,
            kind: NodeKind::Function,
            lang: 1,
            flags: NODE_FLAG_EXPORTED,
            arity: 0,
            start_line: 1,
            end_line: 1,
            name: "alphaHandler".into(),
            qualified_name: "stages.alphaHandler".into(),
        },
        NodeRecord {
            nid: NodeId(11),
            file_id: FileId(7),
            pkg_id: PackageId::ROOT,
            kind: NodeKind::Function,
            lang: 1,
            flags: NODE_FLAG_EXPORTED,
            arity: 0,
            start_line: 2,
            end_line: 2,
            name: "betaRouter".into(),
            qualified_name: "stages.betaRouter".into(),
        },
        NodeRecord {
            nid: NodeId(12),
            file_id: FileId(7),
            pkg_id: PackageId::ROOT,
            kind: NodeKind::Function,
            lang: 1,
            flags: NODE_FLAG_EXPORTED,
            arity: 0,
            start_line: 3,
            end_line: 3,
            name: "gammaStore".into(),
            qualified_name: "stages.gammaStore".into(),
        },
        NodeRecord {
            nid: NodeId(13),
            file_id: FileId(7),
            pkg_id: PackageId::ROOT,
            kind: NodeKind::Function,
            lang: 1,
            flags: NODE_FLAG_EXPORTED,
            arity: 0,
            start_line: 4,
            end_line: 4,
            name: "deltaMetrics".into(),
            qualified_name: "stages.deltaMetrics".into(),
        },
    ];

    for n in &nodes {
        db.conn()
            .execute(
                "INSERT INTO nodes (nid, semantic_hash, file_id, pkg_id, kind, language, flags, arity, name, qualified_name, start_line, end_line)
                 VALUES (?1, zeroblob(16), ?2, 0, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                rusqlite::params![
                    n.nid.raw(),
                    n.file_id.raw(),
                    n.kind as u8,
                    n.lang,
                    n.flags,
                    n.arity,
                    &n.name,
                    &n.qualified_name,
                    n.start_line,
                    n.end_line,
                ],
            )
            .unwrap();
    }

    let snap_input = SnapshotBuildInput {
        epoch: 1,
        nonce: 77,
        repo_fingerprint: [0xCD; 32],
        base_commit_oid: [0x22; 20],
        pkg_count: 1,
        files: file_rows
            .iter()
            .map(|(fid, p, _, _)| (FileId(*fid), (*p).to_string()))
            .collect(),
        nodes,
        edges: Vec::new(),
        contracts: Vec::new(),
        is_portable: false,
    };
    CgSnapshotBuilder::write_atomic(&snap_input, &snaps.join("graph.1.cg")).unwrap();
    CurrentManifest {
        version_envelope: VersionEnvelope::current(),
        repo_fingerprint: "cd".repeat(32),
        base_commit_oid: "22".repeat(20),
        epoch: 1,
        nonce: 77,
        delta_seq: 0,
        db_wal_gen: 1,
    }
    .write_atomic(&pano.join(CURRENT_MANIFEST_FILE))
    .unwrap();

    let engine = QueryEngine::open(root).unwrap();

    // P0-2: weighted OR with unindexed filename token (`xcheck.go`) + real filename (`watch.go`)
    let res_or = engine
        .find("watch.go runWatch xcheck.go", &FindOptions::default())
        .unwrap();
    assert!(
        !res_or.matches.is_empty(),
        "weighted OR must never return 0 matches when 1 filename token is unindexed"
    );
    assert_eq!(res_or.matches[0].detail.name, "runWatch");
    assert!(
        res_or.matches[0]
            .match_reasons
            .iter()
            .any(|r| r.contains("file-boost:watch.go") || r.contains("file-token:watch.go")),
        "expected filename token boost on runWatch, got: {:?}",
        res_or.matches[0].match_reasons
    );

    // P1-2b: cross-case `snake_case <-> CamelCase`
    let r_dur = engine.find("duration_seconds", &FindOptions::default()).unwrap();
    assert_eq!(r_dur.matches[0].detail.name, "DurationSeconds");
    let r_bot = engine.find("is_bot", &FindOptions::default()).unwrap();
    assert_eq!(r_bot.matches[0].detail.name, "IsBot");
    let r_exp = engine.find("expires_at", &FindOptions::default()).unwrap();
    assert_eq!(r_exp.matches[0].detail.name, "ExpiresAt");

    // P1-3a: `class FastAPI` in `fastapi/applications.py` MUST rank strictly #1 over
    // `docs_src/.../import FastAPI`, `examples/.../import FastAPI`, and `tests/.../class FastAPI`!
    let r_fa = engine.find("FastAPI", &FindOptions::default()).unwrap();
    assert_eq!(r_fa.matches[0].detail.file_path, "fastapi/applications.py");
    assert_eq!(r_fa.matches[0].detail.kind, NodeKind::Class);
    assert!(
        r_fa.matches[0].score > r_fa.matches[1].score * 3,
        "core definition score ({}) should decisively beat docs_src/import/test ({})",
        r_fa.matches[0].score,
        r_fa.matches[1].score
    );

    // Knapsack + multi-token coverage: 4-symbol query returns ALL 4 symbols with verbatim `SRC:`!
    let r_four = engine
        .find(
            "alphaHandler betaRouter gammaStore deltaMetrics",
            &FindOptions::default(),
        )
        .unwrap();
    let packed_four = pack_find_result(&engine, &r_four, &KnapsackOptions::default(), None);
    assert!(packed_four.total_chars <= 22_000);
    for expected in ["return 'alpha'", "return 'beta'", "return 'gamma'", "return 'delta'"] {
        assert!(
            packed_four.text.contains(expected),
            "expected verbatim SRC body `{expected}` in packed output:\n{}",
            packed_four.text
        );
    }
}

#[test]
fn p2_1_worktree_overlay_new_symbol_found_and_tombstone_excluded() {
    use pano_storage::manifest::WORKTREE_MANIFEST_FILE;
    use pano_storage::{DeltaGraphBuilder, WorktreeManifest};

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let pano = root.join(".panograph");
    let base_dir = pano.join("base");
    fs::create_dir_all(&base_dir).unwrap();

    // Write both base file and newly added worktree file on disk.
    let old_file = root.join("src/old.ts");
    let new_file = root.join("web/src/lib/server/wt_overlay_new.ts");
    fs::create_dir_all(old_file.parent().unwrap()).unwrap();
    fs::create_dir_all(new_file.parent().unwrap()).unwrap();
    fs::write(&old_file, "export function obsoleteBaseHelper() { return 0; }\n").unwrap();
    fs::write(
        &new_file,
        "export function wtOverlayNewHelper(x: number): number { return x + 1; }\n",
    )
    .unwrap();

    // Base `panograph.db` knows ONLY about `src/old.ts` (simulating read-only main DB!).
    let db = open_db_rw(&pano.join("panograph.db")).unwrap();
    db.conn()
        .execute(
            "INSERT OR REPLACE INTO packages (pkg_id, name, root_path, ecosystem, manifest_rel, flags)
             VALUES (0, 'root', '', 'node', '', 0)",
            [],
        )
        .unwrap();
    db.conn()
        .execute(
            "INSERT INTO files (file_id, path, pkg_id, content_hash, language, size, modified_at, indexed_at, node_count, flags)
             VALUES (1, 'src/old.ts', 0, X'01020304', 1, 50, 1, 1, 1, 0)",
            [],
        )
        .unwrap();
    db.conn()
        .execute(
            "INSERT INTO nodes (nid, semantic_hash, file_id, pkg_id, kind, language, flags, arity, name, qualified_name, start_line, end_line)
             VALUES (10, zeroblob(16), 1, 0, 7, 1, 1, 0, 'obsoleteBaseHelper', 'src/old.ts::obsoleteBaseHelper', 1, 1)",
            [],
        )
        .unwrap();

    let base_snap_input = SnapshotBuildInput {
        epoch: 1,
        nonce: 9001,
        repo_fingerprint: [0xEF; 32],
        base_commit_oid: [0x33; 20],
        pkg_count: 1,
        files: vec![(FileId(1), "src/old.ts".into())],
        nodes: vec![NodeRecord {
            nid: NodeId(10),
            file_id: FileId(1),
            pkg_id: PackageId::ROOT,
            kind: NodeKind::Function,
            lang: 1,
            flags: NODE_FLAG_EXPORTED,
            arity: 0,
            start_line: 1,
            end_line: 1,
            name: "obsoleteBaseHelper".into(),
            qualified_name: "src/old.ts::obsoleteBaseHelper".into(),
        }],
        edges: Vec::new(),
        contracts: Vec::new(),
        is_portable: false,
    };
    CgSnapshotBuilder::write_atomic(&base_snap_input, &base_dir.join("graph.1.cg")).unwrap();

    // Build Bit-31 worktree `overlay.cg`: tombstone base node 10, add brand-new file + symbol.
    let overlay_file_nid = NodeId(0x8000_0001);
    let overlay_fn_nid = NodeId(0x8000_0002);
    let mut ov = DeltaGraphBuilder::new_overlay(1, 9001, 1);
    ov.tombstone(NodeId(10));
    ov.add_node(NodeRecord {
        nid: overlay_file_nid,
        file_id: FileId(99),
        pkg_id: PackageId::ROOT,
        kind: NodeKind::File,
        lang: 1,
        flags: 0,
        arity: 0,
        start_line: 1,
        end_line: 1,
        name: "wt_overlay_new.ts".into(),
        qualified_name: "web/src/lib/server/wt_overlay_new.ts".into(),
    });
    ov.add_node(NodeRecord {
        nid: overlay_fn_nid,
        file_id: FileId(99),
        pkg_id: PackageId::ROOT,
        kind: NodeKind::Function,
        lang: 1,
        flags: NODE_FLAG_EXPORTED,
        arity: 1,
        start_line: 1,
        end_line: 1,
        name: "wtOverlayNewHelper".into(),
        qualified_name: "web/src/lib/server/wt_overlay_new.ts::wtOverlayNewHelper".into(),
    });
    ov.build().write_atomic(&pano.join("overlay.cg")).unwrap();

    WorktreeManifest {
        base_epoch: 1,
        base_nonce: 9001,
        overlay_seq: 1,
        repo_fingerprint: "fp_wt".into(),
        base_commit_oid: "head".into(),
        pinned_base_rel: "base/graph.1.cg".into(),
        pinned_delta_rel: None,
        base_prefix: None,
        base_root: None,
    }
    .write_atomic(&pano.join(WORKTREE_MANIFEST_FILE))
    .unwrap();

    let engine = QueryEngine::open(root).unwrap();
    assert!(engine.is_worktree_overlay());

    // Newly added overlay symbol MUST be found with real file path and verbatim body!
    let found = engine
        .find("wtOverlayNewHelper", &FindOptions::default())
        .unwrap();
    assert_eq!(found.matches.len(), 1);
    assert_eq!(found.matches[0].detail.name, "wtOverlayNewHelper");
    assert_eq!(
        found.matches[0].detail.file_path,
        "web/src/lib/server/wt_overlay_new.ts"
    );
    let packed = pack_find_result(&engine, &found, &KnapsackOptions::default(), None);
    assert!(
        packed.text.contains("return x + 1"),
        "expected verbatim worktree body in SRC:, got:\n{}",
        packed.text
    );

    // Tombstoned base symbol MUST NOT appear!
    let tomb = engine
        .find("obsoleteBaseHelper", &FindOptions::default())
        .unwrap();
    assert!(
        !tomb
            .matches
            .iter()
            .any(|m| m.detail.name == "obsoleteBaseHelper" || m.detail.nid == NodeId(10)),
        "tombstoned base node must be excluded from worktree find, got: {:?}",
        tomb.matches
    );
}

#[test]
fn legacy_v18_lazy_indexed_lookups_file_scope_fts_and_ro_sha256() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let cg_dir = root.join(".codegraph");
    fs::create_dir_all(&cg_dir).unwrap();
    write_file(
        root,
        "pkg/report/model.ts",
        "export class ReportWarning {\n\
           formatViewport(code: string) { return 'VIEWPORT_WARN_' + code; }\n\
         }\n",
    );
    write_file(
        root,
        "pkg/other/helper.ts",
        "export function helperWarn() { return 1; }\n",
    );

    let db_path = cg_dir.join("codegraph.db");
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE schema_versions (version INTEGER PRIMARY KEY, applied_at INTEGER, description TEXT);
             INSERT INTO schema_versions VALUES (18, 1000, 'v18 full indexes');
             CREATE TABLE files (
                path TEXT PRIMARY KEY,
                content_hash TEXT,
                language TEXT,
                size INTEGER,
                modified_at INTEGER,
                indexed_at INTEGER
             );
             CREATE TABLE nodes (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                name TEXT NOT NULL,
                qualified_name TEXT NOT NULL,
                file_path TEXT NOT NULL,
                language TEXT NOT NULL,
                start_line INTEGER NOT NULL,
                end_line INTEGER NOT NULL,
                start_column INTEGER DEFAULT 0,
                end_column INTEGER DEFAULT 0,
                docstring TEXT,
                signature TEXT,
                is_exported INTEGER DEFAULT 0,
                is_async INTEGER DEFAULT 0,
                is_static INTEGER DEFAULT 0
             );
             CREATE INDEX idx_nodes_kind ON nodes(kind, file_path, start_line, id);
             CREATE INDEX idx_nodes_name ON nodes(name);
             CREATE INDEX idx_nodes_qualified_name ON nodes(qualified_name);
             CREATE INDEX idx_nodes_file_line ON nodes(file_path, start_line);
             CREATE INDEX idx_nodes_lower_name ON nodes(lower(name));
             CREATE TABLE edges (
                source TEXT NOT NULL,
                target TEXT NOT NULL,
                kind TEXT NOT NULL,
                line INTEGER DEFAULT 0,
                metadata TEXT
             );
             CREATE INDEX idx_edges_source_kind ON edges(source, kind);
             CREATE INDEX idx_edges_target_kind ON edges(target, kind);
             CREATE VIRTUAL TABLE nodes_fts USING fts5(
                id, name, qualified_name, docstring, signature,
                content='nodes', content_rowid='rowid'
             );
             CREATE TABLE name_segment_vocab (
                segment TEXT NOT NULL,
                name TEXT NOT NULL,
                PRIMARY KEY (segment, name)
             ) WITHOUT ROWID;
             CREATE VIRTUAL TABLE file_content_fts USING fts5(
                file_path UNINDEXED, imports, split_names, body_tokens
             );
             INSERT INTO files VALUES ('pkg/report/model.ts', 'h1', 'typescript', 110.0, 1000.0, 1000.0);
             INSERT INTO files VALUES ('pkg/other/helper.ts', 'h2', 'typescript', 45.0, 1000.0, 1000.0);
             -- Deliberately store REAL numbers in integer columns to verify CAST(COALESCE(...,0) AS INTEGER).
             INSERT INTO nodes VALUES ('c1', 'class', 'ReportWarning', 'ReportWarning', 'pkg/report/model.ts', 'typescript', 1.0, 3.0, 0.0, 0.0, 'Warning model', 'class ReportWarning', 1.0, 0.0, 0.0);
             INSERT INTO nodes VALUES ('m1', 'method', 'formatViewport', 'ReportWarning.formatViewport', 'pkg/report/model.ts', 'typescript', 2.0, 2.0, 2.0, 60.0, NULL, 'formatViewport(code: string)', 1.0, 0.0, 0.0);
             INSERT INTO nodes VALUES ('f1', 'function', 'helperWarn', 'helperWarn', 'pkg/other/helper.ts', 'typescript', 1.0, 1.0, 0.0, 0.0, NULL, 'function helperWarn()', 1.0, 0.0, 0.0);
             INSERT INTO nodes VALUES ('r1', 'route', 'GET /api/warnings', 'GET /api/warnings', 'pkg/report/model.ts', 'typescript', 1.0, 3.0, 0.0, 0.0, NULL, NULL, 1.0, 0.0, 0.0);
             INSERT INTO edges VALUES ('f1', 'm1', 'calls', 1.0, '{\"channel\":\"http\",\"when\":\"ok\"}');
             INSERT INTO nodes_fts(rowid, id, name, qualified_name, docstring, signature)
                SELECT rowid, id, name, qualified_name, docstring, signature FROM nodes;
             INSERT INTO name_segment_vocab VALUES
                ('report', 'ReportWarning'),
                ('warning', 'ReportWarning'),
                ('format', 'formatViewport'),
                ('viewport', 'formatViewport'),
                ('helper', 'helperWarn'),
                ('warn', 'helperWarn');
             INSERT INTO file_content_fts(file_path, imports, split_names, body_tokens) VALUES
                ('pkg/report/model.ts', '', 'report warning format viewport', 'VIEWPORT_WARN_ formatViewport ReportWarning'),
                ('pkg/other/helper.ts', '', 'helper warn', 'helperWarn');",
        )
        .unwrap();
    }

    let sha_before = sha256_file(&db_path);
    fs::set_permissions(&db_path, fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(&cg_dir, fs::Permissions::from_mode(0o555)).unwrap();

    let engine = QueryEngine::open(root).expect("must open lazy legacy v18 RO");
    assert!(engine.is_legacy_v18());
    assert_eq!(engine.node_count(), 4);

    // 1. Lazy symbol bag lookup with PascalCase + method + segment
    let found = engine
        .find("ReportWarning formatViewport", &FindOptions::default())
        .unwrap();
    let names: Vec<&str> = found.matches.iter().map(|m| m.detail.name.as_str()).collect();
    assert!(names.contains(&"ReportWarning"), "got {names:?}");
    assert!(names.contains(&"formatViewport"), "got {names:?}");

    // 2. `file:` scoped selector pushdown
    let scoped = engine
        .find("file:pkg/report/model.ts", &FindOptions::default())
        .unwrap();
    assert!(
        !scoped.matches.is_empty()
            && scoped
                .matches
                .iter()
                .all(|m| m.detail.file_path == "pkg/report/model.ts"),
        "file: scope leaked other files: {:?}",
        scoped
            .matches
            .iter()
            .map(|m| &m.detail.file_path)
            .collect::<Vec<_>>()
    );

    // 3. `file_content_bm25` + `search_literals` + SQL enclosing node resolution
    let bm25_hits = engine.file_content_bm25("\"VIEWPORT_WARN_\"", 5);
    assert_eq!(bm25_hits.len(), 1);
    let model_fid = engine.file_by_path("pkg/report/model.ts").unwrap().file_id;
    assert_eq!(bm25_hits[0].0, model_fid);

    let lit_hits = engine.search_literals("VIEWPORT_WARN_", 5);
    assert_eq!(lit_hits.len(), 1);
    assert_eq!(lit_hits[0].file_path, "pkg/report/model.ts");
    assert_eq!(lit_hits[0].line, 2);
    assert_eq!(
        lit_hits[0].symbol_name.as_deref(),
        Some("ReportWarning.formatViewport")
    );

    // 4. Lazy edge + annotation lookup (before any full scan)
    let helper_id = found
        .matches
        .iter()
        .find(|m| m.detail.name == "formatViewport")
        .unwrap()
        .detail
        .nid;
    let rev = engine.reverse_neighbors(helper_id);
    assert_eq!(rev.len(), 1);
    let ann = engine
        .edge_annotation(rev[0].peer, helper_id, EdgeKind::Calls)
        .expect("edge annotation must load lazily");
    assert_eq!(ann.channel.as_deref(), Some("http"));
    assert_eq!(ann.guard.as_deref(), Some("ok"));

    // 5. SQL-backed `bitmap_for_tag`
    let routes = engine.bitmap_for_tag(
        pano_storage::BitmapTag::NodeKind,
        u32::from(NodeKind::Route as u8),
    );
    assert_eq!(routes.len(), 1);
    let exported = engine.bitmap_for_tag(pano_storage::BitmapTag::IsExported, 0);
    assert_eq!(exported.len(), 4);

    // 6. Strict RO guarantee: SHA-256 unchanged, zero sidecars
    assert!(!cg_dir.join("codegraph.db-wal").exists());
    assert!(!cg_dir.join("codegraph.db-shm").exists());
    let sha_after = sha256_file(&db_path);
    assert_eq!(sha_before, sha_after, "legacy v18 DB SHA-256 must be unchanged");

    fs::set_permissions(&cg_dir, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&db_path, fs::Permissions::from_mode(0o644)).unwrap();
}

// ============================================================================
// 11. P3 Ranking Regression Tests (Centrality, NL Body BM25 + 1-Hop, Scoped Bag)
// ============================================================================

#[test]
fn p3_centrality_and_hierarchy_rank_canonical_definition_first() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let cg_dir = root.join(".codegraph");
    fs::create_dir_all(&cg_dir).unwrap();
    fs::create_dir_all(root.join("src/core")).unwrap();
    fs::create_dir_all(root.join("src/helpers")).unwrap();
    fs::create_dir_all(root.join("docs_src/intro")).unwrap();

    fs::write(root.join("src/core/engine.py"), "class Scheduler:\n    pass\n").unwrap();
    fs::write(
        root.join("src/helpers/shim.py"),
        "def scheduler():\n    return Scheduler()\n",
    )
    .unwrap();
    fs::write(
        root.join("docs_src/intro/demo.py"),
        "class Scheduler:\n    pass\n",
    )
    .unwrap();

    let db_path = cg_dir.join("codegraph.db");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE schema_versions (version INTEGER PRIMARY KEY, applied_at INTEGER, description TEXT);
             INSERT INTO schema_versions VALUES (18, 1000, 'v18');
             CREATE TABLE files (path TEXT PRIMARY KEY, content_hash TEXT, language TEXT, size INTEGER, modified_at INTEGER, indexed_at INTEGER);
             CREATE TABLE nodes (
                id TEXT PRIMARY KEY, kind TEXT, name TEXT, qualified_name TEXT,
                file_path TEXT, language TEXT, start_line INTEGER, end_line INTEGER,
                start_column INTEGER, end_column INTEGER, docstring TEXT, signature TEXT,
                is_exported INTEGER, is_async INTEGER, is_static INTEGER
             );
             CREATE INDEX idx_nodes_lower_name ON nodes(lower(name));
             CREATE INDEX idx_nodes_qualified_name ON nodes(qualified_name);
             CREATE INDEX idx_nodes_file_line ON nodes(file_path, start_line);
             CREATE TABLE edges (source TEXT, target TEXT, kind TEXT, line INTEGER, metadata TEXT);
             CREATE INDEX idx_edges_source_kind ON edges(source, kind);
             CREATE INDEX idx_edges_target_kind ON edges(target, kind);
             CREATE VIRTUAL TABLE nodes_fts USING fts5(id, name, qualified_name, docstring, signature, content='nodes', content_rowid='rowid');
             INSERT INTO files VALUES ('src/core/engine.py', 'h1', 'python', 30, 1000, 1000);
             INSERT INTO files VALUES ('src/helpers/shim.py', 'h2', 'python', 40, 1000, 1000);
             INSERT INTO files VALUES ('docs_src/intro/demo.py', 'h3', 'python', 30, 1000, 1000);
             INSERT INTO nodes VALUES ('canon', 'class', 'Scheduler', 'Scheduler', 'src/core/engine.py', 'python', 1, 2, 0, 0, NULL, 'class Scheduler', 1, 0, 0);
             INSERT INTO nodes VALUES ('shim', 'function', 'scheduler', 'scheduler', 'src/helpers/shim.py', 'python', 1, 2, 0, 0, NULL, 'def scheduler()', 0, 0, 0);
             INSERT INTO nodes VALUES ('imp', 'import', 'Scheduler', 'Scheduler', 'src/helpers/shim.py', 'python', 1, 1, 0, 0, NULL, NULL, 0, 0, 0);
             INSERT INTO nodes VALUES ('doc_stub', 'class', 'Scheduler', 'Scheduler', 'docs_src/intro/demo.py', 'python', 1, 2, 0, 0, NULL, 'class Scheduler', 1, 0, 0);
             INSERT INTO nodes VALUES ('c1', 'function', 'caller_a', 'caller_a', 'src/core/engine.py', 'python', 2, 2, 0, 0, NULL, NULL, 1, 0, 0);
             INSERT INTO nodes VALUES ('c2', 'function', 'caller_b', 'caller_b', 'src/core/engine.py', 'python', 2, 2, 0, 0, NULL, NULL, 1, 0, 0);
             INSERT INTO nodes VALUES ('c3', 'function', 'caller_c', 'caller_c', 'src/core/engine.py', 'python', 2, 2, 0, 0, NULL, NULL, 1, 0, 0);
             INSERT INTO edges VALUES ('c1', 'canon', 'calls', 2, NULL);
             INSERT INTO edges VALUES ('c2', 'canon', 'calls', 2, NULL);
             INSERT INTO edges VALUES ('c3', 'canon', 'calls', 2, NULL);
             INSERT INTO edges VALUES ('shim', 'canon', 'instantiates', 2, NULL);
             INSERT INTO nodes_fts(rowid, id, name, qualified_name, docstring, signature)
                SELECT rowid, id, name, qualified_name, docstring, signature FROM nodes;",
        )
        .unwrap();
    }

    let engine = QueryEngine::open(root).unwrap();
    let res = engine.find("Scheduler", &FindOptions::default()).unwrap();
    assert!(!res.matches.is_empty());
    let top = &res.matches[0].detail;
    assert_eq!(top.name, "Scheduler");
    assert_eq!(top.kind, NodeKind::Class);
    assert_eq!(
        top.file_path, "src/core/engine.py",
        "canonical high-in_degree class must beat shim/import/docs_src stub at Rank #1; got {:?}",
        res.matches
            .iter()
            .take(4)
            .map(|m| (&m.detail.name, m.detail.kind, &m.detail.file_path, m.score))
            .collect::<Vec<_>>()
    );
}

#[test]
fn p3_nl_file_content_fts_1hop_expansion_and_scoped_bag() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let cg_dir = root.join(".codegraph");
    fs::create_dir_all(&cg_dir).unwrap();
    fs::create_dir_all(root.join("svc_a")).unwrap();
    fs::create_dir_all(root.join("svc_b")).unwrap();

    fs::write(
        root.join("svc_a/metering.py"),
        "def count_budget(text):\n    # uses bpe_tokenizer internally\n    return compute_bpe_cost(text)\n",
    )
    .unwrap();
    fs::write(
        root.join("svc_a/pricing.py"),
        "def compute_bpe_cost(text):\n    return len(text)\n",
    )
    .unwrap();
    fs::write(
        root.join("svc_b/other.py"),
        "def count_budget(text):\n    return 0\n",
    )
    .unwrap();

    let db_path = cg_dir.join("codegraph.db");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE schema_versions (version INTEGER PRIMARY KEY, applied_at INTEGER, description TEXT);
             INSERT INTO schema_versions VALUES (18, 1000, 'v18');
             CREATE TABLE files (path TEXT PRIMARY KEY, content_hash TEXT, language TEXT, size INTEGER, modified_at INTEGER, indexed_at INTEGER);
             CREATE TABLE nodes (
                id TEXT PRIMARY KEY, kind TEXT, name TEXT, qualified_name TEXT,
                file_path TEXT, language TEXT, start_line INTEGER, end_line INTEGER,
                start_column INTEGER, end_column INTEGER, docstring TEXT, signature TEXT,
                is_exported INTEGER, is_async INTEGER, is_static INTEGER
             );
             CREATE INDEX idx_nodes_lower_name ON nodes(lower(name));
             CREATE INDEX idx_nodes_qualified_name ON nodes(qualified_name);
             CREATE INDEX idx_nodes_file_line ON nodes(file_path, start_line);
             CREATE TABLE edges (source TEXT, target TEXT, kind TEXT, line INTEGER, metadata TEXT);
             CREATE INDEX idx_edges_source_kind ON edges(source, kind);
             CREATE INDEX idx_edges_target_kind ON edges(target, kind);
             CREATE VIRTUAL TABLE nodes_fts USING fts5(id, name, qualified_name, docstring, signature, content='nodes', content_rowid='rowid');
             CREATE VIRTUAL TABLE file_content_fts USING fts5(file_path UNINDEXED, imports, split_names, body_tokens);
             INSERT INTO files VALUES ('svc_a/metering.py', 'h1', 'python', 95, 1000, 1000);
             INSERT INTO files VALUES ('svc_a/pricing.py', 'h2', 'python', 50, 1000, 1000);
             INSERT INTO files VALUES ('svc_b/other.py', 'h3', 'python', 40, 1000, 1000);
             INSERT INTO nodes VALUES ('n1', 'function', 'count_budget', 'count_budget', 'svc_a/metering.py', 'python', 1, 3, 0, 0, NULL, 'def count_budget(text)', 1, 0, 0);
             INSERT INTO nodes VALUES ('n2', 'function', 'compute_bpe_cost', 'compute_bpe_cost', 'svc_a/pricing.py', 'python', 1, 2, 0, 0, NULL, 'def compute_bpe_cost(text)', 1, 0, 0);
             INSERT INTO nodes VALUES ('n3', 'function', 'count_budget', 'count_budget', 'svc_b/other.py', 'python', 1, 2, 0, 0, NULL, 'def count_budget(text)', 1, 0, 0);
             INSERT INTO edges VALUES ('n1', 'n2', 'calls', 3, NULL);
             INSERT INTO nodes_fts(rowid, id, name, qualified_name, docstring, signature)
                SELECT rowid, id, name, qualified_name, docstring, signature FROM nodes;
             INSERT INTO file_content_fts(file_path, imports, split_names, body_tokens) VALUES
                ('svc_a/metering.py', '', 'count budget compute bpe cost', 'uses bpe_tokenizer internally count_budget compute_bpe_cost'),
                ('svc_a/pricing.py', '', 'compute bpe cost', 'compute_bpe_cost return len'),
                ('svc_b/other.py', '', 'count budget', 'count_budget return');",
        )
        .unwrap();
    }

    let engine = QueryEngine::open(root).unwrap();

    // 1. NL question mentioning a body-only concept (`bpe_tokenizer`) must surface both
    // `count_budget` (via `file_content_fts`) and its 1-hop callee `compute_bpe_cost`.
    let nl = engine
        .find(
            "How does budget counting use bpe_tokenizer?",
            &FindOptions::default(),
        )
        .unwrap();
    let names: Vec<&str> = nl.matches.iter().map(|m| m.detail.name.as_str()).collect();
    assert!(names.contains(&"count_budget"), "expected seed in {names:?}");
    assert!(
        names.contains(&"compute_bpe_cost"),
        "expected 1-hop callee in {names:?}"
    );

    // 2. Scoped bag (`file:svc_b* & (budget counting)`) keeps results strictly inside `svc_b/`.
    let scoped = engine
        .find("file:svc_b* & (budget counting)", &FindOptions::default())
        .unwrap();
    assert!(!scoped.matches.is_empty(), "scoped bag must not return 0 matches");
    assert!(
        scoped
            .matches
            .iter()
            .all(|m| m.detail.file_path.starts_with("svc_b/")),
        "scoped bag leaked out-of-prefix files: {:?}",
        scoped
            .matches
            .iter()
            .map(|m| &m.detail.file_path)
            .collect::<Vec<_>>()
    );
}

#[test]
fn v31_scoped_flow_dynamic_dispatch_suffix_glob_idf_and_missing_symbols() {
    // 1. Legacy v18 fixture verifying:
    //    - Synthesized/dynamic-dispatch FLOW: links emitted on BOTH bare and scoped
    //      `file:<p>* & ~test: & (...)` queries with `[dynamic: ...]` and `@registeredAt`
    //    - Compound `file:<p>* & ~test:` SQL pushdown + `~test:` polarity exclusion
    //    - `file:` suffix/segment globbing (`file:scraper/social/*` matching nested paths)
    //    - File/dir exact stem boost (`savings.go` + `internal/savings/events.go`)
    //    - `MISSING:` reporting for absent identifier-shaped query tokens
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let cg_dir = root.join(".codegraph");
    fs::create_dir_all(&cg_dir).unwrap();
    write_file(
        root,
        "webapp/src/notifications/NotificationBell.tsx",
        "export function NotificationBell() { return <Row />; }\nexport function Row() { return null; }\n",
    );
    write_file(
        root,
        "webapp/src/notifications/NotificationBell.test.tsx",
        "export function testNotificationBell() { return NotificationBell(); }\n",
    );
    write_file(
        root,
        "webapp/src/proxy.ts",
        "export function proxy() { return true; }\n",
    );
    write_file(
        root,
        "internal/scraper/social/social_thread.go",
        "package social\nfunc FormatThread() string { return \"\" }\n",
    );
    write_file(
        root,
        "cmd/app/savings.go",
        "package main\nfunc renderSavings() {}\n",
    );
    write_file(
        root,
        "internal/savings/events.go",
        "package savings\nfunc RecordEvent() {}\n",
    );
    write_file(
        root,
        "internal/persistence/sidecar_savings.go",
        "package persistence\nfunc loadSidecarSavings() {}\n",
    );

    let db_path = cg_dir.join("codegraph.db");
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE schema_versions (version INTEGER PRIMARY KEY, applied_at INTEGER, description TEXT);
             INSERT INTO schema_versions VALUES (18, 1000, 'v18 v3.1 test');
             CREATE TABLE files (path TEXT PRIMARY KEY, content_hash TEXT, language TEXT, size INTEGER, modified_at INTEGER, indexed_at INTEGER);
             CREATE TABLE nodes (
                id TEXT PRIMARY KEY, kind TEXT, name TEXT, qualified_name TEXT, file_path TEXT,
                language TEXT, start_line INTEGER, end_line INTEGER, start_column INTEGER, end_column INTEGER,
                docstring TEXT, signature TEXT, is_exported INTEGER, is_async INTEGER, is_static INTEGER
             );
             CREATE INDEX idx_nodes_lower_name ON nodes(lower(name));
             CREATE INDEX idx_nodes_qualified_name ON nodes(qualified_name);
             CREATE INDEX idx_nodes_file_line ON nodes(file_path, start_line);
             CREATE TABLE edges (source TEXT, target TEXT, kind TEXT, line INTEGER, metadata TEXT);
             CREATE INDEX idx_edges_source_kind ON edges(source, kind);
             CREATE INDEX idx_edges_target_kind ON edges(target, kind);
             CREATE VIRTUAL TABLE nodes_fts USING fts5(id, name, qualified_name, docstring, signature, content='nodes', content_rowid='rowid');
             CREATE VIRTUAL TABLE file_content_fts USING fts5(file_path UNINDEXED, imports, split_names, body_tokens);
             INSERT INTO files VALUES ('webapp/src/notifications/NotificationBell.tsx', 'h1', 'tsx', 100, 1, 1);
             INSERT INTO files VALUES ('webapp/src/notifications/NotificationBell.test.tsx', 'h2', 'tsx', 100, 1, 1);
             INSERT INTO files VALUES ('webapp/src/proxy.ts', 'h3', 'typescript', 50, 1, 1);
             INSERT INTO files VALUES ('internal/scraper/social/social_thread.go', 'h4', 'go', 80, 1, 1);
             INSERT INTO files VALUES ('cmd/app/savings.go', 'h5', 'go', 60, 1, 1);
             INSERT INTO files VALUES ('internal/savings/events.go', 'h6', 'go', 60, 1, 1);
             INSERT INTO files VALUES ('internal/persistence/sidecar_savings.go', 'h7', 'go', 60, 1, 1);
             INSERT INTO nodes VALUES ('n_bell', 'component', 'NotificationBell', 'NotificationBell', 'webapp/src/notifications/NotificationBell.tsx', 'tsx', 1, 1, 0, 0, NULL, 'export function NotificationBell()', 1, 0, 0);
             INSERT INTO nodes VALUES ('n_row', 'component', 'Row', 'Row', 'webapp/src/notifications/NotificationBell.tsx', 'tsx', 2, 2, 0, 0, NULL, 'export function Row()', 1, 0, 0);
             INSERT INTO nodes VALUES ('n_test_bell', 'function', 'testNotificationBell', 'testNotificationBell', 'webapp/src/notifications/NotificationBell.test.tsx', 'tsx', 1, 1, 0, 0, NULL, 'export function testNotificationBell()', 1, 0, 0);
             INSERT INTO nodes VALUES ('n_route', 'route', '/notifications', '/notifications', 'webapp/src/notifications/NotificationBell.tsx', 'tsx', 1, 1, 0, 0, NULL, NULL, 1, 0, 0);
             INSERT INTO nodes VALUES ('n_proxy', 'function', 'proxy', 'proxy', 'webapp/src/proxy.ts', 'typescript', 1, 1, 0, 0, NULL, 'export function proxy()', 1, 0, 0);
             INSERT INTO nodes VALUES ('n_thread', 'function', 'FormatThread', 'FormatThread', 'internal/scraper/social/social_thread.go', 'go', 2, 2, 0, 0, NULL, 'func FormatThread() string', 1, 0, 0);
             INSERT INTO nodes VALUES ('n_sav_cmd', 'function', 'renderSavings', 'renderSavings', 'cmd/app/savings.go', 'go', 2, 2, 0, 0, NULL, 'func renderSavings()', 1, 0, 0);
             INSERT INTO nodes VALUES ('n_sav_ev', 'function', 'RecordEvent', 'RecordEvent', 'internal/savings/events.go', 'go', 2, 2, 0, 0, NULL, 'func RecordEvent()', 1, 0, 0);
             INSERT INTO nodes VALUES ('n_sav_side', 'function', 'loadSidecarSavings', 'loadSidecarSavings', 'internal/persistence/sidecar_savings.go', 'go', 2, 2, 0, 0, NULL, 'func loadSidecarSavings()', 1, 0, 0);
             INSERT INTO edges VALUES ('n_bell', 'n_row', 'calls', 1, '{\"synthesizedBy\":\"jsx-render\",\"via\":\"Row\"}');
             INSERT INTO edges VALUES ('n_route', 'n_proxy', 'calls', 1, '{\"synthesizedBy\":\"next-proxy\",\"matcher\":\"/(.*)\",\"registeredAt\":\"webapp/src/proxy.ts:1\"}');
             INSERT INTO nodes_fts(rowid, id, name, qualified_name, docstring, signature)
                SELECT rowid, id, name, qualified_name, docstring, signature FROM nodes;
             INSERT INTO file_content_fts(file_path, imports, split_names, body_tokens) VALUES
                ('webapp/src/notifications/NotificationBell.tsx', '', 'notification bell row', 'notification bell unread view live update'),
                ('cmd/app/savings.go', '', 'render savings', 'savings dashboard rendering'),
                ('internal/savings/events.go', '', 'record event', 'savings dashboard events'),
                ('internal/persistence/sidecar_savings.go', '', 'load sidecar savings', 'sidecar savings');",
        )
        .unwrap();
    }

    let engine = QueryEngine::open(root).unwrap();

    // A. Scoped `file:webapp* & ~test: & (...)` emits synthesized FLOW: links with [dynamic: ...]
    //    AND excludes `NotificationBell.test.tsx`.
    let scoped = engine
        .find(
            "file:webapp* & ~test: & (notification bell unread view)",
            &FindOptions::default(),
        )
        .unwrap();
    assert!(
        !scoped.flows.is_empty(),
        "scoped query must emit synthesized FLOW: links"
    );
    assert!(
        scoped
            .matches
            .iter()
            .all(|m| !m.detail.file_path.contains(".test.")),
        "~test: must strictly exclude test files"
    );
    let packed = pack_find_result(&engine, &scoped, &KnapsackOptions::default(), None);
    assert!(
        packed.text.contains("FLOW:")
            && packed.text.contains("[dynamic: renders <Row>]")
            && packed.text.contains("@webapp/src/proxy.ts:1"),
        "expected dynamic-dispatch FLOW: links in packed output, got:\n{}",
        packed.text
    );

    // B. Suffix/segment globbing: `file:scraper/social/*` matches `internal/scraper/social/social_thread.go`!
    let suf = engine
        .find(
            "file:scraper/social/* & ~test: & (FormatThread)",
            &FindOptions::default(),
        )
        .unwrap();
    assert_eq!(suf.matches.len(), 1);
    assert_eq!(suf.matches[0].detail.name, "FormatThread");
    assert_eq!(
        suf.matches[0].detail.file_path,
        "internal/scraper/social/social_thread.go"
    );

    // C. Exact file stem + immediate parent dir boost (`cmd/app/savings.go` ranks #1 ahead of `sidecar_savings.go`).
    let sav = engine
        .find("savings dashboard rendering", &FindOptions::default())
        .unwrap();
    assert!(
        sav.matches
            .first()
            .is_some_and(|m| m.detail.file_path == "cmd/app/savings.go"),
        "expected exact stem cmd/app/savings.go first, got: {:?}",
        sav.matches.iter().map(|m| &m.detail.file_path).collect::<Vec<_>>()
    );

    // D. Absent identifier-shaped tokens surface in `MISSING:` header line.
    let miss = engine
        .find(
            "NotificationBell NonExistentHelper run_missing_asr",
            &FindOptions::default(),
        )
        .unwrap();
    assert!(
        miss.missing_symbols.contains(&"NonExistentHelper".to_string())
            && miss.missing_symbols.contains(&"run_missing_asr".to_string()),
        "expected absent identifiers in missing_symbols, got: {:?}",
        miss.missing_symbols
    );
    let miss_packed = pack_find_result(&engine, &miss, &KnapsackOptions::default(), None);
    assert!(
        miss_packed.text.contains("MISSING:"),
        "expected MISSING: header line in packed output"
    );

    // E. D1 fixture also emits FLOW: on scoped `file:... & ~test: & (...)` queries!
    let fix = build_rich_d1_fixture();
    let d1_engine = QueryEngine::open(fix.dir.path()).unwrap();
    let d1_scoped = d1_engine
        .find(
            "file:packages/auth* & ~test: & (login issueJwt)",
            &FindOptions::default(),
        )
        .unwrap();
    assert!(
        !d1_scoped.flows.is_empty(),
        "D1 scoped `file:... & ~test:` query must emit FLOW: paths"
    );
    assert!(
        d1_scoped.matches.iter().all(|m| !m.detail.is_test),
        "D1 ~test: must exclude test symbols"
    );
    let expr = parse_selector("~test: & (login)").unwrap();
    assert!(!expr.mentions_positive_test());
    let expr_pos = parse_selector("test: & (login)").unwrap();
    assert!(expr_pos.mentions_positive_test());
}

#[test]
fn p4_principled_ir_ranking_2hop_subtype_scoped_stopwords_doc_comments_and_extends_flow() {
    use rusqlite::Connection;

    // 1. Scoped-bag stopword parity helper: NL stopwords and framing words are dropped cleanly.
    let filtered = pano_query::selector::filter_bag_stopwords(&[
        "How",
        "does",
        "Acme",
        "implement",
        "its",
        "handler",
        "extraction",
        "system",
    ]);
    assert_eq!(filtered, vec!["Acme", "handler", "extraction"]);
    let short_keep = pano_query::selector::filter_bag_stopwords(&["AppContext", "globals"]);
    assert_eq!(short_keep, vec!["AppContext", "globals"]);

    // 2. Build a compact synthetic LegacyV18 fixture covering exact-ident vs proxy+stem,
    //    eponymous pkg file, stem+multi-tok-name vs unexported verb, stemmed FST lookup,
    //    2-hop subtype expansion, leading doc comments, and Extends FLOW:.
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let cg_dir = root.join(".codegraph");
    std::fs::create_dir_all(&cg_dir).unwrap();

    write_file(root, "src/pkg/ctx.py", "class AppContext:\n    pass\n");
    write_file(root, "src/pkg/globals.py", "class AppContextProxy:\n    pass\n");
    write_file(
        root,
        "internal/graph/graph.go",
        "package graph\ntype Graph struct{}\nfunc (g *Graph) GetOutEdges() {}\n",
    );
    write_file(root, "internal/graph/edge.go", "package graph\ntype Edge struct{}\n");
    write_file(
        root,
        "internal/mcp/server.go",
        "package mcp\ntype Server struct{}\n",
    );
    write_file(
        root,
        "internal/mcp/health.go",
        "package mcp\ntype healthBroadcaster struct{}\nfunc (h *healthBroadcaster) start() {}\n",
    );
    write_file(
        root,
        "cmd/tool/mcp.go",
        "package main\ntype embeddedMCPStart struct{}\n",
    );
    write_file(
        root,
        "src/security/base.py",
        "class SecurityBase:\n    pass\n",
    );
    write_file(
        root,
        "src/security/oauth2.py",
        "class OAuth2(SecurityBase):\n    pass\n",
    );
    write_file(
        root,
        "src/security/http.py",
        "class HTTPBase(SecurityBase):\n    pass\nclass HTTPBearer(HTTPBase):\n    pass\n",
    );
    write_file(
        root,
        "src/routing/mod.rs",
        "pub fn route_layer() {}\npub fn layer() {}\n",
    );
    write_file(
        root,
        "src/markdown.ts",
        "// shared by get_comments and social_thread\nexport type FocusInfo = { kept: number };\n",
    );
    write_file(
        root,
        "contracts/report.py",
        "class WireContract:\n    pass\nclass Report(WireContract):\n    pass\n",
    );

    let db_path = cg_dir.join("codegraph.db");
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE schema_versions (version INTEGER PRIMARY KEY, applied_at INTEGER, description TEXT);
             INSERT INTO schema_versions VALUES (18, 1000, 'p4 test');
             CREATE TABLE files (path TEXT PRIMARY KEY, content_hash TEXT, language TEXT, size INTEGER, modified_at INTEGER, indexed_at INTEGER);
             CREATE TABLE nodes (
                id TEXT PRIMARY KEY, kind TEXT, name TEXT, qualified_name TEXT, file_path TEXT,
                language TEXT, start_line INTEGER, end_line INTEGER, start_column INTEGER, end_column INTEGER,
                docstring TEXT, signature TEXT, is_exported INTEGER, is_async INTEGER, is_static INTEGER
             );
             CREATE INDEX idx_nodes_lower_name ON nodes(lower(name));
             CREATE INDEX idx_nodes_qualified_name ON nodes(qualified_name);
             CREATE INDEX idx_nodes_file_line ON nodes(file_path, start_line);
             CREATE TABLE edges (source TEXT, target TEXT, kind TEXT, line INTEGER, metadata TEXT);
             CREATE INDEX idx_edges_source_kind ON edges(source, kind);
             CREATE INDEX idx_edges_target_kind ON edges(target, kind);
             CREATE VIRTUAL TABLE nodes_fts USING fts5(id, name, qualified_name, docstring, signature, content='nodes', content_rowid='rowid');
             CREATE VIRTUAL TABLE file_content_fts USING fts5(file_path UNINDEXED, imports, split_names, body_tokens);
             INSERT INTO files VALUES ('src/pkg/ctx.py', 'h1', 'python', 50, 1, 1);
             INSERT INTO files VALUES ('src/pkg/globals.py', 'h2', 'python', 50, 1, 1);
             INSERT INTO files VALUES ('internal/graph/graph.go', 'h3', 'go', 80, 1, 1);
             INSERT INTO files VALUES ('internal/graph/edge.go', 'h4', 'go', 50, 1, 1);
             INSERT INTO files VALUES ('internal/mcp/server.go', 'h5', 'go', 50, 1, 1);
             INSERT INTO files VALUES ('internal/mcp/health.go', 'h6', 'go', 80, 1, 1);
             INSERT INTO files VALUES ('cmd/tool/mcp.go', 'h7', 'go', 60, 1, 1);
             INSERT INTO files VALUES ('src/security/base.py', 'h8', 'python', 40, 1, 1);
             INSERT INTO files VALUES ('src/security/oauth2.py', 'h9', 'python', 50, 1, 1);
             INSERT INTO files VALUES ('src/security/http.py', 'h10', 'python', 80, 1, 1);
             INSERT INTO files VALUES ('src/routing/mod.rs', 'h11', 'rust', 60, 1, 1);
             INSERT INTO files VALUES ('src/markdown.ts', 'h12', 'typescript', 80, 1, 1);
             INSERT INTO files VALUES ('contracts/report.py', 'h13', 'python', 80, 1, 1);
             INSERT INTO nodes VALUES ('n_ctx', 'class', 'AppContext', 'AppContext', 'src/pkg/ctx.py', 'python', 1, 2, 0, 0, NULL, 'class AppContext', 0, 0, 0);
             INSERT INTO nodes VALUES ('n_proxy', 'class', 'AppContextProxy', 'AppContextProxy', 'src/pkg/globals.py', 'python', 1, 2, 0, 0, NULL, 'class AppContextProxy', 0, 0, 0);
             INSERT INTO nodes VALUES ('n_graph', 'struct', 'Graph', 'Graph', 'internal/graph/graph.go', 'go', 2, 2, 0, 0, NULL, 'type Graph struct{}', 1, 0, 0);
             INSERT INTO nodes VALUES ('n_gedge', 'method', 'GetOutEdges', 'Graph::GetOutEdges', 'internal/graph/graph.go', 'go', 3, 3, 0, 0, NULL, 'func (g *Graph) GetOutEdges()', 1, 0, 0);
             INSERT INTO nodes VALUES ('n_edge', 'struct', 'Edge', 'Edge', 'internal/graph/edge.go', 'go', 2, 2, 0, 0, NULL, 'type Edge struct{}', 1, 0, 0);
             INSERT INTO nodes VALUES ('n_srv', 'struct', 'Server', 'Server', 'internal/mcp/server.go', 'go', 2, 2, 0, 0, NULL, 'type Server struct{}', 1, 0, 0);
             INSERT INTO nodes VALUES ('n_hstart', 'method', 'start', 'healthBroadcaster::start', 'internal/mcp/health.go', 'go', 3, 3, 0, 0, NULL, 'func (h *healthBroadcaster) start()', 0, 0, 0);
             INSERT INTO nodes VALUES ('n_emcp', 'struct', 'embeddedMCPStart', 'embeddedMCPStart', 'cmd/tool/mcp.go', 'go', 2, 2, 0, 0, NULL, 'type embeddedMCPStart struct{}', 0, 0, 0);
             INSERT INTO nodes VALUES ('n_sbase', 'class', 'SecurityBase', 'SecurityBase', 'src/security/base.py', 'python', 1, 2, 0, 0, NULL, 'class SecurityBase', 0, 0, 0);
             INSERT INTO nodes VALUES ('n_oauth', 'class', 'OAuth2', 'OAuth2', 'src/security/oauth2.py', 'python', 1, 2, 0, 0, NULL, 'class OAuth2(SecurityBase)', 0, 0, 0);
             INSERT INTO nodes VALUES ('n_hbase', 'class', 'HTTPBase', 'HTTPBase', 'src/security/http.py', 'python', 1, 2, 0, 0, NULL, 'class HTTPBase(SecurityBase)', 0, 0, 0);
             INSERT INTO nodes VALUES ('n_hbear', 'class', 'HTTPBearer', 'HTTPBearer', 'src/security/http.py', 'python', 3, 4, 0, 0, NULL, 'class HTTPBearer(HTTPBase)', 0, 0, 0);
             INSERT INTO nodes VALUES ('n_rlayer', 'function', 'route_layer', 'route_layer', 'src/routing/mod.rs', 'rust', 1, 1, 0, 0, NULL, 'pub fn route_layer()', 1, 0, 0);
             INSERT INTO nodes VALUES ('n_layer', 'function', 'layer', 'layer', 'src/routing/mod.rs', 'rust', 2, 2, 0, 0, NULL, 'pub fn layer()', 1, 0, 0);
             INSERT INTO nodes VALUES ('n_focus', 'type_alias', 'FocusInfo', 'FocusInfo', 'src/markdown.ts', 'typescript', 2, 2, 0, 0, 'shared by get_comments and social_thread', 'export type FocusInfo', 1, 0, 0);
             INSERT INTO nodes VALUES ('n_wire', 'class', 'WireContract', 'WireContract', 'contracts/report.py', 'python', 1, 2, 0, 0, NULL, 'class WireContract', 0, 0, 0);
             INSERT INTO nodes VALUES ('n_rep', 'class', 'Report', 'Report', 'contracts/report.py', 'python', 3, 4, 0, 0, NULL, 'class Report(WireContract)', 0, 0, 0);
             INSERT INTO nodes VALUES ('n_s01', 'method', 'start', 'W1::start', 'src/pkg/ctx.py', 'python', 2, 2, 0, 0, NULL, NULL, 0, 0, 0);
             INSERT INTO nodes VALUES ('n_s02', 'method', 'start', 'W2::start', 'src/pkg/ctx.py', 'python', 2, 2, 0, 0, NULL, NULL, 0, 0, 0);
             INSERT INTO nodes VALUES ('n_s03', 'method', 'start', 'W3::start', 'src/pkg/ctx.py', 'python', 2, 2, 0, 0, NULL, NULL, 0, 0, 0);
             INSERT INTO nodes VALUES ('n_s04', 'method', 'start', 'W4::start', 'src/pkg/ctx.py', 'python', 2, 2, 0, 0, NULL, NULL, 0, 0, 0);
             INSERT INTO nodes VALUES ('n_s05', 'method', 'start', 'W5::start', 'src/pkg/ctx.py', 'python', 2, 2, 0, 0, NULL, NULL, 0, 0, 0);
             INSERT INTO nodes VALUES ('n_s06', 'method', 'start', 'W6::start', 'src/pkg/ctx.py', 'python', 2, 2, 0, 0, NULL, NULL, 0, 0, 0);
             INSERT INTO nodes VALUES ('n_s07', 'method', 'start', 'W7::start', 'src/pkg/ctx.py', 'python', 2, 2, 0, 0, NULL, NULL, 0, 0, 0);
             INSERT INTO nodes VALUES ('n_s08', 'method', 'start', 'W8::start', 'src/pkg/ctx.py', 'python', 2, 2, 0, 0, NULL, NULL, 0, 0, 0);
             INSERT INTO nodes VALUES ('n_s09', 'method', 'start', 'W9::start', 'src/pkg/ctx.py', 'python', 2, 2, 0, 0, NULL, NULL, 0, 0, 0);
             INSERT INTO nodes VALUES ('n_s10', 'method', 'start', 'W10::start', 'src/pkg/ctx.py', 'python', 2, 2, 0, 0, NULL, NULL, 0, 0, 0);
             INSERT INTO nodes VALUES ('n_s11', 'method', 'start', 'W11::start', 'src/pkg/ctx.py', 'python', 2, 2, 0, 0, NULL, NULL, 0, 0, 0);
             INSERT INTO nodes VALUES ('n_s12', 'method', 'start', 'W12::start', 'src/pkg/ctx.py', 'python', 2, 2, 0, 0, NULL, NULL, 0, 0, 0);
             INSERT INTO edges VALUES ('n_oauth', 'n_sbase', 'extends', 1, NULL);
             INSERT INTO edges VALUES ('n_hbase', 'n_sbase', 'extends', 1, NULL);
             INSERT INTO edges VALUES ('n_hbear', 'n_hbase', 'extends', 3, NULL);
             INSERT INTO edges VALUES ('n_rep', 'n_wire', 'extends', 3, NULL);
             INSERT INTO nodes_fts(rowid, id, name, qualified_name, docstring, signature)
                SELECT rowid, id, name, qualified_name, docstring, signature FROM nodes;
             INSERT INTO file_content_fts(file_path, imports, split_names, body_tokens) VALUES
                ('src/pkg/ctx.py', '', 'app context', 'app context'),
                ('src/pkg/globals.py', '', 'app context proxy', 'app context globals'),
                ('internal/graph/graph.go', '', 'graph get out edges', 'graph build edges'),
                ('internal/graph/edge.go', '', 'edge', 'graph edge'),
                ('internal/mcp/server.go', '', 'server', 'mcp server start'),
                ('internal/mcp/health.go', '', 'start', 'mcp health start'),
                ('cmd/tool/mcp.go', '', 'embedded mcp start', 'mcp server start'),
                ('src/security/oauth2.py', '', 'oauth2', 'security schemes oauth2'),
                ('src/markdown.ts', '', 'focus info', 'social_thread comment markdown');",
        )
        .unwrap();
    }

    let engine = QueryEngine::open(root).unwrap();

    // A. Exact identifier beats compound-prefix + secondary filename (`AppContext` > `AppContextProxy`)
    let s08 = engine.find("AppContext globals", &FindOptions::default()).unwrap();
    assert_eq!(s08.matches[0].detail.name, "AppContext");
    assert_eq!(s08.matches[0].detail.file_path, "src/pkg/ctx.py");

    // B. Eponymous package file (`graph/graph.go`) beats secondary file (`graph/edge.go`)
    let q08 = engine.find("graph build edges", &FindOptions::default()).unwrap();
    assert_eq!(q08.matches[0].detail.file_path, "internal/graph/graph.go");

    // C. Multi-token name + stem alignment (`cmd/tool/mcp.go::embeddedMCPStart`) beats unexported `health.go::start`
    let q09 = engine.find("MCP server start", &FindOptions::default()).unwrap();
    let q09_files: Vec<&str> = q09.matches.iter().map(|m| m.detail.file_path.as_str()).collect();
    let pos_mcp = q09_files.iter().position(|&p| p == "cmd/tool/mcp.go").unwrap();
    let pos_health = q09_files.iter().position(|&p| p == "internal/mcp/health.go").unwrap_or(usize::MAX);
    assert!(pos_mcp < pos_health, "expected cmd/tool/mcp.go ahead of health.go, got {q09_files:?}");

    // D. Bounded 2-hop inheritance sibling expansion surfaces `HTTPBearer` via `OAuth2 -> SecurityBase <- HTTPBase <- HTTPBearer`
    let sec = engine
        .find("How does app implement security schemes OAuth2?", &FindOptions::default())
        .unwrap();
    assert!(
        sec.matches.iter().any(|m| m.detail.name == "HTTPBearer"),
        "expected 2-hop subtype HTTPBearer in matches, got: {:?}",
        sec.matches.iter().map(|m| &m.detail.name).collect::<Vec<_>>()
    );

    // E. Morphological stem exact/segment lookup matches plural `layers` -> `layer` & `route_layer`
    let lay = engine.find("middleware layers", &FindOptions::default()).unwrap();
    assert!(lay.matches.iter().any(|m| m.detail.name == "layer"));
    assert!(lay.matches.iter().any(|m| m.detail.name == "route_layer"));

    // F. Leading doc-comment lines directly above a symbol are rendered in `SRC:`
    let md = engine.find("FocusInfo social_thread", &FindOptions::default()).unwrap();
    let md_packed = pack_find_result(&engine, &md, &KnapsackOptions::default(), None);
    assert!(
        md_packed.text.contains("social_thread"),
        "expected leading doc comment containing social_thread in SRC:\n{}",
        md_packed.text
    );

    // G. Scoped contracts query emits `Extends` `FLOW:` (`Report -[extends]-> WireContract`)
    let c04 = engine
        .find("file:contracts* & (Report WireContract)", &FindOptions::default())
        .unwrap();
    assert!(
        !c04.flows.is_empty(),
        "expected Extends FLOW: path on scoped contracts query"
    );
}

#[test]
fn p4_cross_tier_flow_scoped_contracts_inline_arrow_and_compact_paths() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();

    // Multi-directory fixture: TS frontend calling HTTP + Topic, Python backend handlers,
    // a MethodDrift HTTP contract, an Orphan HTTP contract, a test file, and many decoy
    // neighbor directories so PATHS pruning + sequential renumbering is thoroughly exercised.
    fs::create_dir_all(root.join("frontend/notifications")).unwrap();
    fs::create_dir_all(root.join("backend/api")).unwrap();
    fs::create_dir_all(root.join("backend/tests")).unwrap();
    fs::create_dir_all(root.join("backend/secret")).unwrap();

    fs::write(
        root.join("frontend/notifications/client.ts"),
        "export async function markRead(id: string) {\n  // literal comment with @1/keep and @9/keep\n  return fetch('/api/notifications/read', { method: 'POST' });\n}\nexport function emitReadEvent(id: string) {\n  publish('notification.read', { id });\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("backend/api/routes.py"),
        "def mark_notification_read(req):\n    return {'ok': True}\n\ndef on_notification_read(ev):\n    return ev\n",
    )
    .unwrap();
    fs::write(
        root.join("backend/tests/test_routes.py"),
        "def test_mark_notification_read():\n    return mark_notification_read({})\n",
    )
    .unwrap();
    fs::write(
        root.join("backend/secret/internal.py"),
        "def secret_handler():\n    return None\n",
    )
    .unwrap();

    let pano_dir = root.join(".panograph");
    let snap_dir = pano_dir.join("snapshots");
    fs::create_dir_all(&snap_dir).unwrap();
    let db = open_db_rw(&pano_dir.join("panograph.db")).unwrap();
    db.upsert_package(&PackageRecord {
        pkg_id: PackageId(1),
        name: "app".to_string(),
        root_path: "app".to_string(),
        ecosystem: "mixed".to_string(),
        manifest_rel: String::new(),
        flags: 0,
    })
    .unwrap();

    let mut snap_files = Vec::new();
    let files = [
        (FileId(1), "frontend/notifications/client.ts", 1u8, 0u32),
        (FileId(2), "backend/api/routes.py", 2u8, 0u32),
        (FileId(3), "backend/tests/test_routes.py", 2u8, 1u32),
        (FileId(4), "backend/secret/internal.py", 2u8, 0u32),
    ];
    for (fid, path, lang, flags) in files {
        let fr = FileRecord {
            file_id: fid,
            path: path.to_string(),
            pkg_id: PackageId(1),
            content_hash: vec![fid.raw() as u8; 16],
            git_blob_oid: None,
            language: lang,
            size: 200,
            modified_at: 1,
            indexed_at: 1,
            node_count: 2,
            flags,
            errors: None,
            scip_doc_hash: None,
        };
        db.upsert_file(&fr).unwrap();
        snap_files.push((fid, path.to_string()));
    }

    let nodes = [
        (NodeId(1), FileId(1), 1u8, 1u32, 4u32, "markRead", "frontend/notifications/client.ts::markRead", NODE_FLAG_EXPORTED),
        (NodeId(2), FileId(1), 1u8, 5u32, 7u32, "emitReadEvent", "frontend/notifications/client.ts::emitReadEvent", NODE_FLAG_EXPORTED),
        (NodeId(3), FileId(2), 2u8, 1u32, 2u32, "mark_notification_read", "backend/api/routes.py::mark_notification_read", NODE_FLAG_EXPORTED),
        (NodeId(4), FileId(2), 2u8, 4u32, 5u32, "on_notification_read", "backend/api/routes.py::on_notification_read", NODE_FLAG_EXPORTED),
        (NodeId(5), FileId(3), 2u8, 1u32, 2u32, "test_mark_notification_read", "backend/tests/test_routes.py::test_mark_notification_read", NODE_FLAG_TEST),
        (NodeId(6), FileId(4), 2u8, 1u32, 2u32, "secret_handler", "backend/secret/internal.py::secret_handler", NODE_FLAG_EXPORTED),
    ];
    let mut cg_nodes = Vec::new();
    for (nid, fid, lang, sl, el, name, qname, flags) in nodes {
        db.upsert_node(&NodeRow {
            nid,
            semantic_hash: [nid.raw() as u8; 16],
            file_id: fid,
            pkg_id: PackageId(1),
            kind: NodeKind::Function,
            language: lang,
            flags,
            arity: 1,
            start_line: sl,
            end_line: el,
            start_col: 0,
            end_col: 1,
            sig_hash: nid.raw() as u64,
            name: name.to_string(),
            qualified_name: qname.to_string(),
            docstring: None,
            signature: Some(format!("fn {name}()")),
            decorators: None,
            type_params: None,
            return_type: None,
        })
        .unwrap();
        cg_nodes.push(NodeRecord {
            nid,
            file_id: fid,
            pkg_id: PackageId(1),
            kind: NodeKind::Function,
            lang,
            flags,
            arity: 1,
            start_line: sl,
            end_line: el,
            name: name.to_string(),
            qualified_name: qname.to_string(),
        });
    }

    // Add 12 extra neighbor files across distinct directories (only a subset fit in output)
    // to prove PATHS pruning drops unused aliases and stays strictly sequential @1..@K.
    let mut cg_edges = Vec::new();
    for i in 0..12u32 {
        let fid = FileId(10 + i);
        let nid = NodeId(100 + i);
        let rel = format!("extra/dir_{i:02}/helper_{i:02}.ts");
        fs::create_dir_all(root.join(format!("extra/dir_{i:02}"))).unwrap();
        fs::write(root.join(&rel), format!("export function helper_{i:02}() {{ return {i}; }}\n")).unwrap();
        let fr = FileRecord {
            file_id: fid,
            path: rel.clone(),
            pkg_id: PackageId(1),
            content_hash: vec![(10 + i) as u8; 16],
            git_blob_oid: None,
            language: 1,
            size: 64,
            modified_at: 1,
            indexed_at: 1,
            node_count: 1,
            flags: 0,
            errors: None,
            scip_doc_hash: None,
        };
        db.upsert_file(&fr).unwrap();
        snap_files.push((fid, rel));
        let name = format!("helper_{i:02}");
        db.upsert_node(&NodeRow {
            nid,
            semantic_hash: [nid.raw() as u8; 16],
            file_id: fid,
            pkg_id: PackageId(1),
            kind: NodeKind::Function,
            language: 1,
            flags: NODE_FLAG_EXPORTED,
            arity: 0,
            start_line: 1,
            end_line: 1,
            start_col: 0,
            end_col: 1,
            sig_hash: nid.raw() as u64,
            name: name.clone(),
            qualified_name: name.clone(),
            docstring: None,
            signature: Some(format!("function {name}()")),
            decorators: None,
            type_params: None,
            return_type: None,
        })
        .unwrap();
        cg_nodes.push(NodeRecord {
            nid,
            file_id: fid,
            pkg_id: PackageId(1),
            kind: NodeKind::Function,
            lang: 1,
            flags: NODE_FLAG_EXPORTED,
            arity: 0,
            start_line: 1,
            end_line: 1,
            name: name.clone(),
            qualified_name: name,
        });
        cg_edges.push(CsrEdgeInput::new(
            NodeId(1),
            nid,
            EdgeKind::Calls,
            EdgeFlags::NONE,
            2,
        ));
    }

    // CSR CROSS_TIER HTTP edge: markRead (TS) -> mark_notification_read (Python)
    // Plus a CROSS_TIER edge to a test node (must be filtered by ~test:) and a secret node
    // (must be filtered by ~file:backend/secret*).
    let meta_http = db
        .intern_edge_meta(&EdgeMetaRecord {
            metadata_json: r#"{"contract_type":"http","contract_key":"http::POST::/api/notifications/read"}"#.to_string(),
            synth_by: Some("pano-contracts:fastapi".to_string()),
            registered_at: Some(FileId(1)),
        })
        .unwrap();
    db.upsert_edge(&EdgeRow {
        src: NodeId(1),
        dst: NodeId(3),
        kind: EdgeKind::Calls,
        callsite_line: 3,
        col: 2,
        flags: EdgeFlags::CROSS_TIER | EdgeFlags::SYNTHESIZED,
        meta_id: Some(meta_http),
        confidence: 80,
    })
    .unwrap();
    for dst in [NodeId(3), NodeId(5), NodeId(6)] {
        cg_edges.push(CsrEdgeInput::new(
            NodeId(1),
            dst,
            EdgeKind::Calls,
            EdgeFlags::CROSS_TIER | EdgeFlags::SYNTHESIZED,
            3,
        ));
    }

    // Contracts table:
    // 1. Matched HTTP (already in CSR FLOW -> must NOT duplicate in CONTRACTS:)
    db.insert_contract(&ContractRecord {
        contract_type: ContractKind::Http,
        key: "http::ANY::/api/notifications/read".to_string(),
        role: ContractRole::Consumer as u8,
        seq_order: None,
        file_id: FileId(1),
        pkg_id: PackageId(1),
        nid: Some(NodeId(1)),
        line: 3,
        confidence: 90,
        flags: 0,
        source_tag: Some("fetch".to_string()),
        meta_json: None,
    })
    .unwrap();
    db.insert_contract(&ContractRecord {
        contract_type: ContractKind::Http,
        key: "http::POST::/api/notifications/read".to_string(),
        role: ContractRole::Producer as u8,
        seq_order: None,
        file_id: FileId(2),
        pkg_id: PackageId(1),
        nid: Some(NodeId(3)),
        line: 1,
        confidence: 95,
        flags: 0,
        source_tag: Some("fastapi".to_string()),
        meta_json: None,
    })
    .unwrap();
    // 2. Matched Topic (NOT in CSR edges -> MUST be folded from c_report into FLOW: AND omitted from CONTRACTS:!)
    db.insert_contract(&ContractRecord {
        contract_type: ContractKind::Topic,
        key: "topic::notification.read".to_string(),
        role: ContractRole::Producer as u8,
        seq_order: None,
        file_id: FileId(1),
        pkg_id: PackageId(1),
        nid: Some(NodeId(2)),
        line: 6,
        confidence: 90,
        flags: 0,
        source_tag: Some("publish".to_string()),
        meta_json: None,
    })
    .unwrap();
    db.insert_contract(&ContractRecord {
        contract_type: ContractKind::Topic,
        key: "topic::notification.read".to_string(),
        role: ContractRole::Consumer as u8,
        seq_order: None,
        file_id: FileId(2),
        pkg_id: PackageId(1),
        nid: Some(NodeId(4)),
        line: 4,
        confidence: 90,
        flags: 0,
        source_tag: Some("subscribe".to_string()),
        meta_json: None,
    })
    .unwrap();
    // 3. MethodDrift HTTP (consumer GET vs producer DELETE -> MUST appear in CONTRACTS: as Drift!)
    db.insert_contract(&ContractRecord {
        contract_type: ContractKind::Http,
        key: "http::GET::/api/notifications/clear".to_string(),
        role: ContractRole::Consumer as u8,
        seq_order: None,
        file_id: FileId(1),
        pkg_id: PackageId(1),
        nid: Some(NodeId(1)),
        line: 3,
        confidence: 90,
        flags: 0,
        source_tag: Some("axios".to_string()),
        meta_json: None,
    })
    .unwrap();
    db.insert_contract(&ContractRecord {
        contract_type: ContractKind::Http,
        key: "http::DELETE::/api/notifications/clear".to_string(),
        role: ContractRole::Producer as u8,
        seq_order: None,
        file_id: FileId(2),
        pkg_id: PackageId(1),
        nid: Some(NodeId(3)),
        line: 1,
        confidence: 95,
        flags: 0,
        source_tag: Some("fastapi".to_string()),
        meta_json: None,
    })
    .unwrap();
    // 4. Orphan HTTP -> MUST appear in CONTRACTS: as Orphan!
    db.insert_contract(&ContractRecord {
        contract_type: ContractKind::Http,
        key: "http::GET::/api/legacy/orphan".to_string(),
        role: ContractRole::Consumer as u8,
        seq_order: None,
        file_id: FileId(1),
        pkg_id: PackageId(1),
        nid: Some(NodeId(1)),
        line: 3,
        confidence: 80,
        flags: 0,
        source_tag: Some("fetch".to_string()),
        meta_json: None,
    })
    .unwrap();

    let snap_input = SnapshotBuildInput {
        epoch: 1,
        nonce: 42,
        repo_fingerprint: [0xCD; 32],
        base_commit_oid: [0x22; 20],
        pkg_count: 1,
        files: snap_files,
        nodes: cg_nodes,
        edges: cg_edges,
        contracts: Vec::new(),
        is_portable: false,
    };
    CgSnapshotBuilder::write_atomic(&snap_input, &snap_dir.join("graph.1.cg")).unwrap();
    CurrentManifest {
        version_envelope: VersionEnvelope::current(),
        repo_fingerprint: "cd".repeat(32),
        base_commit_oid: "22".repeat(20),
        epoch: 1,
        nonce: 42,
        delta_seq: 0,
        db_wal_gen: 1,
    }
    .write_atomic(&pano_dir.join(CURRENT_MANIFEST_FILE))
    .unwrap();

    let engine = QueryEngine::open(root).unwrap();

    // A. Scoped query `file:frontend/* & ~test: & ~file:backend/secret* & (markRead emitReadEvent)`
    // MUST surface BOTH HTTP (CSR) and Topic (folded from c_report) cross-tier flows,
    // while strictly excluding `test_mark_notification_read` and `secret_handler`!
    let scoped = engine
        .find(
            "file:frontend/* & ~test: & ~file:backend/secret* & (markRead emitReadEvent)",
            &FindOptions::default(),
        )
        .unwrap();
    assert!(
        scoped
            .flows
            .iter()
            .any(|f| f.has_cross_tier
                && f.hops
                    .iter()
                    .any(|h| h.from_name == "markRead" && h.to_name == "mark_notification_read")),
        "expected HTTP cross-tier flow across file:frontend/* scope, got: {:?}",
        scoped.flows
    );
    assert!(
        scoped
            .flows
            .iter()
            .any(|f| f.has_cross_tier
                && f.hops
                    .iter()
                    .any(|h| h.from_name == "emitReadEvent" && h.to_name == "on_notification_read")),
        "expected folded Topic cross-tier flow across file:frontend/* scope, got: {:?}",
        scoped.flows
    );
    assert!(
        !scoped.flows.iter().any(|f| f.hops.iter().any(|h| h.to_name == "test_mark_notification_read")),
        "~test: must still exclude test endpoints on cross-tier edges"
    );
    assert!(
        !scoped.flows.iter().any(|f| f.hops.iter().any(|h| h.to_name == "secret_handler")),
        "~file:backend/secret* must still exclude explicitly excluded files on cross-tier edges"
    );

    // B. Knapsack rendering:
    //  - Matched contracts already in FLOW: are NOT duplicated in CONTRACTS:
    //  - Drift & Orphan still appear in CONTRACTS:
    //  - PATHS: has ZERO unreferenced @N entries, strictly sequential @1..@K
    //  - Verbatim code comment `@1/keep and @9/keep` inside SRC: is untouched!
    let packed = pack_find_result(
        &engine,
        &scoped,
        &KnapsackOptions {
            max_chars: 8000,
            ..KnapsackOptions::default()
        },
        None,
    );
    assert!(packed.total_chars <= 8000);
    assert!(
        packed.text.contains("cross-tier HTTP POST /api/notifications/read"),
        "expected crisp HTTP cross-tier label in FLOW:\n{}",
        packed.text
    );
    assert!(
        packed.text.contains("cross-tier Topic notification.read"),
        "expected crisp Topic cross-tier label in FLOW:\n{}",
        packed.text
    );
    assert!(
        packed.text.contains("// literal comment with @1/keep and @9/keep"),
        "verbatim code lines in SRC: must never be modified by PathLegend renumbering:\n{}",
        packed.text
    );
    if let Some((_, after_contracts)) = packed.text.split_once("CONTRACTS:\n") {
        let contracts_section = after_contracts
            .split("\nSRC:\n")
            .next()
            .unwrap_or(after_contracts);
        assert!(
            !contracts_section.contains("/api/notifications/read"),
            "Matched HTTP contract already in FLOW: must not duplicate in CONTRACTS:\n{contracts_section}"
        );
        assert!(
            !contracts_section.contains("notification.read"),
            "Matched Topic contract already in FLOW: must not duplicate in CONTRACTS:\n{contracts_section}"
        );
        assert!(
            contracts_section.contains("/api/notifications/clear")
                && contracts_section.contains("[Drift]"),
            "MethodDrift contract must remain in CONTRACTS:\n{contracts_section}"
        );
        assert!(
            contracts_section.contains("/api/legacy/orphan")
                && contracts_section.contains("[Orphan]"),
            "Orphan contract must remain in CONTRACTS:\n{contracts_section}"
        );
    } else {
        panic!("expected CONTRACTS: section for Drift & Orphan entries:\n{}", packed.text);
    }

    // Verify PATHS: sequential @1..@K with zero unreferenced aliases!
    let mut declared_aliases: Vec<usize> = Vec::new();
    let mut body_non_code = String::new();
    for line in packed.text.lines() {
        if let Some(rest) = line.strip_prefix("PATHS: ") {
            for tok in rest.split_whitespace() {
                if let Some((num_s, _)) = tok.strip_prefix('@').and_then(|s| s.split_once('=')) {
                    declared_aliases.push(num_s.parse::<usize>().unwrap());
                }
            }
        } else if !line.starts_with("PANO: ") {
            let is_code = line.strip_prefix("  ").is_some_and(|r| {
                let d = r.bytes().take_while(u8::is_ascii_digit).count();
                d > 0 && r.as_bytes().get(d) == Some(&b'\t')
            });
            if !is_code {
                body_non_code.push_str(line);
                body_non_code.push('\n');
            }
        }
    }
    let expected_seq: Vec<usize> = (1..=declared_aliases.len()).collect();
    assert_eq!(
        declared_aliases, expected_seq,
        "PATHS aliases must be strictly sequential 1..=K:\n{}",
        packed.text
    );
    for &alias in &declared_aliases {
        let needle = format!("@{alias}/");
        assert!(
            body_non_code.contains(&needle),
            "PATHS alias @{alias} is unreferenced in rendered output!\n{}",
            packed.text
        );
    }

    // C. Inline `A ~> B` and `~test: & (A ~> B)` in `find()` resolve cross-tier path + endpoint SRC in ONE call!
    for q in [
        "markRead ~> mark_notification_read",
        "~test: & (markRead ~> mark_notification_read)",
    ] {
        let res = engine.find(q, &FindOptions::default()).unwrap();
        assert!(
            !res.flows.is_empty() && res.flows[0].has_cross_tier,
            "query `{q}` must return cross-tier FLOW, got: {:?}",
            res.flows
        );
        let out = pack_find_result(&engine, &res, &KnapsackOptions::default(), None);
        assert!(
            out.text.contains("FLOW:")
                && out.text.contains("cross-tier HTTP POST /api/notifications/read")
                && out.text.contains("SRC:")
                && out.text.contains("export async function markRead")
                && out.text.contains("def mark_notification_read"),
            "inline `{q}` must emit FLOW + both endpoint SRC bodies in one call:\n{}",
            out.text
        );
    }
}

#[test]
fn p5_waypoint_chain_hop_depth_literal_enclosing_and_primary_class_parity() {
    // 1. Selector AST parsing for `~>N`, strict waypoint chains `A ~> B ~> C`, `literal:`, and 1-char `g`.
    let chain = parse_selector("start ~>2 middle ~>4 finish").unwrap();
    let (legs, hops) = chain.flatten_flow_chain().expect("must flatten 3-leg chain");
    assert_eq!(legs.len(), 3);
    assert_eq!(hops, vec![Some(2), Some(4)]);

    let scoped_chain = parse_selector("~test: & (start ~>2 middle ~> finish)").unwrap();
    let (scope, slegs, shops) = scoped_chain
        .as_scoped_flow_chain()
        .expect("must recognize scoped 3-leg flow chain");
    assert!(scope.is_some());
    assert_eq!(slegs.len(), 3);
    assert_eq!(shops, vec![Some(2), None]);

    // `~>0` must reject with E104; `~>15` clamps to MAX_TRAVERSAL_DEPTH (10).
    let zero_err = parse_selector("start ~>0 finish").unwrap_err();
    assert_eq!(zero_err.code, "E104");
    let clamped = parse_selector("start ~>15 finish").unwrap();
    let (_, ch) = clamped.flatten_flow_chain().unwrap();
    assert_eq!(ch, vec![Some(pano_query::MAX_TRAVERSAL_DEPTH)]);

    // `literal:"..."` alias parses identically to `lit:"..."`.
    let lit_alias = parse_selector("literal:\"DEVICE_SLOT_UNAVAILABLE\"").unwrap();
    assert_eq!(
        lit_alias,
        SelectorExpr::Predicate(pano_query::Predicate::Lit(
            "DEVICE_SLOT_UNAVAILABLE".to_string()
        ))
    );

    // Scoped NL stopword filter preserves genuine 1-char symbol `g` while dropping possessive `s`.
    let kept_g = pano_query::selector::filter_bag_stopwords(&[
        "How", "does", "Flask", "implement", "the", "g", "object",
    ]);
    assert!(
        kept_g.contains(&"g"),
        "filter_bag_stopwords must preserve 1-char identifier `g`, got {kept_g:?}"
    );
    let dropped_s = pano_query::selector::filter_bag_stopwords(&[
        "How", "does", "Gin", "s", "Context", "implement", "request", "handling",
    ]);
    assert!(
        !dropped_s.contains(&"s"),
        "filter_bag_stopwords must still drop possessive artifact `s`, got {dropped_s:?}"
    );

    // 2. Build a realistic D1 fixture testing:
    //    - Strict waypoint routing (shortcut `start -> finish` MUST NOT bypass `middle` or `detour`)
    //    - Hop-depth cap (`h0 -> h1 -> h2 -> h3`: `~>2` fails, `~>3` succeeds)
    //    - String-literal / error-code -> enclosing-function Tier-1 `SRC:` promotion
    //    - Primary-class method recall beyond per-file slot 3 (`Config::from_file`)
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let pano = root.join(".panograph");
    let snaps = pano.join("snapshots");
    fs::create_dir_all(&snaps).unwrap();

    let files_disk = [
        (
            "src/flow.ts",
            "export function start() {\n  middle();\n  finish();\n}\n\nexport function middle() {\n  finish();\n}\n\nexport function detour() {\n  return 0;\n}\n\nexport function finish() {\n  return 1;\n}\n\nexport function h0() { return h1(); }\nexport function h1() { return h2(); }\nexport function h2() { return h3(); }\nexport function h3() { return 42; }\n",
        ),
        (
            "src/admission.py",
            "def unrelated_helper():\n    return 1\n\ndef admit_device_slot(turn_id):\n    # Return explicit error code when capacity is full\n    return {\"error\": \"DEVICE_SLOT_UNAVAILABLE\", \"turn\": turn_id}\n\ndef subscribe_rpc():\n    payload = '{\"jsonrpc\":\"2.0\",\"method\":\"events.subscribe\"}'\n    return payload\n",
        ),
        (
            "src/config.py",
            "class Config:\n    \"\"\"Configuration dictionary loader.\"\"\"\n    def from_envvar(self): \"\"\"Load configuration from envvar.\"\"\"\n        return True\n    def from_pyfile(self): \"\"\"Load configuration from python file.\"\"\"\n        return True\n    def from_object(self): \"\"\"Load configuration from object.\"\"\"\n        return True\n    def from_file(self): \"\"\"Load configuration from a file using a loader.\"\"\"\n        return True\n",
        ),
        (
            "src/globals.py",
            "g = LocalProxy()\n",
        ),
    ];
    for (rel, body) in files_disk {
        let abs = root.join(rel);
        fs::create_dir_all(abs.parent().unwrap()).unwrap();
        fs::write(&abs, body).unwrap();
    }

    let db = open_db_rw(&pano.join("panograph.db")).unwrap();
    db.conn()
        .execute(
            "INSERT OR REPLACE INTO packages (pkg_id, name, root_path, ecosystem, manifest_rel, flags)
             VALUES (0, 'root', '', 'multi', '', 0)",
            [],
        )
        .unwrap();
    let file_rows = [
        (1u32, "src/flow.ts", 1u8),
        (2, "src/admission.py", 2),
        (3, "src/config.py", 2),
        (4, "src/globals.py", 2),
    ];
    for (fid, path, lang) in file_rows {
        db.conn()
            .execute(
                "INSERT INTO files (file_id, path, pkg_id, content_hash, language, size, modified_at, indexed_at, node_count, flags)
                 VALUES (?1, ?2, 0, X'01020304', ?3, 500, 1, 1, 1, 0)",
                rusqlite::params![fid, path, lang],
            )
            .unwrap();
    }

    let nodes = vec![
        NodeRecord { nid: NodeId(1), file_id: FileId(1), pkg_id: PackageId::ROOT, kind: NodeKind::Function, lang: 1, flags: NODE_FLAG_EXPORTED, arity: 0, start_line: 1, end_line: 4, name: "start".into(), qualified_name: "start".into() },
        NodeRecord { nid: NodeId(2), file_id: FileId(1), pkg_id: PackageId::ROOT, kind: NodeKind::Function, lang: 1, flags: NODE_FLAG_EXPORTED, arity: 0, start_line: 6, end_line: 8, name: "middle".into(), qualified_name: "middle".into() },
        NodeRecord { nid: NodeId(3), file_id: FileId(1), pkg_id: PackageId::ROOT, kind: NodeKind::Function, lang: 1, flags: NODE_FLAG_EXPORTED, arity: 0, start_line: 10, end_line: 12, name: "detour".into(), qualified_name: "detour".into() },
        NodeRecord { nid: NodeId(4), file_id: FileId(1), pkg_id: PackageId::ROOT, kind: NodeKind::Function, lang: 1, flags: NODE_FLAG_EXPORTED, arity: 0, start_line: 14, end_line: 16, name: "finish".into(), qualified_name: "finish".into() },
        NodeRecord { nid: NodeId(5), file_id: FileId(1), pkg_id: PackageId::ROOT, kind: NodeKind::Function, lang: 1, flags: NODE_FLAG_EXPORTED, arity: 0, start_line: 18, end_line: 18, name: "h0".into(), qualified_name: "h0".into() },
        NodeRecord { nid: NodeId(6), file_id: FileId(1), pkg_id: PackageId::ROOT, kind: NodeKind::Function, lang: 1, flags: NODE_FLAG_EXPORTED, arity: 0, start_line: 19, end_line: 19, name: "h1".into(), qualified_name: "h1".into() },
        NodeRecord { nid: NodeId(7), file_id: FileId(1), pkg_id: PackageId::ROOT, kind: NodeKind::Function, lang: 1, flags: NODE_FLAG_EXPORTED, arity: 0, start_line: 20, end_line: 20, name: "h2".into(), qualified_name: "h2".into() },
        NodeRecord { nid: NodeId(8), file_id: FileId(1), pkg_id: PackageId::ROOT, kind: NodeKind::Function, lang: 1, flags: NODE_FLAG_EXPORTED, arity: 0, start_line: 21, end_line: 21, name: "h3".into(), qualified_name: "h3".into() },
        NodeRecord { nid: NodeId(9), file_id: FileId(2), pkg_id: PackageId::ROOT, kind: NodeKind::Function, lang: 2, flags: NODE_FLAG_EXPORTED, arity: 0, start_line: 1, end_line: 2, name: "unrelated_helper".into(), qualified_name: "unrelated_helper".into() },
        NodeRecord { nid: NodeId(10), file_id: FileId(2), pkg_id: PackageId::ROOT, kind: NodeKind::Function, lang: 2, flags: NODE_FLAG_EXPORTED, arity: 1, start_line: 4, end_line: 6, name: "admit_device_slot".into(), qualified_name: "admit_device_slot".into() },
        NodeRecord { nid: NodeId(11), file_id: FileId(2), pkg_id: PackageId::ROOT, kind: NodeKind::Function, lang: 2, flags: NODE_FLAG_EXPORTED, arity: 0, start_line: 8, end_line: 10, name: "subscribe_rpc".into(), qualified_name: "subscribe_rpc".into() },
        NodeRecord { nid: NodeId(12), file_id: FileId(3), pkg_id: PackageId::ROOT, kind: NodeKind::Class, lang: 2, flags: NODE_FLAG_EXPORTED, arity: 0, start_line: 1, end_line: 10, name: "Config".into(), qualified_name: "Config".into() },
        NodeRecord { nid: NodeId(13), file_id: FileId(3), pkg_id: PackageId::ROOT, kind: NodeKind::Method, lang: 2, flags: NODE_FLAG_EXPORTED, arity: 1, start_line: 3, end_line: 4, name: "from_envvar".into(), qualified_name: "Config::from_envvar".into() },
        NodeRecord { nid: NodeId(14), file_id: FileId(3), pkg_id: PackageId::ROOT, kind: NodeKind::Method, lang: 2, flags: NODE_FLAG_EXPORTED, arity: 1, start_line: 5, end_line: 6, name: "from_pyfile".into(), qualified_name: "Config::from_pyfile".into() },
        NodeRecord { nid: NodeId(15), file_id: FileId(3), pkg_id: PackageId::ROOT, kind: NodeKind::Method, lang: 2, flags: NODE_FLAG_EXPORTED, arity: 1, start_line: 7, end_line: 8, name: "from_object".into(), qualified_name: "Config::from_object".into() },
        NodeRecord { nid: NodeId(16), file_id: FileId(3), pkg_id: PackageId::ROOT, kind: NodeKind::Method, lang: 2, flags: NODE_FLAG_EXPORTED, arity: 1, start_line: 9, end_line: 10, name: "from_file".into(), qualified_name: "Config::from_file".into() },
        NodeRecord { nid: NodeId(17), file_id: FileId(4), pkg_id: PackageId::ROOT, kind: NodeKind::Variable, lang: 2, flags: NODE_FLAG_EXPORTED, arity: 0, start_line: 1, end_line: 1, name: "g".into(), qualified_name: "g".into() },
    ];
    for n in &nodes {
        let doc = match n.name.as_str() {
            "Config" => Some("Configuration dictionary loader"),
            "from_envvar" => Some("Load configuration from envvar"),
            "from_pyfile" => Some("Load configuration from python file"),
            "from_object" => Some("Load configuration from object"),
            "from_file" => Some("Load configuration from a file using a loader"),
            _ => None,
        };
        db.conn()
            .execute(
                "INSERT INTO nodes (nid, semantic_hash, file_id, pkg_id, kind, language, flags, arity, name, qualified_name, docstring, start_line, end_line)
                 VALUES (?1, zeroblob(16), ?2, 0, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                rusqlite::params![n.nid.raw(), n.file_id.raw(), n.kind as u8, n.lang, n.flags, n.arity, n.name, n.qualified_name, doc, n.start_line, n.end_line],
            )
            .unwrap();
        db.conn()
            .execute(
                "INSERT INTO nodes_fts (rowid, name, qualified_name, docstring, signature) VALUES (?1, ?2, ?3, ?4, '')",
                rusqlite::params![n.nid.raw(), n.name, n.qualified_name, doc.unwrap_or("")],
            )
            .unwrap();
    }
    db.conn()
        .execute(
            "INSERT INTO file_content_fts (rowid, file_path, imports, literals, split_names, body_tokens)
             VALUES (2, 'src/admission.py', '', 'DEVICE_SLOT_UNAVAILABLE jsonrpc events.subscribe', 'admit device slot subscribe rpc', 'DEVICE_SLOT_UNAVAILABLE jsonrpc events subscribe turn_id')",
            [],
        )
        .unwrap();

    let edges = vec![
        // Direct shortcut `start -> finish` AND 2-leg `start -> middle -> finish`!
        CsrEdgeInput::new(NodeId(1), NodeId(4), EdgeKind::Calls, EdgeFlags::NONE, 3),
        CsrEdgeInput::new(NodeId(1), NodeId(2), EdgeKind::Calls, EdgeFlags::NONE, 2),
        CsrEdgeInput::new(NodeId(2), NodeId(4), EdgeKind::Calls, EdgeFlags::NONE, 7),
        // 3-hop chain `h0 -> h1 -> h2 -> h3`
        CsrEdgeInput::new(NodeId(5), NodeId(6), EdgeKind::Calls, EdgeFlags::NONE, 18),
        CsrEdgeInput::new(NodeId(6), NodeId(7), EdgeKind::Calls, EdgeFlags::NONE, 19),
        CsrEdgeInput::new(NodeId(7), NodeId(8), EdgeKind::Calls, EdgeFlags::NONE, 20),
        // Config contains methods
        CsrEdgeInput::new(NodeId(12), NodeId(13), EdgeKind::Contains, EdgeFlags::NONE, 3),
        CsrEdgeInput::new(NodeId(12), NodeId(14), EdgeKind::Contains, EdgeFlags::NONE, 5),
        CsrEdgeInput::new(NodeId(12), NodeId(15), EdgeKind::Contains, EdgeFlags::NONE, 7),
        CsrEdgeInput::new(NodeId(12), NodeId(16), EdgeKind::Contains, EdgeFlags::NONE, 9),
    ];
    let snap_input = SnapshotBuildInput {
        epoch: 1,
        nonce: 99,
        repo_fingerprint: [0xEF; 32],
        base_commit_oid: [0x33; 20],
        pkg_count: 1,
        files: file_rows
            .iter()
            .map(|(fid, p, _)| (FileId(*fid), (*p).to_string()))
            .collect(),
        nodes,
        edges,
        contracts: Vec::new(),
        is_portable: false,
    };
    CgSnapshotBuilder::write_atomic(&snap_input, &snaps.join("graph.1.cg")).unwrap();
    CurrentManifest {
        version_envelope: VersionEnvelope::current(),
        repo_fingerprint: "ef".repeat(32),
        base_commit_oid: "33".repeat(20),
        epoch: 1,
        nonce: 99,
        delta_seq: 0,
        db_wal_gen: 1,
    }
    .write_atomic(&pano.join(CURRENT_MANIFEST_FILE))
    .unwrap();
    drop(db);

    let engine = QueryEngine::open(root).unwrap();

    // 2a. Strict 3-leg waypoint chaining: MUST route through `middle`, MUST NOT shortcut `start -> finish`!
    let wp_ok = engine.find("start ~> middle ~> finish", &FindOptions::default()).unwrap();
    assert_eq!(wp_ok.flows.len(), 1, "expected 1 stitched 3-leg flow: {:?}", wp_ok.flows);
    assert_eq!(
        wp_ok.flows[0].nodes,
        vec![NodeId(1), NodeId(2), NodeId(4)],
        "3-leg chain must pass strictly through `middle` (not shortcut start->finish)"
    );
    let wp_scoped = engine
        .find("~test: & (start ~> middle ~> finish)", &FindOptions::default())
        .unwrap();
    assert_eq!(wp_scoped.flows[0].nodes, vec![NodeId(1), NodeId(2), NodeId(4)]);

    // Unreachable waypoint `detour`: MUST return 0 flows (never shortcut around `detour`)!
    let wp_fail = engine.find("start ~> detour ~> finish", &FindOptions::default()).unwrap();
    assert!(
        wp_fail.flows.is_empty(),
        "unreachable waypoint `detour` must yield 0 flows, got: {:?}",
        wp_fail.flows
    );

    // 2b. Hop-depth modifier `~>2` vs `~>3` on 3-hop chain `h0 -> h1 -> h2 -> h3`:
    let hop2 = engine.find("h0 ~>2 h3", &FindOptions::default()).unwrap();
    assert!(
        hop2.flows.is_empty(),
        "3-hop chain must NOT satisfy `~>2`, got: {:?}",
        hop2.flows
    );
    let hop3 = engine.find("h0 ~>3 h3", &FindOptions::default()).unwrap();
    assert_eq!(hop3.flows.len(), 1);
    assert_eq!(hop3.flows[0].nodes, vec![NodeId(5), NodeId(6), NodeId(7), NodeId(8)]);

    // 2c. String-literal / error-code -> enclosing-function Tier-1 `SRC:` promotion!
    for q in [
        "literal:\"DEVICE_SLOT_UNAVAILABLE\"",
        "\"DEVICE_SLOT_UNAVAILABLE\"",
        "root turn fails DEVICE_SLOT_UNAVAILABLE",
    ] {
        let res = engine.find(q, &FindOptions::default()).unwrap();
        assert!(
            res.matches.iter().any(|m| m.detail.name == "admit_device_slot"),
            "query `{q}` must promote enclosing function `admit_device_slot`, got: {:?}",
            res.matches.iter().map(|m| &m.detail.name).collect::<Vec<_>>()
        );
        let packed = pack_find_result(&engine, &res, &KnapsackOptions::default(), None);
        assert!(
            packed.text.contains("SRC:")
                && packed.text.contains("def admit_device_slot")
                && packed.text.contains("DEVICE_SLOT_UNAVAILABLE"),
            "query `{q}` must emit enclosing function body in SRC:\n{}",
            packed.text
        );
    }
    let rpc_res = engine.find("How does subscribe connect with jsonrpc?", &FindOptions::default()).unwrap();
    let rpc_packed = pack_find_result(&engine, &rpc_res, &KnapsackOptions::default(), None);
    assert!(
        rpc_packed.text.contains("def subscribe_rpc") && rpc_packed.text.contains("jsonrpc"),
        "rare protocol literal `jsonrpc` must promote enclosing `subscribe_rpc` into SRC:\n{}",
        rpc_packed.text
    );

    // 2d. Primary-class methods & `pano_op` 1-char `g` parity:
    let cfg_res = engine
        .find("~test: & (How does app implement configuration loading from files)", &FindOptions::default())
        .unwrap();
    let cfg_packed = pack_find_result(&engine, &cfg_res, &KnapsackOptions::default(), None);
    for method in ["Config", "from_envvar", "from_pyfile", "from_object", "from_file"] {
        assert!(
            cfg_packed.text.contains(method),
            "expected primary-class symbol `{method}` in output:\n{}",
            cfg_packed.text
        );
    }
    let g_op = engine
        .find("~test: & ~file:docs_src/* & ~file:examples/* & (How does app implement the g object)", &FindOptions::default())
        .unwrap();
    assert!(
        g_op.matches.iter().any(|m| m.detail.name == "g"),
        "scoped pano_op query must retain 1-char symbol `g`, got: {:?}",
        g_op.matches.iter().map(|m| &m.detail.name).collect::<Vec<_>>()
    );
}

#[test]
fn k2_weakest_hop_flow_and_hub_truncation_50plus_callers_and_tia_labels() {
    use pano_core::ProvenanceTier;
    use pano_storage::cg_format::NODE_FLAG_MACRO_HEAVY;
    use pano_storage::ObservedEdgeRecord;

    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();

    // 1. Hub + 3-hop confidence chain + macro-heavy C file + 55 callers + observed/static tests.
    let mut callers_src = String::new();
    for i in 0..55 {
        callers_src.push_str(&format!(
            "pub fn caller_{i:02}() {{ core_dispatch({i}); }}\n"
        ));
    }
    write_file(
        root,
        "src/hub.rs",
        "pub fn core_dispatch(x: i32) -> i32 { x + 1 }\n\
         pub fn entry_api() { middle_handler(); }\n\
         pub fn middle_handler() { dynamic_router(); }\n\
         pub fn dynamic_router() { sink_exec(); }\n\
         pub fn sink_exec() {}\n",
    );
    write_file(root, "src/callers.rs", &callers_src);
    write_file(
        root,
        "src/macros.c",
        "#define GEN_FN(x) int macro_sym_##x(void) { return x; }\nint macro_target(void) { return 7; }\n",
    );
    write_file(
        root,
        "tests/hub_test.rs",
        "pub fn test_observed_dispatch() {}\npub fn test_static_dispatch() { core_dispatch(1); }\n",
    );

    let pano_dir = root.join(".panograph");
    let snap_dir = pano_dir.join("snapshots");
    fs::create_dir_all(&snap_dir).unwrap();
    let db_path = pano_dir.join("panograph.db");
    let db = open_db_rw(&db_path).unwrap();
    db.upsert_package(&PackageRecord {
        pkg_id: PackageId(0),
        name: "k2pkg".to_string(),
        root_path: String::new(),
        ecosystem: "cargo".to_string(),
        manifest_rel: "Cargo.toml".to_string(),
        flags: 0,
    })
    .unwrap();

    let rust_lang = pano_resolve::language_to_u8("rust");
    let c_lang = pano_resolve::language_to_u8("c");
    let f_hub = FileId(1);
    let f_callers = FileId(2);
    let f_macros = FileId(3);
    let f_tests = FileId(4);

    let files = vec![
        (f_hub, "src/hub.rs", rust_lang, 0u32, 6u32),
        (f_callers, "src/callers.rs", rust_lang, 0u32, 56u32),
        (f_macros, "src/macros.c", c_lang, 0u32, 2u32),
        (f_tests, "tests/hub_test.rs", rust_lang, 2u32, 3u32),
    ];
    let mut snap_files = Vec::new();
    for &(fid, path, lang, flags, ncnt) in &files {
        let content = fs::read_to_string(root.join(path)).unwrap_or_default();
        db.upsert_file(&FileRecord {
            file_id: fid,
            path: path.to_string(),
            pkg_id: PackageId(0),
            content_hash: blake3::hash(content.as_bytes()).as_bytes().to_vec(),
            git_blob_oid: None,
            language: lang,
            size: content.len() as i64,
            modified_at: 1000,
            indexed_at: 1000,
            node_count: ncnt,
            flags,
            errors: None,
            scip_doc_hash: None,
        })
        .unwrap();
        snap_files.push((fid, path.to_string()));
    }

    let mut nodes: Vec<NodeRecord> = Vec::new();
    let mut node_rows: Vec<NodeRow> = Vec::new();
    let mut next_nid = 1u32;
    let mut push_node = |fid: FileId,
                         lang: u8,
                         kind: NodeKind,
                         name: &str,
                         qname: &str,
                         sl: u32,
                         el: u32,
                         flags: u32|
     -> NodeId {
        let nid = NodeId(next_nid);
        next_nid += 1;
        let hash = *blake3::hash(qname.as_bytes()).as_bytes();
        let mut sh = [0u8; 16];
        sh.copy_from_slice(&hash[..16]);
        nodes.push(NodeRecord {
            nid,
            file_id: fid,
            pkg_id: PackageId(0),
            kind,
            lang,
            flags,
            arity: 0,
            start_line: sl,
            end_line: el,
            name: name.to_string(),
            qualified_name: qname.to_string(),
        });
        node_rows.push(NodeRow {
            nid,
            semantic_hash: sh,
            file_id: fid,
            pkg_id: PackageId(0),
            kind,
            language: lang,
            flags,
            arity: 0,
            start_line: sl,
            end_line: el,
            start_col: 0,
            end_col: 1,
            sig_hash: 0,
            name: name.to_string(),
            qualified_name: qname.to_string(),
            docstring: None,
            signature: Some(format!("fn {name}()")),
            decorators: None,
            type_params: None,
            return_type: None,
        });
        nid
    };

    let _fn_hub = push_node(f_hub, rust_lang, NodeKind::File, "hub.rs", "src/hub.rs", 1, 5, 0);
    let n_dispatch = push_node(f_hub, rust_lang, NodeKind::Function, "core_dispatch", "core_dispatch", 1, 1, NODE_FLAG_EXPORTED);
    let n_entry = push_node(f_hub, rust_lang, NodeKind::Function, "entry_api", "entry_api", 2, 2, NODE_FLAG_EXPORTED);
    let n_mid = push_node(f_hub, rust_lang, NodeKind::Function, "middle_handler", "middle_handler", 3, 3, NODE_FLAG_EXPORTED);
    let n_dyn = push_node(f_hub, rust_lang, NodeKind::Function, "dynamic_router", "dynamic_router", 4, 4, NODE_FLAG_EXPORTED);
    let n_sink = push_node(f_hub, rust_lang, NodeKind::Function, "sink_exec", "sink_exec", 5, 5, NODE_FLAG_EXPORTED);

    let _fn_callers = push_node(f_callers, rust_lang, NodeKind::File, "callers.rs", "src/callers.rs", 1, 55, 0);
    let mut caller_nids = Vec::new();
    for i in 0..55u32 {
        let cname = format!("caller_{i:02}");
        caller_nids.push(push_node(
            f_callers,
            rust_lang,
            NodeKind::Function,
            &cname,
            &cname,
            i + 1,
            i + 1,
            NODE_FLAG_EXPORTED,
        ));
    }

    let _fn_macros = push_node(
        f_macros,
        c_lang,
        NodeKind::File,
        "macros.c",
        "src/macros.c",
        1,
        2,
        NODE_FLAG_MACRO_HEAVY,
    );
    let _n_macro_target = push_node(
        f_macros,
        c_lang,
        NodeKind::Function,
        "macro_target",
        "macro_target",
        2,
        2,
        NODE_FLAG_EXPORTED,
    );

    let _fn_tests = push_node(f_tests, rust_lang, NodeKind::File, "hub_test.rs", "tests/hub_test.rs", 1, 2, NODE_FLAG_TEST);
    let n_test_obs = push_node(
        f_tests,
        rust_lang,
        NodeKind::Function,
        "test_observed_dispatch",
        "test_observed_dispatch",
        1,
        1,
        NODE_FLAG_TEST,
    );
    let n_test_static = push_node(
        f_tests,
        rust_lang,
        NodeKind::Function,
        "test_static_dispatch",
        "test_static_dispatch",
        2,
        2,
        NODE_FLAG_TEST,
    );

    for nr in &node_rows {
        db.upsert_node(nr).unwrap();
    }

    let mut edges: Vec<CsrEdgeInput> = Vec::new();
    // 55 callers -> core_dispatch
    for (i, &cnid) in caller_nids.iter().enumerate() {
        edges.push(CsrEdgeInput {
            src: cnid,
            dst: n_dispatch,
            kind: EdgeKind::Calls,
            flags: EdgeFlags::NONE.with_provenance(ProvenanceTier::Extracted),
            callsite_line: (i as u32) + 1,
            confidence: 100,
        });
    }
    // 3-hop chain with confidences 100 -> 65 -> 20
    edges.push(CsrEdgeInput {
        src: n_entry,
        dst: n_mid,
        kind: EdgeKind::Calls,
        flags: EdgeFlags::NONE.with_provenance(ProvenanceTier::Extracted),
        callsite_line: 2,
        confidence: 100,
    });
    edges.push(CsrEdgeInput {
        src: n_mid,
        dst: n_dyn,
        kind: EdgeKind::Calls,
        flags: EdgeFlags::SYNTHESIZED.with_provenance(ProvenanceTier::Inferred),
        callsite_line: 3,
        confidence: 65,
    });
    edges.push(CsrEdgeInput {
        src: n_dyn,
        dst: n_sink,
        kind: EdgeKind::Calls,
        flags: EdgeFlags::DYNAMIC.with_provenance(ProvenanceTier::Ambiguous),
        callsite_line: 4,
        confidence: 20,
    });
    // Static test -> core_dispatch
    edges.push(CsrEdgeInput {
        src: n_test_static,
        dst: n_dispatch,
        kind: EdgeKind::Calls,
        flags: EdgeFlags::NONE.with_provenance(ProvenanceTier::Extracted),
        callsite_line: 2,
        confidence: 100,
    });

    for e in &edges {
        db.upsert_edge(&EdgeRow {
            src: e.src,
            dst: e.dst,
            kind: e.kind,
            callsite_line: e.callsite_line,
            col: 0,
            flags: e.flags,
            meta_id: None,
            confidence: e.confidence,
        })
        .unwrap();
    }
    // Observed test -> core_dispatch via `observed_edges`
    db.upsert_observed_edge(&ObservedEdgeRecord {
        src_nid: n_test_obs,
        dst_nid: n_dispatch,
        test_nid: n_test_obs.raw(),
        source_kind: 1,
        confidence: 100,
        hit_count: 5,
        artifact_hash: [7u8; 16],
        observed_at: 1_700_000_000,
    })
    .unwrap();

    let snap_input = SnapshotBuildInput {
        epoch: 1,
        nonce: 42,
        repo_fingerprint: [0xCD; 32],
        base_commit_oid: [0x22; 20],
        pkg_count: 1,
        files: snap_files,
        nodes,
        edges,
        contracts: Vec::new(),
        is_portable: false,
    };
    CgSnapshotBuilder::write_atomic(&snap_input, &snap_dir.join("graph.1.cg")).unwrap();
    let manifest = CurrentManifest {
        version_envelope: VersionEnvelope::current(),
        repo_fingerprint: "cd".repeat(32),
        base_commit_oid: "22".repeat(20),
        epoch: 1,
        nonce: 42,
        delta_seq: 0,
        db_wal_gen: 1,
    };
    manifest
        .write_atomic(&pano_dir.join(CURRENT_MANIFEST_FILE))
        .unwrap();

    let engine = QueryEngine::open(root).unwrap();

    // A. Weakest-hop flow propagation (`100 -> 65 -> 20`) + text badge `[conf: 20%, ambiguous]`.
    let flow_res = engine
        .flow("entry_api", "sink_exec", &FlowOptions::default())
        .unwrap();
    assert_eq!(flow_res.paths.len(), 1, "{:?}", flow_res.paths);
    let fp = &flow_res.paths[0];
    assert_eq!(fp.hops.len(), 3);
    assert_eq!(
        fp.hops.iter().map(|h| h.confidence).collect::<Vec<_>>(),
        vec![100, 65, 20]
    );
    assert_eq!(fp.weakest_confidence, 20);
    assert_eq!(fp.weakest_provenance, ProvenanceTier::Ambiguous);

    let find_flow = engine
        .find("entry_api ~> sink_exec", &FindOptions::default())
        .unwrap();
    let packed_flow = pack_find_result(&engine, &find_flow, &KnapsackOptions::default(), None);
    assert!(
        packed_flow.text.contains("[conf: 20%, ambiguous]"),
        "FLOW output must render weakest-hop confidence/provenance badge:\n{}",
        packed_flow.text
    );

    // B. >50-caller hub: unbounded default stays lossless, bounded query reports `returned/total`.
    let blast_all = engine.blast("core_dispatch", 2).unwrap();
    assert_eq!(blast_all.returned, 55, "unbounded default blast must stay lossless");
    assert_eq!(blast_all.total, 55);
    assert!(!blast_all.truncated);

    let blast = engine
        .blast_with_limit("core_dispatch", 2, pano_query::engine::DEFAULT_BLAST_CALLER_LIMIT)
        .unwrap();
    assert_eq!(blast.total, 55, "expected 55 total callers");
    assert_eq!(blast.returned, 50, "bounded blast cap must return 50 callers");
    assert!(blast.truncated, "55-caller bounded hub must set truncated=true");
    assert_eq!(blast.truncation_badge().as_deref(), Some("[truncated: 50/55]"));
    assert!(
        blast.warnings.iter().any(|w| w.contains("[truncated: 50/55]")),
        "warnings must include explicit truncation ratio: {:?}",
        blast.warnings
    );

    // C. TIA `Measured ([OBS])` vs `Inferred (static CSR)` labels.
    let obs_t = blast
        .affected_tests
        .iter()
        .find(|t| t.test_name == "test_observed_dispatch")
        .expect("observed test missing");
    assert_eq!(obs_t.evidence, TestEvidence::Observed);
    assert_eq!(obs_t.provenance_label, "Measured ([OBS])");

    let static_t = blast
        .affected_tests
        .iter()
        .find(|t| t.test_name == "test_static_dispatch")
        .expect("static test missing");
    assert_eq!(static_t.evidence, TestEvidence::Static);
    assert_eq!(static_t.provenance_label, "Inferred (static CSR)");

    let find_hub = engine.find("core_dispatch", &FindOptions::default()).unwrap();
    let packed_hub = pack_find_result(&engine, &find_hub, &KnapsackOptions::default(), None);
    assert!(
        packed_hub.text.contains("Measured ([OBS])")
            && packed_hub.text.contains("Inferred (static CSR)"),
        "packed TESTS must distinguish Measured ([OBS]) vs Inferred (static CSR):\n{}",
        packed_hub.text
    );

    // D. NODE_FLAG_MACRO_HEAVY 1-line NOTE hint suggesting `rg` fallback.
    let find_macro = engine.find("macro_target", &FindOptions::default()).unwrap();
    let packed_macro = pack_find_result(&engine, &find_macro, &KnapsackOptions::default(), None);
    assert!(
        packed_macro.text.contains("NOTE:") && packed_macro.text.contains("`rg`"),
        "macro-heavy file must emit concise rg fallback NOTE:\n{}",
        packed_macro.text
    );
}

#[test]
fn k3_ppr_deterministic_anchor_only_and_abstention_and_sainte_lague_2400() {
    use pano_core::{CliOverrides, EffectiveConfig, EnvOverrides, UserConfig};
    use pano_query::{PprConfig, compute_anchor_ppr};
    use pano_resolve::{IndexOptions, index_project};

    let dir = TempDir::new().expect("tempdir");
    let root = fs::canonicalize(dir.path()).unwrap();

    // Build 5 distinct production modules, each with 3 large 35-line functions matching
    // `payment_pipeline` / `payment` concepts, connected structurally via imports & calls,
    // plus a test file that must stay out of primary non-test `SRC:`.
    let make_long_mod = |prefix: &str, next_call: Option<&str>| -> String {
        let mut s = String::new();
        if let Some(nc) = next_call {
            s.push_str(&format!("use crate::{nc};\n"));
        }
        for k in 1..=3 {
            s.push_str(&format!(
                "/// Processes payment pipeline stage {prefix}_{k} for checkout ledger.\n\
                 pub fn {prefix}_payment_stage_{k}(amount: i64) -> i64 {{\n\
                     let mut acc = amount;\n"
            ));
            for line in 0..32 {
                s.push_str(&format!("    acc += {line};\n"));
            }
            if k == 1
                && let Some(nc) = next_call
            {
                s.push_str(&format!("    acc += {nc}(acc);\n"));
            }
            s.push_str("    acc\n}\n\n");
        }
        s
    };

    write_file(
        &root,
        "src/alpha.rs",
        &make_long_mod("alpha", Some("beta::beta_payment_stage_1")),
    );
    write_file(
        &root,
        "src/beta.rs",
        &make_long_mod("beta", Some("gamma::gamma_payment_stage_1")),
    );
    write_file(
        &root,
        "src/gamma.rs",
        &make_long_mod("gamma", Some("delta::delta_payment_stage_1")),
    );
    write_file(
        &root,
        "src/delta.rs",
        &make_long_mod("delta", Some("epsilon::epsilon_payment_stage_1")),
    );
    write_file(&root, "src/epsilon.rs", &make_long_mod("epsilon", None));
    write_file(
        &root,
        "tests/payment_test.rs",
        "#[test]\npub fn test_payment_pipeline() { let _ = 1; }\n",
    );

    let cfg = EffectiveConfig::resolve(
        &UserConfig::default(),
        None,
        &EnvOverrides::default(),
        &CliOverrides::default(),
    )
    .unwrap();
    index_project(&root, &cfg, &IndexOptions::default()).unwrap();
    let engine = QueryEngine::open(&root).unwrap();

    // 1. 20-iteration anchor-only PPR determinism across shuffled anchor input orders.
    let alpha_nids = engine.lookup_symbol_nodes("alpha_payment_stage_1");
    let beta_nids = engine.lookup_symbol_nodes("beta_payment_stage_1");
    let gamma_nids = engine.lookup_symbol_nodes("gamma_payment_stage_1");
    assert!(!alpha_nids.is_empty() && !beta_nids.is_empty() && !gamma_nids.is_empty());

    let base_anchors = vec![
        (alpha_nids[0], 100.0),
        (beta_nids[0], 80.0),
        (gamma_nids[0], 60.0),
    ];
    let rev_anchors = vec![
        (gamma_nids[0], 60.0),
        (alpha_nids[0], 100.0),
        (beta_nids[0], 80.0),
    ];
    let ppr_cfg = PprConfig {
        alpha: 0.70,
        iterations: 20,
        ..PprConfig::default()
    };
    let ppr_a = compute_anchor_ppr(&engine, &base_anchors, &ppr_cfg);
    let ppr_b = compute_anchor_ppr(&engine, &rev_anchors, &ppr_cfg);
    assert!(!ppr_a.is_empty());
    assert_eq!(
        ppr_a.iter().map(|s| (s.nid, s.score.to_bits())).collect::<Vec<_>>(),
        ppr_b.iter().map(|s| (s.nid, s.score.to_bits())).collect::<Vec<_>>(),
        "20-iteration PPR must be bit-for-bit deterministic across shuffled anchor order"
    );

    // 2. Clean abstention on absent-capability queries with 0 `SRC:` bodies.
    let absent = engine
        .find(
            "quantum zkSNARK homomorphic blockchain prover",
            &FindOptions::default(),
        )
        .unwrap();
    assert!(
        absent.matches.is_empty(),
        "absent-capability query must abstain with 0 matches, got: {:?}",
        absent.matches.iter().map(|m| &m.detail.name).collect::<Vec<_>>()
    );
    assert!(
        absent
            .warnings
            .iter()
            .any(|w| w.contains("No confident matches in index")),
        "absent-capability query must emit concise abstention note: {:?}",
        absent.warnings
    );
    let absent_packed = pack_find_result(&engine, &absent, &KnapsackOptions::default(), None);
    assert!(
        !absent_packed.text.contains("\nSRC:\n") && !absent_packed.text.starts_with("SRC:\n"),
        "abstained result must emit 0 SRC: bodies:\n{}",
        absent_packed.text
    );

    // 3. Non-abstention on real positive queries.
    let positive = engine
        .find("payment pipeline stage checkout ledger", &FindOptions::default())
        .unwrap();
    assert!(
        !positive.matches.is_empty(),
        "real domain query must NOT abstain"
    );
    assert!(
        !positive
            .warnings
            .iter()
            .any(|w| w.contains("No confident matches in index")),
        "real domain query must not emit abstention warning: {:?}",
        positive.warnings
    );

    // 4. Sainte-Laguë declaration-first packing under `--max-chars 2400`:
    //    MUST surface declarations from ALL 5 top files (`5/5` recall) within `<= 2400` chars
    //    and keep `tests/payment_test.rs` out of primary non-test `SRC:`.
    let tight_opts = KnapsackOptions {
        max_chars: 2400,
        ..KnapsackOptions::default()
    };
    let packed_2400 = pack_find_result(&engine, &positive, &tight_opts, None);
    assert!(
        packed_2400.text.len() <= 2400,
        "packed len {} exceeded 2400",
        packed_2400.text.len()
    );
    assert!(
        packed_2400.text.contains("DECL:"),
        "truncated multi-file packing must emit declaration-first DECL: block:\n{}",
        packed_2400.text
    );
    for fname in ["alpha.rs", "beta.rs", "gamma.rs", "delta.rs", "epsilon.rs"] {
        assert!(
            packed_2400.text.contains(fname),
            "5/5 file declaration recall at --max-chars 2400 missed `{fname}`:\n{}",
            packed_2400.text
        );
    }
    if let Some((_, src_part)) = packed_2400.text.split_once("\nSRC:\n") {
        let src_only = src_part.split("\nOUTLINE:\n").next().unwrap_or(src_part);
        assert!(
            !src_only.contains("test_payment_pipeline"),
            "test file must not enter primary non-test SRC:\n{src_only}"
        );
    }
}

