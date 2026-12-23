//! Deterministic `TestBackend` snapshot, keybinding state-machine, WCAG AA contrast,
//! Context-Packet Basket, inline `pano-viz`, and live `127.0.0.1:0` `BrowserSyncServer`
//! bidirectional intent tests for `pano-tui`.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use pano_contracts::ContractRole;
use pano_core::{
    ContractKind, EdgeFlags, EdgeKind, FileId, NodeId, NodeKind, PackageId, VersionEnvelope,
};
use pano_storage::cg_format::{
    NODE_FLAG_ENTRYPOINT, NODE_FLAG_EXPORTED, NODE_FLAG_TEST,
};
use pano_storage::manifest::CURRENT_MANIFEST_FILE;
use pano_storage::{
    CgSnapshotBuilder, ContractPostingInput, ContractRecord, CsrEdgeInput, CurrentManifest,
    EdgeMetaRecord, EdgeRow, FileRecord, NodeRecord, NodeRow, PackageRecord, SnapshotBuildInput,
    open_db_rw,
};
use pano_tui::{
    ActiveView, AppState, DaemonStatus, InclusionMode, PendingAction, ThemeRgbPalette, TuiOptions,
    TuiTheme, classify_background_rgb, contrast_ratio, detect_terminal_theme, encode_osc52,
    parse_osc11_response, render_snapshot_text,
};
use tempfile::TempDir;

struct TuiFixture {
    dir: TempDir,
    nids: HashMap<&'static str, NodeId>,
}

impl TuiFixture {
    fn root(&self) -> &Path {
        self.dir.path()
    }
}

fn write_file(root: &Path, rel: &str, content: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("mkdir");
    }
    fs::write(full, content).expect("write");
}

fn build_tui_fixture() -> TuiFixture {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();

    // Active ignore files + excluded files so View 5 Hygiene reports real sources & excluded count.
    write_file(root, ".gitignore", "ignored_build/\n*.tmp\n");
    write_file(root, ".panographignore", "scratch_notes/\n");
    write_file(root, "ignored_build/out.js", "console.log('ignored');\n");
    write_file(root, "scratch_notes/todo.txt", "ignored by panographignore\n");

    // Source files on disk for verbatim syntax preview & Context-Packet Basket Body mode.
    write_file(
        root,
        "packages/auth/src/service.rs",
        "pub fn main() { login(); }\n\
         pub fn login() {\n\
             if verify_password() {\n\
                 let _ = issue_jwt(\"u1\");\n\
             }\n\
         }\n\
         fn verify_password() -> bool {\n\
             true\n\
         }\n\
         fn dead_private_helper() -> i32 {\n\
             42\n\
         }\n",
    );
    write_file(
        root,
        "packages/auth/src/tokens.rs",
        "pub fn issue_jwt(user: &str) -> String {\n\
             format!(\"jwt:{user}\")\n\
         }\n\
         pub fn refresh_session() {\n\
             let _ = issue_jwt(\"refresh\");\n\
         }\n",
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
        "packages/core/src/orphan_dead.rs",
        "fn completely_isolated_fn() -> i32 { 0 }\n",
    );
    write_file(
        root,
        "packages/auth/tests/auth_test.rs",
        "#[test]\nfn test_login_flow() { login(); }\n",
    );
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
    fs::create_dir_all(&snap_dir).expect("snap_dir");
    let db_path = pano_dir.join("panograph.db");
    let db = open_db_rw(&db_path).expect("open_db_rw");

    // Seed a telemetry event for View 6 live agent tail.
    write_file(
        root,
        ".panograph/telemetry.jsonl",
        "{\"ts\":\"13:04:11\",\"status\":\"OK\",\"tool\":\"pano_query\",\"query\":\"login issue_jwt\",\"latency_ms\":2.4,\"note\":\"1-shot\",\"fallback\":false}\n",
    );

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
        db.upsert_package(&pkg).expect("pkg");
    }

    let rust_lang = 1u8;
    let sql_lang = 29u8;
    let file_specs: &[(u32, &str, PackageId, u8, u32)] = &[
        (1, "packages/auth/src/service.rs", pkg_auth, rust_lang, 0),
        (2, "packages/auth/src/tokens.rs", pkg_auth, rust_lang, 0),
        (3, "packages/api/src/routes.rs", pkg_api, rust_lang, 0),
        (4, "packages/core/src/orphan_dead.rs", pkg_core, rust_lang, 0),
        (5, "packages/auth/tests/auth_test.rs", pkg_auth, rust_lang, 2),
        (6, "migrations/001_create_users.sql", pkg_root, sql_lang, 0),
        (7, "migrations/002_drop_legacy_token.sql", pkg_root, sql_lang, 0),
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
        .expect("file");
        snap_files.push((fid, path.to_string()));
    }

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
                        sig: Option<&str>| {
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
            decorators: None,
            type_params: None,
            return_type: None,
        })
        .expect("node");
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

    let n_main = add_node(
        "main",
        1,
        pkg_auth,
        NodeKind::Function,
        NODE_FLAG_EXPORTED | NODE_FLAG_ENTRYPOINT,
        0,
        1,
        1,
        "main",
        "auth::main",
        Some("pub fn main()"),
    );
    let n_login = add_node(
        "login",
        1,
        pkg_auth,
        NodeKind::Function,
        NODE_FLAG_EXPORTED,
        0,
        2,
        6,
        "login",
        "AuthService.login",
        Some("pub fn login()"),
    );
    let n_verify = add_node(
        "verify_password",
        1,
        pkg_auth,
        NodeKind::Function,
        0,
        0,
        7,
        9,
        "verify_password",
        "AuthService.verify_password",
        Some("fn verify_password() -> bool"),
    );
    let _n_dead = add_node(
        "dead_private_helper",
        1,
        pkg_auth,
        NodeKind::Function,
        0,
        0,
        10,
        12,
        "dead_private_helper",
        "auth::dead_private_helper",
        Some("fn dead_private_helper() -> i32"),
    );
    let n_jwt = add_node(
        "issue_jwt",
        2,
        pkg_auth,
        NodeKind::Function,
        NODE_FLAG_EXPORTED,
        1,
        1,
        3,
        "issue_jwt",
        "auth::issue_jwt",
        Some("pub fn issue_jwt(user: &str) -> String"),
    );
    let n_refresh = add_node(
        "refresh_session",
        2,
        pkg_auth,
        NodeKind::Function,
        NODE_FLAG_EXPORTED,
        0,
        4,
        6,
        "refresh_session",
        "auth::refresh_session",
        Some("pub fn refresh_session()"),
    );
    let n_route = add_node(
        "post_login_route",
        3,
        pkg_api,
        NodeKind::Route,
        NODE_FLAG_EXPORTED | NODE_FLAG_ENTRYPOINT,
        0,
        1,
        1,
        "post_login_route",
        "POST /v1/login",
        Some("pub fn post_login_route()"),
    );
    let n_client = add_node(
        "call_login_client",
        3,
        pkg_api,
        NodeKind::Function,
        NODE_FLAG_EXPORTED,
        0,
        2,
        2,
        "call_login_client",
        "api::call_login_client",
        Some("pub fn call_login_client()"),
    );
    let n_sql = add_node(
        "query_users_token",
        3,
        pkg_api,
        NodeKind::Function,
        NODE_FLAG_EXPORTED,
        0,
        3,
        3,
        "query_users_token",
        "api::query_users_token",
        Some("pub fn query_users_token()"),
    );
    let _n_orphan = add_node(
        "completely_isolated_fn",
        4,
        pkg_core,
        NodeKind::Function,
        0,
        0,
        1,
        1,
        "completely_isolated_fn",
        "core::completely_isolated_fn",
        Some("fn completely_isolated_fn() -> i32"),
    );
    let n_test = add_node(
        "test_login_flow",
        5,
        pkg_auth,
        NodeKind::Function,
        NODE_FLAG_TEST,
        0,
        1,
        2,
        "test_login_flow",
        "auth_test::test_login_flow",
        Some("fn test_login_flow()"),
    );

    let meta_guard_id = db
        .intern_edge_meta(&EdgeMetaRecord {
            metadata_json: r#"{"when":"verify_password()","channel":"callback"}"#.to_string(),
            synth_by: Some("callback".to_string()),
            registered_at: Some(FileId(1)),
        })
        .expect("meta");

    let mut snap_edges = Vec::new();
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
        })
        .expect("edge");
        snap_edges.push(CsrEdgeInput {
            src,
            dst,
            kind,
            flags,
            callsite_line: line,
        });
    };

    add_edge(n_main, n_login, EdgeKind::Calls, EdgeFlags::NONE, 1, None);
    add_edge(n_route, n_login, EdgeKind::Calls, EdgeFlags::NONE, 1, None);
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
    add_edge(n_client, n_route, EdgeKind::Calls, EdgeFlags::CROSS_TIER, 2, None);
    add_edge(n_test, n_login, EdgeKind::Calls, EdgeFlags::NONE, 2, None);

    // Persisted contracts (HTTP matched + SQL schema drift)
    db.insert_contract(&ContractRecord {
        file_id: FileId(3),
        contract_type: ContractKind::Http,
        key: "POST /v1/login".to_string(),
        role: ContractRole::Producer as u8,
        seq_order: None,
        line: 1,
        pkg_id: pkg_api,
        nid: Some(n_route),
        confidence: 100,
        flags: 0,
        source_tag: Some("axum".to_string()),
        meta_json: None,
    })
    .expect("http prod");
    db.insert_contract(&ContractRecord {
        file_id: FileId(3),
        contract_type: ContractKind::Http,
        key: "POST /v1/login".to_string(),
        role: ContractRole::Consumer as u8,
        seq_order: None,
        line: 2,
        pkg_id: pkg_api,
        nid: Some(n_client),
        confidence: 95,
        flags: 0,
        source_tag: Some("fetch".to_string()),
        meta_json: None,
    })
    .expect("http cons");
    db.insert_contract(&ContractRecord {
        file_id: FileId(6),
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
    .expect("mig 1");
    db.insert_contract(&ContractRecord {
        file_id: FileId(7),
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
    .expect("mig 2");
    db.insert_contract(&ContractRecord {
        file_id: FileId(3),
        contract_type: ContractKind::Table,
        key: "users".to_string(),
        role: ContractRole::Consumer as u8,
        seq_order: None,
        line: 3,
        pkg_id: pkg_api,
        nid: Some(n_sql),
        confidence: 95,
        flags: 0,
        source_tag: Some("sql-select".to_string()),
        meta_json: Some(r#"{"columns":["legacy_token"]}"#.to_string()),
    })
    .expect("sql cons");

    let snap_input = SnapshotBuildInput {
        epoch: 1,
        nonce: 42,
        repo_fingerprint: [0xCD; 32],
        base_commit_oid: [0x22; 20],
        pkg_count: 4,
        files: snap_files,
        nodes: snap_nodes,
        edges: snap_edges,
        contracts: vec![ContractPostingInput {
            contract_key: "POST /v1/login".to_string(),
            nid: n_route,
        }],
        is_portable: false,
    };
    CgSnapshotBuilder::write_atomic(&snap_input, &snap_dir.join("graph.1.cg")).expect("snap");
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
        .expect("manifest");

    TuiFixture { dir, nids }
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn open_test_app(root: &Path) -> AppState {
    AppState::open(
        root,
        TuiOptions {
            theme: Some(TuiTheme::DarkPaper),
            no_color: false,
            ..TuiOptions::default()
        },
    )
    .expect("open AppState")
}

// ============================================================================
// 1. WCAG AA Contrast & OSC 11 Terminal Background Detection
// ============================================================================

#[test]
fn wcag_aa_dark_and_light_paper_contrast_and_osc11_parsing() {
    for (name, p) in [
        ("DarkPaper", ThemeRgbPalette::DARK_PAPER),
        ("LightPaper", ThemeRgbPalette::LIGHT_PAPER),
    ] {
        // Exact required surfaces and teal accents
        if name == "DarkPaper" {
            assert_eq!(p.bg_base, (0x14, 0x13, 0x11));
            assert_eq!(p.accent_teal, (0x2D, 0xD4, 0xBF));
        } else {
            assert_eq!(p.bg_base, (0xFA, 0xF9, 0xF6));
            assert_eq!(p.accent_teal, (0x0D, 0x73, 0x77));
        }

        // WCAG 2.1 AA text contrast floor >= 4.5:1 on both bg_base and bg_sel
        let text_tokens = [
            ("fg_primary", p.fg_primary),
            ("fg_secondary", p.fg_secondary),
            ("fg_muted", p.fg_muted),
            ("fg_line_num", p.fg_line_num),
            ("accent_teal", p.accent_teal),
            ("accent_primary", p.accent_primary),
            ("diff_added", p.diff_added),
            ("diff_removed", p.diff_removed),
            ("diff_broken", p.diff_broken),
            ("diff_modified", p.diff_modified),
            ("port_http", p.port_http),
            ("port_rpc", p.port_rpc),
            ("port_export", p.port_export),
        ];
        for (tok_name, fg) in text_tokens {
            let cr_base = contrast_ratio(fg, p.bg_base);
            let cr_sel = contrast_ratio(fg, p.bg_sel);
            assert!(
                cr_base >= 4.5,
                "{name}.{tok_name} vs bg_base CR={cr_base:.2} < 4.5"
            );
            assert!(
                cr_sel >= 4.5,
                "{name}.{tok_name} vs bg_sel CR={cr_sel:.2} < 4.5"
            );
        }

        // WCAG 2.1 AA UI non-text rule floor >= 3.0:1
        assert!(contrast_ratio(p.ui_rule, p.bg_base) >= 3.0);
        assert!(contrast_ratio(p.ui_rule, p.bg_sel) >= 3.0);
    }

    // OSC 11 parsing (16-bit BEL and 8-bit ST forms)
    let light_rgb = parse_osc11_response("\x1b]11;rgb:fafa/f9f9/f6f6\x07").expect("light rgb");
    assert_eq!(light_rgb, (0xFA, 0xF9, 0xF6));
    assert_eq!(classify_background_rgb(light_rgb), TuiTheme::LightPaper);

    let dark_rgb = parse_osc11_response("\x1b]11;rgb:14/13/11\x1b\\").expect("dark rgb");
    assert_eq!(dark_rgb, (0x14, 0x13, 0x11));
    assert_eq!(classify_background_rgb(dark_rgb), TuiTheme::DarkPaper);

    // Bounded timeout in non-TTY test harness returns immediately without hanging
    let detected = detect_terminal_theme(Duration::from_millis(50));
    assert!(matches!(
        detected,
        TuiTheme::DarkPaper | TuiTheme::LightPaper
    ));
}

// ============================================================================
// 2. Deterministic TestBackend Snapshots Across All 6 Views (Wide & Compact)
// ============================================================================

#[test]
fn test_backend_renders_all_6_views_wide_and_compact_zero_panics() {
    let fixture = build_tui_fixture();
    let mut app = open_test_app(fixture.root());
    assert_eq!(app.daemon_status, DaemonStatus::Off);

    let view_expectations: &[(ActiveView, &str)] = &[
        (ActiveView::ExploreMap, "Explore / Map"),
        (ActiveView::FlowBlast, "Flow & Blast"),
        (ActiveView::DiffSubtraction, "Diff Subtraction"),
        (ActiveView::Contracts, "Contracts Split-Inspector"),
        (ActiveView::Hygiene, "Hygiene"),
        (ActiveView::AgentBasket, "Agent Tail & Context-Packet Basket"),
    ];

    for &(view, expected_title) in view_expectations {
        app.active_view = view;
        app.focused_pane = 0;

        // Wide 144x36 + Standard 120x36 + Compact 80x24 + Extreme Narrow 40x12
        let snap_120 = render_snapshot_text(&mut app, 120, 36);
        assert!(snap_120.contains("PANO"), "header missing PANO in {view:?}");
        assert!(
            snap_120.contains("daemon: off"),
            "status bar missing `daemon: off` in {view:?}:\n{snap_120}"
        );
        assert!(
            snap_120.contains(expected_title),
            "missing view title `{expected_title}` in {view:?}:\n{snap_120}"
        );
        assert!(snap_120.contains("[Basket:"), "tab strip missing Basket badge");

        let snap_wide = render_snapshot_text(&mut app, 150, 36);
        assert!(snap_wide.contains("daemon: off"));

        let snap_compact = render_snapshot_text(&mut app, 80, 24);
        assert!(snap_compact.contains("PANO"));
        assert!(snap_compact.contains("daemon: off"));

        // Narrow terminal sanity (zero panics)
        let snap_tiny = render_snapshot_text(&mut app, 40, 12);
        assert!(!snap_tiny.is_empty());

        if view == ActiveView::Hygiene {
            assert!(
                snap_120.contains("Ignores:"),
                "View 5 missing active ignore summary:\n{snap_120}"
            );
            assert!(
                snap_120.contains("pano check --why-ignored"),
                "View 5 missing `--why-ignored` guidance:\n{snap_120}"
            );
            assert!(
                snap_120.contains("excluded"),
                "View 5 missing excluded count:\n{snap_120}"
            );
            assert!(
                snap_compact.contains("Ignores:"),
                "Compact View 5 missing active ignore summary:\n{snap_compact}"
            );
            assert!(
                snap_wide.contains("18-Bucket Exclusion Accounting"),
                "Wide View 5 missing 18-bucket accounting:\n{snap_wide}"
            );
        }
    }
}

// ============================================================================
// 3. Keybinding State Machine: 1-6, /, d, t, s, e, j/k, Mouse
// ============================================================================

#[test]
fn keybindings_navigation_search_diff_theme_simulate_and_editor() {
    let fixture = build_tui_fixture();
    let mut app = open_test_app(fixture.root());

    // 1..=6 view switching
    for (digit, expected) in [
        ('2', ActiveView::FlowBlast),
        ('3', ActiveView::DiffSubtraction),
        ('4', ActiveView::Contracts),
        ('5', ActiveView::Hygiene),
        ('6', ActiveView::AgentBasket),
        ('1', ActiveView::ExploreMap),
    ] {
        app.handle_key(key(KeyCode::Char(digit)));
        assert_eq!(app.active_view, expected);
    }

    // `/` live search for `issue_jwt`
    app.handle_key(key(KeyCode::Char('/')));
    assert!(app.search_mode);
    for ch in "issue_jwt".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    app.handle_key(key(KeyCode::Enter));
    assert!(!app.search_mode);
    assert!(
        app.explore_matches
            .iter()
            .any(|m| m.detail.name == "issue_jwt"),
        "expected `issue_jwt` in search matches"
    );

    // `d` toggles Diff Subtraction
    assert!(!app.diff_mode);
    app.handle_key(key(KeyCode::Char('d')));
    assert!(app.diff_mode);
    app.handle_key(key(KeyCode::Char('d')));
    assert!(!app.diff_mode);

    // `t` toggles DarkPaper <-> LightPaper theme
    assert_eq!(app.theme, TuiTheme::DarkPaper);
    app.handle_key(key(KeyCode::Char('t')));
    assert_eq!(app.theme, TuiTheme::LightPaper);
    let light_snap = render_snapshot_text(&mut app, 120, 36);
    assert!(light_snap.contains("LightPaper"));
    app.handle_key(key(KeyCode::Char('t')));
    assert_eq!(app.theme, TuiTheme::DarkPaper);

    // `s` toggles <10ms pre-edit simulate in View 2 on `issue_jwt` (has callers `verify_password`, `refresh_session`)
    app.handle_key(key(KeyCode::Char('2')));
    app.handle_key(key(KeyCode::Char('s')));
    assert!(app.simulate_active);
    let sim = app
        .simulation_report
        .as_ref()
        .expect("simulation report generated");
    assert!(
        !sim.broken_callers.is_empty(),
        "changing `issue_jwt` sig should detect broken callers"
    );
    let flow_snap = render_snapshot_text(&mut app, 144, 36);
    assert!(flow_snap.contains("Pre-Edit Simulate [s: ON]"));

    // `e` queues clean $EDITOR suspend/resume action for focused symbol
    app.handle_key(key(KeyCode::Char('e')));
    assert!(matches!(
        app.pending_action.take(),
        Some(PendingAction::OpenEditor { .. })
    ));

    // SGR mouse wheel + tab strip click
    app.handle_mouse(
        MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: 1,
            row: 1,
            modifiers: KeyModifiers::NONE,
        },
        120,
    );
    assert_eq!(app.active_view, ActiveView::ExploreMap);
}

// ============================================================================
// 4. Context-Packet Basket: Space Stage/Unstage, m Mode, y @1= + OSC-52, p Export
// ============================================================================

#[test]
fn context_packet_basket_stage_cycle_yank_osc52_and_export_file() {
    let fixture = build_tui_fixture();
    let mut app = open_test_app(fixture.root());

    // Stage symbol from View 1 (`Space`)
    assert!(app.basket.is_empty());
    app.handle_key(key(KeyCode::Char(' ')));
    assert_eq!(app.basket.len(), 1);

    // Pressing Space again on the same symbol unstages it cleanly
    app.handle_key(key(KeyCode::Char(' ')));
    assert_eq!(app.basket.len(), 0);

    // Re-stage symbol in View 1, plus a contract in View 4!
    app.handle_key(key(KeyCode::Char(' ')));
    assert_eq!(app.basket.len(), 1);
    app.handle_key(key(KeyCode::Char('4')));
    app.handle_key(key(KeyCode::Char(' ')));
    assert_eq!(app.basket.len(), 2);

    // Switch to View 6 and cycle inclusion mode (`m`: Body -> Signature -> Tree -> Body)
    app.handle_key(key(KeyCode::Char('6')));
    assert_eq!(app.basket.items()[0].mode, InclusionMode::Body);
    app.handle_key(key(KeyCode::Char('m')));
    assert_eq!(app.basket.items()[0].mode, InclusionMode::Signature);
    app.handle_key(key(KeyCode::Char('m')));
    assert_eq!(app.basket.items()[0].mode, InclusionMode::Tree);

    // Yank (`y`) produces lossless `PATHS: @1=` Context Packet + OSC-52 payload
    app.handle_key(key(KeyCode::Char('y')));
    let osc = app
        .last_osc52_payload
        .as_ref()
        .expect("OSC-52 payload recorded");
    assert!(
        osc.contains("]52;c;"),
        "expected OSC-52 clipboard sequence, got: {osc}"
    );
    let tmux_osc = encode_osc52("PATHS: @1=packages/auth/src", true);
    assert!(tmux_osc.starts_with("\x1bPtmux;\x1b\x1b]52;c;"));
    assert!(tmux_osc.ends_with("\x07\x1b\\"));

    let packet = app.basket.render_packet(&app.engine);
    assert!(
        packet.contains("PATHS:") && packet.contains("@1="),
        "packet missing lossless PATHS: @1= header:\n{packet}"
    );

    // Export (`p`) writes `.panograph-packet.txt`
    app.handle_key(key(KeyCode::Char('p')));
    let exported_path = app
        .last_exported_packet_path
        .as_ref()
        .expect("exported packet path");
    assert!(exported_path.ends_with(".panograph-packet.txt"));
    let disk_packet = fs::read_to_string(exported_path).expect("read exported packet");
    assert!(disk_packet.contains("PATHS:") && disk_packet.contains("@1="));

    // View 6 snapshot displays Basket count and lossless preview
    let snap = render_snapshot_text(&mut app, 144, 36);
    assert!(snap.contains("Context-Packet Basket (2"));
    assert!(snap.contains("PATHS:"));
}

// ============================================================================
// 5. Inline `pano-viz` Preview (`v`) & Live `127.0.0.1:0` Browser Sync (`g`)
// ============================================================================

#[test]
fn inline_viz_preview_and_live_browser_sync_bidirectional_intents() {
    let fixture = build_tui_fixture();
    let mut app = open_test_app(fixture.root());

    // `v` toggles inline `pano_viz::render_terminal_preview` overlay
    assert!(!app.preview_visible);
    app.handle_key(key(KeyCode::Char('v')));
    assert!(app.preview_visible);
    assert!(app.preview_text.as_deref().is_some_and(|s| !s.is_empty()));
    let preview_snap = render_snapshot_text(&mut app, 120, 36);
    assert!(preview_snap.contains("pano-viz Inline Preview"));
    app.handle_key(key(KeyCode::Char('v')));
    assert!(!app.preview_visible);

    // `g` starts ephemeral 127.0.0.1:0 BrowserSyncServer (zero-tokio)
    app.handle_key(key(KeyCode::Char('g')));
    let (port, token) = {
        let server = app.browser_sync.as_ref().expect("browser sync active");
        (server.port(), server.token().to_string())
    };
    assert!(port > 0);
    assert_eq!(token.len(), 32);

    // Pick a real symbol card ID from the fixture (`issue_jwt`) and POST /intent over loopback HTTP!
    let jwt_nid = fixture.nids["issue_jwt"];
    let card_id = format!("sym-{}", jwt_nid.raw());

    let focus_body = format!(r#"{{"op":"focus","id":"{card_id}"}}"#);
    match try_post_loopback_intent(port, &token, &focus_body) {
        Ok(status1) => {
            assert!(
                status1.starts_with("HTTP/1.1 200"),
                "unexpected response: {status1}"
            );

            let stage_body = format!(r#"{{"op":"stage_basket","id":"{card_id}"}}"#);
            let status2 =
                try_post_loopback_intent(port, &token, &stage_body).expect("stage intent POST");
            assert!(
                status2.starts_with("HTTP/1.1 200"),
                "unexpected response: {status2}"
            );

            // Poll intents on next frame — TUI state updates bidirectionally!
            let mut synced = Vec::new();
            for _ in 0..20 {
                synced.extend(app.poll_browser_intents());
                if synced.len() >= 2 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(synced.len(), 2, "expected 2 browser intents received");
        }
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            // Sandboxed environments block outbound loopback `connect()` with EPERM;
            // still exercise `poll_browser_intents()` and bidirectional intent handlers directly.
            assert!(app.poll_browser_intents().is_empty());
            app.apply_browser_intent(&pano_viz::BrowserIntent {
                op: pano_viz::IntentOp::Focus,
                id: card_id.clone(),
            });
            app.apply_browser_intent(&pano_viz::BrowserIntent {
                op: pano_viz::IntentOp::StageBasket,
                id: card_id.clone(),
            });
        }
        Err(err) => panic!("unexpected loopback connect failure: {err}"),
    }

    assert_eq!(
        app.focused_symbol().map(|d| d.nid),
        Some(jwt_nid),
        "browser Focus intent should focus `issue_jwt` in TUI"
    );
    assert!(
        app.basket.contains_key(&format!("sym:{}", jwt_nid.raw())),
        "browser StageBasket intent should stage `issue_jwt` into Basket"
    );

    // Also verify OpenEditor & TogglePkg browser intents cleanly update TUI state
    app.apply_browser_intent(&pano_viz::BrowserIntent {
        op: pano_viz::IntentOp::OpenEditor,
        id: card_id,
    });
    assert!(matches!(
        app.pending_action.take(),
        Some(PendingAction::OpenEditor { .. })
    ));

    // Second `g` cleanly stops BrowserSyncServer
    app.handle_key(key(KeyCode::Char('g')));
    assert!(app.browser_sync.is_none());
    assert!(app.browser_sync_url.is_none());
}

// ============================================================================
// 6. View 4 Contracts Drift Filter & View 5 Hygiene Safe-Prune + Orphan Toggle
// ============================================================================

#[test]
fn contracts_drift_filter_and_hygiene_orphan_toggle_and_safe_prune_sim() {
    let fixture = build_tui_fixture();
    let mut app = open_test_app(fixture.root());

    // View 4: Contracts Split-Inspector (`f` toggles drift-only filter)
    app.handle_key(key(KeyCode::Char('4')));
    let total_contracts = app.filtered_contracts().len();
    assert!(total_contracts >= 2, "expected HTTP + SQL contracts");
    app.handle_key(key(KeyCode::Char('f')));
    assert!(app.contract_drift_only);
    let drift_contracts = app.filtered_contracts();
    assert!(
        !drift_contracts.is_empty() && drift_contracts.len() <= total_contracts,
        "drift-only filter should surface drifted SQL contract"
    );
    app.handle_key(key(KeyCode::Char('f')));
    assert!(!app.contract_drift_only);

    // View 5: Hygiene (`s` runs <10ms safe-prune simulation, `o` toggles Dead <-> Orphan)
    app.handle_key(key(KeyCode::Char('5')));
    assert!(!app.dead_code.dead_symbols.is_empty(), "fixture has dead_private_helper");
    assert!(!app.unreachable_files.orphans.is_empty(), "fixture has orphan_dead.rs");
    app.handle_key(key(KeyCode::Char('s')));
    let sim = app
        .hygiene_sim_report
        .as_ref()
        .expect("safe-prune simulation report generated");
    assert!(
        sim.broken_callers.is_empty(),
        "removing private dead helper should break 0 callers"
    );

    // Toggle to Orphan Files tab (`o`), stage orphan file (`Space`), verify snapshot
    app.handle_key(key(KeyCode::Char('o')));
    assert_eq!(app.hygiene_tab, pano_tui::HygieneTab::OrphanFiles);
    app.handle_key(key(KeyCode::Char(' ')));
    assert_eq!(app.basket.len(), 1);
    let snap = render_snapshot_text(&mut app, 144, 36);
    assert!(snap.contains("orphan_dead.rs"));
    assert!(snap.contains("Ignores:"));
}

fn try_post_loopback_intent(port: u16, token: &str, body: &str) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    let req = format!(
        "POST /intent HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    Ok(resp)
}
