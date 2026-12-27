use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use pano_core::{
    ContractKind, CURRENT_EXTRACTOR_ABI_VER, EdgeFlags, EdgeKind, FileId, MigrationStep, NodeId,
    NodeKind, PackageId, PathValidationError, UPGRADE_COMMAND, VersionEnvelope,
    semantic_hash_128,
};
use pano_storage::cg_format::{
    NODE_FLAG_ENTRYPOINT, NODE_FLAG_EXPORTED, NODE_FLAG_GENERATED, NODE_FLAG_TEST,
};
use pano_storage::{
    BitmapTag, CgSnapshot, CgSnapshotBuilder, ContractPostingInput, ContractRecord, CsrEdgeInput,
    CurrentManifest, DbOpenMode, DeltaGraph, DeltaGraphBuilder, EdgeMetaRecord, EdgeRow,
    FileRecord, GraphHeader, HEADER_SIZE, LegacyV18Store, MigrateOptions, MigrateOutcome,
    MigrationRunner, NodeRecord, NodeRow, ObservedEdgeRecord, PackageRecord, PortablePackOptions,
    PortableUnpackOptions, RoOpenOptions, SECTION_ALIGN, SectionKind, ShadowRebuildSession,
    SnapshotBuildInput, SqliteMigrationStep, StackedGraph, StorageError, UnresolvedRefRecord,
    WriteLock, gc_old_snapshots, guard_write_access, is_legacy_v18_db, open_db_ro, open_db_rw,
    pack_portable_snapshot, pin_worktree_base, unpack_portable_snapshot,
};
use proptest::prelude::*;
use rusqlite::{Connection, OpenFlags, Transaction};
use tempfile::TempDir;
use xxhash_rust::xxh3::xxh3_128;

// ---------------------------------------------------------------------------
// Minimal self-contained SHA-256 (FIPS 180-4) for exact byte-identity assertions
// without adding extra crate dependencies.
// ---------------------------------------------------------------------------
fn sha256_file(path: &Path) -> [u8; 32] {
    let data = fs::read(path).expect("read file for sha256");
    sha256_bytes(&data)
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("set permissions");
}

fn sample_node(nid: u32, file_id: u32, kind: NodeKind, name: &str, qname: &str, flags: u32) -> NodeRecord {
    NodeRecord {
        nid: NodeId(nid),
        file_id: FileId(file_id),
        pkg_id: PackageId(0),
        kind,
        lang: 3,
        flags,
        arity: 2,
        start_line: 10,
        end_line: 25,
        name: name.to_string(),
        qualified_name: qname.to_string(),
    }
}

fn build_sample_snapshot_input() -> SnapshotBuildInput {
    let nodes = vec![
        sample_node(
            10,
            1,
            NodeKind::Function,
            "parseAuthToken",
            "auth::jwt::parseAuthToken",
            NODE_FLAG_EXPORTED | NODE_FLAG_ENTRYPOINT,
        ),
        sample_node(
            20,
            1,
            NodeKind::Function,
            "verifySignature",
            "auth::jwt::verifySignature",
            NODE_FLAG_EXPORTED,
        ),
        sample_node(
            30,
            2,
            NodeKind::Method,
            "test_auth_flow",
            "tests::auth::test_auth_flow",
            NODE_FLAG_TEST,
        ),
        sample_node(
            40,
            3,
            NodeKind::Struct,
            "GeneratedProto",
            "proto::GeneratedProto",
            NODE_FLAG_GENERATED,
        ),
    ];

    let edges = vec![
        CsrEdgeInput::new(NodeId(10), NodeId(20), EdgeKind::Calls, EdgeFlags::NONE, 14),
        CsrEdgeInput::new(
            NodeId(30),
            NodeId(10),
            EdgeKind::Calls,
            EdgeFlags::SYNTHESIZED | EdgeFlags::OBSERVED,
            42,
        ),
        CsrEdgeInput::new(
            NodeId(20),
            NodeId(40),
            EdgeKind::References,
            EdgeFlags::CROSS_TIER,
            21,
        ),
    ];

    SnapshotBuildInput {
        epoch: 7,
        nonce: 0xDEAD_BEEF_CAFE_BABE,
        repo_fingerprint: [0xAB; 32],
        base_commit_oid: [0xCD; 20],
        pkg_count: 1,
        files: vec![
            (FileId(1), "src/auth/jwt.rs".to_string()),
            (FileId(2), "tests/auth_test.rs".to_string()),
            (FileId(3), "gen/proto/types.rs".to_string()),
        ],
        nodes,
        edges,
        contracts: vec![
            ContractPostingInput {
                contract_key: "http::GET::/v1/session".to_string(),
                nid: NodeId(10),
            },
            ContractPostingInput {
                contract_key: "env::JWT_SECRET".to_string(),
                nid: NodeId(20),
            },
        ],
        is_portable: true,
    }
}

fn create_legacy_v18_db(db_path: &Path) {
    fs::create_dir_all(db_path.parent().unwrap()).unwrap();
    let conn = Connection::open(db_path).unwrap();
    conn.execute_batch(
        r#"
        CREATE TABLE schema_versions (
            version INTEGER PRIMARY KEY,
            applied_at INTEGER NOT NULL,
            description TEXT NOT NULL
        );
        INSERT INTO schema_versions VALUES (18, 1700000000, 'legacy v18');

        CREATE TABLE files (
            path TEXT PRIMARY KEY,
            content_hash TEXT NOT NULL,
            language TEXT NOT NULL,
            size INTEGER NOT NULL,
            modified_at INTEGER NOT NULL,
            indexed_at INTEGER NOT NULL
        );
        INSERT INTO files VALUES ('src/main.ts', 'abc123', 'typescript', 420, 1700000000, 1700000001);
        INSERT INTO files VALUES ('src/service.ts', 'def456', 'typescript', 880, 1700000000, 1700000001);

        CREATE TABLE nodes (
            id TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            name TEXT NOT NULL,
            qualified_name TEXT NOT NULL,
            file_path TEXT NOT NULL,
            language TEXT NOT NULL,
            start_line INTEGER NOT NULL,
            end_line INTEGER NOT NULL,
            start_column INTEGER NOT NULL DEFAULT 0,
            end_column INTEGER NOT NULL DEFAULT 0,
            docstring TEXT,
            signature TEXT,
            is_exported INTEGER NOT NULL DEFAULT 0,
            is_async INTEGER NOT NULL DEFAULT 0,
            is_static INTEGER NOT NULL DEFAULT 0
        );
        INSERT INTO nodes VALUES (
            'function:src/main.ts:bootstrap:1', 'function', 'bootstrap', 'main.bootstrap',
            'src/main.ts', 'typescript', 1, 20, 0, 1, 'Starts app', 'async function bootstrap()',
            1, 1, 0
        );
        INSERT INTO nodes VALUES (
            'method:src/service.ts:UserService.load:10', 'method', 'load', 'UserService.load',
            'src/service.ts', 'typescript', 10, 35, 2, 3, 'Loads user', 'load(id: string)',
            1, 0, 0
        );

        CREATE TABLE edges (
            source TEXT NOT NULL,
            target TEXT NOT NULL,
            kind TEXT NOT NULL,
            line INTEGER,
            metadata TEXT
        );
        INSERT INTO edges VALUES (
            'function:src/main.ts:bootstrap:1',
            'method:src/service.ts:UserService.load:10',
            'calls',
            12,
            '{"synthBy":"router"}'
        );

        CREATE VIRTUAL TABLE nodes_fts USING fts5(name, qualified_name, docstring);
        CREATE VIRTUAL TABLE object_members_fts USING fts5(names);
        CREATE VIRTUAL TABLE file_content_fts USING fts5(file_path, body_tokens);
        "#,
    )
    .unwrap();
}

// ===========================================================================
// 1. 0444 / 0555 Read-Only Fallback Tests (non-empty WAL & clean immutable)
// ===========================================================================

#[test]
#[cfg(unix)]
fn ro_0444_with_nonempty_wal_reads_wal_rows_via_cache_and_zero_source_bytes_modified() {
    let tmp = TempDir::new().unwrap();
    let ro_dir = tmp.path().join("ro_repo_db");
    let cache_dir = tmp.path().join("isolated_cache");
    fs::create_dir_all(&ro_dir).unwrap();
    let db_path = ro_dir.join("panograph.db");
    let wal_path = ro_dir.join("panograph.db-wal");
    let shm_path = ro_dir.join("panograph.db-shm");

    // Step 1: Create DB, insert baseline row, checkpoint into main DB file.
    let writer = open_db_rw(&db_path).unwrap();
    writer.set_metadata("baseline_key", "from_main_db").unwrap();
    writer
        .conn()
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();

    // Step 2: Disable auto-checkpoint and write a row that lives ONLY inside `-wal`.
    writer
        .conn()
        .execute_batch("PRAGMA wal_autocheckpoint = 0;")
        .unwrap();
    writer.set_metadata("wal_only_key", "from_live_wal").unwrap();

    // Confirm `-wal` is strictly non-empty (> 0 bytes) while writer holds handle open.
    let wal_len = fs::metadata(&wal_path).expect("-wal must exist").len();
    assert!(wal_len > 0, "expected non-empty -wal, got {wal_len}");

    // Prove the new row is NOT in the main DB file yet (opening immutable=1 misses it).
    {
        let uri = format!("file:{}?immutable=1", db_path.display());
        let imm_conn = Connection::open_with_flags(
            uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
        )
        .unwrap();
        let wal_visible_in_immutable: rusqlite::Result<String> = imm_conn.query_row(
            "SELECT value FROM project_metadata WHERE key = 'wal_only_key'",
            [],
            |r| r.get(0),
        );
        assert!(
            wal_visible_in_immutable.is_err(),
            "wal_only_key must live exclusively in -wal before RO open"
        );
    }

    // Record exact SHA-256 of source DB + -wal before locking permissions to 0444/0555.
    let db_sha_before = sha256_file(&db_path);
    let wal_sha_before = sha256_file(&wal_path);
    let entries_before: BTreeSet<String> = fs::read_dir(&ro_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();

    // Lock files to 0444 and parent dir to 0555.
    set_mode(&db_path, 0o444);
    set_mode(&wal_path, 0o444);
    if shm_path.exists() {
        set_mode(&shm_path, 0o444);
    }
    set_mode(&ro_dir, 0o555);

    // Step 3: Open strictly RO via `open_db_ro` -> must stage & checkpoint in `cache_dir`.
    let ro_result = open_db_ro(
        &db_path,
        &RoOpenOptions {
            ro_cache_dir: Some(cache_dir.clone()),
        },
    );

    // Always restore permissions before assertions/drop so TempDir cleans up even on panic.
    let ro_db = match ro_result {
        Ok(db) => db,
        Err(e) => {
            set_mode(&ro_dir, 0o755);
            set_mode(&db_path, 0o644);
            set_mode(&wal_path, 0o644);
            if shm_path.exists() {
                set_mode(&shm_path, 0o644);
            }
            panic!("open_db_ro failed on 0444/0555 WAL DB: {e}");
        }
    };

    assert!(
        matches!(
            ro_db.open_mode(),
            DbOpenMode::ReadOnlyCheckpointedCache { .. }
        ),
        "expected ReadOnlyCheckpointedCache, got {:?}",
        ro_db.open_mode()
    );
    assert_eq!(
        ro_db.get_metadata("baseline_key").unwrap().as_deref(),
        Some("from_main_db")
    );
    assert_eq!(
        ro_db.get_metadata("wal_only_key").unwrap().as_deref(),
        Some("from_live_wal")
    );
    // Strict RO enforcement: mutating queries must fail.
    assert!(ro_db.set_metadata("should_fail", "nope").is_err());

    // Verify source repo directory and files are 100% byte-identical and untouched!
    let db_sha_after = sha256_file(&db_path);
    let wal_sha_after = sha256_file(&wal_path);
    let entries_after: BTreeSet<String> = fs::read_dir(&ro_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();

    assert_eq!(db_sha_before, db_sha_after, "source DB bytes modified!");
    assert_eq!(wal_sha_before, wal_sha_after, "source -wal bytes modified!");
    assert_eq!(
        entries_before, entries_after,
        "unexpected files created in 0555 dir"
    );

    // Restore permissions before dropping writer and TempDir.
    drop(ro_db);
    set_mode(&ro_dir, 0o755);
    set_mode(&db_path, 0o644);
    set_mode(&wal_path, 0o644);
    if shm_path.exists() {
        set_mode(&shm_path, 0o644);
    }
    drop(writer);
}

#[test]
#[cfg(unix)]
fn ro_0444_clean_db_without_wal_uses_direct_immutable_no_cache_copy() {
    let tmp = TempDir::new().unwrap();
    let ro_dir = tmp.path().join("clean_ro_db");
    let cache_dir = tmp.path().join("unused_cache");
    fs::create_dir_all(&ro_dir).unwrap();
    let db_path = ro_dir.join("panograph.db");

    {
        let db = open_db_rw(&db_path).unwrap();
        db.set_metadata("clean_key", "clean_val").unwrap();
        db.conn()
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode = DELETE;")
            .unwrap();
    }
    assert!(!ro_dir.join("panograph.db-wal").exists());

    let sha_before = sha256_file(&db_path);
    set_mode(&db_path, 0o444);
    set_mode(&ro_dir, 0o555);

    let ro_db = open_db_ro(
        &db_path,
        &RoOpenOptions {
            ro_cache_dir: Some(cache_dir.clone()),
        },
    )
    .unwrap();
    assert_eq!(ro_db.open_mode(), &DbOpenMode::ReadOnlyImmutable);
    assert_eq!(
        ro_db.get_metadata("clean_key").unwrap().as_deref(),
        Some("clean_val")
    );
    assert!(
        !cache_dir.exists(),
        "immutable=1 direct open must not create cache copies"
    );
    assert_eq!(sha_before, sha256_file(&db_path));

    drop(ro_db);
    set_mode(&ro_dir, 0o755);
    set_mode(&db_path, 0o644);
}

// ===========================================================================
// 2. Canonical SQLite Schema, FTS5, Contracts, Observed Edges & E302
// ===========================================================================

#[test]
fn db_canonical_schema_fts5_contracts_observed_and_e302_rejection() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("panograph.db");
    let db = open_db_rw(&db_path).unwrap();

    assert_eq!(db.schema_version().unwrap(), 3);
    assert!(db.integrity_check_ok().unwrap());
    assert_eq!(db.count_file_surfaces().unwrap(), 0);
    assert!(db.query_files_by_dep_hashes(&[42]).unwrap().is_empty());

    // Canonical metadata keys.
    db.set_metadata("ignore_fingerprint", "deadbeef").unwrap();
    db.set_metadata("ignore_excluded_count", "12").unwrap();
    db.set_metadata("repo_fingerprint", &"a".repeat(64)).unwrap();
    db.set_metadata("base_commit_oid", &"b".repeat(40)).unwrap();
    assert_eq!(
        db.get_version_envelope().unwrap().unwrap(),
        VersionEnvelope::current()
    );

    // Package + File + E302 rejection on absolute paths.
    db.upsert_package(&PackageRecord {
        pkg_id: PackageId(1),
        name: "api".to_string(),
        root_path: "services/api".to_string(),
        ecosystem: "cargo".to_string(),
        manifest_rel: "services/api/Cargo.toml".to_string(),
        flags: 0,
    })
    .unwrap();

    let bad_pkg = db.upsert_package(&PackageRecord {
        pkg_id: PackageId(2),
        name: "bad".to_string(),
        root_path: "/Users/alice/repo".to_string(),
        ecosystem: "cargo".to_string(),
        manifest_rel: String::new(),
        flags: 0,
    });
    assert!(matches!(
        bad_pkg,
        Err(StorageError::PathValidation(
            PathValidationError::AbsolutePathNotAllowed { .. }
        ))
    ));

    let bad_file = db.upsert_file(&FileRecord {
        file_id: FileId(99),
        path: "/etc/passwd".to_string(),
        pkg_id: PackageId(1),
        content_hash: vec![0u8; 16],
        git_blob_oid: None,
        language: 3,
        size: 100,
        modified_at: 1,
        indexed_at: 1,
        node_count: 0,
        flags: 0,
        errors: None,
        scip_doc_hash: None,
    });
    assert!(matches!(
        bad_file,
        Err(StorageError::PathValidation(
            PathValidationError::AbsolutePathNotAllowed { .. }
        ))
    ));

    db.upsert_file(&FileRecord {
        file_id: FileId(1),
        path: "services/api/src/auth.rs".to_string(),
        pkg_id: PackageId(1),
        content_hash: vec![1u8; 16],
        git_blob_oid: Some(vec![2u8; 20]),
        language: 3,
        size: 1024,
        modified_at: 100,
        indexed_at: 101,
        node_count: 2,
        flags: 0,
        errors: None,
        scip_doc_hash: None,
    })
    .unwrap();

    let h1 = semantic_hash_128(FileId(1), NodeKind::Function, "auth::login", 2);
    let h2 = semantic_hash_128(FileId(1), NodeKind::Function, "auth::verify", 1);
    db.upsert_node(&NodeRow {
        nid: NodeId(101),
        semantic_hash: h1,
        file_id: FileId(1),
        pkg_id: PackageId(1),
        kind: NodeKind::Function,
        language: 3,
        flags: NODE_FLAG_EXPORTED,
        arity: 2,
        start_line: 10,
        end_line: 40,
        start_col: 0,
        end_col: 1,
        sig_hash: 0x1234,
        name: "login".to_string(),
        qualified_name: "auth::login".to_string(),
        docstring: Some("Authenticates user credentials via JWT".to_string()),
        signature: Some("pub fn login(user: &str, pass: &str) -> Token".to_string()),
        decorators: None,
        type_params: None,
        return_type: Some("Token".to_string()),
    })
    .unwrap();
    db.upsert_node(&NodeRow {
        nid: NodeId(102),
        semantic_hash: h2,
        file_id: FileId(1),
        pkg_id: PackageId(1),
        kind: NodeKind::Function,
        language: 3,
        flags: 0,
        arity: 1,
        start_line: 42,
        end_line: 60,
        start_col: 0,
        end_col: 1,
        sig_hash: 0x5678,
        name: "verify".to_string(),
        qualified_name: "auth::verify".to_string(),
        docstring: Some("Verifies HMAC digest".to_string()),
        signature: Some("fn verify(token: &str) -> bool".to_string()),
        decorators: None,
        type_params: None,
        return_type: Some("bool".to_string()),
    })
    .unwrap();

    let meta_id = db
        .intern_edge_meta(&EdgeMetaRecord {
            metadata_json: r#"{"via":"middleware"}"#.to_string(),
            synth_by: Some("axum".to_string()),
            registered_at: Some(FileId(1)),
        })
        .unwrap();
    // Interning identical payload returns the same meta_id.
    let meta_id2 = db
        .intern_edge_meta(&EdgeMetaRecord {
            metadata_json: r#"{"via":"middleware"}"#.to_string(),
            synth_by: Some("axum".to_string()),
            registered_at: Some(FileId(1)),
        })
        .unwrap();
    assert_eq!(meta_id, meta_id2);

    db.upsert_edge(&EdgeRow {
        src: NodeId(101),
        dst: NodeId(102),
        kind: EdgeKind::Calls,
        callsite_line: 25,
        col: 8,
        flags: EdgeFlags::SYNTHESIZED,
        meta_id: Some(meta_id),
        confidence: 80,
    })
    .unwrap();

    db.insert_contract(&ContractRecord {
        file_id: FileId(1),
        contract_type: ContractKind::Http,
        key: "http::POST::/v1/login".to_string(),
        role: 0,
        seq_order: Some(1),
        line: 10,
        pkg_id: PackageId(1),
        nid: Some(NodeId(101)),
        confidence: 100,
        flags: 0,
        source_tag: Some("axum".to_string()),
        meta_json: None,
    })
    .unwrap();

    db.insert_unresolved_ref(&UnresolvedRefRecord {
        from_nid: NodeId(101),
        file_id: FileId(1),
        language: 3,
        reference_kind: 1,
        line: 30,
        col: 4,
        status: 0,
        reference_name: "external_audit".to_string(),
        name_tail: "external_audit".to_string(),
        candidates: None,
    })
    .unwrap();

    db.upsert_observed_edge(&ObservedEdgeRecord {
        src_nid: NodeId(101),
        dst_nid: NodeId(102),
        source_kind: 4,
        test_nid: 0,
        hit_count: 15,
        confidence: 99,
        observed_at: 1_700_000_000,
        artifact_hash: [0x55; 16],
    })
    .unwrap();

    db.insert_file_content_fts(
        "services/api/src/auth.rs",
        "hmac sha256",
        "login verify",
        "token secret",
        "E_AUTH_EXPIRED JWT_SECRET",
    )
    .unwrap();

    // FTS5 triggers on `nodes_fts` work automatically.
    let fts_hits = db.search_nodes_fts("credentials", 10).unwrap();
    assert_eq!(fts_hits, vec![NodeId(101)]);
}

// ===========================================================================
// 3. Legacy v18 RO Adapter + `pano migrate` (--dry-run, --check, live, idempotent, --prune-legacy)
// ===========================================================================

#[test]
#[cfg(unix)]
fn legacy_v18_0444_ro_and_migrate_dry_run_live_idempotent_and_prune() {
    let tmp = TempDir::new().unwrap();
    let repo_root = tmp.path().join("repo");
    let legacy_dir = repo_root.join(".codegraph");
    let legacy_db = legacy_dir.join("codegraph.db");
    let cache_dir = tmp.path().join("ro_cache");

    create_legacy_v18_db(&legacy_db);
    fs::write(repo_root.join(".codegraphignore"), "dist/\n*.min.js\n").unwrap();

    let sha_before = sha256_file(&legacy_db);

    // Lock legacy DB & dir to 0444 / 0555.
    set_mode(&legacy_db, 0o444);
    set_mode(&legacy_dir, 0o555);

    let ro_opts = RoOpenOptions {
        ro_cache_dir: Some(cache_dir.clone()),
    };
    assert!(is_legacy_v18_db(&legacy_db, &ro_opts).unwrap());

    let store = LegacyV18Store::open(&legacy_db, &ro_opts).unwrap();
    assert_eq!(store.schema_version(), 18);
    let summary = store.summary().unwrap();
    assert_eq!(summary.file_count, 2);
    assert_eq!(summary.node_count, 2);
    assert_eq!(summary.edge_count, 1);
    assert!(summary.has_nodes_fts);
    assert!(summary.has_object_members_fts);
    assert!(summary.has_file_content_fts);

    let nodes = store.read_nodes().unwrap();
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].kind, NodeKind::Function);
    assert_eq!(nodes[1].kind, NodeKind::Method);

    let edges = store.read_edges().unwrap();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].kind, EdgeKind::Calls);
    assert!(edges[0].flags.contains(EdgeFlags::SYNTHESIZED));
    drop(store);

    // Verify legacy DB SHA-256 untouched.
    assert_eq!(sha_before, sha256_file(&legacy_db));

    let runner = MigrationRunner::default().with_ro_cache_dir(cache_dir);

    // `--dry-run`: returns Pending and writes ZERO files.
    let dry = runner
        .run(
            &repo_root,
            MigrateOptions {
                check: false,
                dry_run: true,
                prune_legacy: false,
            },
        )
        .unwrap();
    assert!(matches!(dry, MigrateOutcome::Pending { .. }));
    assert!(!repo_root.join(".panograph").exists());
    assert!(!repo_root.join(".panographignore").exists());

    // `--check`: returns Pending and writes ZERO files.
    let chk = runner
        .run(
            &repo_root,
            MigrateOptions {
                check: true,
                dry_run: false,
                prune_legacy: false,
            },
        )
        .unwrap();
    assert!(matches!(chk, MigrateOutcome::Pending { .. }));
    assert!(!repo_root.join(".panograph").exists());

    // Live migration (without --prune-legacy): migrates cleanly AND keeps `.codegraph/` intact!
    let live = runner
        .run(
            &repo_root,
            MigrateOptions {
                check: false,
                dry_run: false,
                prune_legacy: false,
            },
        )
        .unwrap();
    match live {
        MigrateOutcome::Migrated {
            migrated_files,
            migrated_nodes,
            migrated_edges,
            pruned_legacy,
            ..
        } => {
            assert_eq!(migrated_files, 2);
            assert_eq!(migrated_nodes, 2);
            assert_eq!(migrated_edges, 1);
            assert!(!pruned_legacy);
        }
        other => panic!("expected Migrated, got {other:?}"),
    }

    // Legacy `.codegraph/` MUST remain intact and byte-identical!
    assert!(legacy_db.exists());
    assert_eq!(sha_before, sha256_file(&legacy_db));
    assert!(repo_root.join(".panographignore").exists());

    // Verify migrated `graph.1.cg` opens cleanly via zero-copy mmap.
    let snap = CgSnapshot::open(&repo_root.join(".panograph/snapshots/graph.1.cg")).unwrap();
    assert_eq!(snap.node_count(), 2);
    assert_eq!(snap.edge_count(), 1);
    assert_eq!(snap.lookup_exact("bootstrap").len(), 1);

    // The index files stay out of git, the shared config does not.
    let ignore = repo_root.join(".panograph/.gitignore");
    let expected = "*\n!.gitignore\n!config.toml\n!frameworks/\n!frameworks/**\n";
    assert_eq!(fs::read_to_string(&ignore).unwrap(), expected);

    // Idempotent re-run reports `UpToDate`. It writes a missing ignore file, a preview does not.
    fs::remove_file(&ignore).unwrap();
    let preview = MigrateOptions { check: true, ..MigrateOptions::default() };
    assert_eq!(runner.run(&repo_root, preview).unwrap(), MigrateOutcome::UpToDate);
    assert!(!ignore.exists());
    let rerun = runner
        .run(&repo_root, MigrateOptions::default())
        .unwrap();
    assert_eq!(rerun, MigrateOutcome::UpToDate);
    assert_eq!(fs::read_to_string(&ignore).unwrap(), expected);

    // An ignore file of the user stays, and a read-only index is no error.
    fs::write(&ignore, "*\n").unwrap();
    runner.run(&repo_root, MigrateOptions::default()).unwrap();
    assert_eq!(fs::read_to_string(&ignore).unwrap(), "*\n");
    fs::remove_file(&ignore).unwrap();
    set_mode(&repo_root.join(".panograph"), 0o555);
    let read_only = runner.run(&repo_root, MigrateOptions::default());
    set_mode(&repo_root.join(".panograph"), 0o755);
    assert_eq!(read_only.unwrap(), MigrateOutcome::UpToDate);
    assert!(!ignore.exists());

    // Restore perms on `.codegraph/` and verify `--prune-legacy` removes it after integrity check.
    set_mode(&legacy_dir, 0o755);
    set_mode(&legacy_db, 0o644);
    let pruned = runner
        .run(
            &repo_root,
            MigrateOptions {
                check: false,
                dry_run: false,
                prune_legacy: true,
            },
        )
        .unwrap();
    assert!(matches!(
        pruned,
        MigrateOutcome::Migrated {
            pruned_legacy: true,
            ..
        }
    ));
    assert!(!legacy_dir.exists());
}

#[test]
fn migrate_versioned_step_chain_and_automatic_backups() {
    struct V1ToV2Step;
    impl MigrationStep for V1ToV2Step {
        fn id(&self) -> &'static str {
            "sqlite_v1_to_v2"
        }
        fn source_version(&self) -> u32 {
            1
        }
        fn target_version(&self) -> u32 {
            2
        }
        fn description(&self) -> &'static str {
            "Add test v2 table"
        }
    }
    impl SqliteMigrationStep for V1ToV2Step {
        fn apply(&self, tx: &Transaction<'_>) -> pano_storage::Result<()> {
            tx.execute_batch("CREATE TABLE IF NOT EXISTS v2_marker (id INTEGER PRIMARY KEY);")?;
            Ok(())
        }
    }

    let tmp = TempDir::new().unwrap();
    let repo_root = tmp.path().join("repo");
    let pano_dir = repo_root.join(".panograph");
    fs::create_dir_all(pano_dir.join("snapshots")).unwrap();

    // Seed v1 DB + graph.1.cg + manifest + TOML missing `schema_version`.
    let db = open_db_rw(&pano_dir.join("panograph.db")).unwrap();
    let input = db
        .export_snapshot_input(1, 42, [0x11; 32], [0x22; 20])
        .unwrap();
    CgSnapshotBuilder::write_atomic(&input, &pano_dir.join("snapshots/graph.1.cg")).unwrap();
    drop(db);

    let mut v1_env = VersionEnvelope::current();
    v1_env.db_schema_ver = 1;
    let v1_manifest = CurrentManifest {
        version_envelope: v1_env,
        repo_fingerprint: "11".repeat(32),
        base_commit_oid: "22".repeat(20),
        epoch: 1,
        nonce: 42,
        delta_seq: 0,
        db_wal_gen: 1,
    };
    v1_manifest
        .write_atomic(&pano_dir.join("current.manifest"))
        .unwrap();
    fs::write(pano_dir.join("config.toml"), "[daemon]\nmode = \"off\"\n").unwrap();

    // Target v2 binary envelope.
    let mut target_env = VersionEnvelope::current();
    target_env.db_schema_ver = 2;

    let mut runner = MigrationRunner::new(target_env.clone());
    runner.register_step(Box::new(V1ToV2Step));

    let res = runner
        .run(&repo_root, MigrateOptions::default())
        .unwrap();
    match res {
        MigrateOutcome::Migrated { backups, .. } => {
            assert_eq!(backups.len(), 2, "must back up both config.toml and panograph.db");
            for b in &backups {
                assert!(b.exists(), "backup must exist: {}", b.display());
                assert!(b.to_string_lossy().contains(".bak."));
            }
        }
        other => panic!("expected Migrated, got {other:?}"),
    }

    let upgraded_manifest = CurrentManifest::read_from(&pano_dir.join("current.manifest")).unwrap();
    assert_eq!(upgraded_manifest.version_envelope.db_schema_ver, 2);
    assert_eq!(upgraded_manifest.epoch, 2);
    let updated_toml = fs::read_to_string(pano_dir.join("config.toml")).unwrap();
    assert!(updated_toml.contains("schema_version = 1"));

    // Idempotent re-run reports `UpToDate`.
    assert_eq!(
        runner.run(&repo_root, MigrateOptions::default()).unwrap(),
        MigrateOutcome::UpToDate
    );
}

// ===========================================================================
// 4. `graph.cg` Binary Layout, 4 FSTs, Roaring, CSR & Adversarial Corruption/Fuzz
// ===========================================================================

#[test]
fn cg_snapshot_header_layout_fsts_roaring_and_csr_queries() {
    assert_eq!(std::mem::size_of::<GraphHeader>(), HEADER_SIZE);
    assert_eq!(std::mem::size_of::<GraphHeader>(), 192);
    assert_eq!(std::mem::align_of::<GraphHeader>(), SECTION_ALIGN);
    assert_eq!(std::mem::align_of::<GraphHeader>(), 64);

    let tmp = TempDir::new().unwrap();
    let cg_path = tmp.path().join("graph.7.cg");

    let mut bad_input = build_sample_snapshot_input();
    bad_input.files.push((FileId(99), "/abs/forbidden.rs".to_string()));
    assert!(matches!(
        CgSnapshotBuilder::write_atomic(&bad_input, &cg_path),
        Err(StorageError::PathValidation(
            PathValidationError::AbsolutePathNotAllowed { .. }
        ))
    ));

    let input = build_sample_snapshot_input();
    let written_hdr = CgSnapshotBuilder::write_atomic(&input, &cg_path).unwrap();
    let snap = CgSnapshot::open(&cg_path).unwrap();

    assert_eq!(snap.header(), &written_hdr);
    assert_eq!(snap.node_count(), 4);
    assert_eq!(snap.edge_count(), 3);
    assert_eq!(snap.header().snapshot_epoch, 7);
    assert_eq!(snap.header().snapshot_nonce, 0xDEAD_BEEF_CAFE_BABE);

    // FST_EXACT (case-insensitive)
    assert_eq!(snap.lookup_exact("parseAuthToken"), vec![NodeId(10)]);
    assert_eq!(snap.lookup_exact("parseauthtoken"), vec![NodeId(10)]);

    // FST_SEGMENTS (camelCase / snake_case)
    assert_eq!(snap.lookup_segment("auth"), vec![NodeId(10), NodeId(20), NodeId(30)]);
    assert_eq!(snap.lookup_segment("signature"), vec![NodeId(20)]);

    // FST_REV_PATHS (suffix lookup)
    assert_eq!(snap.lookup_path_suffix("auth/jwt.rs"), vec![FileId(1)]);
    assert_eq!(snap.lookup_path_suffix(".rs").len(), 3);
    snap.validate_portable_paths().unwrap();

    // FST_CONTRACTS
    assert_eq!(
        snap.lookup_contract("http::GET::/v1/session"),
        vec![NodeId(10)]
    );
    assert_eq!(snap.lookup_contract("env::JWT_SECRET"), vec![NodeId(20)]);

    // Roaring bitmaps
    assert!(
        snap.bitmap(BitmapTag::NodeKind, NodeKind::Function as u32)
            .unwrap()
            .contains(10)
    );
    assert!(
        snap.bitmap(BitmapTag::IsTest, 0).unwrap().contains(30)
            && !snap.bitmap(BitmapTag::IsTest, 0).unwrap().contains(10)
    );
    assert!(
        snap.bitmap(BitmapTag::IsGenerated, 0).unwrap().contains(40)
    );
    assert!(
        snap.bitmap(BitmapTag::PackageId, 0).unwrap().len() == 4
    );

    // Bidirectional CSR with callsite_line & flags
    let fwd_10 = snap.forward_neighbors(NodeId(10));
    assert_eq!(fwd_10.len(), 1);
    assert_eq!(fwd_10[0].peer, NodeId(20));
    assert_eq!(fwd_10[0].callsite_line, 14);
    assert_eq!(fwd_10[0].kind, EdgeKind::Calls);

    let rev_10 = snap.reverse_neighbors(NodeId(10));
    assert_eq!(rev_10.len(), 1);
    assert_eq!(rev_10[0].peer, NodeId(30));
    assert_eq!(rev_10[0].callsite_line, 42);
    assert!(rev_10[0].flags.contains(EdgeFlags::SYNTHESIZED | EdgeFlags::OBSERVED));
}

#[test]
fn cg_corruption_fuzz_all_guardrails_zero_panics() {
    let tmp = TempDir::new().unwrap();
    let input = build_sample_snapshot_input();
    let valid_bytes = CgSnapshotBuilder::build_bytes(&input).unwrap();

    let assert_corrupt = |label: &str, bytes: &[u8]| {
        let path = tmp.path().join(format!("corrupt_{label}.cg"));
        fs::write(&path, bytes).unwrap();
        let res = CgSnapshot::open(&path);
        assert!(
            matches!(res, Err(StorageError::CorruptGraph(_))),
            "case '{label}' expected Err(CorruptGraph), got {:?}",
            res.err()
        );
    };

    // 1. Truncated at critical boundaries + sweep across entire file.
    let mut trunc_points = vec![0, 1, 7, 8, 63, 64, 191, 192, 193, 224, 300, 512, valid_bytes.len() - 1];
    for step in 1..=32 {
        trunc_points.push((valid_bytes.len() * step) / 33);
    }
    trunc_points.sort_unstable();
    trunc_points.dedup();
    for (idx, &len) in trunc_points.iter().enumerate() {
        if len == 0 {
            // Empty file cannot be mmap'd or fails length check; ensure no panic.
            let path = tmp.path().join("trunc_0.cg");
            fs::write(&path, []).unwrap();
            assert!(CgSnapshot::open(&path).is_err());
            continue;
        }
        assert_corrupt(&format!("trunc_{idx}_{len}"), &valid_bytes[..len]);
    }

    // 2. Bad magic.
    let mut bad_magic = valid_bytes.clone();
    bad_magic[0..8].copy_from_slice(b"BADMAGIC");
    assert_corrupt("bad_magic", &bad_magic);

    // 3. Wrong endian marker.
    let mut bad_endian = valid_bytes.clone();
    bad_endian[10..12].copy_from_slice(&0x0201u16.to_le_bytes());
    assert_corrupt("bad_endian", &bad_endian);

    // 4. Flipped bits across payload -> caught by xxh3_128.
    let payload_len = valid_bytes.len() - HEADER_SIZE;
    for i in 0..32 {
        let mut flipped = valid_bytes.clone();
        let pos = HEADER_SIZE + (payload_len * i) / 32;
        flipped[pos] ^= 0x01;
        assert_corrupt(&format!("bitflip_{i}"), &flipped);
    }

    // Helper: recompute payload xxh3_128 so structural guardrails #2, #3, #4 are tested
    // EVEN IF an attacker or cosmic ray bypassed checksum verification.
    let resign = |buf: &mut [u8]| {
        let hash = xxh3_128(&buf[HEADER_SIZE..]).to_le_bytes();
        buf[40..56].copy_from_slice(&hash);
    };

    // 5. Guardrail #2: Unaligned section offset (+4 bytes).
    {
        let mut unaligned = valid_bytes.clone();
        let off_pos = HEADER_SIZE + 8; // first descriptor's `offset` field
        let orig_off = u64::from_le_bytes(unaligned[off_pos..off_pos + 8].try_into().unwrap());
        unaligned[off_pos..off_pos + 8].copy_from_slice(&(orig_off + 4).to_le_bytes());
        resign(&mut unaligned);
        assert_corrupt("unaligned_section", &unaligned);
    }

    // 6. Guardrail #2: Out-of-bounds section length.
    {
        let mut oob_sec = valid_bytes.clone();
        let len_pos = HEADER_SIZE + 16; // first descriptor's `len` field
        oob_sec[len_pos..len_pos + 8].copy_from_slice(&(u64::MAX / 2).to_le_bytes());
        resign(&mut oob_sec);
        assert_corrupt("oob_section_len", &oob_sec);
    }

    // 7. Guardrail #3: Corrupt rkyv NODES_SOA bytes (re-signed).
    {
        let mut bad_rkyv = valid_bytes.clone();
        let desc_off = HEADER_SIZE + 32; // section index 1 = NodesSoa
        let sec_kind = u32::from_le_bytes(bad_rkyv[desc_off..desc_off + 4].try_into().unwrap());
        assert_eq!(sec_kind, SectionKind::NodesSoa as u32);
        let sec_off = u64::from_le_bytes(bad_rkyv[desc_off + 8..desc_off + 16].try_into().unwrap()) as usize;
        let sec_len = u64::from_le_bytes(bad_rkyv[desc_off + 16..desc_off + 24].try_into().unwrap()) as usize;
        // Scramble the rkyv root metadata at the end of the NodesSoa section.
        for b in &mut bad_rkyv[sec_off + sec_len - 16..sec_off + sec_len] {
            *b ^= 0xFF;
        }
        resign(&mut bad_rkyv);
        assert_corrupt("corrupt_rkyv_nodes_soa", &bad_rkyv);
    }

    // 8. Guardrail #4: Out-of-range CSR `row_ptr` in `FWD_CSR` (re-signed).
    {
        let mut bad_csr = valid_bytes.clone();
        let desc_off = HEADER_SIZE + 2 * 32; // section index 2 = FwdCsr
        let sec_kind = u32::from_le_bytes(bad_csr[desc_off..desc_off + 4].try_into().unwrap());
        assert_eq!(sec_kind, SectionKind::FwdCsr as u32);
        let sec_off = u64::from_le_bytes(bad_csr[desc_off + 8..desc_off + 16].try_into().unwrap()) as usize;
        // `row_ptr` starts at the beginning of the rkyv `CsrSection` buffer (first Vec serialized).
        // Overwrite `row_ptr[1]` with 999_999 (far exceeding col_peer.len() == 3).
        bad_csr[sec_off + 4..sec_off + 8].copy_from_slice(&999_999u32.to_le_bytes());
        resign(&mut bad_csr);
        assert_corrupt("oob_csr_row_ptr", &bad_csr);
    }

    // 9. DeltaGraph corruption checks (truncation, bad magic, flipped bit).
    let mut db = DeltaGraphBuilder::new_delta(7, 0xDEAD_BEEF_CAFE_BABE, 1);
    db.tombstone(NodeId(40));
    let delta_bytes = db.build().to_bytes().unwrap();
    assert!(matches!(
        DeltaGraph::from_bytes(&delta_bytes[..16]),
        Err(StorageError::CorruptGraph(_))
    ));
    let mut bad_d_magic = delta_bytes.clone();
    bad_d_magic[0..4].copy_from_slice(b"XXXX");
    assert!(matches!(
        DeltaGraph::from_bytes(&bad_d_magic),
        Err(StorageError::CorruptGraph(_))
    ));
    let mut bad_d_flip = delta_bytes.clone();
    let last = bad_d_flip.len() - 1;
    bad_d_flip[last] ^= 0x80;
    assert!(matches!(
        DeltaGraph::from_bytes(&bad_d_flip),
        Err(StorageError::CorruptGraph(_))
    ));
}

// ===========================================================================
// 5. `proptest` Differential Algebra Gate (`StackedGraph` vs Fresh `CgSnapshot`)
// ===========================================================================

fn edge_kind_strategy() -> impl Strategy<Value = EdgeKind> {
    (0u8..12u8).prop_map(|k| EdgeKind::from_u8(k).unwrap())
}

fn edge_flags_strategy() -> impl Strategy<Value = EdgeFlags> {
    (0u16..32u16).prop_map(EdgeFlags::from_bits_truncate)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn proptest_stacked_graph_differential_algebra_exact(
        base_nids in prop::collection::btree_set(1u32..=24u32, 3..=16),
        base_edges_raw in prop::collection::vec((1u32..=24u32, 1u32..=24u32, edge_kind_strategy(), edge_flags_strategy(), 1u32..=200u32), 0..=40),
        delta_tombstones_raw in prop::collection::btree_set(1u32..=24u32, 0..=5),
        delta_replaced_raw in prop::collection::btree_set(1u32..=24u32, 0..=6),
        delta_added_nids in prop::collection::btree_set(25u32..=34u32, 0..=4),
        delta_edges_raw in prop::collection::vec((1u32..=34u32, 1u32..=34u32, edge_kind_strategy(), edge_flags_strategy(), 1u32..=200u32), 0..=30),
        overlay_tombstones_raw in prop::collection::btree_set(1u32..=34u32, 0..=5),
        overlay_replaced_raw in prop::collection::btree_set(1u32..=34u32, 0..=6),
        overlay_bit31_offsets in prop::collection::btree_set(1u32..=12u32, 1..=5),
        overlay_edges_raw in prop::collection::vec((0u8..=45u8, 0u8..=45u8, edge_kind_strategy(), edge_flags_strategy(), 1u32..=200u32), 0..=35),
    ) {
        let tmp = TempDir::new().unwrap();
        let epoch = 11u64;
        let nonce = 0x1122_3344_5566_7788u64;

        // 1. Build immutable base snapshot + reference graph state `ref_nodes` / `ref_edges`.
        let mut ref_nodes: BTreeMap<NodeId, NodeRecord> = BTreeMap::new();
        for &raw in &base_nids {
            let nid = NodeId(raw);
            ref_nodes.insert(nid, sample_node(raw, 1, NodeKind::Function, &format!("fn_{raw}"), &format!("m::fn_{raw}"), 0));
        }

        let mut base_edges: BTreeSet<CsrEdgeInput> = BTreeSet::new();
        for (s, d, kind, flags, line) in base_edges_raw {
            let src = NodeId(s);
            let dst = NodeId(d);
            if ref_nodes.contains_key(&src) && ref_nodes.contains_key(&dst) {
                base_edges.insert(CsrEdgeInput::new(src, dst, kind, flags, line));
            }
        }
        let mut ref_edges = base_edges.clone();

        let base_input = SnapshotBuildInput {
            epoch,
            nonce,
            repo_fingerprint: [0x33; 32],
            base_commit_oid: [0x44; 20],
            pkg_count: 1,
            files: vec![(FileId(1), "src/lib.rs".to_string())],
            nodes: ref_nodes.values().cloned().collect(),
            edges: base_edges.iter().copied().collect(),
            contracts: Vec::new(),
            is_portable: true,
        };
        let base_path = tmp.path().join("base.cg");
        CgSnapshotBuilder::write_atomic(&base_input, &base_path).unwrap();
        let base_snap = CgSnapshot::open(&base_path).unwrap();

        // 2. Apply main delta (T_1, R_1, V_1, E_1) to both `DeltaGraphBuilder` and reference graph.
        let mut d_builder = DeltaGraphBuilder::new_delta(epoch, nonce, 1);
        for &raw in &delta_tombstones_raw {
            let nid = NodeId(raw);
            if ref_nodes.remove(&nid).is_some() {
                d_builder.tombstone(nid);
                ref_edges.retain(|e| e.src != nid && e.dst != nid);
            }
        }
        for &raw in &delta_replaced_raw {
            let nid = NodeId(raw);
            if ref_nodes.contains_key(&nid) {
                d_builder.replace_source(nid);
                ref_edges.retain(|e| e.src != nid);
            }
        }
        for &raw in &delta_added_nids {
            let nid = NodeId(raw);
            let rec = sample_node(raw, 1, NodeKind::Function, &format!("d_{raw}"), &format!("d::fn_{raw}"), 0);
            ref_nodes.insert(nid, rec.clone());
            d_builder.add_node(rec);
        }
        for (s, d, kind, flags, line) in delta_edges_raw {
            let src = NodeId(s);
            let dst = NodeId(d);
            if ref_nodes.contains_key(&src) && ref_nodes.contains_key(&dst) {
                let e = CsrEdgeInput::new(src, dst, kind, flags, line);
                d_builder.add_edge(e);
                ref_edges.insert(e);
            }
        }
        let delta_path = tmp.path().join("delta.cg");
        d_builder.build().write_atomic(&delta_path).unwrap();
        let delta = DeltaGraph::open(&delta_path).unwrap();

        // 3. Apply Bit-31 worktree overlay (T_2, R_2, V_2, E_2) on top of `base + delta`.
        let mut o_builder = DeltaGraphBuilder::new_overlay(epoch, nonce, 1);
        for &raw in &overlay_tombstones_raw {
            let nid = NodeId(raw);
            if ref_nodes.remove(&nid).is_some() {
                o_builder.tombstone(nid);
                ref_edges.retain(|e| e.src != nid && e.dst != nid);
            }
        }
        for &raw in &overlay_replaced_raw {
            let nid = NodeId(raw);
            if ref_nodes.contains_key(&nid) {
                o_builder.replace_source(nid);
                ref_edges.retain(|e| e.src != nid);
            }
        }
        let overlay_nids: Vec<NodeId> = overlay_bit31_offsets
            .iter()
            .map(|&off| NodeId::from_overlay(NodeId::OVERLAY_BIT | off).unwrap())
            .collect();
        for &nid in &overlay_nids {
            prop_assert!(nid.is_overlay());
            let rec = sample_node(nid.raw(), 1, NodeKind::Method, &format!("wt_{}", nid.raw()), &format!("wt::m_{}", nid.raw()), 0);
            ref_nodes.insert(nid, rec.clone());
            o_builder.add_node(rec);
        }
        // Map 0..45 uniformly across base IDs (1..=34) and Bit-31 overlay IDs.
        let decode_id = |idx: u8| -> NodeId {
            if idx <= 34 {
                NodeId(u32::from(idx.max(1)))
            } else {
                NodeId(NodeId::OVERLAY_BIT | u32::from(idx - 34))
            }
        };
        for (s_idx, d_idx, kind, flags, line) in overlay_edges_raw {
            let src = decode_id(s_idx);
            let dst = decode_id(d_idx);
            if ref_nodes.contains_key(&src) && ref_nodes.contains_key(&dst) {
                let e = CsrEdgeInput::new(src, dst, kind, flags, line);
                o_builder.add_edge(e);
                ref_edges.insert(e);
            }
        }
        let overlay_path = tmp.path().join("overlay.cg");
        o_builder.build().write_atomic(&overlay_path).unwrap();
        let overlay = DeltaGraph::open(&overlay_path).unwrap();

        // 4. Build fresh full `CgSnapshot` from the exact ground-truth graph.
        let fresh_input = SnapshotBuildInput {
            epoch: epoch + 1,
            nonce: nonce + 1,
            repo_fingerprint: [0x33; 32],
            base_commit_oid: [0x44; 20],
            pkg_count: 1,
            files: vec![(FileId(1), "src/lib.rs".to_string())],
            nodes: ref_nodes.values().cloned().collect(),
            edges: ref_edges.iter().copied().collect(),
            contracts: Vec::new(),
            is_portable: true,
        };
        let fresh_path = tmp.path().join("fresh.cg");
        CgSnapshotBuilder::write_atomic(&fresh_input, &fresh_path).unwrap();
        let fresh_snap = CgSnapshot::open(&fresh_path).unwrap();

        // 5. Assert 100% differential identity between `StackedGraph` and `fresh_snap`!
        let stacked = StackedGraph::new(base_snap, Some(delta), Some(overlay)).unwrap();
        prop_assert_eq!(stacked.all_live_node_ids(), fresh_snap.all_node_ids());

        // Check every possible base ID (1..=34) AND every Bit-31 overlay ID (tombstoned or live).
        let mut all_probe_ids: Vec<NodeId> = (1u32..=34u32).map(NodeId).collect();
        for off in 1u32..=12u32 {
            all_probe_ids.push(NodeId(NodeId::OVERLAY_BIT | off));
        }

        for nid in all_probe_ids {
            prop_assert_eq!(
                stacked.contains_node(nid),
                fresh_snap.contains_node(nid),
                "contains_node mismatch for {}",
                nid
            );
            prop_assert_eq!(
                stacked.forward_neighbors(nid),
                fresh_snap.forward_neighbors(nid),
                "forward_neighbors mismatch for {}",
                nid
            );
            prop_assert_eq!(
                stacked.reverse_neighbors(nid),
                fresh_snap.reverse_neighbors(nid),
                "reverse_neighbors mismatch for {}",
                nid
            );
        }
    }
}

// ===========================================================================
// 6. Manifest, OS `flock`, Worktree Hardlink, Epoch GC, Shadow Rebuild & Class 4 Refusal
// ===========================================================================

#[test]
fn manifest_write_lock_hardlink_gc_shadow_rebuild_and_unsupported_newer() {
    let tmp = TempDir::new().unwrap();
    let main_pano = tmp.path().join("main/.panograph");
    let wt_pano = tmp.path().join("wt/.panograph");
    fs::create_dir_all(main_pano.join("snapshots")).unwrap();

    // WriteLock exclusivity + try_acquire contention + drop release.
    {
        let _guard = WriteLock::acquire(&main_pano).unwrap();
        let contended = WriteLock::try_acquire(&main_pano);
        assert!(matches!(contended, Err(StorageError::LockHeld { .. })));
    }
    let _reacquired = WriteLock::try_acquire(&main_pano).unwrap();
    drop(_reacquired);

    // Seed snapshots at epochs 1, 2, 3, 4.
    let mut input = build_sample_snapshot_input();
    for ep in 1..=4u64 {
        input.epoch = ep;
        input.nonce = ep * 100;
        CgSnapshotBuilder::write_atomic(
            &input,
            &main_pano.join(format!("snapshots/graph.{ep}.cg")),
        )
        .unwrap();
    }

    // Worktree hardlink pinning shares exact inode on Unix.
    let pinned = pin_worktree_base(&main_pano, &wt_pano, 4).unwrap();
    assert!(pinned.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let main_ino = fs::metadata(main_pano.join("snapshots/graph.4.cg"))
            .unwrap()
            .ino();
        let wt_ino = fs::metadata(&pinned).unwrap().ino();
        assert_eq!(main_ino, wt_ino, "worktree base should be hardlinked");
    }

    // Epoch GC at current_epoch = 4 unlinks ONLY epochs < 3 (1 and 2), keeping 3 and 4.
    let removed = gc_old_snapshots(&main_pano, 4).unwrap();
    assert_eq!(removed.len(), 2);
    assert!(!main_pano.join("snapshots/graph.1.cg").exists());
    assert!(!main_pano.join("snapshots/graph.2.cg").exists());
    assert!(main_pano.join("snapshots/graph.3.cg").exists());
    assert!(main_pano.join("snapshots/graph.4.cg").exists());

    // Live manifest at epoch 4.
    let m4 = CurrentManifest {
        version_envelope: VersionEnvelope::current(),
        repo_fingerprint: "ab".repeat(32),
        base_commit_oid: "cd".repeat(20),
        epoch: 4,
        nonce: 400,
        delta_seq: 0,
        db_wal_gen: 10,
    };
    m4.write_atomic(&main_pano.join("current.manifest")).unwrap();

    // Uncommitted shadow rebuild (simulated crash/drop) leaves live epoch 4 untouched!
    {
        let session = ShadowRebuildSession::begin(&main_pano, VersionEnvelope::current(), 500).unwrap();
        assert_eq!(session.new_epoch(), 5);
        let _staged_db = session.open_staged_db().unwrap();
        // Drop without commit!
    }
    let after_abort = CurrentManifest::read_from(&main_pano.join("current.manifest")).unwrap();
    assert_eq!(after_abort.epoch, 4);

    // Committed shadow rebuild atomically flips manifest to epoch 5.
    {
        let session = ShadowRebuildSession::begin(&main_pano, VersionEnvelope::current(), 500).unwrap();
        let staged_db = session.open_staged_db().unwrap();
        let mut s_input = build_sample_snapshot_input();
        s_input.epoch = session.new_epoch();
        s_input.nonce = 500;
        drop(staged_db);
        session.write_staged_graph(&s_input).unwrap();
        let committed = session
            .commit("ab".repeat(32), "cd".repeat(20), 11)
            .unwrap();
        assert_eq!(committed.epoch, 5);
    }
    let live_m = CurrentManifest::read_from(&main_pano.join("current.manifest")).unwrap();
    assert_eq!(live_m.epoch, 5);
    assert!(main_pano.join("snapshots/graph.5.cg").exists());

    // Class 4 `UnsupportedNewerIndex` write refusal naming `mise up github:samhvw8/panograph`.
    let mut future_env = VersionEnvelope::current();
    future_env.min_reader_ver = "9.9.9".to_string();
    future_env.binary_semver = "9.9.9".to_string();

    let guard_err = guard_write_access(&future_env, &VersionEnvelope::current());
    match guard_err {
        Err(StorageError::UnsupportedNewerIndex { upgrade_cmd, .. }) => {
            assert_eq!(upgrade_cmd, UPGRADE_COMMAND);
            assert_eq!(upgrade_cmd, "mise up github:samhvw8/panograph");
        }
        other => panic!("expected UnsupportedNewerIndex, got {other:?}"),
    }

    // Write future manifest and ensure ShadowRebuildSession refuses writes cleanly.
    let future_manifest = CurrentManifest {
        version_envelope: future_env,
        repo_fingerprint: "ab".repeat(32),
        base_commit_oid: "cd".repeat(20),
        epoch: 6,
        nonce: 600,
        delta_seq: 0,
        db_wal_gen: 12,
    };
    future_manifest
        .write_atomic(&main_pano.join("current.manifest"))
        .unwrap();
    let refused = ShadowRebuildSession::begin(&main_pano, VersionEnvelope::current(), 700);
    assert!(matches!(
        refused,
        Err(StorageError::UnsupportedNewerIndex { .. })
    ));
}

// ===========================================================================
// 7. Portable Snapshot `.tar.zst` Round-Trip, `E302`, `xxh3_128` & ABI Rejection
// ===========================================================================

#[test]
fn portable_snapshot_roundtrip_and_e302_and_abi_rejection() {
    let tmp = TempDir::new().unwrap();
    let src_pano = tmp.path().join("src/.panograph");
    let dst_pano = tmp.path().join("dst/.panograph");
    let bundle_path = tmp.path().join("snapshot.tar.zst");

    fs::create_dir_all(src_pano.join("snapshots")).unwrap();
    let db = open_db_rw(&src_pano.join("panograph.db")).unwrap();
    db.upsert_file(&FileRecord {
        file_id: FileId(1),
        path: "src/auth/jwt.rs".to_string(),
        pkg_id: PackageId::ROOT,
        content_hash: vec![9u8; 16],
        git_blob_oid: None,
        language: 3,
        size: 512,
        modified_at: 100,
        indexed_at: 101,
        node_count: 1,
        flags: 0,
        errors: None,
        scip_doc_hash: None,
    })
    .unwrap();
    let h = semantic_hash_128(FileId(1), NodeKind::Function, "auth::jwt::parseAuthToken", 2);
    db.upsert_node(&NodeRow {
        nid: NodeId(10),
        semantic_hash: h,
        file_id: FileId(1),
        pkg_id: PackageId::ROOT,
        kind: NodeKind::Function,
        language: 3,
        flags: NODE_FLAG_EXPORTED,
        arity: 2,
        start_line: 1,
        end_line: 20,
        start_col: 0,
        end_col: 1,
        sig_hash: 1,
        name: "parseAuthToken".to_string(),
        qualified_name: "auth::jwt::parseAuthToken".to_string(),
        docstring: None,
        signature: None,
        decorators: None,
        type_params: None,
        return_type: None,
    })
    .unwrap();
    // Flush WAL into main DB file before packing portable snapshot.
    db.conn()
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();

    let repo_fp = [0xAA; 32];
    let commit_oid = [0xBB; 20];
    let snap_input = db
        .export_snapshot_input(3, 999, repo_fp, commit_oid)
        .unwrap();
    CgSnapshotBuilder::write_atomic(&snap_input, &src_pano.join("snapshots/graph.3.cg")).unwrap();
    drop(db);

    let manifest = CurrentManifest {
        version_envelope: VersionEnvelope::current(),
        repo_fingerprint: "aa".repeat(32),
        base_commit_oid: "bb".repeat(20),
        epoch: 3,
        nonce: 999,
        delta_seq: 0,
        db_wal_gen: 5,
    };
    manifest
        .write_atomic(&src_pano.join("current.manifest"))
        .unwrap();

    // Pack portable `.tar.zst` bundle.
    let packed = pack_portable_snapshot(&src_pano, &bundle_path, &PortablePackOptions::default())
        .unwrap();
    assert_eq!(packed.graph_filename, "graph.3.cg");
    assert!(packed.compressed_bytes > 0);

    // Unpack into clean destination verifying repo_fingerprint + commit_oid + xxh3_128 + ABI.
    let unpacked = unpack_portable_snapshot(
        &bundle_path,
        &dst_pano,
        &PortableUnpackOptions {
            current_envelope: VersionEnvelope::current(),
            expected_repo_fingerprint: Some("aa".repeat(32)),
            expected_commit_oid: Some("bb".repeat(20)),
            ro_cache_dir: None,
        },
    )
    .unwrap();
    assert_eq!(unpacked.manifest, manifest);

    let unpacked_snap = CgSnapshot::open(&dst_pano.join("snapshots/graph.3.cg")).unwrap();
    assert_eq!(unpacked_snap.node_count(), 1);
    assert_eq!(unpacked_snap.lookup_exact("parseAuthToken"), vec![NodeId(10)]);
    assert_eq!(unpacked_snap.lookup_path_suffix("auth/jwt.rs"), vec![FileId(1)]);

    // Reject incompatible `extractor_abi_ver` on unpack.
    let mut wrong_abi_env = VersionEnvelope::current();
    wrong_abi_env.extractor_abi_ver = CURRENT_EXTRACTOR_ABI_VER + 5;
    let abi_err = unpack_portable_snapshot(
        &bundle_path,
        &tmp.path().join("dst_wrong_abi/.panograph"),
        &PortableUnpackOptions {
            current_envelope: wrong_abi_env,
            ..Default::default()
        },
    );
    assert!(matches!(abi_err, Err(StorageError::Portable(_))));

    // Reject a DB containing an injected absolute path during `pack_portable_snapshot` (`E302`).
    {
        let raw_conn = Connection::open(src_pano.join("panograph.db")).unwrap();
        raw_conn
            .execute(
                "INSERT INTO files (file_id, path, pkg_id, content_hash, language, size, modified_at, indexed_at)
                 VALUES (99, '/Users/leak/secret.rs', 0, X'00000000000000000000000000000000', 3, 10, 1, 1)",
                [],
            )
            .unwrap();
        raw_conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }
    let e302_err = pack_portable_snapshot(
        &src_pano,
        &tmp.path().join("rejected.tar.zst"),
        &PortablePackOptions::default(),
    );
    assert!(matches!(
        e302_err,
        Err(StorageError::PathValidation(
            PathValidationError::AbsolutePathNotAllowed { .. }
        ))
    ));
}

#[test]
fn stacked_graph_replaced_source_drops_ghost_reverse_caller_and_rejects_nonce_mismatch() {
    let tmp = TempDir::new().unwrap();
    let input = build_sample_snapshot_input(); // 10 -> 20, 30 -> 10, 20 -> 40
    let base_path = tmp.path().join("base.cg");
    CgSnapshotBuilder::write_atomic(&input, &base_path).unwrap();
    let base = CgSnapshot::open(&base_path).unwrap();

    // Verify mismatching base_epoch or base_nonce is rejected cleanly.
    let bad_delta = DeltaGraphBuilder::new_delta(999, input.nonce, 1).build();
    assert!(matches!(
        StackedGraph::new(base.clone(), Some(bad_delta), None),
        Err(StorageError::SnapshotMismatch(_))
    ));

    // Node 10 keeps its nid (NOT tombstoned) but replaces its outgoing edges:
    // removes `10 -> 20` and adds `10 -> 40`.
    let mut d = DeltaGraphBuilder::new_delta(input.epoch, input.nonce, 1);
    d.replace_source(NodeId(10));
    d.add_edge(CsrEdgeInput::new(
        NodeId(10),
        NodeId(40),
        EdgeKind::Calls,
        EdgeFlags::NONE,
        19,
    ));
    let delta = d.build();

    let stacked = StackedGraph::new(base, Some(delta), None).unwrap();

    // Forward neighbors of 10 must show ONLY 40 (not 20).
    let fwd_10 = stacked.forward_neighbors(NodeId(10));
    assert_eq!(fwd_10.len(), 1);
    assert_eq!(fwd_10[0].peer, NodeId(40));

    // Load-bearing `u ∉ R` check: reverse callers of 20 MUST be empty (10 must NOT ghost-appear!).
    assert!(
        stacked.reverse_neighbors(NodeId(20)).is_empty(),
        "replaced source 10 ghost-appeared in reverse_neighbors(20)"
    );

    // Reverse callers of 40 must include both base caller 20 and new delta caller 10.
    let rev_40_peers: Vec<NodeId> = stacked
        .reverse_neighbors(NodeId(40))
        .into_iter()
        .map(|e| e.peer)
        .collect();
    assert_eq!(rev_40_peers, vec![NodeId(10), NodeId(20)]);
}

#[test]
fn portable_unpack_rejects_corrupt_xxh3_and_tar_e302_paths() {
    let tmp = TempDir::new().unwrap();

    // Build a malicious `.tar.zst` with an absolute path member `/etc/evil`.
    let mut tar_buf = Vec::new();
    let mut hdr = [0u8; 512];
    let evil_name = b"/etc/evil";
    hdr[0..evil_name.len()].copy_from_slice(evil_name);
    hdr[100..108].copy_from_slice(b"0000644\0");
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    hdr[124..136].copy_from_slice(b"00000000000\0");
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[148..156].fill(b' ');
    hdr[156] = b'0';
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let chk: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    hdr[148..156].copy_from_slice(format!("{chk:06o}\0 ").as_bytes());
    tar_buf.extend_from_slice(&hdr);
    tar_buf.extend_from_slice(&[0u8; 1024]);

    let evil_bundle = tmp.path().join("evil.tar.zst");
    let compressed = zstd::stream::encode_all(std::io::Cursor::new(&tar_buf), 1).unwrap();
    fs::write(&evil_bundle, compressed).unwrap();

    let err = unpack_portable_snapshot(
        &evil_bundle,
        &tmp.path().join("target_evil"),
        &PortableUnpackOptions::default(),
    );
    assert!(matches!(
        err,
        Err(StorageError::PathValidation(
            PathValidationError::AbsolutePathNotAllowed { .. }
        ))
    ));
}

#[test]
fn legacy_v18_ro_handles_sqlite_real_modified_at_and_numeric_columns_on_0444_db() {
    let tmp = TempDir::new().unwrap();
    let codegraph_dir = tmp.path().join(".codegraph");
    fs::create_dir_all(&codegraph_dir).unwrap();
    let db_path = codegraph_dir.join("codegraph.db");

    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE schema_versions (version INTEGER PRIMARY KEY);
             INSERT INTO schema_versions (version) VALUES (18);
             CREATE TABLE files (
                 path TEXT PRIMARY KEY,
                 content_hash TEXT,
                 language TEXT,
                 size NUMERIC,
                 modified_at NUMERIC,
                 indexed_at NUMERIC
             );
             CREATE TABLE nodes (
                 id TEXT PRIMARY KEY,
                 kind TEXT NOT NULL,
                 name TEXT NOT NULL,
                 qualified_name TEXT,
                 file_path TEXT NOT NULL,
                 language TEXT,
                 start_line NUMERIC,
                 end_line NUMERIC,
                 start_column NUMERIC,
                 end_column NUMERIC,
                 docstring TEXT,
                 signature TEXT,
                 is_exported NUMERIC,
                 is_async NUMERIC,
                 is_static NUMERIC
             );
             CREATE TABLE edges (
                 source TEXT NOT NULL,
                 target TEXT NOT NULL,
                 kind TEXT NOT NULL,
                 line NUMERIC,
                 metadata TEXT
             );",
        )
        .unwrap();

        // Insert SQLite REAL float timestamps (Node `mtimeMs` = `1734912345678.5`),
        // plus REAL values in other numeric columns that JS/Node SQLite can emit.
        conn.execute(
            "INSERT INTO files (path, content_hash, language, size, modified_at, indexed_at)
             VALUES ('src/app.ts', 'abc123', 'typescript', 4096.0, 1734912345678.5, 1734912345999.25)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO nodes (id, kind, name, qualified_name, file_path, language, start_line, end_line, start_column, end_column, is_exported, is_async, is_static)
             VALUES ('n1', 'function', 'boot', 'src/app.ts::boot', 'src/app.ts', 'typescript', 10.0, 25.0, 0.0, 1.0, 1.0, 0.0, 0.0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO nodes (id, kind, name, qualified_name, file_path, language, start_line, end_line, start_column, end_column, is_exported, is_async, is_static)
             VALUES ('n2', 'function', 'init', 'src/app.ts::init', 'src/app.ts', 'typescript', 1.0, 8.0, 0.0, 1.0, 1.0, 0.0, 0.0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO edges (source, target, kind, line, metadata)
             VALUES ('n1', 'n2', 'calls', 14.0, NULL)",
            [],
        )
        .unwrap();
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o444)).unwrap();
    }

    let store = LegacyV18Store::open(&db_path, &RoOpenOptions::default())
        .expect("0444 legacy v18 DB with REAL modified_at must open strictly RO");
    assert_eq!(store.schema_version(), 18);

    let files = store
        .read_files()
        .expect("read_files must cast REAL modified_at to INTEGER cleanly");
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].path, "src/app.ts");
    assert_eq!(files[0].size, 4096);
    assert_eq!(files[0].modified_at, 1_734_912_345_678);
    assert_eq!(files[0].indexed_at, 1_734_912_345_999);

    let nodes = store
        .read_nodes()
        .expect("read_nodes must cast REAL numeric columns cleanly");
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].start_line, 10);
    assert_eq!(nodes[0].end_line, 25);
    assert!(nodes[0].is_exported);

    let edges = store
        .read_edges()
        .expect("read_edges must cast REAL line column cleanly");
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].line, 14);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&db_path, fs::Permissions::from_mode(0o644));
    }
}

#[test]
fn legacy_edge_flags_maps_tier_synthesizer_and_channel_to_cross_tier_synthesized() {
    use pano_storage::legacy_v18::legacy_edge_flags;

    let f_tier_synth = legacy_edge_flags(Some(
        r#"{"synth_by":"tier-synthesizer","tier":"client->server","channel":"http","method":"POST","href":"/api/notifications/read"}"#,
    ));
    assert!(
        f_tier_synth.contains(EdgeFlags::CROSS_TIER | EdgeFlags::SYNTHESIZED),
        "tier-synthesizer metadata must map to CROSS_TIER | SYNTHESIZED, got {f_tier_synth:?}"
    );

    let f_http = legacy_edge_flags(Some(
        r#"{"synthesizedBy":"http-client","channel":"http","href":"/api/users"}"#,
    ));
    assert!(f_http.contains(EdgeFlags::CROSS_TIER | EdgeFlags::SYNTHESIZED));

    let f_channel_only = legacy_edge_flags(Some(r#"{"channel":"queue","event":"job.done"}"#));
    assert!(f_channel_only.contains(EdgeFlags::CROSS_TIER | EdgeFlags::SYNTHESIZED));

    let f_tier_only = legacy_edge_flags(Some(r#"{"tier":"server->client"}"#));
    assert!(f_tier_only.contains(EdgeFlags::CROSS_TIER | EdgeFlags::SYNTHESIZED));

    // A non-cross-tier synthesized edge whose file path happens to contain "tier" must NOT
    // falsely receive CROSS_TIER.
    let f_jsx_in_tier_dir = legacy_edge_flags(Some(
        r#"{"synthesizedBy":"jsx-render","via":"Row","registeredAt":"src/tier/page.tsx:12"}"#,
    ));
    assert!(f_jsx_in_tier_dir.contains(EdgeFlags::SYNTHESIZED));
    assert!(
        !f_jsx_in_tier_dir.contains(EdgeFlags::CROSS_TIER),
        "path substring 'tier' must not falsely set CROSS_TIER"
    );

    assert_eq!(legacy_edge_flags(None), EdgeFlags::NONE);
    assert_eq!(legacy_edge_flags(Some("{}")), EdgeFlags::NONE);
}

#[test]
fn open_for_queries_rejects_a_flipped_payload_byte() {
    let tmp = TempDir::new().unwrap();
    let valid = CgSnapshotBuilder::build_bytes(&build_sample_snapshot_input()).unwrap();
    let path = tmp.path().join("flipped.cg");
    for at in (HEADER_SIZE..valid.len()).step_by(7) {
        let mut bytes = valid.clone();
        bytes[at] ^= 0xFF;
        fs::write(&path, &bytes).unwrap();
        let opened = CgSnapshot::open_for_queries(&path);
        assert!(matches!(opened, Err(StorageError::CorruptGraph(_))), "byte {at}");
    }
}

#[test]
fn open_for_queries_has_the_bitmaps_and_reports_damaged_ones() {
    let tmp = TempDir::new().unwrap();
    let mut bytes = CgSnapshotBuilder::build_bytes(&build_sample_snapshot_input()).unwrap();
    let path = tmp.path().join("graph.cg");
    fs::write(&path, &bytes).unwrap();
    let snap = CgSnapshot::open_for_queries(&path).unwrap();
    assert!(snap.bitmap(BitmapTag::IsTest, 0).unwrap().contains(30));

    let descriptor = (0..16)
        .map(|i| HEADER_SIZE + i * 32)
        .find(|&d| bytes[d..d + 4] == (SectionKind::Roaring as u32).to_le_bytes())
        .unwrap();
    let start = u64::from_le_bytes(bytes[descriptor + 8..descriptor + 16].try_into().unwrap()) as usize;
    bytes[start..start + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    let hash = xxh3_128(&bytes[HEADER_SIZE..]).to_le_bytes();
    bytes[40..56].copy_from_slice(&hash);
    fs::write(&path, &bytes).unwrap();
    assert!(matches!(CgSnapshot::open_for_queries(&path), Err(StorageError::CorruptGraph(_))));
}

#[test]
fn k2_edge_provenance_call_kind_validator_and_confidence_roundtrip_100pct() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("panograph.db");
    let db = open_db_rw(&db_path).unwrap();
    db.upsert_file(&FileRecord {
        file_id: FileId(1),
        path: "src/lib.rs".to_string(),
        pkg_id: PackageId::ROOT,
        content_hash: vec![0xAA; 16],
        git_blob_oid: None,
        language: 1,
        size: 120,
        modified_at: 1,
        indexed_at: 1,
        node_count: 12,
        flags: 0,
        errors: None,
        scip_doc_hash: None,
    })
    .unwrap();
    let mut nodes = Vec::new();
    for raw in 1u32..=12 {
        let nr = sample_node(
            raw,
            1,
            NodeKind::Function,
            &format!("fn_{raw}"),
            &format!("mod::fn_{raw}"),
            0,
        );
        let h = semantic_hash_128(nr.file_id, nr.kind, &nr.qualified_name, nr.arity);
        db.upsert_node(&NodeRow {
            nid: nr.nid,
            semantic_hash: h,
            file_id: nr.file_id,
            pkg_id: nr.pkg_id,
            kind: nr.kind,
            language: nr.lang,
            flags: nr.flags,
            arity: nr.arity,
            start_line: nr.start_line,
            end_line: nr.end_line,
            start_col: 0,
            end_col: 1,
            sig_hash: u64::from(raw),
            name: nr.name.clone(),
            qualified_name: nr.qualified_name.clone(),
            docstring: None,
            signature: None,
            decorators: None,
            type_params: None,
            return_type: None,
        })
        .unwrap();
        nodes.push(nr);
    }

    // Exercise every ProvenanceTier x CallKind x OBSERVED x VALIDATED_MUST/MAY x explicit u8 conf.
    let matrix = [
        (
            1u32,
            2u32,
            EdgeKind::Calls,
            EdgeFlags::NONE
                .with_provenance(pano_core::ProvenanceTier::Extracted)
                .with_call_kind(pano_core::CallKind::Direct)
                | EdgeFlags::VALIDATED_MUST,
            100u8,
            11u32,
        ),
        (
            2,
            3,
            EdgeKind::Calls,
            EdgeFlags::SYNTHESIZED
                .with_provenance(pano_core::ProvenanceTier::Inferred)
                .with_call_kind(pano_core::CallKind::Method)
                | EdgeFlags::OBSERVED
                | EdgeFlags::VALIDATED_MAY,
            85,
            22,
        ),
        (
            3,
            4,
            EdgeKind::Calls,
            EdgeFlags::DYNAMIC
                .with_provenance(pano_core::ProvenanceTier::Ambiguous)
                .with_call_kind(pano_core::CallKind::DynamicDispatch)
                | EdgeFlags::GUARDED,
            25,
            33,
        ),
        (
            4,
            5,
            EdgeKind::Calls,
            EdgeFlags::CROSS_TIER
                .with_provenance(pano_core::ProvenanceTier::Inferred)
                .with_call_kind(pano_core::CallKind::CrossTier),
            72,
            44,
        ),
        (
            5,
            6,
            EdgeKind::Instantiates,
            EdgeFlags::NONE
                .with_provenance(pano_core::ProvenanceTier::Extracted)
                .with_call_kind(pano_core::CallKind::Constructor),
            95,
            55,
        ),
        (
            6,
            7,
            EdgeKind::Decorates,
            EdgeFlags::SYNTHESIZED
                .with_provenance(pano_core::ProvenanceTier::Inferred)
                .with_call_kind(pano_core::CallKind::MacroOrDecorator),
            65,
            66,
        ),
        (
            7,
            8,
            EdgeKind::Imports,
            EdgeFlags::NONE
                .with_provenance(pano_core::ProvenanceTier::Extracted)
                .with_call_kind(pano_core::CallKind::ImportOrReexport),
            100,
            77,
        ),
        (
            8,
            9,
            EdgeKind::Calls,
            EdgeFlags::OBSERVED
                .with_provenance(pano_core::ProvenanceTier::Ambiguous)
                .with_call_kind(pano_core::CallKind::Callback),
            20,
            88,
        ),
    ];

    for &(src, dst, kind, flags, conf, line) in &matrix {
        db.upsert_edge(&EdgeRow {
            src: NodeId(src),
            dst: NodeId(dst),
            kind,
            callsite_line: line,
            col: 1,
            flags,
            meta_id: None,
            confidence: conf,
        })
        .unwrap();
    }

    // Export DB -> graph.cg (CSR v2) and verify 100% lossless round-trip.
    let snap_in = db
        .export_snapshot_input(1, 777, [0x11; 32], [0x22; 20])
        .unwrap();
    let cg_path = tmp.path().join("graph.1.cg");
    CgSnapshotBuilder::write_atomic(&snap_in, &cg_path).unwrap();
    let snap = CgSnapshot::open(&cg_path).unwrap();
    assert_eq!(snap.header().format_ver, pano_core::CURRENT_CG_FORMAT_VER as u16);

    for &(src, dst, kind, flags, conf, line) in &matrix {
        let fwd = snap.forward_neighbors(NodeId(src));
        let e = fwd
            .iter()
            .find(|e| e.peer == NodeId(dst) && e.kind == kind)
            .expect("edge present in fwd CSR");
        assert_eq!(e.flags, flags, "flags round-trip failed for {src}->{dst}");
        assert_eq!(e.flags.provenance(), flags.provenance());
        assert_eq!(e.flags.call_kind(), flags.call_kind());
        assert_eq!(e.flags.contains(EdgeFlags::OBSERVED), flags.contains(EdgeFlags::OBSERVED));
        assert_eq!(e.flags.contains(EdgeFlags::VALIDATED_MUST), flags.contains(EdgeFlags::VALIDATED_MUST));
        assert_eq!(e.flags.contains(EdgeFlags::VALIDATED_MAY), flags.contains(EdgeFlags::VALIDATED_MAY));
        assert_eq!(e.confidence, conf, "confidence round-trip failed for {src}->{dst}");
        assert_eq!(e.callsite_line, line);

        // Also check reverse CSR parity!
        let rev = snap.reverse_neighbors(NodeId(dst));
        let re = rev
            .iter()
            .find(|e| e.peer == NodeId(src) && e.kind == kind)
            .expect("edge present in rev CSR");
        assert_eq!(re.flags, flags);
        assert_eq!(re.confidence, conf);
        assert_eq!(re.callsite_line, line);
    }

    // Verify DeltaGraph round-trip preserves identical metadata.
    let mut dbld = DeltaGraphBuilder::new_delta(1, 777, 1);
    for &(src, dst, kind, flags, conf, line) in &matrix {
        dbld.add_edge(CsrEdgeInput {
            src: NodeId(src),
            dst: NodeId(dst),
            kind,
            flags,
            callsite_line: line,
            confidence: conf,
        });
    }
    let delta_path = tmp.path().join("delta.1.1.cg");
    dbld.build().write_atomic(&delta_path).unwrap();
    let delta = DeltaGraph::open(&delta_path).unwrap();
    for &(src, dst, kind, flags, conf, line) in &matrix {
        let e = delta
            .fwd_edges
            .get(&NodeId(src))
            .unwrap()
            .iter()
            .find(|e| e.peer == NodeId(dst) && e.kind == kind)
            .unwrap();
        assert_eq!(e.flags, flags);
        assert_eq!(e.confidence, conf);
        assert_eq!(e.callsite_line, line);
    }
}

#[test]
fn k2_v010_to_v02_additive_migration_and_shadow_csr_v2_upgrade() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path();
    let pano_dir = repo.join(".panograph");
    fs::create_dir_all(pano_dir.join("snapshots")).unwrap();

    // Synthesize an exact v0.1.0 SQLite v2 database (no `edges.confidence`, no `file_bm25_stats`).
    let db_path = pano_dir.join("panograph.db");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE schema_versions (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL, description TEXT NOT NULL);
             CREATE TABLE project_metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;
             CREATE TABLE packages (pkg_id INTEGER PRIMARY KEY, name TEXT NOT NULL, root_path TEXT NOT NULL UNIQUE, ecosystem TEXT NOT NULL, manifest_rel TEXT NOT NULL DEFAULT '', flags INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE files (file_id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE, pkg_id INTEGER NOT NULL DEFAULT 0, content_hash BLOB NOT NULL, git_blob_oid BLOB, language INTEGER NOT NULL DEFAULT 0, size INTEGER NOT NULL DEFAULT 0, modified_at INTEGER NOT NULL DEFAULT 0, indexed_at INTEGER NOT NULL, node_count INTEGER NOT NULL DEFAULT 0, flags INTEGER NOT NULL DEFAULT 0, errors TEXT, scip_doc_hash BLOB);
             CREATE TABLE nodes (nid INTEGER PRIMARY KEY, semantic_hash BLOB NOT NULL, file_id INTEGER NOT NULL, pkg_id INTEGER NOT NULL DEFAULT 0, kind INTEGER NOT NULL, language INTEGER NOT NULL DEFAULT 0, flags INTEGER NOT NULL DEFAULT 0, arity INTEGER NOT NULL DEFAULT 0, start_line INTEGER NOT NULL, end_line INTEGER NOT NULL, start_col INTEGER NOT NULL DEFAULT 0, end_col INTEGER NOT NULL DEFAULT 0, sig_hash INTEGER NOT NULL DEFAULT 0, name TEXT NOT NULL, qualified_name TEXT NOT NULL, docstring TEXT, signature TEXT, decorators TEXT, type_params TEXT, return_type TEXT);
             CREATE TABLE edges (src INTEGER NOT NULL, dst INTEGER NOT NULL, kind INTEGER NOT NULL, callsite_line INTEGER NOT NULL DEFAULT 0, col INTEGER NOT NULL DEFAULT 0, flags INTEGER NOT NULL DEFAULT 0, meta_id INTEGER, PRIMARY KEY (src, dst, kind, callsite_line)) WITHOUT ROWID;
             CREATE TABLE contracts (contract_pk INTEGER PRIMARY KEY, file_id INTEGER NOT NULL, contract_type INTEGER NOT NULL, key TEXT NOT NULL, role INTEGER NOT NULL, seq_order INTEGER, line INTEGER NOT NULL, pkg_id INTEGER NOT NULL DEFAULT 0, nid INTEGER, confidence INTEGER NOT NULL DEFAULT 100, flags INTEGER NOT NULL DEFAULT 0, source_tag TEXT, meta_json TEXT);
             CREATE VIRTUAL TABLE file_content_fts USING fts5(file_path UNINDEXED, imports, split_names, body_tokens, literals, tokenize='unicode61');
             INSERT INTO schema_versions VALUES (2, 1700000000, 'v0.1.0 schema v2');
             INSERT INTO packages VALUES (0, 'root', '', 'generic', '', 0);
             INSERT INTO files VALUES (1, 'src/app.rs', 0, X'0102030405060708090a0b0c0d0e0f10', NULL, 1, 40, 1, 1, 2, 0, NULL, NULL);
             INSERT INTO nodes VALUES (1, X'0102030405060708090a0b0c0d0e0f11', 1, 0, 1, 1, 0, 0, 1, 5, 0, 1, 1, 'caller', 'app::caller', NULL, NULL, NULL, NULL, NULL);
             INSERT INTO nodes VALUES (2, X'0102030405060708090a0b0c0d0e0f12', 1, 0, 1, 1, 0, 0, 6, 10, 0, 1, 2, 'callee', 'app::callee', NULL, NULL, NULL, NULL, NULL);
             INSERT INTO edges VALUES (1, 2, 1, 3, 2, 4, NULL);",
        )
        .unwrap();
    }

    // Write a v0.1.0 manifest (`db_schema_ver = 2`, `cg_format_ver = 1`).
    let mut v01_env = VersionEnvelope::current();
    v01_env.db_schema_ver = 2;
    v01_env.cg_format_ver = 1;
    let old_manifest = CurrentManifest {
        version_envelope: v01_env,
        repo_fingerprint: "11".repeat(32),
        base_commit_oid: "22".repeat(20),
        epoch: 4,
        nonce: 99,
        delta_seq: 0,
        db_wal_gen: 1,
    };
    old_manifest
        .write_atomic(&pano_dir.join("current.manifest"))
        .unwrap();

    // Run MigrationRunner -> must classify as Class 2 AdditiveSqlite, backfill edges.confidence,
    // create file_bm25_stats + file_content_vocab, and shadow-compile CSR v2 `graph.5.cg`.
    let runner = MigrationRunner::default();
    let outcome = runner.run(repo, MigrateOptions::default()).unwrap();
    match outcome {
        MigrateOutcome::Migrated { plan, backups, .. } => {
            assert_eq!(plan.upgrade_class, pano_core::UpgradeClass::AdditiveSqlite);
            assert!(!backups.is_empty(), "must create timestamped DB backup");
        }
        other => panic!("expected Migrated, got {other:?}"),
    }

    let new_manifest = CurrentManifest::read_from(&pano_dir.join("current.manifest")).unwrap();
    assert_eq!(new_manifest.version_envelope.db_schema_ver, 3);
    assert_eq!(new_manifest.version_envelope.cg_format_ver, 2);
    assert_eq!(new_manifest.epoch, 5);

    let snap = CgSnapshot::open(&pano_dir.join("snapshots").join("graph.5.cg")).unwrap();
    let fwd = snap.forward_neighbors(NodeId(1));
    assert_eq!(fwd.len(), 1);
    assert_eq!(fwd[0].flags.provenance(), pano_core::ProvenanceTier::Ambiguous);
    assert_eq!(fwd[0].confidence, 20);
    assert_eq!(fwd[0].callsite_line, 3);

    // Re-running MigrationRunner must be idempotent `UpToDate`.
    let second = runner.run(repo, MigrateOptions::default()).unwrap();
    assert_eq!(second, MigrateOutcome::UpToDate);
}
