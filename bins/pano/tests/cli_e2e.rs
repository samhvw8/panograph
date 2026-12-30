use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use rusqlite::Connection;
use serde_json::Value;
use tempfile::TempDir;

mod support;
use support::ChildGuard;

#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};

fn pano_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pano"))
}

/// Pure-Rust FIPS 180-4 SHA-256 hex digest (zero external crates needed for offline E2E checks).
fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1,
        0x923f_82a4, 0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3,
        0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786,
        0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
        0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147,
        0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13,
        0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
        0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
        0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a,
        0x5b9c_ca4f, 0x682e_6ff3, 0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208,
        0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c,
        0x1f83_d9ab, 0x5be0_cd19,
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
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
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

    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(&mut out, "{word:08x}");
    }
    out
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Panograph Test")
        .env("GIT_AUTHOR_EMAIL", "test@panograph.invalid")
        .env("GIT_COMMITTER_NAME", "Panograph Test")
        .env("GIT_COMMITTER_EMAIL", "test@panograph.invalid")
        .output()
        .expect("git must be available for CLI E2E tests");
    assert!(
        out.status.success(),
        "git {:?} failed: stdout={} stderr={}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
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

#[test]
fn cli_version_plain_and_strict_pano_v1_json() {
    let plain = pano_bin().arg("version").output().unwrap();
    assert!(plain.status.success());
    let plain_stdout = String::from_utf8_lossy(&plain.stdout);
    assert!(plain_stdout.contains("pano "));
    assert!(plain_stdout.contains("db_schema=3"));
    assert!(plain_stdout.contains("cg_format=2"));
    assert!(plain_stdout.contains("extractor_abi=1"));
    assert!(plain_stdout.contains("cli_json=pano.v1"));
    assert!(plain_stdout.contains("mcp_schema=pano-mcp.v1"));

    let flag_ver = pano_bin().arg("--version").output().unwrap();
    assert!(flag_ver.status.success());
    assert_eq!(flag_ver.stdout, plain.stdout);

    let json_out = pano_bin().args(["version", "--json"]).output().unwrap();
    assert!(json_out.status.success());
    let env: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(env["schema_version"], "pano.v1");
    assert_eq!(env["command"], "version");
    assert_eq!(env["data"]["db_schema_ver"], 3);
    assert_eq!(env["data"]["cg_format_ver"], 2);
    assert_eq!(env["data"]["extractor_abi_ver"], 1);
    assert_eq!(env["data"]["cli_json_ver"], "pano.v1");
    assert_eq!(env["data"]["mcp_schema_ver"], "pano-mcp.v1");
}

#[test]
fn cli_check_worktree_main_linked_and_subdirectory() {
    let tmp = TempDir::new().unwrap();
    let main_repo = tmp.path().join("main-repo");
    let linked_wt = tmp.path().join("feature-wt");
    fs::create_dir_all(main_repo.join("crates/app/src")).unwrap();

    fs::write(
        main_repo.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/app\"]\n",
    )
    .unwrap();
    fs::write(
        main_repo.join("crates/app/Cargo.toml"),
        "[package]\nname = \"demo-app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(main_repo.join("crates/app/src/lib.rs"), "pub fn hi() {}\n").unwrap();

    run_git(&main_repo, &["init", "-b", "main"]);
    run_git(&main_repo, &["add", "."]);
    run_git(&main_repo, &["commit", "-m", "init"]);
    let expected_oid = run_git(&main_repo, &["rev-parse", "HEAD"]);

    run_git(
        &main_repo,
        &[
            "worktree",
            "add",
            "-b",
            "feat/check",
            linked_wt.to_str().unwrap(),
        ],
    );

    // 1. Main checkout
    let main_out = pano_bin()
        .args([
            "-C",
            main_repo.to_str().unwrap(),
            "check",
            "--worktree",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(main_out.status.success());
    let main_env: Value = serde_json::from_slice(&main_out.stdout).unwrap();
    assert_eq!(main_env["schema_version"], "pano.v1");
    assert_eq!(main_env["data"]["checkout"]["kind"], "main_checkout");
    assert_eq!(main_env["data"]["head_oid"], expected_oid);
    assert_eq!(main_env["data"]["packages"].as_array().unwrap().len(), 1);
    assert_eq!(main_env["data"]["packages"][0]["name"], "demo-app");
    let main_fp = main_env["data"]["repo_fingerprint"].as_str().unwrap();
    assert_eq!(main_fp.len(), 64);

    // 2. Linked worktree root
    let wt_out = pano_bin()
        .args([
            "-C",
            linked_wt.to_str().unwrap(),
            "check",
            "--worktree",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(wt_out.status.success());
    let wt_env: Value = serde_json::from_slice(&wt_out.stdout).unwrap();
    assert_eq!(wt_env["schema_version"], "pano.v1");
    assert_eq!(wt_env["freshness"]["worktree_overlay"], true);
    assert_eq!(wt_env["data"]["checkout"]["kind"], "linked_worktree");
    assert_eq!(wt_env["data"]["head_oid"], expected_oid);
    assert_eq!(wt_env["data"]["repo_fingerprint"], main_fp);

    // 3. Subdirectory inside linked worktree
    let sub_dir = linked_wt.join("crates/app/src");
    let sub_out = pano_bin()
        .current_dir(&sub_dir)
        .args(["check", "--worktree", "--json"])
        .output()
        .unwrap();
    assert!(sub_out.status.success());
    let sub_env: Value = serde_json::from_slice(&sub_out.stdout).unwrap();
    assert_eq!(sub_env["data"]["checkout"]["kind"], "linked_worktree");
    assert_eq!(sub_env["data"]["repo_fingerprint"], main_fp);
    assert_eq!(sub_env["data"]["head_oid"], expected_oid);
    assert_eq!(
        sub_env["data"]["repo_root"],
        fs::canonicalize(&linked_wt).unwrap().display().to_string()
    );
}

#[test]
fn cli_check_why_ignored_global_negation_panographignore_and_legacy_fallback() {
    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("home");
    let global_ignore_dir = fake_home.join(".config/panograph");
    fs::create_dir_all(&global_ignore_dir).unwrap();
    fs::write(global_ignore_dir.join("ignore"), "*.secret\n!src/allowed.log\n").unwrap();

    // Case A: Repo with .gitignore + global ignore + .panographignore + ! negation
    let repo_a = tmp.path().join("repo-a");
    fs::create_dir_all(repo_a.join("src")).unwrap();
    fs::write(repo_a.join(".gitignore"), "*.log\n").unwrap();
    fs::write(repo_a.join(".panographignore"), "*.tmp\n!src/keep.secret\n").unwrap();
    fs::write(repo_a.join("src/a.secret"), "s").unwrap();
    fs::write(repo_a.join("src/keep.secret"), "k").unwrap();
    fs::write(repo_a.join("src/allowed.log"), "ok").unwrap();
    fs::write(repo_a.join("src/scratch.tmp"), "t").unwrap();

    // Ignored by Layer 3 global ignore
    let out_global = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args([
            "-C",
            repo_a.to_str().unwrap(),
            "check",
            "--why-ignored",
            "src/a.secret",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out_global.status.success());
    let v: Value = serde_json::from_slice(&out_global.stdout).unwrap();
    assert_eq!(v["schema_version"], "pano.v1");
    assert_eq!(v["data"]["provenance"]["ignored"], true);
    assert_eq!(v["data"]["provenance"]["layer"], "GlobalIgnore");
    assert_eq!(v["data"]["provenance"]["line_no"], 1);
    assert_eq!(v["data"]["provenance"]["pattern"], "*.secret");
    assert_eq!(v["data"]["provenance"]["negated"], false);

    // Negated by Layer 3 global ignore (`!src/allowed.log` overrides Layer 2 `.gitignore` `*.log`)
    let out_neg_global = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args([
            "-C",
            repo_a.to_str().unwrap(),
            "check",
            "--why-ignored",
            "src/allowed.log",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out_neg_global.status.success());
    let v: Value = serde_json::from_slice(&out_neg_global.stdout).unwrap();
    assert_eq!(v["data"]["provenance"]["ignored"], false);
    assert_eq!(v["data"]["provenance"]["negated"], true);
    assert_eq!(v["data"]["provenance"]["layer"], "GlobalIgnore");
    assert_eq!(v["data"]["provenance"]["line_no"], 2);

    // Negated by Layer 4 `.panographignore` (`!src/keep.secret` overrides Layer 3 `*.secret`)
    let out_neg_proj = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args([
            "-C",
            repo_a.to_str().unwrap(),
            "check",
            "--why-ignored",
            "src/keep.secret",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out_neg_proj.status.success());
    let v: Value = serde_json::from_slice(&out_neg_proj.stdout).unwrap();
    assert_eq!(v["data"]["provenance"]["ignored"], false);
    assert_eq!(v["data"]["provenance"]["negated"], true);
    assert_eq!(v["data"]["provenance"]["layer"], "ProjectIgnore");
    assert_eq!(v["data"]["provenance"]["source_file"], ".panographignore");
    assert_eq!(v["data"]["provenance"]["line_no"], 2);

    // Case B: Repo WITHOUT `.panographignore`, WITH legacy `.codegraphignore` RO fallback
    let repo_b = tmp.path().join("repo-b");
    fs::create_dir_all(repo_b.join("gen")).unwrap();
    fs::write(repo_b.join(".codegraphignore"), "gen/**\n").unwrap();
    fs::write(repo_b.join("gen/out.ts"), "export const x = 1;\n").unwrap();

    let out_legacy = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args([
            "-C",
            repo_b.to_str().unwrap(),
            "check",
            "--why-ignored",
            "gen/out.ts",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out_legacy.status.success());
    let v: Value = serde_json::from_slice(&out_legacy.stdout).unwrap();
    assert_eq!(v["data"]["provenance"]["ignored"], true);
    assert_eq!(v["data"]["provenance"]["layer"], "ProjectIgnore");
    assert_eq!(v["data"]["provenance"]["source_file"], ".codegraphignore");
    assert_eq!(v["data"]["provenance"]["line_no"], 1);
    assert_eq!(v["data"]["provenance"]["pattern"], "gen/**");
    let sources = v["data"]["active_sources"].as_array().unwrap();
    assert!(sources.iter().any(|s| {
        s["source_file"] == ".codegraphignore" && s["legacy_fallback"] == true
    }));
}

#[test]
#[cfg(unix)]
fn cli_status_on_0444_legacy_v18_zero_writes_then_dry_run_migrate_and_idempotent_check() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("legacy-repo");
    let fake_home = tmp.path().join("home");
    let cache_dir = tmp.path().join("xdg-cache");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();

    let legacy_dir = repo.join(".codegraph");
    let legacy_db = legacy_dir.join("codegraph.db");
    create_legacy_v18_db(&legacy_db);

    // Snapshot SHA-256 before making strictly read-only (`0444` file + `0555` dir).
    let before_bytes = fs::read(&legacy_db).unwrap();
    let sha_before = sha256_hex(&before_bytes);
    fs::set_permissions(&legacy_db, fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(&legacy_dir, fs::Permissions::from_mode(0o555)).unwrap();

    // 1. `pano check --status --json` on 0444 legacy DB -> strictly RO, zero bytes modified
    let status_out = pano_bin()
        .env("HOME", &fake_home)
        .env("XDG_CACHE_HOME", &cache_dir)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", repo.to_str().unwrap(), "check", "--status", "--json"])
        .output()
        .unwrap();
    assert!(
        status_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_env: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_env["schema_version"], "pano.v1");
    assert_eq!(status_env["freshness"]["read_only"], true);
    assert_eq!(status_env["freshness"]["legacy_compat"], true);
    assert_eq!(status_env["data"]["index"]["kind"], "legacy_codegraph");
    assert_eq!(status_env["data"]["index"]["schema_version"], 18);
    assert_eq!(status_env["data"]["index"]["file_count"], 2);
    assert_eq!(status_env["data"]["index"]["node_count"], 2);
    assert_eq!(status_env["data"]["index"]["edge_count"], 1);
    assert_eq!(
        sha256_hex(&fs::read(&legacy_db).unwrap()),
        sha_before,
        "legacy v18 DB must remain byte-for-byte SHA-256 identical after `pano check --status`"
    );

    // 2. `pano migrate --dry-run --json` -> exits 0, zero writes, .panograph/ NOT created
    let dry_out = pano_bin()
        .env("HOME", &fake_home)
        .env("XDG_CACHE_HOME", &cache_dir)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", repo.to_str().unwrap(), "migrate", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(dry_out.status.success());
    let dry_env: Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert_eq!(dry_env["schema_version"], "pano.v1");
    assert_eq!(dry_env["data"]["status"], "pending");
    assert!(!repo.join(".panograph").exists());
    assert_eq!(sha256_hex(&fs::read(&legacy_db).unwrap()), sha_before);

    // 3. `pano migrate --json` -> migrates into `.panograph/` cleanly while keeping legacy DB intact
    let mig_out = pano_bin()
        .env("HOME", &fake_home)
        .env("XDG_CACHE_HOME", &cache_dir)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", repo.to_str().unwrap(), "migrate", "--json"])
        .output()
        .unwrap();
    assert!(
        mig_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&mig_out.stderr)
    );
    let mig_env: Value = serde_json::from_slice(&mig_out.stdout).unwrap();
    assert_eq!(mig_env["schema_version"], "pano.v1");
    assert_eq!(mig_env["data"]["status"], "migrated");
    assert_eq!(mig_env["data"]["migrated_files"], 2);
    assert_eq!(mig_env["data"]["migrated_nodes"], 2);
    assert_eq!(mig_env["data"]["migrated_edges"], 1);
    assert_eq!(mig_env["data"]["pruned_legacy"], false);
    assert!(repo.join(".panograph/current.manifest").is_file());
    assert!(repo.join(".panograph/panograph.db").is_file());
    assert!(repo.join(".panograph/snapshots/graph.1.cg").is_file());
    assert_eq!(sha256_hex(&fs::read(&legacy_db).unwrap()), sha_before);

    // 4. `pano check --status --json` after migration -> detects native D1 `.panograph/` + graph.cg stats
    let post_status = pano_bin()
        .env("HOME", &fake_home)
        .env("XDG_CACHE_HOME", &cache_dir)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", repo.to_str().unwrap(), "check", "--status", "--json"])
        .output()
        .unwrap();
    assert!(post_status.status.success());
    let post_env: Value = serde_json::from_slice(&post_status.stdout).unwrap();
    assert_eq!(post_env["data"]["index"]["kind"], "panograph");
    assert_eq!(post_env["data"]["index"]["upgrade_class"]["class"], "up_to_date");
    assert_eq!(post_env["data"]["index"]["graph_stats"]["node_count"], 2);
    assert_eq!(post_env["data"]["index"]["graph_stats"]["edge_count"], 1);

    // 5. Second `pano migrate --check --json` -> exits 0 and reports `up_to_date`
    let check_out = pano_bin()
        .env("HOME", &fake_home)
        .env("XDG_CACHE_HOME", &cache_dir)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", repo.to_str().unwrap(), "migrate", "--check", "--json"])
        .output()
        .unwrap();
    assert!(check_out.status.success());
    let check_env: Value = serde_json::from_slice(&check_out.stdout).unwrap();
    assert_eq!(check_env["data"]["status"], "up_to_date");

    // Restore permissions so TempDir cleans up cleanly.
    fs::set_permissions(&legacy_dir, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&legacy_db, fs::Permissions::from_mode(0o644)).unwrap();
}

#[test]
fn cli_config_show_hard_daemon_opt_outs_always_win() {
    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("home");
    let user_cfg_dir = fake_home.join(".config/panograph");
    let repo = tmp.path().join("cfg-repo");
    fs::create_dir_all(&user_cfg_dir).unwrap();
    fs::create_dir_all(repo.join(".panograph")).unwrap();

    // User config requests daemon.mode = "on", project config also requests daemon.mode = "on".
    fs::write(
        user_cfg_dir.join("config.toml"),
        "schema_version = 1\n\n[daemon]\nmode = \"on\"\nidle_ttl_secs = 600\n",
    )
    .unwrap();
    fs::write(
        repo.join(".panograph/config.toml"),
        "schema_version = 1\n\n[daemon]\nmode = \"on\"\n",
    )
    .unwrap();

    // 1. `--no-daemon` hard opt-out beats user + project + PANO_DAEMON=1
    let cli_out = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .env("PANO_DAEMON", "1")
        .args([
            "-C",
            repo.to_str().unwrap(),
            "config",
            "show",
            "--no-daemon",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(cli_out.status.success());
    let v: Value = serde_json::from_slice(&cli_out.stdout).unwrap();
    assert_eq!(v["schema_version"], "pano.v1");
    assert_eq!(v["data"]["schema_version"], 1);
    assert_eq!(v["data"]["effective"]["daemon"]["mode"], "off");
    assert_eq!(
        v["data"]["effective"]["daemon_opt_out_reason"],
        "cli_no_daemon"
    );

    // 2. `PANO_DAEMON=0` env override beats user + project daemon.mode = "on"
    let env_out = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .env("PANO_DAEMON", "0")
        .args(["-C", repo.to_str().unwrap(), "config", "show", "--json"])
        .output()
        .unwrap();
    assert!(env_out.status.success());
    let v: Value = serde_json::from_slice(&env_out.stdout).unwrap();
    assert_eq!(v["data"]["effective"]["daemon"]["mode"], "off");
    assert_eq!(
        v["data"]["effective"]["daemon_opt_out_reason"],
        "env_pano_daemon_off"
    );

    // 3. User-global `mode = "off"` (default) beats project `mode = "on"`
    fs::write(
        user_cfg_dir.join("config.toml"),
        "schema_version = 1\n\n[daemon]\nmode = \"off\"\n",
    )
    .unwrap();
    let user_off = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("PANO_DAEMON")
        .args(["-C", repo.to_str().unwrap(), "config", "show", "--json"])
        .output()
        .unwrap();
    assert!(user_off.status.success());
    let v: Value = serde_json::from_slice(&user_off.stdout).unwrap();
    assert_eq!(v["data"]["effective"]["daemon"]["mode"], "off");
    assert_eq!(
        v["data"]["effective"]["daemon_opt_out_reason"],
        "user_global_off"
    );
}

#[test]
fn cli_help_grammar_and_bare_piped_invocation() {
    let help = pano_bin().arg("--help").output().unwrap();
    assert!(help.status.success());
    let help_text = String::from_utf8_lossy(&help.stdout);
    for sub in [
        "version", "check", "migrate", "config", "find", "blast", "map", "viz", "tui", "setup",
        "index", "sync", "mcp", "daemon", "publish",
    ] {
        assert!(
            help_text.contains(sub),
            "`pano --help` missing expected subcommand `{sub}`"
        );
    }
    // Hidden `hook` subcommand must NOT appear in visible `--help`.
    assert!(
        !help_text.lines().any(|l| l.trim_start().starts_with("hook ")),
        "`hook` subcommand must stay hidden from `--help`: {help_text}"
    );

    // Bare piped `pano` (non-TTY stdin/stdout) prints concise help and exits 0.
    let bare = pano_bin()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(
        bare.status.success(),
        "bare piped `pano` must exit 0, got {:?}",
        bare.status
    );
    let bare_out = String::from_utf8_lossy(&bare.stdout);
    assert!(
        bare_out.contains("Usage: pano"),
        "bare piped `pano` should print usage help, got: {bare_out}"
    );
}

#[test]
fn cli_non_git_indexed_and_gitignored_dirs_do_not_climb_into_enclosing_git_repo() {
    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("home");
    let cache_dir = tmp.path().join("cache");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();

    let enclosing = tmp.path().join("enclosing-bench");
    fs::create_dir_all(enclosing.join("src/nested")).unwrap();
    run_git(&enclosing, &["init", "-b", "main"]);
    fs::write(
        enclosing.join(".gitignore"),
        ".env\n.env.*\n!.env.example\ndata/\n",
    )
    .unwrap();
    fs::write(enclosing.join("src/nested/main.rs"), "fn main() {}\n").unwrap();
    run_git(&enclosing, &["add", "."]);
    run_git(&enclosing, &["commit", "-m", "initial"]);
    let enclosing_canon = fs::canonicalize(&enclosing).unwrap();

    // Bug 1a: Non-git directory with `.codegraph/codegraph.db` nested inside gitignored `data/`.
    let voxtract = enclosing.join("data/stage2-bench/voxtract");
    let voxtract_sub = voxtract.join("bot/src");
    fs::create_dir_all(&voxtract_sub).unwrap();
    let legacy_db = voxtract.join(".codegraph/codegraph.db");
    create_legacy_v18_db(&legacy_db);
    let sha_before = sha256_hex(&fs::read(&legacy_db).unwrap());
    let voxtract_canon = fs::canonicalize(&voxtract).unwrap();

    for target in [&voxtract, &voxtract_sub] {
        let out = pano_bin()
            .env("HOME", &fake_home)
            .env("XDG_CACHE_HOME", &cache_dir)
            .env_remove("XDG_CONFIG_HOME")
            .args(["-C", target.to_str().unwrap(), "check", "--status", "--json"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let env: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(env["schema_version"], "pano.v1");
        assert_eq!(env["repo_root"], voxtract_canon.display().to_string());
        assert_eq!(env["data"]["repo_root"], voxtract_canon.display().to_string());
        assert_eq!(env["data"]["checkout"]["kind"], "not_git_repo");
        assert_eq!(env["data"]["legacy_compat"], true);
        assert_eq!(env["data"]["read_only"], true);
        assert_eq!(env["data"]["index"]["kind"], "legacy_codegraph");
        assert_eq!(env["data"]["index"]["schema_version"], 18);
        assert_eq!(env["data"]["index"]["node_count"], 2);
    }
    assert_eq!(sha256_hex(&fs::read(&legacy_db).unwrap()), sha_before);

    // Bug 1b: Non-git directory with `.panograph/` nested inside enclosing git repo (not gitignored).
    let sub_pano = enclosing.join("nested-pano");
    let sub_pano_child = sub_pano.join("pkg");
    fs::create_dir_all(sub_pano.join(".panograph")).unwrap();
    fs::create_dir_all(&sub_pano_child).unwrap();
    let sub_pano_canon = fs::canonicalize(&sub_pano).unwrap();

    let pano_out = pano_bin()
        .env("HOME", &fake_home)
        .env("XDG_CACHE_HOME", &cache_dir)
        .env_remove("XDG_CONFIG_HOME")
        .args([
            "-C",
            sub_pano_child.to_str().unwrap(),
            "check",
            "--status",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(pano_out.status.success());
    let pano_env: Value = serde_json::from_slice(&pano_out.stdout).unwrap();
    assert_eq!(pano_env["repo_root"], sub_pano_canon.display().to_string());
    assert_eq!(pano_env["data"]["checkout"]["kind"], "not_git_repo");

    // Bug 1c: Unindexed directory nested inside gitignored `data/scratch/`.
    let scratch = enclosing.join("data/scratch");
    fs::create_dir_all(&scratch).unwrap();
    let scratch_canon = fs::canonicalize(&scratch).unwrap();

    let scratch_out = pano_bin()
        .env("HOME", &fake_home)
        .env("XDG_CACHE_HOME", &cache_dir)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", scratch.to_str().unwrap(), "check", "--status", "--json"])
        .output()
        .unwrap();
    assert!(scratch_out.status.success());
    let scratch_env: Value = serde_json::from_slice(&scratch_out.stdout).unwrap();
    assert_eq!(
        scratch_env["repo_root"],
        scratch_canon.display().to_string()
    );
    assert_eq!(scratch_env["data"]["checkout"]["kind"], "not_git_repo");
    assert_eq!(scratch_env["data"]["index"]["kind"], "not_indexed");

    // Normal non-ignored subdir inside enclosing git repo still climbs cleanly to git root.
    let normal_out = pano_bin()
        .env("HOME", &fake_home)
        .env("XDG_CACHE_HOME", &cache_dir)
        .env_remove("XDG_CONFIG_HOME")
        .args([
            "-C",
            enclosing.join("src/nested").to_str().unwrap(),
            "check",
            "--status",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(normal_out.status.success());
    let normal_env: Value = serde_json::from_slice(&normal_out.stdout).unwrap();
    assert_eq!(
        normal_env["repo_root"],
        enclosing_canon.display().to_string()
    );
    assert_eq!(normal_env["data"]["checkout"]["kind"], "main_checkout");
}

#[test]
fn cli_status_prunes_gitignored_trees_from_active_sources_and_fingerprint() {
    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("home");
    fs::create_dir_all(&fake_home).unwrap();

    let repo = tmp.path().join("bench-repo");
    fs::create_dir_all(repo.join("data/a/b/c")).unwrap();
    fs::create_dir_all(repo.join("packages/app")).unwrap();
    run_git(&repo, &["init", "-b", "main"]);
    fs::write(
        repo.join(".gitignore"),
        ".env\n.env.*\n!.env.example\ndata/\n",
    )
    .unwrap();
    fs::write(repo.join("data/a/b/c/.gitignore"), "*.tmp\n").unwrap();
    fs::write(repo.join("data/a/.panographignore"), "*.bak\n").unwrap();
    fs::write(repo.join("packages/app/.gitignore"), "*.log\n").unwrap();
    run_git(&repo, &["add", ".gitignore", "packages/app/.gitignore"]);
    run_git(&repo, &["commit", "-m", "initial"]);

    let run_status = || -> Value {
        let out = pano_bin()
            .env("HOME", &fake_home)
            .env_remove("XDG_CONFIG_HOME")
            .args(["-C", repo.to_str().unwrap(), "check", "--status", "--json"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };

    let before = run_status();
    let sources = before["data"]["active_ignore_sources"].as_array().unwrap();
    assert!(
        !sources.iter().any(|s| {
            let sf = s["source_file"].as_str().unwrap_or("");
            let bd = s["base_dir"].as_str().unwrap_or("");
            sf.starts_with("data/") || bd.starts_with("data")
        }),
        "active_ignore_sources must contain 0 entries under data/, got: {sources:?}"
    );
    assert!(
        sources
            .iter()
            .any(|s| s["source_file"].as_str() == Some("packages/app/.gitignore")),
        "active_ignore_sources must still contain non-ignored packages/app/.gitignore"
    );

    let fp_before = before["data"]["ignore_fingerprint"]
        .as_str()
        .unwrap()
        .to_string();

    // Mutate nested ignore files inside gitignored `data/` -> fingerprint MUST stay identical!
    fs::write(repo.join("data/a/b/c/.gitignore"), "*.tmp\n*.extra\n").unwrap();
    fs::write(repo.join("data/a/.panographignore"), "*.bak\n*.more\n").unwrap();

    let after = run_status();
    let fp_after = after["data"]["ignore_fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        fp_before, fp_after,
        "editing data/a/b/c/.gitignore must not change ignore_fingerprint"
    );
}

#[test]
fn cli_check_self_test_verifies_all_34_grammars_and_graph_cg_roundtrip() {
    let json_out = pano_bin()
        .args(["check", "--self-test", "--json"])
        .output()
        .unwrap();
    assert!(
        json_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let env: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(env["schema_version"], "pano.v1");
    assert_eq!(env["command"], "check");
    assert_eq!(env["selector"], "self-test");
    assert_eq!(env["data"]["passed"], true);
    assert_eq!(env["data"]["grammars_passed"], 34);
    assert_eq!(env["data"]["grammars_total"], 34);
    assert_eq!(env["data"]["cfml_tags_ok"], true);
    assert_eq!(env["data"]["graph_cg_roundtrip_ok"], true);
    assert!(env["data"]["graph_cg_bytes"].as_u64().unwrap() > 0);

    let grammars = env["data"]["grammars"].as_array().unwrap();
    assert_eq!(grammars.len(), 34);
    for required in [
        "ruby",
        "swift",
        "php",
        "cobol",
        "cfscript",
        "cfquery",
        "typescript",
        "rust",
        "tla",
        "spock",
        "lean",
    ] {
        assert!(
            grammars.iter().any(|g| {
                g["language"].as_str() == Some(required)
                    && g["has_error"].as_bool() == Some(false)
                    && g["node_count"].as_u64().unwrap_or(0) > 1
            }),
            "self-test missing clean entry for {required}"
        );
    }

    let plain_out = pano_bin().args(["check", "--self-test"]).output().unwrap();
    assert!(plain_out.status.success());
    let stdout = String::from_utf8_lossy(&plain_out.stdout);
    assert!(stdout.contains("self_test: PASS (34/34 grammars"));
    assert!(stdout.contains("graph_cg_roundtrip=ok"));
}

#[test]
fn cli_index_and_sync_noop_incremental_delta_and_panographignore_edit() {
    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("home");
    fs::create_dir_all(&fake_home).unwrap();

    let repo = tmp.path().join("ts-app");
    fs::create_dir_all(repo.join("src")).unwrap();
    run_git(&repo, &["init", "-b", "main"]);
    fs::write(
        repo.join("package.json"),
        r#"{"name":"ts-app","version":"1.0.0"}"#,
    )
    .unwrap();
    fs::write(
        repo.join("src/util.ts"),
        "export function compute(x: number): number {\n  return x + 1;\n}\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/service.ts"),
        "import { compute } from './util';\nexport function run(n: number): number {\n  return compute(n) * 2;\n}\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/extra.ts"),
        "export function helper(): number { return 7; }\n",
    )
    .unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "initial"]);

    // 1. Full `pano index --json`.
    let idx_out = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", repo.to_str().unwrap(), "index", "--json"])
        .output()
        .unwrap();
    assert!(
        idx_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&idx_out.stderr)
    );
    let idx_env: Value = serde_json::from_slice(&idx_out.stdout).unwrap();
    assert_eq!(idx_env["schema_version"], "pano.v1");
    assert_eq!(idx_env["command"], "index");
    assert_eq!(idx_env["data"]["mode"], "full");
    assert_eq!(idx_env["data"]["epoch"], 1);
    assert_eq!(idx_env["data"]["files_indexed"], 3);
    assert!(idx_env["data"]["nodes_count"].as_u64().unwrap() >= 3);
    assert!(idx_env["data"]["edges_count"].as_u64().unwrap() >= 1);
    assert!(idx_env["data"]["panograph_db_bytes"].as_u64().unwrap() > 0);
    assert!(idx_env["data"]["graph_cg_bytes"].as_u64().unwrap() > 0);

    // 2. No-op `pano sync --json`.
    let noop_out = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", repo.to_str().unwrap(), "sync", "--json"])
        .output()
        .unwrap();
    assert!(
        noop_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&noop_out.stderr)
    );
    let noop_env: Value = serde_json::from_slice(&noop_out.stdout).unwrap();
    assert_eq!(noop_env["schema_version"], "pano.v1");
    assert_eq!(noop_env["command"], "sync");
    assert_eq!(noop_env["data"]["mode"], "no_op");
    assert_eq!(noop_env["data"]["dirty_files_synced"], 0);
    assert_eq!(noop_env["data"]["delta_seq"], 0);
    assert_eq!(noop_env["freshness"]["mode"], "fresh");

    // 3. 1-file body-only edit -> `incremental_delta` + Salsa early cutoff.
    fs::write(
        repo.join("src/util.ts"),
        "export function compute(x: number): number {\n  return x + 42;\n}\n",
    )
    .unwrap();
    let delta_out = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", repo.to_str().unwrap(), "sync", "--json"])
        .output()
        .unwrap();
    assert!(
        delta_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&delta_out.stderr)
    );
    let delta_env: Value = serde_json::from_slice(&delta_out.stdout).unwrap();
    assert_eq!(delta_env["data"]["mode"], "incremental_delta");
    assert_eq!(delta_env["data"]["modified_files"], 1);
    assert_eq!(delta_env["data"]["dirty_files_synced"], 1);
    assert_eq!(delta_env["data"]["delta_seq"], 1);
    assert!(delta_env["data"]["delta_bytes"].as_u64().unwrap() > 0);
    assert_eq!(delta_env["data"]["early_cutoff_files"], 1);
    assert_eq!(delta_env["freshness"]["mode"], "synced");

    // 4. `.panographignore` edit excludes `src/extra.ts` -> tombstoned on sync.
    fs::write(repo.join(".panographignore"), "src/extra.ts\n").unwrap();
    let ign_out = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", repo.to_str().unwrap(), "sync", "--json"])
        .output()
        .unwrap();
    assert!(
        ign_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&ign_out.stderr)
    );
    let ign_env: Value = serde_json::from_slice(&ign_out.stdout).unwrap();
    assert_eq!(ign_env["data"]["ignore_fingerprint_changed"], true);
    assert_eq!(ign_env["data"]["deleted_files"], 1);
    assert_eq!(ign_env["data"]["mode"], "incremental_delta");
    assert_eq!(ign_env["data"]["delta_seq"], 2);

    // 5. `pano index --force --json` rebuilds cleanly to epoch 2 with 2 files.
    let force_out = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", repo.to_str().unwrap(), "index", "--force", "--json"])
        .output()
        .unwrap();
    assert!(
        force_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&force_out.stderr)
    );
    let force_env: Value = serde_json::from_slice(&force_out.stdout).unwrap();
    assert_eq!(force_env["data"]["mode"], "full");
    assert_eq!(force_env["data"]["forced"], true);
    assert_eq!(force_env["data"]["epoch"], 2);
    assert_eq!(force_env["data"]["files_indexed"], 2);
}

#[test]
fn cli_index_portable_bundle_writes_valid_tar_zst() {
    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("home");
    fs::create_dir_all(&fake_home).unwrap();

    let repo = tmp.path().join("portable-repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    run_git(&repo, &["init", "-b", "main"]);
    fs::write(
        repo.join("src/lib.rs"),
        "pub fn greet(name: &str) -> String { format!(\"hi {name}\") }\n",
    )
    .unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "initial"]);

    let bundle_path = tmp.path().join("out/snapshot.tar.zst");
    fs::create_dir_all(bundle_path.parent().unwrap()).unwrap();

    let out = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args([
            "-C",
            repo.to_str().unwrap(),
            "index",
            "--portable",
            "--out",
            bundle_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let env: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(env["schema_version"], "pano.v1");
    assert_eq!(env["data"]["mode"], "full");
    let compressed_bytes = env["data"]["portable_bundle"]["compressed_bytes"]
        .as_u64()
        .unwrap();
    assert!(compressed_bytes > 0);
    assert!(bundle_path.exists());
    let bytes = fs::read(&bundle_path).unwrap();
    assert_eq!(bytes.len() as u64, compressed_bytes);
    // Zstd frame magic: 0x28 0xB5 0x2F 0xFD.
    assert_eq!(&bytes[0..4], &[0x28, 0xB5, 0x2F, 0xFD]);
}

#[test]
fn cli_index_and_sync_linked_git_worktree_uses_bit31_overlay_without_mutating_main() {
    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("home");
    fs::create_dir_all(&fake_home).unwrap();

    let main_repo = tmp.path().join("main-repo");
    fs::create_dir_all(main_repo.join("src")).unwrap();
    run_git(&main_repo, &["init", "-b", "main"]);
    fs::write(
        main_repo.join("src/core.ts"),
        "export function core(): number { return 1; }\n",
    )
    .unwrap();
    fs::write(
        main_repo.join("src/caller.ts"),
        "import { core } from './core';\nexport function run(): number { return core(); }\n",
    )
    .unwrap();
    run_git(&main_repo, &["add", "."]);
    run_git(&main_repo, &["commit", "-m", "initial"]);

    // Index main repo first.
    let main_idx = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", main_repo.to_str().unwrap(), "index", "--json"])
        .output()
        .unwrap();
    assert!(
        main_idx.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&main_idx.stderr)
    );

    let main_manifest_path = main_repo.join(".panograph/current.manifest");
    let main_db_path = main_repo.join(".panograph/panograph.db");
    let manifest_sha_before = sha256_hex(&fs::read(&main_manifest_path).unwrap());
    let db_sha_before = sha256_hex(&fs::read(&main_db_path).unwrap());

    // Add a linked worktree and modify/add files inside it.
    let wt_dir = tmp.path().join("wt-feature");
    run_git(
        &main_repo,
        &["worktree", "add", "-b", "feat/wt", wt_dir.to_str().unwrap()],
    );
    fs::write(
        wt_dir.join("src/core.ts"),
        "export function core(): number { return 99; }\n",
    )
    .unwrap();
    fs::write(
        wt_dir.join("src/feature.ts"),
        "import { core } from './core';\nexport function feat(): number { return core() + 1; }\n",
    )
    .unwrap();

    // `pano index` in linked worktree automatically runs `sync_worktree_overlay`.
    let wt_idx = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", wt_dir.to_str().unwrap(), "index", "--json"])
        .output()
        .unwrap();
    assert!(
        wt_idx.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&wt_idx.stderr)
    );
    let wt_env: Value = serde_json::from_slice(&wt_idx.stdout).unwrap();
    assert_eq!(wt_env["schema_version"], "pano.v1");
    assert_eq!(wt_env["command"], "index");
    assert_eq!(wt_env["selector"], "worktree_overlay");
    assert_eq!(wt_env["freshness"]["worktree_overlay"], true);
    assert_eq!(wt_env["data"]["mode"], "worktree_overlay");
    assert_eq!(wt_env["data"]["changed_files"], 2);
    assert!(wt_env["data"]["overlay_nodes"].as_u64().unwrap() >= 2);
    assert!(wt_env["data"]["overlay_cg_bytes"].as_u64().unwrap() > 0);
    assert!(wt_dir.join(".panograph/overlay.cg").exists());
    assert!(wt_dir.join(".panograph/worktree.manifest").exists());

    // `pano sync` in linked worktree also runs worktree overlay sync cleanly.
    let wt_sync = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", wt_dir.to_str().unwrap(), "sync", "--json"])
        .output()
        .unwrap();
    assert!(
        wt_sync.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&wt_sync.stderr)
    );
    let sync_env: Value = serde_json::from_slice(&wt_sync.stdout).unwrap();
    assert_eq!(sync_env["command"], "sync");
    assert_eq!(sync_env["data"]["mode"], "worktree_overlay");
    assert_eq!(sync_env["data"]["worktree_overlay"], true);

    // Main repo's `.panograph/` files MUST remain byte-for-byte untouched!
    assert_eq!(
        sha256_hex(&fs::read(&main_manifest_path).unwrap()),
        manifest_sha_before
    );
    assert_eq!(
        sha256_hex(&fs::read(&main_db_path).unwrap()),
        db_sha_before
    );
}

fn create_rich_phase2_fixture(repo: &Path) {
    fs::create_dir_all(repo.join("src/api")).unwrap();
    fs::create_dir_all(repo.join("src/domain")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();

    fs::write(
        repo.join("package.json"),
        r#"{ "name": "phase2-demo", "version": "1.0.0", "dependencies": { "express": "^4.19.0" } }"#,
    )
    .unwrap();

    fs::write(
        repo.join("src/domain/pricing.ts"),
        r#"export interface DiscountPolicy {
    apply(amount: number): number;
}

export class SeasonalDiscount implements DiscountPolicy {
    apply(amount: number): number {
        return computeDiscount(amount);
    }
}

export function computeDiscount(amount: number): number {
    return amount > 100 ? amount * 0.9 : amount;
}

function unusedInternalHelper(): number {
    return 42;
}
"#,
    )
    .unwrap();

    fs::write(
        repo.join("src/domain/service.ts"),
        r#"import { computeDiscount } from './pricing';

export function processOrder(total: number): number {
    return computeDiscount(total);
}
"#,
    )
    .unwrap();

    fs::write(
        repo.join("src/api/server.ts"),
        r#"import express from 'express';
import { processOrder } from '../domain/service';

const app = express();
app.post('/api/orders', (req: any, res: any) => {
    const net = processOrder(req.body.total);
    res.json({ net });
});
"#,
    )
    .unwrap();

    fs::write(
        repo.join("src/api/client.ts"),
        r#"export async function submitOrder(total: number): Promise<Response> {
    return fetch('/api/orders', { method: 'POST', body: JSON.stringify({ total }) });
}
"#,
    )
    .unwrap();

    // Intentional 2-file import cycle + standalone orphan file.
    fs::write(
        repo.join("src/domain/cyc_a.ts"),
        "import { cycB } from './cyc_b';\nexport function cycA(): number { return cycB(); }\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/domain/cyc_b.ts"),
        "import { cycA } from './cyc_a';\nexport function cycB(): number { return cycA(); }\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/domain/orphan_module.ts"),
        "export function orphanFn(): string { return 'alone'; }\n",
    )
    .unwrap();

    fs::write(
        repo.join("tests/pricing.test.ts"),
        r#"import { processOrder } from '../src/domain/service';

export function testProcessOrder(): void {
    const out = processOrder(200);
    if (out !== 180) throw new Error('bad discount');
}
"#,
    )
    .unwrap();
}

#[test]
fn cli_find_blast_check_map_viz_full_surface_e2e() {
    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    create_rich_phase2_fixture(&repo);

    // 1. Index fixture repo.
    let idx = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", repo.to_str().unwrap(), "index", "--json"])
        .output()
        .unwrap();
    assert!(
        idx.status.success(),
        "index failed: {}",
        String::from_utf8_lossy(&idx.stderr)
    );

    // 2. `pano find <sym>` in compact tree (`@1=`), `--format raw`, and `--json`.
    let find_tree = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", repo.to_str().unwrap(), "find", "computeDiscount"])
        .output()
        .unwrap();
    assert!(
        find_tree.status.success(),
        "find tree failed: {}",
        String::from_utf8_lossy(&find_tree.stderr)
    );
    let tree_out = String::from_utf8_lossy(&find_tree.stdout);
    assert!(
        tree_out.contains("@1=") && tree_out.contains("computeDiscount"),
        "expected compact tree `@1=` legend & body, got:\n{tree_out}"
    );

    let find_raw = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args([
            "-C",
            repo.to_str().unwrap(),
            "--format",
            "raw",
            "find",
            "computeDiscount",
        ])
        .output()
        .unwrap();
    assert!(find_raw.status.success());
    let raw_out = String::from_utf8_lossy(&find_raw.stdout);
    assert!(
        raw_out.contains("src/domain/pricing.ts") && raw_out.contains("```"),
        "expected raw markdown with full path & code fence, got:\n{raw_out}"
    );

    let find_json = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args([
            "-C",
            repo.to_str().unwrap(),
            "find",
            "computeDiscount",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(find_json.status.success());
    let find_v: Value = serde_json::from_slice(&find_json.stdout).unwrap();
    assert_eq!(find_v["schema_version"], "pano.v1");
    assert_eq!(find_v["command"], "find");
    assert!(
        find_v["data"]["result"]["matches"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["detail"]["name"] == "computeDiscount")
    );

    // 3. Selector algebra `pano find "processOrder ->1"`.
    let find_sel = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args([
            "-C",
            repo.to_str().unwrap(),
            "find",
            "processOrder ->1",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        find_sel.status.success(),
        "selector find failed: {}",
        String::from_utf8_lossy(&find_sel.stderr)
    );
    let sel_v: Value = serde_json::from_slice(&find_sel.stdout).unwrap();
    assert_eq!(sel_v["schema_version"], "pano.v1");
    assert!(
        !sel_v["data"]["result"]["matches"]
            .as_array()
            .unwrap()
            .is_empty(),
        "selector `processOrder ->1` should return matches"
    );

    // 4. `pano blast computeDiscount --sim remove --tests --json`.
    let blast = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args([
            "-C",
            repo.to_str().unwrap(),
            "blast",
            "computeDiscount",
            "--sim",
            "remove",
            "--tests",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        blast.status.success(),
        "blast failed: {}",
        String::from_utf8_lossy(&blast.stderr)
    );
    let blast_v: Value = serde_json::from_slice(&blast.stdout).unwrap();
    assert_eq!(blast_v["command"], "blast");
    assert_eq!(blast_v["data"]["simulation"]["is_breaking"], true);
    assert!(
        !blast_v["data"]["simulation"]["broken_callers"]
            .as_array()
            .unwrap()
            .is_empty(),
        "removing computeDiscount should break callers"
    );
    assert!(blast_v["data"]["tia"].is_object());

    // 5. Combined `pano check --dead --orphans --contracts --cycles --impl DiscountPolicy --json`.
    let check = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args([
            "-C",
            repo.to_str().unwrap(),
            "check",
            "--dead",
            "--orphans",
            "--contracts",
            "--cycles",
            "--impl",
            "DiscountPolicy",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "check failed: {}",
        String::from_utf8_lossy(&check.stderr)
    );
    let check_v: Value = serde_json::from_slice(&check.stdout).unwrap();
    assert_eq!(check_v["command"], "check");
    assert!(check_v["data"]["dead"]["dead_symbols"].is_array());
    assert!(check_v["data"]["orphans"]["orphans"].is_array());
    assert!(check_v["data"]["contracts"]["groups"].is_array());
    assert!(
        !check_v["data"]["cycles"].as_array().unwrap().is_empty(),
        "expected cyc_a <-> cyc_b Tarjan SCC cycle"
    );
    assert!(
        check_v["data"]["implementations"]["subtypes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["name"] == "SeasonalDiscount"),
        "expected SeasonalDiscount implementing DiscountPolicy: {}",
        check_v["data"]["implementations"]
    );

    // 6. `pano map --json`.
    let map = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", repo.to_str().unwrap(), "map", "--json"])
        .output()
        .unwrap();
    assert!(map.status.success());
    let map_v: Value = serde_json::from_slice(&map.stdout).unwrap();
    assert_eq!(map_v["command"], "map");
    assert!(!map_v["data"]["files"].as_array().unwrap().is_empty());
    assert!(!map_v["data"]["cycles"].as_array().unwrap().is_empty());

    // 7. `pano viz --out graph.svg`, `--out graph.html`, and `--inline`.
    let svg_path = tmp.path().join("graph.svg");
    let html_path = tmp.path().join("graph.html");

    let viz_svg = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args([
            "-C",
            repo.to_str().unwrap(),
            "viz",
            "computeDiscount",
            "--out",
            svg_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        viz_svg.status.success(),
        "viz svg failed: {}",
        String::from_utf8_lossy(&viz_svg.stderr)
    );
    let svg_content = fs::read_to_string(&svg_path).unwrap();
    assert!(svg_content.contains("<svg") && svg_content.contains("</svg>"));

    let viz_html = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args([
            "-C",
            repo.to_str().unwrap(),
            "viz",
            "--mode",
            "flow",
            "--out",
            html_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        viz_html.status.success(),
        "viz html failed: {}",
        String::from_utf8_lossy(&viz_html.stderr)
    );
    let html_content = fs::read_to_string(&html_path).unwrap();
    assert!(
        html_content.contains("<html") && html_content.contains("<svg"),
        "expected self-contained HTML with embedded SVG"
    );

    let viz_inline = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", repo.to_str().unwrap(), "viz", "--inline"])
        .output()
        .unwrap();
    assert!(
        viz_inline.status.success(),
        "viz inline failed: {}",
        String::from_utf8_lossy(&viz_inline.stderr)
    );
    assert!(!viz_inline.stdout.is_empty());
}

#[test]
fn cli_setup_dry_run_hordo_symlink_protection_and_non_clobber_ignore() {
    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("fake_home");
    fs::create_dir_all(fake_home.join(".config/panograph")).unwrap();
    fs::create_dir_all(fake_home.join(".claude")).unwrap();
    fs::create_dir_all(fake_home.join(".hordo/profiles/default/claude")).unwrap();

    // Existing custom user ignore file (must NEVER be clobbered!).
    let custom_ignore = "# custom user rule\nmy_secret_dir/\n";
    let ignore_path = fake_home.join(".config/panograph/ignore");
    fs::write(&ignore_path, custom_ignore).unwrap();

    // Hordo-managed symlink at `.claude/settings.json` (must NEVER be clobbered!).
    let hordo_target = fake_home.join(".hordo/profiles/default/claude/settings.json");
    let hordo_payload = "{\"managed_by\": \"hordo\"}\n";
    fs::write(&hordo_target, hordo_payload).unwrap();
    let claude_settings = fake_home.join(".claude/settings.json");
    #[cfg(unix)]
    symlink(&hordo_target, &claude_settings).unwrap();

    // 1. `--dry-run` must write ZERO files while reporting exact planned actions.
    let dry = pano_bin()
        .args([
            "setup",
            "--harness",
            "all",
            "--home",
            fake_home.to_str().unwrap(),
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        dry.status.success(),
        "setup dry-run failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_v: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_v["command"], "setup");
    assert_eq!(dry_v["data"]["dry_run"], true);
    assert!(!fake_home.join(".config/panograph/config.toml").exists());
    assert!(!fake_home.join(".claude.json").exists());

    let actions = dry_v["data"]["actions"].as_array().unwrap();
    assert!(
        actions
            .iter()
            .any(|a| a["component"] == "global_ignore" && a["status"] == "kept_existing"),
        "existing global ignore must be kept_existing: {actions:?}"
    );
    #[cfg(unix)]
    assert!(
        actions
            .iter()
            .any(|a| a["harness"] == "claude"
                && a["component"] == "hook"
                && a["status"] == "skipped_hordo_symlink"),
        "hordo symlink must be skipped_hordo_symlink: {actions:?}"
    );

    // 2. Real setup run inside isolated fake_home writes all non-hordo configs cleanly.
    let apply = pano_bin()
        .args([
            "setup",
            "--harness",
            "all",
            "--home",
            fake_home.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        apply.status.success(),
        "setup apply failed: {}",
        String::from_utf8_lossy(&apply.stderr)
    );
    // Non-clobber check on global ignore:
    assert_eq!(fs::read_to_string(&ignore_path).unwrap(), custom_ignore);
    // Starter config.toml created with schema_version = 1:
    let cfg_raw = fs::read_to_string(fake_home.join(".config/panograph/config.toml")).unwrap();
    assert!(cfg_raw.contains("schema_version = 1"));
    // Hordo symlink and its target remain completely untouched:
    #[cfg(unix)]
    {
        assert!(
            fs::symlink_metadata(&claude_settings)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_to_string(&hordo_target).unwrap(), hordo_payload);
    }
    // All 6 harnesses configured cleanly in isolated fake_home:
    assert!(fake_home.join(".claude.json").is_file());
    assert!(fake_home.join(".gemini/config/mcp_config.json").is_file());
    assert!(fake_home.join(".gemini/config/plugins/panograph/plugin.json").is_file());
    assert!(fake_home.join(".gemini/config/plugins/panograph/hooks.json").is_file());
    assert!(fake_home.join(".codex/config.toml").is_file());
    assert!(fake_home.join(".omp/agent/mcp.json").is_file());
    assert!(fake_home.join(".omp/agent/extensions/panograph.ts").is_file());
    assert!(fake_home.join(".config/opencode/opencode.jsonc").is_file());
    assert!(fake_home.join(".config/opencode/plugins/panograph.ts").is_file());
    assert!(fake_home.join(".pi/agent/mcp.json").is_file());
    assert!(fake_home.join(".pi/agent/extensions/panograph.ts").is_file());
}

#[test]
fn cli_hook_claude_agy_invocation_gate_and_failure_safety() {
    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    let unindexed = tmp.path().join("unindexed");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&unindexed).unwrap();
    create_rich_phase2_fixture(&repo);

    let idx = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", repo.to_str().unwrap(), "index"])
        .output()
        .unwrap();
    assert!(idx.status.success());

    let run_hook_with_stdin = |harness: &str, stdin_payload: &str, extra_env: Option<(&str, &str)>| {
        let mut cmd = pano_bin();
        cmd.env("HOME", &fake_home)
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("PANO_NO_HOOK")
            .args(["hook", "--harness", harness, "--deadline-ms", "50"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some((k, v)) = extra_env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(stdin_payload.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };

    // 1. Claude hook returns <= 1.5 KB JSON with `hookSpecificOutput.additionalContext`.
    let claude_payload = serde_json::json!({
        "prompt": "How does computeDiscount work with processOrder?",
        "cwd": repo.to_str().unwrap()
    })
    .to_string();
    let claude_out = run_hook_with_stdin("claude", &claude_payload, None);
    assert!(claude_out.status.success());
    assert!(
        claude_out.stdout.len() <= 1536,
        "claude hook output exceeded 1.5 KB: {} bytes",
        claude_out.stdout.len()
    );
    let claude_v: Value = serde_json::from_slice(&claude_out.stdout).unwrap();
    let ctx = claude_v["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(
        ctx.contains("computeDiscount"),
        "expected computeDiscount in claude hook context: {ctx}"
    );

    // 2. Agy hook with `invocationNum: 0` returns protojson `injectSteps` <= 1.5 KB.
    let agy_turn0 = serde_json::json!({
        "invocationNum": 0,
        "prompt": "Inspect computeDiscount callers",
        "cwd": repo.to_str().unwrap()
    })
    .to_string();
    let agy_out0 = run_hook_with_stdin("agy", &agy_turn0, None);
    assert!(agy_out0.status.success());
    assert!(
        agy_out0.stdout.len() <= 1536,
        "agy hook output exceeded 1.5 KB: {} bytes",
        agy_out0.stdout.len()
    );
    let agy_v: Value = serde_json::from_slice(&agy_out0.stdout).unwrap();
    let step_text = agy_v["injectSteps"][0]["text"].as_str().unwrap();
    assert!(
        step_text.contains("computeDiscount"),
        "expected computeDiscount in agy injectSteps: {step_text}"
    );

    // 3. Agy hook with `invocationNum: 1` skips silently (exit 0, empty stdout).
    let agy_turn1 = serde_json::json!({
        "invocationNum": 1,
        "prompt": "Inspect computeDiscount callers",
        "cwd": repo.to_str().unwrap()
    })
    .to_string();
    let agy_out1 = run_hook_with_stdin("agy", &agy_turn1, None);
    assert!(agy_out1.status.success());
    assert!(
        agy_out1.stdout.is_empty(),
        "agy invocationNum=1 must emit zero stdout, got: {}",
        String::from_utf8_lossy(&agy_out1.stdout)
    );

    // 4. Failure-safe invariants: unindexed repo, malformed JSON, PANO_NO_HOOK=1 -> exit 0, empty stdout.
    let unindexed_payload = serde_json::json!({
        "prompt": "Inspect computeDiscount",
        "cwd": unindexed.to_str().unwrap()
    })
    .to_string();
    let unidx_out = run_hook_with_stdin("claude", &unindexed_payload, None);
    assert!(unidx_out.status.success());
    assert!(unidx_out.stdout.is_empty());

    let bad_json_out = run_hook_with_stdin("claude", "{not-valid-json", None);
    assert!(bad_json_out.status.success());
    assert!(bad_json_out.stdout.is_empty());

    let disabled_out = run_hook_with_stdin("claude", &claude_payload, Some(("PANO_NO_HOOK", "1")));
    assert!(disabled_out.status.success());
    assert!(disabled_out.stdout.is_empty());
}

#[test]
fn cli_mcp_stdio_real_binary_jsonrpc_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    create_rich_phase2_fixture(&repo);

    let idx = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", repo.to_str().unwrap(), "index"])
        .output()
        .unwrap();
    assert!(idx.status.success());

    let mut child = ChildGuard(
pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", repo.to_str().unwrap(), "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap(),
);

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    let send_recv = |stdin: &mut std::process::ChildStdin,
                     reader: &mut BufReader<std::process::ChildStdout>,
                     req: Value|
     -> Value {
        let mut line = serde_json::to_string(&req).unwrap();
        line.push('\n');
        stdin.write_all(line.as_bytes()).unwrap();
        stdin.flush().unwrap();
        let mut resp_line = String::new();
        reader.read_line(&mut resp_line).unwrap();
        serde_json::from_str(&resp_line).unwrap_or_else(|e| {
            panic!("invalid JSON-RPC response `{resp_line}`: {e}");
        })
    };

    // 1. `initialize`
    let init_resp = send_recv(
        &mut stdin,
        &mut reader,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "cli-e2e", "version": "1.0" }
            }
        }),
    );
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "panograph");

    // 2. `tools/list` -> exactly 3 tools (`pano_query`, `pano_impact`, `pano_audit`)
    let list_resp = send_recv(
        &mut stdin,
        &mut reader,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }),
    );
    let tools = list_resp["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 3, "expected exactly 3 MCP tools: {tools:?}");
    let names: Vec<&str> = tools
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(names, vec!["pano_query", "pano_impact", "pano_audit"]);

    // 3. `tools/call` `pano_query`
    let call_resp = send_recv(
        &mut stdin,
        &mut reader,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "pano_query",
                "arguments": { "query": "computeDiscount" }
            }
        }),
    );
    assert_ne!(call_resp["result"]["isError"], true);
    let text = call_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        text.contains("computeDiscount"),
        "expected computeDiscount in pano_query output: {text}"
    );

    // Close stdin -> clean EOF exit 0.
    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success(), "mcp stdio should exit 0 on EOF, got {status:?}");
}

#[test]
fn cli_mcp_sse_publish_remote_find_and_sigterm_port_file_e2e() {
    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    let empty_cwd = tmp.path().join("empty_client_dir");
    let snap_dir = tmp.path().join("snapshots");
    let port_file = tmp.path().join("pano-mcp.port");
    let bundle_path = tmp.path().join("portable.tar.zst");
    let commit_sha = "deadbeef0123456789abcdef0123456789abcdef";
    let token = "e2e-secret-token-42";

    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&empty_cwd).unwrap();
    fs::create_dir_all(&snap_dir).unwrap();
    create_rich_phase2_fixture(&repo);

    // 1. Index repo & export portable `.tar.zst` with explicit `--commit`.
    let idx = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args([
            "-C",
            repo.to_str().unwrap(),
            "index",
            "--portable",
            "--commit",
            commit_sha,
            "--out",
            bundle_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        idx.status.success(),
        "portable index failed: {}",
        String::from_utf8_lossy(&idx.stderr)
    );
    assert!(bundle_path.is_file());

    // 2. Spawn live `pano mcp --sse --listen 127.0.0.1:0 --port-file <tmp>`.
    let mut server = ChildGuard(
pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args([
            "-C",
            repo.to_str().unwrap(),
            "mcp",
            "--sse",
            "--listen",
            "127.0.0.1:0",
            "--port-file",
            port_file.to_str().unwrap(),
            "--snapshot-dir",
            snap_dir.to_str().unwrap(),
            "--token",
            token,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap(),
);

    // Poll until port-file is written (up to 5s).
    let deadline = Instant::now() + Duration::from_secs(5);
    let port: u16 = loop {
        if let Ok(raw) = fs::read_to_string(&port_file) {
            if let Ok(p) = raw.trim().parse::<u16>() {
                if p > 0 {
                    break p;
                }
            }
        }
        if let Ok(Some(exited)) = server.try_wait() {
            let mut stderr = String::new();
            if let Some(pipe) = server.stderr.as_mut() {
                let _ = pipe.read_to_string(&mut stderr);
            }
            panic!("pano mcp --sse exited prematurely ({exited}): stderr={stderr}");
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for port-file {}",
            port_file.display()
        );
        std::thread::sleep(Duration::from_millis(25));
    };

    let remote_url = format!("http://127.0.0.1:{port}");

    // 3. `pano publish` real portable `.tar.zst` bundle to the live server.
    let pub_out = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args([
            "publish",
            bundle_path.to_str().unwrap(),
            "--remote",
            &remote_url,
            "--repo",
            "phase2-demo",
            "--commit",
            commit_sha,
            "--token",
            token,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        pub_out.status.success(),
        "pano publish failed: stdout={} stderr={}",
        String::from_utf8_lossy(&pub_out.stdout),
        String::from_utf8_lossy(&pub_out.stderr)
    );
    let pub_v: Value = serde_json::from_slice(&pub_out.stdout).unwrap();
    assert_eq!(pub_v["command"], "publish");
    assert_eq!(pub_v["data"]["repo"], "phase2-demo");
    assert_eq!(pub_v["data"]["commit"], commit_sha);
    assert!(pub_v["data"]["bytes"].as_u64().unwrap() > 0);

    // 4. `pano find --remote ... --remote-mode remote-only` from an unindexed client directory!
    let rem_find = pano_bin()
        .current_dir(&empty_cwd)
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args([
            "find",
            "computeDiscount",
            "--remote",
            &remote_url,
            "--remote-mode",
            "remote-only",
            "--token",
            token,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        rem_find.status.success(),
        "remote-only find failed: stdout={} stderr={}",
        String::from_utf8_lossy(&rem_find.stdout),
        String::from_utf8_lossy(&rem_find.stderr)
    );
    let rem_text = String::from_utf8_lossy(&rem_find.stdout);
    assert!(
        rem_text.contains("computeDiscount"),
        "expected computeDiscount in remote-only response: {rem_text}"
    );

    // 5. Send `SIGTERM` -> verify clean exit 0 & `--port-file` removed!
    #[cfg(unix)]
    {
        let pid = server.id().to_string();
        let kill_status = Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .unwrap();
        assert!(kill_status.success());
    }
    #[cfg(not(unix))]
    {
        let _ = server.kill();
    }

    let status = server.wait().unwrap();
    assert!(
        status.success(),
        "pano mcp --sse should exit 0 on SIGTERM, got {status:?}"
    );
    assert!(
        !port_file.exists(),
        "port-file {} should be removed on clean SIGTERM shutdown",
        port_file.display()
    );
}

#[test]
fn cli_daemon_opt_out_refusal_and_status_install() {
    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    let rt_dir = tmp.path().join("run");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();

    // 1. Refused under `--no-daemon`.
    let no_daemon = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("PANO_DAEMON")
        .args([
            "--no-daemon",
            "-C",
            repo.to_str().unwrap(),
            "daemon",
            "start",
            "--runtime-dir",
            rt_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !no_daemon.status.success(),
        "`pano --no-daemon daemon start` must fail"
    );
    let err1 = String::from_utf8_lossy(&no_daemon.stderr);
    assert!(
        err1.contains("--no-daemon"),
        "expected --no-daemon refusal reason, got: {err1}"
    );

    // 2. Refused under `PANO_DAEMON=0`.
    let env_off = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .env("PANO_DAEMON", "0")
        .args([
            "-C",
            repo.to_str().unwrap(),
            "daemon",
            "start",
            "--runtime-dir",
            rt_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !env_off.status.success(),
        "`PANO_DAEMON=0 pano daemon start` must fail"
    );
    let err2 = String::from_utf8_lossy(&env_off.stderr);
    assert!(
        err2.contains("PANO_DAEMON"),
        "expected PANO_DAEMON refusal reason, got: {err2}"
    );

    // 3. `pano daemon status` succeeds synchronously with zero daemon running.
    let st = pano_bin()
        .env("HOME", &fake_home)
        .args([
            "daemon",
            "status",
            "--runtime-dir",
            rt_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(st.status.success());
    let st_v: Value = serde_json::from_slice(&st.stdout).unwrap();
    assert_eq!(st_v["data"]["running"], false);

    // 4. `pano daemon install` prints explicit user-managed service unit without mutating OS dirs.
    let inst = pano_bin()
        .env("HOME", &fake_home)
        .args([
            "daemon",
            "install",
            "--runtime-dir",
            rt_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(inst.status.success());
    let unit_txt = String::from_utf8_lossy(&inst.stdout);
    assert!(
        unit_txt.contains("panograph") || unit_txt.contains("pano"),
        "expected launchd/systemd unit content, got: {unit_txt}"
    );
}

#[test]
fn p0_1_p2_1_p2_2_cli_nl_find_strict_selector_worktree_overlay_and_broken_pipe() {
    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("home");
    fs::create_dir_all(&fake_home).unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();

    fs::write(
        repo.join("src/pricing.ts"),
        "export function computeDiscount(total: number): number {\n  return total * 0.9;\n}\n",
    )
    .unwrap();

    // Initialize real git repo for linked worktree test.
    let run_git = |cwd: &Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(cwd)
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&repo, &["init", "-q"]);
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-q", "-m", "initial"]);

    // Index main checkout.
    let idx = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", repo.to_str().unwrap(), "--no-daemon", "index"])
        .output()
        .unwrap();
    assert!(
        idx.status.success(),
        "index failed: {}",
        String::from_utf8_lossy(&idx.stderr)
    );

    // P0-1: NL question with `()` and `?` succeeds by default, and fails with E106 under `--strict-selector`.
    let nl_out = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args([
            "-C",
            repo.to_str().unwrap(),
            "--no-daemon",
            "find",
            "How does pricing.ts computeDiscount() work?",
        ])
        .output()
        .unwrap();
    assert!(
        nl_out.status.success(),
        "NL find failed: {}",
        String::from_utf8_lossy(&nl_out.stderr)
    );
    let nl_stdout = String::from_utf8_lossy(&nl_out.stdout);
    assert!(
        nl_stdout.contains("computeDiscount") && nl_stdout.contains("total * 0.9"),
        "expected computeDiscount body in NL find output:\n{nl_stdout}"
    );

    let strict_out = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args([
            "-C",
            repo.to_str().unwrap(),
            "--no-daemon",
            "find",
            "--strict-selector",
            "How does computeDiscount() work?",
        ])
        .output()
        .unwrap();
    assert!(!strict_out.status.success());
    let strict_err = String::from_utf8_lossy(&strict_out.stderr);
    assert!(
        strict_err.contains("E106"),
        "expected E106 under --strict-selector, got: {strict_err}"
    );

    // P2-1: Linked git worktree overlay (`pano sync` + `pano find --no-sync wtOverlayNewHelper`).
    let wt = tmp.path().join("wt-feature");
    run_git(
        &repo,
        &["worktree", "add", "-q", "-b", "feat-overlay", wt.to_str().unwrap()],
    );
    fs::write(
        wt.join("src/wt_overlay_new.ts"),
        "export function wtOverlayNewHelper(x: number): number {\n  return x + 1;\n}\n",
    )
    .unwrap();

    let wt_sync = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", wt.to_str().unwrap(), "--no-daemon", "sync"])
        .output()
        .unwrap();
    assert!(
        wt_sync.status.success(),
        "worktree sync failed: {}",
        String::from_utf8_lossy(&wt_sync.stderr)
    );

    let wt_find = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args([
            "-C",
            wt.to_str().unwrap(),
            "--no-daemon",
            "find",
            "--no-sync",
            "wtOverlayNewHelper",
        ])
        .output()
        .unwrap();
    assert!(
        wt_find.status.success(),
        "worktree find failed: {}",
        String::from_utf8_lossy(&wt_find.stderr)
    );
    let wt_stdout = String::from_utf8_lossy(&wt_find.stdout);
    assert!(
        wt_stdout.contains("wtOverlayNewHelper")
            && wt_stdout.contains("wt_overlay_new.ts")
            && wt_stdout.contains("return x + 1"),
        "expected overlay symbol + path + verbatim body in worktree find:\n{wt_stdout}"
    );

    // P2-2: BrokenPipe / SIGPIPE exits 0 cleanly with zero Rust panic backtrace!
    let mut child = ChildGuard(
pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args([
            "-C",
            repo.to_str().unwrap(),
            "--no-daemon",
            "find",
            "computeDiscount",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap(),
);
    // Immediately close the read end of stdout so the child hits EPIPE / BrokenPipe on write.
    drop(child.stdout.take());
    let mut stderr_str = String::new();
    if let Some(mut err) = child.stderr.take() {
        let _ = err.read_to_string(&mut stderr_str);
    }
    let status = child.wait().unwrap();
    assert!(
        !stderr_str.contains("panicked at") && !stderr_str.contains("Broken pipe"),
        "BrokenPipe must never panic, got stderr:\n{stderr_str}"
    );
    // On Unix, either clean exit 0 (catching BrokenPipe) or default SIGPIPE termination is clean;
    // with Rust's SIG_IGN default, write_stdout catches BrokenPipe and exits 0.
    assert_eq!(
        status.code(),
        Some(0),
        "expected clean exit code 0 on BrokenPipe, got: {status:?} stderr={stderr_str}"
    );
}

#[test]
fn cli_cross_language_ts_fastapi_http_and_topic_flow_scoped_and_inline_arrow() {
    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("home");
    fs::create_dir_all(&fake_home).unwrap();

    let repo = tmp.path().join("crosslang-app");
    fs::create_dir_all(repo.join("frontend")).unwrap();
    fs::create_dir_all(repo.join("backend/tests")).unwrap();
    run_git(&repo, &["init", "-b", "main"]);

    fs::write(
        repo.join("frontend/package.json"),
        r#"{"name": "frontend", "version": "1.0.0"}"#,
    )
    .unwrap();
    fs::write(
        repo.join("frontend/notifications.ts"),
        r#"export async function markRead(notificationId: string) {
  const res = await fetch('/api/notifications/read', {
    method: 'POST',
    body: JSON.stringify({ notificationId }),
  });
  publish('notification.read', { notificationId });
  return res.json();
}
"#,
    )
    .unwrap();
    fs::write(repo.join("backend/requirements.txt"), "fastapi>=0.115.0\n").unwrap();
    fs::write(
        repo.join("backend/routes.py"),
        r#"from fastapi import FastAPI

app = FastAPI()

@app.post('/api/notifications/read')
def mark_notification_read(payload: dict):
    return {"status": "read", "id": payload.get("notificationId")}

def register_notification_consumer():
    subscribe('notification.read', handle_notification_read)

def handle_notification_read(event: dict):
    return event
"#,
    )
    .unwrap();
    fs::write(
        repo.join("backend/tests/test_routes.py"),
        r#"def test_mark_notification_read():
    return True
"#,
    )
    .unwrap();

    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "initial cross-language fixture"]);

    // Index with real D1 `pano index`.
    let idx = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", repo.to_str().unwrap(), "--no-daemon", "index"])
        .output()
        .unwrap();
    assert!(
        idx.status.success(),
        "pano index failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&idx.stdout),
        String::from_utf8_lossy(&idx.stderr)
    );

    let run_find = |q: &str| -> String {
        let out = pano_bin()
            .env("HOME", &fake_home)
            .env_remove("XDG_CONFIG_HOME")
            .args([
                "-C",
                repo.to_str().unwrap(),
                "--no-daemon",
                "find",
                "--no-sync",
                q,
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "pano find `{q}` failed:\nstderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    };

    // 1. Unscoped single `pano find`: surfaces BOTH HTTP and Topic cross-language links in FLOW:
    let unscoped = run_find("markRead");
    assert!(
        unscoped.contains("FLOW:")
            && unscoped.contains("cross-tier HTTP POST /api/notifications/read")
            && unscoped.contains("mark_notification_read")
            && unscoped.contains("cross-tier Topic notification.read")
            && unscoped.contains("register_notification_consumer"),
        "unscoped pano find must surface both HTTP and Topic cross-language bridges in FLOW:\n{unscoped}"
    );

    // 2. Scoped `file:frontend/* & ~test: & (markRead)`: STILL surfaces BOTH cross-language bridges!
    let scoped = run_find("file:frontend/* & ~test: & (markRead)");
    assert!(
        scoped.contains("FLOW:")
            && scoped.contains("cross-tier HTTP POST /api/notifications/read")
            && scoped.contains("mark_notification_read")
            && scoped.contains("cross-tier Topic notification.read")
            && scoped.contains("register_notification_consumer"),
        "scoped file:frontend/* & ~test: must still surface both cross-language bridges:\n{scoped}"
    );
    assert!(
        !scoped.contains("test_routes.py"),
        "~test: must exclude test files:\n{scoped}"
    );

    // 3. Explicit negative exclusion `~file:backend/*` MUST still block backend hops!
    let excluded = run_find("file:frontend/* & ~test: & ~file:backend/* & (markRead)");
    assert!(
        !excluded.contains("mark_notification_read"),
        "explicit ~file:backend/* must exclude backend cross-tier targets:\n{excluded}"
    );

    // 4. Inline `markRead ~> mark_notification_read` traces TS -> HTTP -> Python + both SRC bodies in ONE call!
    let arrow = run_find("markRead ~> mark_notification_read");
    assert!(
        arrow.contains("FLOW:")
            && arrow.contains("cross-tier HTTP POST /api/notifications/read")
            && arrow.contains("SRC:")
            && arrow.contains("export async function markRead")
            && arrow.contains("def mark_notification_read"),
        "inline A ~> B must trace TS -> HTTP -> Python and return both SRC bodies in one call:\n{arrow}"
    );

    // 5. Verify PATHS: has zero unreferenced @N aliases and stays strictly sequential @1..@K!
    for label_out in [&unscoped, &scoped, &arrow] {
        let mut aliases: Vec<usize> = Vec::new();
        let mut non_code = String::new();
        for line in label_out.lines() {
            if let Some(rest) = line.strip_prefix("PATHS: ") {
                for tok in rest.split_whitespace() {
                    if let Some((n, _)) = tok.strip_prefix('@').and_then(|s| s.split_once('=')) {
                        aliases.push(n.parse::<usize>().unwrap());
                    }
                }
            } else if !line.starts_with("PANO: ") {
                let is_code = line.strip_prefix("  ").is_some_and(|r| {
                    let d = r.bytes().take_while(u8::is_ascii_digit).count();
                    d > 0 && r.as_bytes().get(d) == Some(&b'\t')
                });
                if !is_code {
                    non_code.push_str(line);
                    non_code.push('\n');
                }
            }
        }
        let seq: Vec<usize> = (1..=aliases.len()).collect();
        assert_eq!(aliases, seq, "PATHS aliases must be sequential:\n{label_out}");
        for a in aliases {
            assert!(
                non_code.contains(&format!("@{a}/")),
                "PATHS alias @{a} is unreferenced:\n{label_out}"
            );
        }
    }
}

#[test]
fn p5_e2e_3leg_cross_tier_waypoint_hop_depth_and_literal_enclosing() {
    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("home");
    fs::create_dir_all(&fake_home).unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("frontend")).unwrap();
    fs::create_dir_all(repo.join("backend")).unwrap();
    fs::create_dir_all(repo.join("worker")).unwrap();

    fs::write(
        repo.join("frontend/package.json"),
        r#"{"name":"web","version":"1.0.0"}"#,
    )
    .unwrap();
    fs::write(
        repo.join("frontend/ui.ts"),
        "export async function submitOrder(id: string) {\n  return fetch('/api/orders/create', { method: 'POST', body: id });\n}\n",
    )
    .unwrap();
    fs::write(
        repo.join("backend/requirements.txt"),
        "fastapi==0.115.0\n",
    )
    .unwrap();
    fs::write(
        repo.join("backend/orders.py"),
        "from fastapi import FastAPI\napp = FastAPI()\n\n@app.post(\"/api/orders/create\")\ndef create_order(payload: dict):\n    if not payload:\n        return {\"error\": \"DEVICE_SLOT_UNAVAILABLE\"}\n    publish(\"orders.created\", payload)\n    return {\"ok\": True}\n",
    )
    .unwrap();
    fs::write(
        repo.join("worker/go.mod"),
        "module example.com/worker\n\ngo 1.22\n",
    )
    .unwrap();
    fs::write(
        repo.join("worker/consumer.go"),
        "package worker\n\nfunc consumeOrderEvents() {\n\tsubscribe(\"orders.created\", processOrder)\n}\n\nfunc processOrder() int {\n\treturn 1\n}\n",
    )
    .unwrap();

    let idx = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .args(["-C", repo.to_str().unwrap(), "--no-daemon", "index", "--force"])
        .output()
        .unwrap();
    assert!(
        idx.status.success(),
        "index failed: {}",
        String::from_utf8_lossy(&idx.stderr)
    );

    let run_find = |q: &str| -> String {
        let out = pano_bin()
            .env("HOME", &fake_home)
            .env_remove("XDG_CONFIG_HOME")
            .env("NO_COLOR", "1")
            .args([
                "-C",
                repo.to_str().unwrap(),
                "--no-daemon",
                "find",
                "--no-sync",
                "--",
                q,
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "pano find `{q}` failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    };

    // 1. Strict 3-leg cross-language waypoint chain: TS -> HTTP -> Python -> Topic -> Go!
    for q in [
        "submitOrder ~> create_order ~> consumeOrderEvents",
        "file:frontend/* & ~test: & (submitOrder ~> create_order ~> consumeOrderEvents)",
    ] {
        let out = run_find(q);
        assert!(
            out.contains("FLOW:")
                && out.contains("cross-tier HTTP POST /api/orders/create")
                && out.contains("cross-tier Topic orders.created")
                && out.contains("export async function submitOrder")
                && out.contains("def create_order")
                && out.contains("func consumeOrderEvents"),
            "3-leg cross-language chain `{q}` must stitch TS -> HTTP -> Py -> Topic -> Go + SRC:\n{out}"
        );
    }

    // 2. Hop-depth modifier: 2-hop TS -> Py -> Go fails `~>1` and succeeds `~>2`!
    let hop1 = run_find("submitOrder ~>1 consumeOrderEvents");
    assert!(
        !hop1.contains("FLOW:"),
        "2-hop cross-tier chain must NOT satisfy `~>1`:\n{hop1}"
    );
    let hop2 = run_find("submitOrder ~>2 consumeOrderEvents");
    assert!(
        hop2.contains("FLOW:")
            && hop2.contains("cross-tier HTTP POST /api/orders/create")
            && hop2.contains("cross-tier Topic orders.created"),
        "2-hop cross-tier chain must satisfy `~>2`:\n{hop2}"
    );

    // 3. String-literal / error-code -> enclosing-function Tier-1 SRC promotion!
    for q in [
        "literal:\"DEVICE_SLOT_UNAVAILABLE\"",
        "\"DEVICE_SLOT_UNAVAILABLE\"",
        "DEVICE_SLOT_UNAVAILABLE",
    ] {
        let out = run_find(q);
        assert!(
            out.contains("SRC:")
                && out.contains("def create_order")
                && out.contains("DEVICE_SLOT_UNAVAILABLE"),
            "literal query `{q}` must promote enclosing `create_order` into Tier-1 SRC:\n{out}"
        );
    }
}

#[test]
fn cli_hook_pre_tool_session_start_zero_noop_disk_writes_and_telemetry_cli() {
    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("home");
    let tel_dir = tmp.path().join("telemetry");
    let plain = tmp.path().join("plain-repo");
    let cg_repo = tmp.path().join("legacy-cg-repo");
    let cg_sub = cg_repo.join("src/pkg");
    let pano_repo = tmp.path().join("pano-repo");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&plain).unwrap();
    fs::create_dir_all(cg_repo.join(".codegraph")).unwrap();
    fs::create_dir_all(&cg_sub).unwrap();
    fs::create_dir_all(pano_repo.join(".panograph")).unwrap();
    // $HOME/.codegraph is global state dir, NEVER a project index!
    fs::create_dir_all(fake_home.join(".codegraph")).unwrap();

    let run_hook = |args: &[&str], stdin_json: &str| {
        let mut cmd = pano_bin();
        cmd.env("HOME", &fake_home)
            .env("PANO_TELEMETRY_DIR", &tel_dir)
            .env_remove("PANO_TELEMETRY")
            .env_remove("PANO_NO_HOOK")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(stdin_json.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };

    // --- 1. Every silent case from test-codegraph-remind.sh + $HOME + pano bypass ---
    // MUST exit 0, emit empty stdout, AND write ZERO telemetry bytes!
    let silent_cases: Vec<(&str, Value)> = vec![
        (
            "non-indexed dir with Grep symbol",
            serde_json::json!({"tool_name":"Grep","cwd":plain,"tool_input":{"pattern":"handleRequest"}}),
        ),
        (
            "$HOME/.codegraph must never trigger",
            serde_json::json!({"tool_name":"Grep","cwd":fake_home,"tool_input":{"pattern":"handleRequest"}}),
        ),
        (
            "indexed dir + Bash ls",
            serde_json::json!({"tool_name":"Bash","cwd":cg_repo,"tool_input":{"command":"ls -la"}}),
        ),
        (
            "indexed dir + Bash git status",
            serde_json::json!({"tool_name":"Bash","cwd":cg_repo,"tool_input":{"command":"git status"}}),
        ),
        (
            "indexed dir + Grep log phrase",
            serde_json::json!({"tool_name":"Grep","cwd":cg_repo,"tool_input":{"pattern":"failed to connect to database"}}),
        ),
        (
            "indexed dir + Grep config key server.port",
            serde_json::json!({"tool_name":"Grep","cwd":cg_repo,"tool_input":{"pattern":"server.port"}}),
        ),
        (
            "indexed dir + Grep file path",
            serde_json::json!({"tool_name":"Grep","cwd":cg_repo,"tool_input":{"pattern":"src/auth/login.ts"}}),
        ),
        (
            "indexed dir + Bash rg log phrase",
            serde_json::json!({"tool_name":"Bash","cwd":cg_repo,"tool_input":{"command":"rg \"failed to connect to database\""}}),
        ),
        (
            "indexed dir + Bash codegraph explore Foo",
            serde_json::json!({"tool_name":"Bash","cwd":cg_repo,"tool_input":{"command":"codegraph explore Foo"}}),
        ),
        (
            "indexed dir + Bash pano find handleRequest",
            serde_json::json!({"tool_name":"Bash","cwd":pano_repo,"tool_input":{"command":"pano find handleRequest"}}),
        ),
        (
            "indexed dir + Grep plain lowercase word",
            serde_json::json!({"tool_name":"Grep","cwd":pano_repo,"tool_input":{"pattern":"timeout"}}),
        ),
    ];
    for (name, payload) in silent_cases {
        let out = run_hook(&["hook", "pre-tool"], &payload.to_string());
        assert!(out.status.success(), "{name}: non-zero exit");
        assert!(
            out.stdout.is_empty(),
            "{name}: expected silent output, got: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
    // Silent session-start in unindexed repo also writes ZERO telemetry bytes!
    let ss_plain = run_hook(
        &["hook", "session-start"],
        &serde_json::json!({"cwd": plain}).to_string(),
    );
    assert!(ss_plain.status.success() && ss_plain.stdout.is_empty());
    assert!(
        !tel_dir.join("usage.jsonl").exists(),
        "no-op hooks MUST NOT create or touch usage.jsonl!"
    );

    // --- 2. Every firing case (legacy .codegraph/ + .panograph/ + agy run_command) ---
    let firing_cases: Vec<(&str, Value)> = vec![
        (
            "legacy .codegraph Grep camelCase",
            serde_json::json!({"tool_name":"Grep","cwd":cg_repo,"tool_input":{"pattern":"handleRequest"}}),
        ),
        (
            "legacy .codegraph Grep class Foo",
            serde_json::json!({"tool_name":"Grep","cwd":cg_repo,"tool_input":{"pattern":"class Foo"}}),
        ),
        (
            "legacy .codegraph subdir Grep snake_case",
            serde_json::json!({"tool_name":"Grep","cwd":cg_sub,"tool_input":{"pattern":"validate_token"}}),
        ),
        (
            "legacy .codegraph Grep func main",
            serde_json::json!({"tool_name":"Grep","cwd":cg_repo,"tool_input":{"pattern":"func main"}}),
        ),
        (
            "legacy .codegraph Bash rg validateToken",
            serde_json::json!({"tool_name":"Bash","cwd":cg_repo,"tool_input":{"command":"rg \"validateToken\""}}),
        ),
        (
            "legacy .codegraph Bash grep -rn handleRequest src/",
            serde_json::json!({"tool_name":"Bash","cwd":cg_repo,"tool_input":{"command":"grep -rn handleRequest src/"}}),
        ),
        (
            "legacy .codegraph Bash rg -e class Foo",
            serde_json::json!({"tool_name":"Bash","cwd":cg_repo,"tool_input":{"command":"rg -e \"class Foo\" ."}}),
        ),
        (
            ".panograph Grep SCREAMING_SNAKE",
            serde_json::json!({"tool_name":"Grep","cwd":pano_repo,"tool_input":{"pattern":"MAX_RETRIES"}}),
        ),
        (
            ".panograph Grep scoped Foo::bar",
            serde_json::json!({"tool_name":"Grep","cwd":pano_repo,"tool_input":{"pattern":"QueryEngine::blast"}}),
        ),
        (
            ".panograph Grep .method(",
            serde_json::json!({"tool_name":"Grep","cwd":pano_repo,"tool_input":{"pattern":".handleRequest("}}),
        ),
    ];
    for (name, payload) in firing_cases {
        let out = run_hook(&["hook", "pre-tool"], &payload.to_string());
        assert!(out.status.success(), "{name}: non-zero exit");
        let v: Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("{name}: invalid JSON ({e}): {}", String::from_utf8_lossy(&out.stdout)));
        assert_eq!(v["hookSpecificOutput"]["hookEventName"], "PreToolUse", "{name}");
        assert!(
            v["hookSpecificOutput"]["additionalContext"]
                .as_str()
                .unwrap()
                .contains("pano_query"),
            "{name}: missing pano_query steer"
        );
    }

    // Direct agy `run_command` payload with `--harness agy` emits `{"decision":"allow","reason":...}`
    let agy_pre = run_hook(
        &["hook", "pre-tool", "--harness", "agy"],
        &serde_json::json!({
            "workspacePaths": [pano_repo],
            "toolCall": { "name": "run_command", "args": { "CommandLine": "rg handleRequest src/" } }
        })
        .to_string(),
    );
    assert!(agy_pre.status.success());
    let agy_v: Value = serde_json::from_slice(&agy_pre.stdout).unwrap();
    assert_eq!(agy_v["decision"], "allow");
    assert!(agy_v["reason"].as_str().unwrap().contains("pano_query"));

    // SessionStart fires on both `.panograph/` and legacy `.codegraph/`
    for (dir, expected_frag) in [(&pano_repo, ".panograph/"), (&cg_repo, "legacy .codegraph/")] {
        let out = run_hook(
            &["hook", "session-start"],
            &serde_json::json!({"cwd": dir}).to_string(),
        );
        assert!(out.status.success());
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["hookSpecificOutput"]["hookEventName"], "SessionStart");
        assert!(
            v["hookSpecificOutput"]["additionalContext"]
                .as_str()
                .unwrap()
                .contains(expected_frag)
        );
    }

    // --- 3. `pano telemetry` CLI summary, status, clear, on/off & PANO_TELEMETRY=0 ---
    let sum_out = pano_bin()
        .env("HOME", &fake_home)
        .env("PANO_TELEMETRY_DIR", &tel_dir)
        .args(["telemetry", "summary", "--json"])
        .output()
        .unwrap();
    assert!(sum_out.status.success());
    let sum_v: Value = serde_json::from_slice(&sum_out.stdout).unwrap();
    assert_eq!(sum_v["data"]["total_events"], 13);
    assert_eq!(sum_v["data"]["hook_steer_events"], 13);

    let off_out = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .env("PANO_TELEMETRY_DIR", &tel_dir)
        .args(["telemetry", "off"])
        .output()
        .unwrap();
    assert!(off_out.status.success());
    let st_out = pano_bin()
        .env("HOME", &fake_home)
        .env_remove("XDG_CONFIG_HOME")
        .env("PANO_TELEMETRY_DIR", &tel_dir)
        .args(["telemetry", "status", "--json"])
        .output()
        .unwrap();
    let st_v: Value = serde_json::from_slice(&st_out.stdout).unwrap();
    assert_eq!(st_v["data"]["enabled"], false);

    let clr = pano_bin()
        .env("HOME", &fake_home)
        .env("PANO_TELEMETRY_DIR", &tel_dir)
        .args(["telemetry", "clear"])
        .output()
        .unwrap();
    assert!(clr.status.success());
    assert!(!tel_dir.join("usage.jsonl").exists());
}

#[test]
fn cli_install_alias_check_replace_codegraph_and_install_sh_checksum_verified() {
    let tmp = TempDir::new().unwrap();
    let fake_home = tmp.path().join("home");
    fs::create_dir_all(fake_home.join(".omp/agent/extensions")).unwrap();
    fs::create_dir_all(fake_home.join(".gemini/config/hooks")).unwrap();
    // Seed legacy codegraph MCP & hook adapters to test `--replace-codegraph`
    fs::write(
        fake_home.join(".claude.json"),
        "{\"mcpServers\":{\"codegraph\":{\"command\":\"codegraph\",\"args\":[\"serve\",\"--mcp\"]}}}\n",
    )
    .unwrap();
    fs::write(
        fake_home.join(".omp/agent/extensions/codegraph-remind.ts"),
        "// legacy\n",
    )
    .unwrap();
    fs::write(
        fake_home.join(".gemini/config/hooks/agy-codegraph-remind.sh"),
        "#!/bin/sh\n",
    )
    .unwrap();

    // 1. `pano install --check` exits 1 when drift is detected and writes nothing.
    let chk1 = pano_bin()
        .args([
            "install",
            "--harness",
            "opencode,omp,pi",
            "--no-mcp",
            "--home",
            fake_home.to_str().unwrap(),
            "--check",
        ])
        .output()
        .unwrap();
    assert_eq!(chk1.status.code(), Some(1));
    assert!(!fake_home.join(".omp/agent/extensions/panograph.ts").exists());

    // 2. Apply with `--yes --force --replace-codegraph` across all harnesses.
    let apply = pano_bin()
        .args([
            "install",
            "--harness",
            "all",
            "--home",
            fake_home.to_str().unwrap(),
            "--replace-codegraph",
            "--yes",
            "--force",
        ])
        .output()
        .unwrap();
    assert!(
        apply.status.success(),
        "install failed: {}",
        String::from_utf8_lossy(&apply.stderr)
    );
    let claude_json = fs::read_to_string(fake_home.join(".claude.json")).unwrap();
    assert!(claude_json.contains("panograph") && !claude_json.contains("codegraph"));
    assert!(!fake_home.join(".omp/agent/extensions/codegraph-remind.ts").exists());
    assert!(!fake_home.join(".gemini/config/hooks/agy-codegraph-remind.sh").exists());
    assert!(fake_home.join(".omp/agent/extensions/panograph.ts").is_file());
    assert!(fake_home.join(".config/opencode/plugins/panograph.ts").is_file());
    assert!(fake_home.join(".pi/agent/extensions/panograph.ts").is_file());
    assert!(fake_home.join(".gemini/config/plugins/panograph/hooks.json").is_file());
    assert!(fake_home.join(".gemini/config/plugins/panograph/rules/AGENTS.md").is_file());
    assert!(fake_home.join(".gemini/config/plugins/panograph/skills/panograph/SKILL.md").is_file());
    assert!(fake_home.join(".codex/hooks.json").is_file());
    assert!(fake_home.join(".cursor/mcp.json").is_file());
    assert!(fake_home.join(".cursor/plugins/local/panograph/.cursor-plugin/plugin.json").is_file());
    assert!(fake_home.join(".cursor/plugins/local/panograph/rules/panograph.mdc").is_file());
    assert!(fake_home.join(".cursor/plugins/local/panograph/hooks/hooks.json").is_file());
    assert!(fake_home.join(".cursor/plugins/local/panograph/skills/panograph/SKILL.md").is_file());
    assert!(fake_home.join(".gemini/extensions/panograph/gemini-extension.json").is_file());
    assert!(fake_home.join(".gemini/extensions/panograph/rules/panograph.md").is_file());
    assert!(fake_home.join(".gemini/extensions/panograph/hooks/hooks.json").is_file());
    assert!(fake_home.join(".gemini/extensions/panograph/skills/panograph/SKILL.md").is_file());

    // 3. Re-running `--check` now exits 0 (zero drift).
    let chk2 = pano_bin()
        .args([
            "install",
            "--harness",
            "all",
            "--home",
            fake_home.to_str().unwrap(),
            "--check",
        ])
        .output()
        .unwrap();
    assert!(
        chk2.status.success(),
        "second --check still reported drift: {}",
        String::from_utf8_lossy(&chk2.stdout)
    );

    // 4. Verify `install.sh` checksum-verified local install via `PANO_BASE_URL=file://...`
    #[cfg(unix)]
    {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let install_sh = repo_root.join("install.sh");
        let arch = match (std::env::consts::OS, std::env::consts::ARCH) {
            ("macos", "aarch64") => Some("aarch64-apple-darwin"),
            ("macos", "x86_64") => Some("x86_64-apple-darwin"),
            ("linux", "x86_64") => Some("x86_64-unknown-linux-musl"),
            ("linux", "aarch64") => Some("aarch64-unknown-linux-musl"),
            _ => None,
        };
        if let Some(target) = arch {
            let mirror = tmp.path().join("mirror/v0.1.0");
            fs::create_dir_all(&mirror).unwrap();
            let stage = tmp.path().join("stage");
            fs::create_dir_all(&stage).unwrap();
            fs::write(stage.join("pano"), "#!/bin/sh\necho pano-stub\n").unwrap();
            let asset = format!("panograph-v0.1.0-{target}.tar.gz");
            let tar_st = Command::new("tar")
                .args(["-C", stage.to_str().unwrap(), "-czf", mirror.join(&asset).to_str().unwrap(), "pano"])
                .status()
                .unwrap();
            assert!(tar_st.success());

            let skill_asset = "panograph-skill-v0.1.0.tar.gz";
            let tar_sk = Command::new("tar")
                .args(["-C", repo_root.to_str().unwrap(), "-czf", mirror.join(skill_asset).to_str().unwrap(), "skills/panograph"])
                .status()
                .unwrap();
            assert!(tar_sk.success());

            let sha_cmd = if Command::new("shasum").arg("--version").output().is_ok() {
                Command::new("shasum")
                    .current_dir(&mirror)
                    .args(["-a", "256", &asset, skill_asset])
                    .output()
                    .unwrap()
            } else {
                Command::new("sha256sum")
                    .current_dir(&mirror)
                    .args([&asset, skill_asset])
                    .output()
                    .unwrap()
            };
            assert!(sha_cmd.status.success());
            fs::write(mirror.join("SHA256SUMS"), &sha_cmd.stdout).unwrap();

            let bin_out = tmp.path().join("installed_bin");
            let skill_out = tmp.path().join("installed_skills");
            let sh_out = Command::new("sh")
                .arg(&install_sh)
                .env(
                    "PANO_BASE_URL",
                    format!("file://{}", tmp.path().join("mirror").display()),
                )
                .args([
                    "--version",
                    "v0.1.0",
                    "--bin-dir",
                    bin_out.to_str().unwrap(),
                    "--skill",
                    skill_out.to_str().unwrap(),
                ])
                .output()
                .unwrap();
            assert!(
                sh_out.status.success(),
                "install.sh failed: {}\n{}",
                String::from_utf8_lossy(&sh_out.stdout),
                String::from_utf8_lossy(&sh_out.stderr)
            );
            assert!(bin_out.join("pano").is_file());
            assert!(skill_out.join("panograph/SKILL.md").is_file());
        }
    }
}

#[test]
fn committed_all_harness_plugin_manifests_are_valid_and_schema_conformant() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();

    // 1. Every committed JSON manifest parses cleanly.
    let json_files = [
        ".mcp.json",
        "gemini-extension.json",
        ".claude-plugin/plugin.json",
        ".claude-plugin/marketplace.json",
        ".cursor-plugin/plugin.json",
        ".cursor-plugin/marketplace.json",
        "hooks/hooks.json",
        "hooks/panograph/hooks.json",
        "plugins/agy-panograph/plugin.json",
        "plugins/agy-panograph/mcp_config.json",
        "plugins/agy-panograph/hooks.json",
        "plugins/codex-panograph/hooks.json",
        "plugins/omp-panograph/mcp.json",
        "plugins/opencode-panograph/opencode.json",
        "plugins/pi-panograph/mcp.json",
    ];
    for rel in json_files {
        let path = repo_root.join(rel);
        let raw = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("missing committed plugin file {rel}: {e}"));
        let val: Value = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("invalid JSON in {rel}: {e}"));
        assert!(val.is_object(), "{rel} must be a JSON object");
    }

    // 2. Codex TOML config parses cleanly with [mcp_servers.panograph].
    let codex_toml_raw = fs::read_to_string(repo_root.join("plugins/codex-panograph/config.toml"))
        .unwrap();
    let codex_toml: toml::Value = toml::from_str(&codex_toml_raw).unwrap();
    assert_eq!(
        codex_toml["mcp_servers"]["panograph"]["command"].as_str(),
        Some("pano")
    );

    // 3. Antigravity hooks.json MUST live directly at plugin root, never under hooks/.
    assert!(repo_root.join("plugins/agy-panograph/hooks.json").is_file());
    assert!(!repo_root.join("plugins/agy-panograph/hooks/hooks.json").exists());
    assert!(repo_root.join("plugins/agy-panograph/rules/AGENTS.md").is_file());

    // 4. Cursor plugin.json strictly obeys plugin.schema.json (additionalProperties: false).
    let cursor_plugin: Value = serde_json::from_str(
        &fs::read_to_string(repo_root.join(".cursor-plugin/plugin.json")).unwrap(),
    )
    .unwrap();
    let allowed_plugin_keys = [
        "name",
        "displayName",
        "description",
        "version",
        "minClientVersions",
        "author",
        "publisher",
        "homepage",
        "repository",
        "license",
        "logo",
        "keywords",
        "category",
        "tags",
        "commands",
        "agents",
        "skills",
        "rules",
        "hooks",
        "variables",
        "mcpServers",
    ];
    for k in cursor_plugin.as_object().unwrap().keys() {
        assert!(
            allowed_plugin_keys.contains(&k.as_str()),
            "disallowed key `{k}` in .cursor-plugin/plugin.json"
        );
    }
    if let Some(author) = cursor_plugin.get("author").and_then(Value::as_object) {
        assert!(author.contains_key("name"));
        for ak in author.keys() {
            assert!(
                matches!(ak.as_str(), "name" | "email"),
                "disallowed author key `{ak}` in .cursor-plugin/plugin.json"
            );
        }
    }
    for rel_key in ["skills", "rules", "hooks", "mcpServers"] {
        let rel_path = cursor_plugin[rel_key].as_str().unwrap();
        assert!(
            repo_root.join(rel_path).exists(),
            "cursor plugin declared `{rel_key}: {rel_path}` which does not exist"
        );
    }

    // 5. Cursor marketplace.json strictly obeys marketplace.schema.json (additionalProperties: false).
    let cursor_mkt: Value = serde_json::from_str(
        &fs::read_to_string(repo_root.join(".cursor-plugin/marketplace.json")).unwrap(),
    )
    .unwrap();
    for k in cursor_mkt.as_object().unwrap().keys() {
        assert!(
            matches!(k.as_str(), "name" | "owner" | "metadata" | "plugins"),
            "disallowed key `{k}` in .cursor-plugin/marketplace.json"
        );
    }
    if let Some(owner) = cursor_mkt.get("owner").and_then(Value::as_object) {
        assert!(owner.contains_key("name"));
        for ok in owner.keys() {
            assert!(
                matches!(ok.as_str(), "name" | "email"),
                "disallowed owner key `{ok}` in .cursor-plugin/marketplace.json"
            );
        }
    }

    // 6. Codex hooks.json omits `matcher` on UserPromptSubmit.
    let codex_hooks: Value = serde_json::from_str(
        &fs::read_to_string(repo_root.join("plugins/codex-panograph/hooks.json")).unwrap(),
    )
    .unwrap();
    for entry in codex_hooks["hooks"]["UserPromptSubmit"].as_array().unwrap() {
        assert!(
            entry.get("matcher").is_none(),
            "codex UserPromptSubmit must omit matcher"
        );
    }

    // 7. TypeScript extensions match harness-specific imports (zero @opencode-ai/plugin in opencode).
    let omp_ts = fs::read_to_string(repo_root.join("plugins/omp-panograph/panograph.ts")).unwrap();
    assert!(omp_ts.contains("@oh-my-pi/pi-coding-agent"));
    let pi_ts = fs::read_to_string(repo_root.join("plugins/pi-panograph/panograph.ts")).unwrap();
    assert!(pi_ts.contains("@earendil-works/pi-coding-agent"));
    let oc_ts =
        fs::read_to_string(repo_root.join("plugins/opencode-panograph/panograph.ts")).unwrap();
    assert!(!oc_ts.contains("@opencode-ai/plugin"));

    // 8. Bundled SKILL.md copies stay byte-identical to skills/panograph/SKILL.md.
    let canonical_skill = fs::read_to_string(repo_root.join("skills/panograph/SKILL.md")).unwrap();
    for copy_rel in [
        "plugins/agy-panograph/skills/panograph/SKILL.md",
        "plugins/codex-panograph/skills/panograph/SKILL.md",
    ] {
        let copy = fs::read_to_string(repo_root.join(copy_rel)).unwrap();
        assert_eq!(copy, canonical_skill, "{copy_rel} drifted from skills/panograph/SKILL.md");
    }

    // 9. `pano hook session-start` works for codex/cursor/gemini (JSON hookSpecificOutput).
    let hook_tmp = TempDir::new().unwrap();
    fs::create_dir_all(hook_tmp.path().join(".panograph")).unwrap();
    let repo_str = hook_tmp.path().to_str().unwrap();
    for harness in ["codex", "cursor", "gemini"] {
        let out = pano_bin()
            .args(["hook", "session-start", "--harness", harness])
            .env("PANO_TELEMETRY", "0")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write;
                let payload = serde_json::json!({"cwd": repo_str}).to_string();
                child.stdin.take().unwrap().write_all(payload.as_bytes())?;
                child.wait_with_output()
            })
            .unwrap();
        assert!(out.status.success());
        let parsed: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!("--harness {harness} session-start output not JSON: {e} ({})", String::from_utf8_lossy(&out.stdout))
        });
        assert_eq!(
            parsed["hookSpecificOutput"]["hookEventName"].as_str(),
            Some("SessionStart")
        );
    }
}

#[test]
fn cli_init_alias_session_start_four_states_and_legacy_status_warnings() {
    let tmp = TempDir::new().unwrap();
    let tel_dir = tmp.path().join("telemetry");

    // 1. `pano init` and `pano init -i` alias `pano index`.
    let init_repo = tmp.path().join("init-repo");
    fs::create_dir_all(init_repo.join("src")).unwrap();
    fs::write(init_repo.join("src/app.ts"), "export function greet() { return 1; }\n").unwrap();

    let out_init = pano_bin()
        .args(["-C", init_repo.to_str().unwrap(), "init", "-i", "--json"])
        .env("PANO_TELEMETRY", "0")
        .output()
        .unwrap();
    assert!(
        out_init.status.success(),
        "pano init -i failed: {}",
        String::from_utf8_lossy(&out_init.stderr)
    );
    assert!(init_repo.join(".panograph/panograph.db").is_file());

    // Helper to run `pano hook session-start` with isolated telemetry dir.
    let run_session_start = |dir: &Path| -> String {
        let mut child = pano_bin()
            .args(["hook", "session-start", "--harness", "claude"])
            .env("PANO_TELEMETRY_DIR", tel_dir.to_str().unwrap())
            .env("PANO_TELEMETRY", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            use std::io::Write;
            let payload = serde_json::json!({"cwd": dir.to_str().unwrap()}).to_string();
            child.stdin.take().unwrap().write_all(payload.as_bytes()).unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).to_string()
    };

    // 2. State 4 (non-repo plain folder): silent + ZERO telemetry disk writes.
    let plain_dir = tmp.path().join("plain-folder");
    fs::create_dir_all(&plain_dir).unwrap();
    let plain_out = run_session_start(&plain_dir);
    assert!(plain_out.trim().is_empty(), "non-repo must be silent: {plain_out}");
    assert!(
        !tel_dir.join("usage.jsonl").exists(),
        "non-repo session-start must perform zero telemetry disk writes"
    );

    // 3. State 3 (uninitialized code repo with Cargo.toml): NOTICE naming `pano init`.
    let uninit_repo = tmp.path().join("uninit-rust");
    fs::create_dir_all(&uninit_repo).unwrap();
    fs::write(uninit_repo.join("Cargo.toml"), "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n").unwrap();
    let uninit_out = run_session_start(&uninit_repo);
    assert!(
        uninit_out.contains("NOTICE:") && uninit_out.contains("pano init"),
        "expected NOTICE naming pano init, got: {uninit_out}"
    );

    // 4. State 2 (legacy .codegraph/ only): WARN naming read-only, no auto-sync, pano init/migrate.
    let legacy_repo = tmp.path().join("legacy-repo");
    fs::create_dir_all(legacy_repo.join("src")).unwrap();
    fs::write(legacy_repo.join("src/main.ts"), "export async function bootstrap() {}\n").unwrap();
    create_legacy_v18_db(&legacy_repo.join(".codegraph/codegraph.db"));
    let legacy_out = run_session_start(&legacy_repo);
    assert!(
        legacy_out.contains("WARN:")
            && legacy_out.contains("legacy .codegraph/")
            && legacy_out.contains("do NOT auto-sync")
            && legacy_out.contains("pano init"),
        "expected legacy WARN, got: {legacy_out}"
    );

    // 5. State 1 (.panograph/ indexed): terse pointer.
    let pano_out = run_session_start(&init_repo);
    assert!(
        pano_out.contains("Repo is indexed for Panograph (.panograph/)") && !pano_out.contains("WARN:"),
        "expected terse .panograph/ pointer, got: {pano_out}"
    );

    // 6. `pano status` text & JSON on legacy .codegraph/ emit explicit WARN.
    let st_txt = pano_bin()
        .args(["-C", legacy_repo.to_str().unwrap(), "status"])
        .env("PANO_TELEMETRY", "0")
        .output()
        .unwrap();
    assert!(st_txt.status.success());
    let st_txt_s = String::from_utf8_lossy(&st_txt.stdout);
    assert!(
        st_txt_s.contains("WARN: legacy .codegraph/ index is strictly read-only")
            && st_txt_s.contains("pano init"),
        "expected legacy status WARN, got:\n{st_txt_s}"
    );

    let st_json = pano_bin()
        .args(["-C", legacy_repo.to_str().unwrap(), "status", "--json"])
        .env("PANO_TELEMETRY", "0")
        .output()
        .unwrap();
    assert!(st_json.status.success());
    let st_env: Value = serde_json::from_slice(&st_json.stdout).unwrap();
    let warns = st_env["warnings"].as_array().unwrap();
    assert!(
        warns
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("legacy .codegraph/ index is strictly read-only")),
        "expected legacy warning in status JSON warnings: {warns:?}"
    );
}

#[test]
fn umbrella_polyrepo_cli_and_worktree_e2e() {
    let tmp = TempDir::new().unwrap();
    let base = fs::canonicalize(tmp.path()).unwrap();
    let umbrella = base.join("workspace");
    fs::create_dir_all(&umbrella).unwrap();
    fs::write(umbrella.join(".gitignore"), "ignored-repo/\n").unwrap();

    // 3 nested git repos (repo-a, repo-b, repo-c) + 1 gitignored nested repo.
    let repo_a = umbrella.join("repo-a");
    fs::create_dir_all(repo_a.join("src")).unwrap();
    fs::write(
        repo_a.join("package.json"),
        r#"{"name":"repo-a","dependencies":{"express":"^4.18.0"}}"#,
    )
    .unwrap();
    fs::write(
        repo_a.join("src/server.ts"),
        "import express from 'express';\nconst app = express();\nexport function handleSharedOrder() { return 'from-a'; }\napp.get('/api/umbrella-orders', (_req, res) => res.json(handleSharedOrder()));\n",
    )
    .unwrap();
    run_git(&repo_a, &["init", "-b", "main"]);
    run_git(&repo_a, &["add", "."]);
    run_git(&repo_a, &["commit", "-m", "init a"]);

    let repo_b = umbrella.join("repo-b");
    fs::create_dir_all(repo_b.join("src")).unwrap();
    fs::write(repo_b.join("package.json"), r#"{"name":"repo-b"}"#).unwrap();
    fs::write(
        repo_b.join("src/client.ts"),
        "export function handleSharedOrder() { return 'from-b'; }\nexport async function fetchUmbrellaOrders() { return fetch('/api/umbrella-orders'); }\n",
    )
    .unwrap();
    run_git(&repo_b, &["init", "-b", "main"]);
    run_git(&repo_b, &["add", "."]);
    run_git(&repo_b, &["commit", "-m", "init b"]);

    let repo_c = umbrella.join("repo-c");
    fs::create_dir_all(repo_c.join("src")).unwrap();
    fs::write(repo_c.join("package.json"), r#"{"name":"repo-c"}"#).unwrap();
    fs::write(
        repo_c.join("src/worker.ts"),
        "export function runWorkerTask() { return 'worker-c'; }\n",
    )
    .unwrap();
    run_git(&repo_c, &["init", "-b", "main"]);
    run_git(&repo_c, &["add", "."]);
    run_git(&repo_c, &["commit", "-m", "init c"]);

    let ignored = umbrella.join("ignored-repo");
    fs::create_dir_all(ignored.join("src")).unwrap();
    fs::write(
        ignored.join("src/secret.ts"),
        "export function hiddenIgnoredSecret() { return 0; }\n",
    )
    .unwrap();
    run_git(&ignored, &["init", "-b", "main"]);
    run_git(&ignored, &["add", "."]);
    run_git(&ignored, &["commit", "-m", "init ignored"]);

    // 1 nested linked worktree (must be pruned by umbrella index) + 1 external linked worktree.
    let nested_wt = repo_a.join(".claude/worktrees/wt1");
    fs::create_dir_all(nested_wt.parent().unwrap()).unwrap();
    run_git(&repo_a, &["worktree", "add", "-b", "wt1", nested_wt.to_str().unwrap()]);
    let ext_wt = base.join("wt-ext-a");
    run_git(&repo_a, &["worktree", "add", "-b", "ext-a", ext_wt.to_str().unwrap()]);

    // 1. Zero-config `pano init` inside umbrella root.
    let init_out = pano_bin()
        .args(["-C", umbrella.to_str().unwrap(), "init", "-i"])
        .env("PANO_TELEMETRY", "0")
        .env("XDG_CONFIG_HOME", base.join("xdg"))
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "pano init failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&init_out.stdout),
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_stdout = String::from_utf8_lossy(&init_out.stdout);
    let init_stderr = String::from_utf8_lossy(&init_out.stderr);
    let init_combined = format!("{init_stdout}\n{init_stderr}");
    assert!(
        init_combined.contains("nested_repos=3") && init_combined.contains("pruned_worktrees=1"),
        "expected nested_repos=3 pruned_worktrees=1, got:\n{init_combined}"
    );
    assert!(
        init_combined.contains("ignored-repo"),
        "expected ignored nested repo hint, got:\n{init_combined}"
    );

    // Ignored repo and nested worktree files must be absent.
    let ign_find = pano_bin()
        .args(["-C", umbrella.to_str().unwrap(), "find", "hiddenIgnoredSecret", "--json"])
        .env("PANO_TELEMETRY", "0")
        .output()
        .unwrap();
    assert!(ign_find.status.success());
    let ign_json: Value = serde_json::from_slice(&ign_find.stdout).unwrap();
    assert!(
        ign_json["data"]["result"]["matches"].as_array().unwrap().is_empty(),
        "ignored-repo symbol must not be indexed: {ign_json}"
    );

    // 2. From child `-C <umbrella>/repo-a`: default queries ALL repos with 1.30x caller boost
    // and umbrella header tag.
    let child_find_txt = pano_bin()
        .args(["-C", repo_a.to_str().unwrap(), "find", "handleSharedOrder"])
        .env("PANO_TELEMETRY", "0")
        .output()
        .unwrap();
    assert!(child_find_txt.status.success());
    let child_txt = String::from_utf8_lossy(&child_find_txt.stdout);
    assert!(
        child_txt.contains("[umbrella: 3 repos · cwd: repo:repo-a]"),
        "expected umbrella cwd header tag, got:\n{child_txt}"
    );

    let child_find_json = pano_bin()
        .args(["-C", repo_a.to_str().unwrap(), "find", "handleSharedOrder", "--json"])
        .env("PANO_TELEMETRY", "0")
        .output()
        .unwrap();
    assert!(child_find_json.status.success());
    let cfj: Value = serde_json::from_slice(&child_find_json.stdout).unwrap();
    let matches = cfj["data"]["result"]["matches"].as_array().unwrap();
    let paths: Vec<&str> = matches
        .iter()
        .filter_map(|m| m["detail"]["file_path"].as_str())
        .collect();
    assert!(
        paths.iter().any(|p| p.starts_with("repo-a/"))
            && paths.iter().any(|p| p.starts_with("repo-b/")),
        "default query must return matches across all repos: {paths:?}"
    );
    assert!(
        paths[0].starts_with("repo-a/"),
        "caller-location boost must rank repo-a first from repo-a cwd: {paths:?}"
    );

    // Same behavior when running with real OS cwd inside `repo-a`.
    let cwd_find_json = pano_bin()
        .current_dir(&repo_a)
        .args(["find", "--in-repo", ".", "handleSharedOrder", "--json"])
        .env("PANO_TELEMETRY", "0")
        .output()
        .unwrap();
    assert!(cwd_find_json.status.success());
    let narrow_a: Value = serde_json::from_slice(&cwd_find_json.stdout).unwrap();
    let narrow_a_paths: Vec<&str> = narrow_a["data"]["result"]["matches"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["detail"]["file_path"].as_str())
        .collect();
    assert!(!narrow_a_paths.is_empty() && narrow_a_paths.iter().all(|p| p.starts_with("repo-a/")));

    // `--in-repo repo-b` and `repo:.` and `--all-repos`.
    let only_b = pano_bin()
        .args(["-C", repo_a.to_str().unwrap(), "find", "--in-repo", "repo-b", "handleSharedOrder", "--json"])
        .env("PANO_TELEMETRY", "0")
        .output()
        .unwrap();
    let only_b_j: Value = serde_json::from_slice(&only_b.stdout).unwrap();
    let only_b_paths: Vec<&str> = only_b_j["data"]["result"]["matches"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["detail"]["file_path"].as_str())
        .collect();
    assert!(!only_b_paths.is_empty() && only_b_paths.iter().all(|p| p.starts_with("repo-b/")));

    let all_out = pano_bin()
        .args(["-C", repo_a.to_str().unwrap(), "find", "--all-repos", "runWorkerTask", "--json"])
        .env("PANO_TELEMETRY", "0")
        .output()
        .unwrap();
    let all_j: Value = serde_json::from_slice(&all_out.stdout).unwrap();
    assert!(
        all_j["data"]["result"]["matches"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["detail"]["file_path"].as_str().unwrap_or("").starts_with("repo-c/"))
    );

    // Child-relative `--lines` read.
    let read_rel = pano_bin()
        .args(["-C", repo_a.to_str().unwrap(), "find", "src/server.ts", "--lines", "1..4"])
        .env("PANO_TELEMETRY", "0")
        .output()
        .unwrap();
    assert!(read_rel.status.success());
    let read_s = String::from_utf8_lossy(&read_rel.stdout);
    assert!(
        read_s.contains("READ: repo-a/src/server.ts:1-4") && read_s.contains("handleSharedOrder"),
        "expected child-relative line read, got:\n{read_s}"
    );

    // Cross-repo contracts filtered by `--in-repo repo-a` preserve `[Matched]`.
    let contracts_out = pano_bin()
        .args(["-C", umbrella.to_str().unwrap(), "--in-repo", "repo-a", "check", "--contracts"])
        .env("PANO_TELEMETRY", "0")
        .output()
        .unwrap();
    assert!(contracts_out.status.success());
    let cs = String::from_utf8_lossy(&contracts_out.stdout);
    assert!(
        cs.contains("/api/umbrella-orders") && cs.contains("Matched"),
        "expected cross-repo [Matched] contract scoped to repo-a, got:\n{cs}"
    );

    // SessionStart hook names umbrella + active repo.
    let mut hook = pano_bin()
        .args(["hook", "session-start", "--harness", "claude"])
        .env("PANO_TELEMETRY", "0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        hook.stdin
            .take()
            .unwrap()
            .write_all(serde_json::json!({"cwd": repo_a.to_str().unwrap()}).to_string().as_bytes())
            .unwrap();
    }
    let hook_out = hook.wait_with_output().unwrap();
    let hook_s = String::from_utf8_lossy(&hook_out.stdout);
    assert!(
        hook_s.contains("cwd: repo:repo-a") && hook_s.contains("repo:."),
        "expected umbrella hook hint, got: {hook_s}"
    );

    // External linked worktree auto-syncs prefix-mapped overlay and reads sibling repo files!
    fs::write(
        ext_wt.join("src/server.ts"),
        "import express from 'express';\nconst app = express();\nexport function extWorktreeAddedSymbol() { return 'wt-ok'; }\nexport function handleSharedOrder() { return 'from-wt'; }\napp.get('/api/umbrella-orders', (_req, res) => res.json(handleSharedOrder()));\n",
    )
    .unwrap();
    let wt_find = pano_bin()
        .args(["-C", ext_wt.to_str().unwrap(), "find", "extWorktreeAddedSymbol", "--json"])
        .env("PANO_TELEMETRY", "0")
        .env("XDG_CONFIG_HOME", base.join("xdg"))
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(
        wt_find.status.success(),
        "external worktree find failed:\n{}",
        String::from_utf8_lossy(&wt_find.stderr)
    );
    let wt_j: Value = serde_json::from_slice(&wt_find.stdout).unwrap();
    assert!(
        wt_j["data"]["result"]["matches"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["detail"]["name"] == "extWorktreeAddedSymbol"),
        "expected updated worktree symbol: {wt_j}"
    );

    let wt_sib = pano_bin()
        .args(["-C", ext_wt.to_str().unwrap(), "find", "repo-b/src/client.ts", "--lines", "1..2"])
        .env("PANO_TELEMETRY", "0")
        .env("XDG_CONFIG_HOME", base.join("xdg"))
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(wt_sib.status.success());
    let wt_sib_s = String::from_utf8_lossy(&wt_sib.stdout);
    assert!(
        wt_sib_s.contains("from-b"),
        "external worktree must read sibling repo-b file via DualRootMapper:\n{wt_sib_s}"
    );
}

#[test]
fn cli_formal_specs_shell_toml_modes_and_local_config_e2e() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join("formal")).unwrap();
    fs::create_dir_all(root.join("proofs")).unwrap();
    fs::create_dir_all(root.join("scripts")).unwrap();

    fs::write(
        root.join("formal/Lock.tla"),
        "---- MODULE Lock ----\nVARIABLE held\nAcquire == held' = TRUE\n====\n",
    )
    .unwrap();
    fs::write(
        root.join("formal/model.spock"),
        "struct S { x: Int }\nimpl S {\n  fn safe(self) -> Bool { true }\n}\nmodel demo_model { init = S::safe; }\n",
    )
    .unwrap();
    fs::write(
        root.join("proofs/Main.lean"),
        "def doubleIt (n : Nat) : Nat := n + n\n",
    )
    .unwrap();
    fs::write(
        root.join("scripts/build.sh"),
        "export SECRET_KEY=\"top_secret_cli_val\"\ncompile_step() {\n  echo hi\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("mise.toml"),
        "[tasks]\ncheck_all = \"echo ok\"\n[env]\nAPI_TOKEN = \"mise_cli_secret_val\"\n",
    )
    .unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"cli-demo\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();

    // 1. Default init indexes all 5 new formats including both TOMLs.
    let init_all = pano_bin()
        .args(["-C", root.to_str().unwrap(), "init"])
        .env("PANO_TELEMETRY", "0")
        .env("XDG_CONFIG_HOME", root.join("xdg"))
        .output()
        .unwrap();
    assert!(
        init_all.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_all.stderr)
    );

    for sym in ["Acquire", "demo_model", "doubleIt", "compile_step", "check_all"] {
        let out = pano_bin()
            .args(["-C", root.to_str().unwrap(), "find", sym, "--json"])
            .env("PANO_TELEMETRY", "0")
            .env("XDG_CONFIG_HOME", root.join("xdg"))
            .output()
            .unwrap();
        assert!(out.status.success(), "find {sym} failed");
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(
            !v["data"]["result"]["matches"].as_array().unwrap().is_empty(),
            "expected symbol {sym} in index: {v}"
        );
    }

    // Secrets from shell and mise.toml must never be persisted into the index DB or graph.cg.
    // (Note: `pano find` renders source lines directly from disk; verify storage + contracts.)
    let db_bytes = fs::read(root.join(".panograph/panograph.db")).unwrap();
    assert!(
        !db_bytes
            .windows(b"top_secret_cli_val".len())
            .any(|w| w == b"top_secret_cli_val"),
        "shell secret leaked into panograph.db"
    );
    assert!(
        !db_bytes
            .windows(b"mise_cli_secret_val".len())
            .any(|w| w == b"mise_cli_secret_val"),
        "mise.toml secret leaked into panograph.db"
    );
    let env_out = pano_bin()
        .args(["-C", root.to_str().unwrap(), "check", "--contracts", "env"])
        .env("PANO_TELEMETRY", "0")
        .env("XDG_CONFIG_HOME", root.join("xdg"))
        .output()
        .unwrap();
    let env_s = String::from_utf8_lossy(&env_out.stdout);
    assert!(!env_s.contains("top_secret_cli_val"));
    assert!(!env_s.contains("mise_cli_secret_val"));

    // 2. `.panograph/config.local.toml` sets `toml = "mise_only"` and shows up in `pano config show`.
    fs::write(
        root.join(".panograph/config.local.toml"),
        "schema_version = 1\n[index]\ntoml = \"mise_only\"\n",
    )
    .unwrap();
    let cfg_out = pano_bin()
        .args(["-C", root.to_str().unwrap(), "config", "show"])
        .env("PANO_TELEMETRY", "0")
        .env("XDG_CONFIG_HOME", root.join("xdg"))
        .output()
        .unwrap();
    assert!(cfg_out.status.success());
    let cfg_s = String::from_utf8_lossy(&cfg_out.stdout);
    assert!(
        cfg_s.contains("config.local.toml") && cfg_s.contains("toml = \"mise_only\""),
        "unexpected config show output:\n{cfg_s}"
    );

    let map_mise = pano_bin()
        .args(["-C", root.to_str().unwrap(), "map", "--json"])
        .env("PANO_TELEMETRY", "0")
        .env("XDG_CONFIG_HOME", root.join("xdg"))
        .output()
        .unwrap();
    assert!(map_mise.status.success());
    let mv: Value = serde_json::from_slice(&map_mise.stdout).unwrap();
    let files: Vec<&str> = mv["data"]["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["path"].as_str())
        .collect();
    assert!(files.contains(&"mise.toml"), "expected mise.toml in {files:?}");
    assert!(!files.contains(&"Cargo.toml"), "Cargo.toml must be excluded under mise_only: {files:?}");

    // 3. `--toml off` overrides local config and drops `mise.toml`.
    let map_off = pano_bin()
        .args(["-C", root.to_str().unwrap(), "--toml", "off", "map", "--json"])
        .env("PANO_TELEMETRY", "0")
        .env("XDG_CONFIG_HOME", root.join("xdg"))
        .output()
        .unwrap();
    assert!(map_off.status.success());
    let mov: Value = serde_json::from_slice(&map_off.stdout).unwrap();
    let off_files: Vec<&str> = mov["data"]["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["path"].as_str())
        .collect();
    assert!(!off_files.contains(&"mise.toml"), "mise.toml must be excluded under --toml off: {off_files:?}");
    assert!(!off_files.contains(&"Cargo.toml"));
}
