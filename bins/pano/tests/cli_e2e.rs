use std::fs;
use std::path::Path;
use std::process::Command;

use rusqlite::Connection;
use serde_json::Value;
use tempfile::TempDir;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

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
    assert!(plain_stdout.contains("db_schema=1"));
    assert!(plain_stdout.contains("cg_format=1"));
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
    assert_eq!(env["data"]["db_schema_ver"], 1);
    assert_eq!(env["data"]["cg_format_ver"], 1);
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
fn cli_help_grammar_and_phase_stubs_return_exit_code_2() {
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

    for (cmd, phase) in [
        ("find", "Phase 1"),
        ("blast", "Phase 1"),
        ("map", "Phase 1"),
        ("viz", "Phase 1"),
        ("tui", "Phase 1"),
        ("setup", "Phase 1"),
        ("mcp", "Phase 2"),
        ("daemon", "Phase 2"),
        ("publish", "Phase 2"),
    ] {
        let out = pano_bin().args([cmd, "--example-arg"]).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "`pano {cmd}` should exit with code 2"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(phase),
            "`pano {cmd}` stderr should mention {phase}, got: {stderr}"
        );
    }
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
fn cli_check_self_test_verifies_all_31_grammars_and_graph_cg_roundtrip() {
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
    assert_eq!(env["data"]["grammars_passed"], 31);
    assert_eq!(env["data"]["grammars_total"], 31);
    assert_eq!(env["data"]["cfml_tags_ok"], true);
    assert_eq!(env["data"]["graph_cg_roundtrip_ok"], true);
    assert!(env["data"]["graph_cg_bytes"].as_u64().unwrap() > 0);

    let grammars = env["data"]["grammars"].as_array().unwrap();
    assert_eq!(grammars.len(), 31);
    for required in [
        "ruby",
        "swift",
        "php",
        "cobol",
        "cfscript",
        "cfquery",
        "typescript",
        "rust",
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
    assert!(stdout.contains("self_test: PASS (31/31 grammars"));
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
