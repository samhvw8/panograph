//! What the index directory looks like from outside, and how often a worktree overlay is rebuilt.

mod common;

use std::fs;
use std::path::Path;
use std::process::Command;

use common::{caller_names, index, test_config, write_file};
use pano_resolve::{
    IndexOptions, SyncOptions, index_project, open_stacked_graph, sync_project,
    sync_worktree_overlay,
};
use tempfile::TempDir;

fn git(root: &Path, args: &[&str]) -> String {
    let out = Command::new("git").arg("-C").arg(root).args(args).output().expect("run git");
    assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).expect("utf-8")
}

fn committed_repo(root: &Path) {
    write_file(root, "a.ts", "export function one() { return 1; }\n");
    write_file(root, "b.ts", "import { one } from './a';\nexport function two() { return one(); }\n");
    write_file(root, "c.ts", "export function three() { return 3; }\n");
    git(root, &["init", "-q"]);
    git(root, &["config", "user.email", "test@panograph.dev"]);
    git(root, &["config", "user.name", "Panograph Test"]);
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "initial"]);
}

const IGNORE_FILE: &str = "*\n!.gitignore\n!config.toml\n!frameworks/\n!frameworks/**\n";

#[test]
fn git_sees_the_shared_config_but_no_index_file() {
    let dir = TempDir::new().expect("tempdir");
    let (main, wt) = (dir.path().join("main"), dir.path().join("wt"));
    committed_repo(&main);
    index(&main);
    let untracked = |root: &Path| git(root, &["status", "--porcelain", "--untracked-files=all"]);
    assert_eq!(untracked(&main), "?? .panograph/.gitignore\n");

    // An index from before the ignore file existed gets one with its next sync.
    let ignore = main.join(".panograph/.gitignore");
    fs::remove_file(&ignore).expect("remove");
    sync_project(&main, &test_config(), &SyncOptions::default()).expect("sync");
    assert_eq!(fs::read_to_string(&ignore).expect("read"), IGNORE_FILE);

    // With the ignore file committed, only what a team shares shows up.
    git(&main, &["add", "-A"]);
    git(&main, &["commit", "-q", "-m", "ignore file"]);
    assert_eq!(untracked(&main), "");
    write_file(&main, ".panograph/config.toml", "schema_version = 1\n");
    let pack = "schema_version = 1\nid = \"mine\"\nname = \"Mine\"\nlanguages = [\"typescript\"]\n";
    write_file(&main, ".panograph/frameworks/mine.toml", pack);
    assert_eq!(
        untracked(&main),
        "?? .panograph/config.toml\n?? .panograph/frameworks/mine.toml\n"
    );
    git(&main, &["add", "-A"]);
    git(&main, &["commit", "-q", "-m", "shared config"]);

    // The file belongs to the user once it exists.
    fs::write(&ignore, "*\n!frameworks/\n").expect("write");
    index(&main);
    assert_eq!(fs::read_to_string(&ignore).expect("read"), "*\n!frameworks/\n");

    git(&main, &["worktree", "add", "-q", "-b", "side", wt.to_str().expect("utf-8 path")]);
    sync_worktree_overlay(&wt, &main, &test_config()).expect("overlay");
    assert_eq!(git(&wt, &["status", "--porcelain"]), "");
}

#[test]
fn a_worktree_sync_without_new_changes_does_not_build_the_overlay_again() {
    let dir = TempDir::new().expect("tempdir");
    let (main, wt) = (dir.path().join("main"), dir.path().join("wt"));
    committed_repo(&main);
    index_project(&main, &test_config(), &IndexOptions::default()).expect("index");
    git(&main, &["worktree", "add", "-q", "-b", "side", wt.to_str().expect("utf-8 path")]);
    let sync = || sync_worktree_overlay(&wt, &main, &test_config()).expect("overlay");

    write_file(&wt, "c.ts", "import { one } from './a';\nexport function three() { return one(); }\n");
    let first = sync();
    assert_eq!(first.changed_files, 1);

    let again = sync();
    assert_eq!((again.changed_files, again.deleted_files), (0, 0));
    assert_eq!(again.overlay_seq, first.overlay_seq, "the overlay was not written again");
    assert_eq!(again.overlay_nodes, first.overlay_nodes);
    let callers = || caller_names(&open_stacked_graph(&wt).expect("graph"), "one");
    assert!(callers().contains("three"));

    // One edit.
    write_file(&wt, "c.ts", "export function three() { return 33; }\n");
    let edited = sync();
    assert_eq!(edited.changed_files, 1);
    assert!(edited.overlay_seq > again.overlay_seq);
    assert!(!callers().contains("three"));

    // One deletion.
    fs::remove_file(wt.join("b.ts")).expect("remove");
    let deleted = sync();
    assert_eq!(deleted.deleted_files, 1);
    assert!(callers().is_empty());
    assert_eq!(sync().overlay_seq, deleted.overlay_seq);

    // A new index of the main checkout has new node ids.
    index_project(&main, &test_config(), &IndexOptions::default()).expect("index");
    let rebased = sync();
    assert_eq!((rebased.changed_files, rebased.deleted_files), (1, 1));

    // A manifest is not an indexed file, but it decides which packages can use each other.
    write_file(&wt, "package.json", "{\"name\": \"app\"}");
    assert_eq!(sync().changed_files, 1);
    assert_eq!(sync().changed_files, 0);

    // A damaged overlay or state file means a rebuild, not an error.
    fs::write(wt.join(".panograph/overlay.state"), "{").expect("write");
    assert_eq!(sync().changed_files, 1);
    fs::remove_file(wt.join(".panograph/overlay.cg")).expect("remove");
    assert_eq!(sync().changed_files, 1);
}
