//! A route prefix, a prefix constant and a client base URL can live in another file than the route
//! or the call they apply to. A sync must end in the same routes, contracts and links as a fresh
//! index, whichever of these files changed.

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use common::{index, test_config, write_file};
use pano_core::{EdgeKind, NodeKind};
use pano_resolve::{
    IndexOptions, SyncMode, SyncOptions, SyncReport, index_project, open_stacked_graph,
    sync_project, sync_worktree_overlay,
};
use pano_storage::StackedGraph;
use proptest::prelude::*;
use tempfile::TempDir;

type Files = &'static [(&'static str, &'static str)];

fn sync(root: &Path) -> SyncReport {
    sync_project(root, &test_config(), &SyncOptions::default()).expect("sync")
}

fn rows(root: &Path, label: &str, sql: &str) -> Vec<String> {
    let db = rusqlite::Connection::open(root.join(".panograph/panograph.db")).expect("db");
    let mut stmt = db.prepare(sql).expect("sql");
    let columns = stmt.column_count();
    stmt.query_map([], |r| {
        let values: Vec<String> = (0..columns)
            .map(|i| r.get::<_, rusqlite::types::Value>(i).map(|v| format!("{v:?}")))
            .collect::<Result<_, _>>()?;
        Ok(format!("{label} {}", values.join(" | ")))
    })
    .expect("query")
    .collect::<Result<_, _>>()
    .expect("rows")
}

/// Live edges and nodes of the graph files that queries read.
fn graph_state(graph: &StackedGraph) -> BTreeSet<String> {
    let name = |nid| graph.get_node(nid).map(|n| format!("{}#{nid:?}", n.qualified_name));
    let mut out = BTreeSet::new();
    for nid in graph.all_live_node_ids() {
        let node = graph.get_node(nid).expect("live node");
        out.insert(format!("graph node {:?} {}#{nid:?} L{}", node.kind, node.qualified_name, node.start_line));
        for e in graph.forward_neighbors(nid) {
            if let Some(dst) = name(e.peer) {
                out.insert(format!(
                    "graph edge {}#{nid:?} -{:?}@{} {:?}-> {dst}",
                    node.qualified_name, e.kind, e.callsite_line, e.flags
                ));
            }
        }
    }
    out
}

/// Everything that the index says about the tree: graph files and database.
fn state(root: &Path) -> BTreeSet<String> {
    let mut out = graph_state(&open_stacked_graph(root).expect("graph"));
    out.extend(rows(
        root,
        "contract",
        "SELECT f.path, c.contract_type, c.key, c.role, c.line, c.nid, c.source_tag, c.meta_json
         FROM contracts c JOIN files f ON f.file_id = c.file_id",
    ));
    out.extend(rows(
        root,
        "node",
        "SELECT f.path, n.nid, n.kind, n.qualified_name, n.start_line
         FROM nodes n JOIN files f ON f.file_id = n.file_id",
    ));
    out.extend(rows(root, "file", "SELECT path, node_count FROM files"));
    out.extend(rows(
        root,
        "link",
        "SELECT s.qualified_name, d.qualified_name, e.kind, e.callsite_line, m.metadata_json
         FROM edges e JOIN nodes s ON s.nid = e.src JOIN nodes d ON d.nid = e.dst
         JOIN edge_meta m ON m.meta_id = e.meta_id",
    ));
    out
}

fn assert_like_fresh_index(root: &Path, what: &str) {
    let got = state(root);
    let fresh = TempDir::new().expect("tempdir");
    copy_tree(root, fresh.path());
    index(fresh.path());
    let want = state(fresh.path());
    let missing: Vec<_> = want.difference(&got).collect();
    let stale: Vec<_> = got.difference(&want).collect();
    assert!(
        missing.is_empty() && stale.is_empty(),
        "{what}\nmissing: {missing:#?}\nstale: {stale:#?}"
    );
}

fn copy_tree(from: &Path, to: &Path) {
    for entry in fs::read_dir(from).expect("read dir") {
        let entry = entry.expect("entry");
        let name = entry.file_name();
        if name == ".panograph" || name == ".git" {
            continue;
        }
        let target = to.join(&name);
        if entry.file_type().expect("file type").is_dir() {
            fs::create_dir_all(&target).expect("create dir");
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).expect("copy");
        }
    }
}

/// Names of the live route nodes.
fn routes(graph: &StackedGraph) -> BTreeSet<String> {
    graph
        .all_live_node_ids()
        .iter()
        .filter_map(|&nid| graph.get_node(nid))
        .filter(|n| n.kind == NodeKind::Route)
        .map(|n| n.name)
        .collect()
}

/// Paths of the HTTP producers in the database.
fn contracts(root: &Path) -> BTreeSet<String> {
    let db = rusqlite::Connection::open(root.join(".panograph/panograph.db")).expect("db");
    let mut stmt = db
        .prepare("SELECT key FROM contracts WHERE contract_type = 0 AND role = 0")
        .expect("sql");
    stmt.query_map([], |r| r.get::<_, String>(0))
        .expect("query")
        .map(|key| key.expect("row").replace("http::", "").replace("::", " "))
        .collect()
}

/// "caller -> callee" for every live call edge.
fn calls(graph: &StackedGraph) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for nid in graph.all_live_node_ids() {
        let src = graph.get_node(nid).expect("live node").name;
        for e in graph.forward_neighbors(nid) {
            if e.kind == EdgeKind::Calls
                && let Some(dst) = graph.get_node(e.peer)
            {
                out.insert(format!("{src} -> {}", dst.name));
            }
        }
    }
    out
}

struct Framework {
    name: &'static str,
    files: Files,
    handler: &'static str,
    client: &'static str,
    /// The file that states the prefix, with the text to replace and its replacement.
    prefix: (&'static str, &'static str, &'static str),
    routes: (&'static str, &'static str),
    /// True when the contract, not extraction, creates the route node.
    has_route_node: bool,
    /// Client text to replace, so that the client follows the new prefix.
    client_edit: (&'static str, &'static str),
    link: &'static str,
}

const FASTAPI: Files = &[
    ("server/__init__.py", ""),
    ("server/main.py", "from fastapi import FastAPI\nfrom .ship import router\napp = FastAPI()\napp.include_router(router, prefix=\"/api/shipments\")\n"),
    ("server/ship.py", "from fastapi import APIRouter\nrouter = APIRouter()\n\n@router.post(\"\")\ndef create_shipment():\n    return 1\n"),
    ("web/api.ts", "export async function createShipment() {\n  return fetch(\"/api/shipments\", { method: \"POST\" });\n}\n"),
];

const FASTAPI_CONSTANT: Files = &[
    ("server/__init__.py", ""),
    ("server/config.py", "API_PREFIX = \"/api/shipments\"\n"),
    ("server/main.py", "from fastapi import FastAPI\nfrom .config import API_PREFIX\nfrom .ship import router\napp = FastAPI()\napp.include_router(router, prefix=API_PREFIX)\n"),
    ("server/ship.py", "from fastapi import APIRouter\nrouter = APIRouter()\n\n@router.post(\"\")\ndef create_shipment():\n    return 1\n"),
    ("web/api.ts", "export async function createShipment() {\n  return fetch(\"/api/shipments\", { method: \"POST\" });\n}\n"),
];

/// The router reaches the application through a module that only passes it on.
const FASTAPI_RE_EXPORT: Files = &[
    ("server/__init__.py", ""),
    ("server/main.py", "from fastapi import FastAPI\nfrom .routes import router\napp = FastAPI()\napp.include_router(router, prefix=\"/api/shipments\")\n"),
    ("server/routes.py", "from .ship import router\n"),
    ("server/ship.py", "from fastapi import APIRouter\nrouter = APIRouter()\n\n@router.post(\"\")\ndef create_shipment():\n    return 1\n"),
    ("web/api.ts", "export async function createShipment() {\n  return fetch(\"/api/shipments\", { method: \"POST\" });\n}\n"),
];

const FLASK: Files = &[
    ("shop/__init__.py", ""),
    ("shop/app.py", "from flask import Flask\nfrom shop.orders import bp\napp = Flask(__name__)\napp.register_blueprint(bp, url_prefix=\"/api/orders\")\n"),
    ("shop/orders.py", "from flask import Blueprint\nbp = Blueprint(\"orders\", __name__)\n\n@bp.route(\"/new\", methods=[\"POST\"])\ndef create_order():\n    return 1\n"),
    ("web/api.ts", "export function saveOrder() {\n  return fetch(\"/api/orders/new\", { method: \"POST\" });\n}\n"),
];

const EXPRESS: Files = &[
    ("package.json", "{\"dependencies\":{\"express\":\"4\",\"axios\":\"1\"}}\n"),
    ("server/app.ts", "import express from 'express';\nimport { usersRouter } from './users';\nconst app = express();\napp.use('/api/users', usersRouter);\n"),
    ("server/users.ts", "import { Router } from 'express';\nexport const usersRouter = Router();\nexport function listUsers() {}\nusersRouter.get('/all', listUsers);\n"),
    ("web/http.ts", "import axios from 'axios';\nexport const http = axios.create({ baseURL: '/api' });\n"),
    ("web/users.ts", "import { http } from './http';\nexport function loadUsers() {\n  return http.get('/users/all');\n}\n"),
];

const DJANGO: Files = &[
    ("requirements.txt", "django\n"),
    ("site/__init__.py", ""),
    ("site/urls.py", "from django.urls import include, path\n\nurlpatterns = [\n    path(\"api/\", include(\"billing.urls\")),\n]\n"),
    ("billing/__init__.py", ""),
    ("billing/views.py", "def list_bills(request):\n    return 1\n"),
    ("billing/urls.py", "from django.urls import path\nfrom .views import list_bills\n\nurlpatterns = [\n    path(\"bills/\", list_bills),\n]\n"),
    ("web/bills.ts", "export function loadBills() {\n  return fetch(\"/api/bills/\");\n}\n"),
];

const FRAMEWORKS: &[Framework] = &[
    Framework {
        name: "fastapi",
        files: FASTAPI,
        handler: "server/ship.py",
        client: "web/api.ts",
        prefix: ("server/main.py", "/api/shipments", "/api/v2/shipments"),
        routes: ("POST /api/shipments", "POST /api/v2/shipments"),
        has_route_node: false,
        client_edit: ("/api/shipments", "/api/v2/shipments"),
        link: "createShipment -> create_shipment",
    },
    Framework {
        name: "fastapi, imported constant",
        files: FASTAPI_CONSTANT,
        handler: "server/ship.py",
        client: "web/api.ts",
        prefix: ("server/config.py", "/api/shipments", "/api/v3/shipments"),
        routes: ("POST /api/shipments", "POST /api/v3/shipments"),
        has_route_node: false,
        client_edit: ("/api/shipments", "/api/v3/shipments"),
        link: "createShipment -> create_shipment",
    },
    Framework {
        name: "fastapi, router passed on by a module",
        files: FASTAPI_RE_EXPORT,
        handler: "server/ship.py",
        client: "web/api.ts",
        prefix: ("server/main.py", "/api/shipments", "/api/v2/shipments"),
        routes: ("POST /api/shipments", "POST /api/v2/shipments"),
        has_route_node: false,
        client_edit: ("/api/shipments", "/api/v2/shipments"),
        link: "createShipment -> create_shipment",
    },
    Framework {
        name: "flask",
        files: FLASK,
        handler: "shop/orders.py",
        client: "web/api.ts",
        prefix: ("shop/app.py", "/api/orders", "/api/v2/orders"),
        routes: ("POST /api/orders/new", "POST /api/v2/orders/new"),
        has_route_node: false,
        client_edit: ("/api/orders", "/api/v2/orders"),
        link: "saveOrder -> create_order",
    },
    Framework {
        name: "express",
        files: EXPRESS,
        handler: "server/users.ts",
        client: "web/users.ts",
        prefix: ("server/app.ts", "/api/users", "/api/v2/users"),
        routes: ("GET /api/users/all", "GET /api/v2/users/all"),
        has_route_node: true,
        client_edit: ("/users/all", "/v2/users/all"),
        link: "loadUsers -> listUsers",
    },
    Framework {
        name: "django",
        files: DJANGO,
        handler: "billing/urls.py",
        client: "web/bills.ts",
        prefix: ("site/urls.py", "api/", "api/v2/"),
        routes: ("ANY /api/bills", "ANY /api/v2/bills"),
        has_route_node: true,
        client_edit: ("/api/bills/", "/api/v2/bills/"),
        link: "loadBills -> list_bills",
    },
];

fn write_all(root: &Path, files: Files) {
    for (path, text) in files {
        write_file(root, path, text);
    }
}

fn append_comment(root: &Path, path: &str) {
    let mark = if path.ends_with(".py") { "# edit\n" } else { "// edit\n" };
    let text = fs::read_to_string(root.join(path)).expect("read") + mark;
    write_file(root, path, &text);
}

fn replace(root: &Path, path: &str, old: &str, new: &str) {
    let text = fs::read_to_string(root.join(path)).expect("read");
    assert!(text.contains(old), "{path} does not contain {old}");
    write_file(root, path, &text.replace(old, new));
}

fn indexed(files: Files) -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    write_all(dir.path(), files);
    index(dir.path());
    dir
}

#[test]
fn the_fixtures_link_after_a_full_index() {
    for fw in FRAMEWORKS {
        let dir = indexed(fw.files);
        let graph = open_stacked_graph(dir.path()).expect("graph");
        let keys = contracts(dir.path());
        assert!(keys.contains(fw.routes.0), "{}: {keys:?}", fw.name);
        assert!(calls(&graph).contains(fw.link), "{}: {:?}", fw.name, calls(&graph));
        // A decorator route gets its node from extraction, with the path as written.
        assert_eq!(routes(&graph).contains(fw.routes.0), fw.has_route_node, "{}", fw.name);
    }
}

#[test]
fn a_comment_in_any_file_keeps_every_route_and_link() {
    for fw in FRAMEWORKS {
        for (path, _) in fw.files.iter().filter(|(p, _)| p.ends_with(".py") || p.ends_with(".ts")) {
            let dir = indexed(fw.files);
            append_comment(dir.path(), path);
            let report = sync(dir.path());
            assert_eq!(report.mode, SyncMode::IncrementalDelta, "{}: {report:?}", fw.name);
            assert_like_fresh_index(dir.path(), &format!("{}: comment in {path}", fw.name));
        }
    }
}

#[test]
fn a_new_prefix_replaces_the_route_and_the_client_follows() {
    for fw in FRAMEWORKS {
        let dir = indexed(fw.files);
        let root = dir.path();
        append_comment(root, fw.handler);
        sync(root);
        append_comment(root, fw.client);
        sync(root);
        assert_like_fresh_index(root, &format!("{}: comments", fw.name));

        let (file, old, new) = fw.prefix;
        replace(root, file, old, new);
        sync(root);
        let graph = open_stacked_graph(root).expect("graph");
        let keys = contracts(root);
        assert!(!keys.contains(fw.routes.0), "{}: stale {keys:?}", fw.name);
        assert!(keys.contains(fw.routes.1), "{}: {keys:?}", fw.name);
        assert!(!routes(&graph).contains(fw.routes.0), "{}: stale {:?}", fw.name, routes(&graph));
        assert_eq!(routes(&graph).contains(fw.routes.1), fw.has_route_node, "{}", fw.name);
        assert!(!calls(&graph).contains(fw.link), "{}: the client calls the old URL", fw.name);
        assert_like_fresh_index(root, &format!("{}: new prefix", fw.name));

        replace(root, fw.client, fw.client_edit.0, fw.client_edit.1);
        sync(root);
        let graph = open_stacked_graph(root).expect("graph");
        assert!(calls(&graph).contains(fw.link), "{}: {:?}", fw.name, calls(&graph));
        assert_like_fresh_index(root, &format!("{}: client follows", fw.name));
    }
}

#[test]
fn a_new_base_url_moves_the_calls_of_the_files_that_import_the_client() {
    let dir = indexed(EXPRESS);
    replace(dir.path(), "web/http.ts", "baseURL: '/api'", "baseURL: '/other'");
    sync(dir.path());
    assert!(!calls(&open_stacked_graph(dir.path()).expect("graph")).contains("loadUsers -> listUsers"));
    assert_like_fresh_index(dir.path(), "other base URL");
    replace(dir.path(), "web/http.ts", "baseURL: '/other'", "baseURL: '/api'");
    sync(dir.path());
    assert!(calls(&open_stacked_graph(dir.path()).expect("graph")).contains("loadUsers -> listUsers"));
    assert_like_fresh_index(dir.path(), "first base URL again");
}

/// Next.js routes come from the file path, not from a contract. A sync must not take them for
/// leftovers of a route that moved.
#[test]
fn a_new_prefix_keeps_the_routes_that_extraction_found() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    write_all(root, EXPRESS);
    write_file(root, "package.json", "{\"dependencies\":{\"express\":\"4\",\"axios\":\"1\",\"next\":\"14\"}}\n");
    write_file(
        root,
        "app/api/orders/route.ts",
        "import { http } from '../../../web/http';\nexport async function GET() {\n  return http.get('/users/all');\n}\n",
    );
    index(root);
    replace(root, "web/http.ts", "'/api'", "'/other'");
    sync(root);
    assert_like_fresh_index(root, "base URL of a client that a route file calls");
}

/// An edit of a file that mounts nothing must not re-resolve the other route files.
#[test]
fn a_handler_edit_re_resolves_only_the_handler() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    let n = 60;
    let mut main = "from fastapi import FastAPI\napp = FastAPI()\n".to_owned();
    for i in 0..n {
        main += &format!("from .r{i} import router as r{i}\napp.include_router(r{i}, prefix=\"/api/r{i}\")\n");
        write_file(
            root,
            &format!("server/r{i}.py"),
            &format!("from fastapi import APIRouter\nrouter = APIRouter()\n\n@router.get(\"/x\")\ndef get_{i}():\n    return 1\n"),
        );
        write_file(
            root,
            &format!("web/c{i}.ts"),
            &format!("export function load{i}() {{\n  return fetch('/api/r{i}/x');\n}}\n"),
        );
    }
    write_file(root, "server/__init__.py", "");
    write_file(root, "server/main.py", &main);
    index(root);

    append_comment(root, "server/r7.py");
    let report = sync(root);
    assert_eq!((report.mode, report.re_resolved_files), (SyncMode::IncrementalDelta, 1), "{report:?}");

    // One route moves: its file, the file that mounts it and its client.
    replace(root, "server/main.py", "/api/r9\"", "/api/v2/r9\"");
    let report = sync(root);
    assert_eq!(report.mode, SyncMode::IncrementalDelta, "{report:?}");
    assert!(report.re_resolved_files <= 4, "{report:?}");
    assert_like_fresh_index(root, "one prefix of many");
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"])
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run git");
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

/// A main checkout with an index, and a linked worktree next to it.
fn with_worktree(files: Files) -> (TempDir, std::path::PathBuf, std::path::PathBuf) {
    let dir = TempDir::new().expect("tempdir");
    let (main, wt) = (dir.path().join("main"), dir.path().join("wt"));
    fs::create_dir_all(&main).expect("create main");
    write_all(&main, files);
    git(&main, &["init", "-q", "-b", "main"]);
    git(&main, &["add", "-A"]);
    git(&main, &["commit", "-q", "-m", "init"]);
    index(&main);
    git(&main, &["worktree", "add", "-q", "-b", "side", wt.to_str().expect("utf-8")]);
    (dir, main, wt)
}

#[test]
fn a_worktree_edit_keeps_or_moves_the_route_like_an_edit_in_the_main_checkout() {
    for fw in FRAMEWORKS {
        let (_dir, main, wt) = with_worktree(fw.files);
        append_comment(&wt, fw.handler);
        let report = sync_worktree_overlay(&wt, &main, &test_config()).expect("overlay");
        assert_eq!(report.changed_files, 1, "{}", fw.name);
        let graph = open_stacked_graph(&wt).expect("graph");
        assert_eq!(routes(&graph).contains(fw.routes.0), fw.has_route_node, "{}", fw.name);
        assert!(calls(&graph).contains(fw.link), "{}: {:?}", fw.name, calls(&graph));

        // The handler and the client are unchanged from here on, or changed in the comment only.
        let (file, old, new) = fw.prefix;
        replace(&wt, file, old, new);
        sync_worktree_overlay(&wt, &main, &test_config()).expect("overlay");
        let graph = open_stacked_graph(&wt).expect("graph");
        assert!(!routes(&graph).contains(fw.routes.0), "{}: stale {:?}", fw.name, routes(&graph));
        assert_eq!(routes(&graph).contains(fw.routes.1), fw.has_route_node, "{}", fw.name);
        assert!(!calls(&graph).contains(fw.link), "{}: the client calls the old URL", fw.name);

        replace(&wt, fw.client, fw.client_edit.0, fw.client_edit.1);
        sync_worktree_overlay(&wt, &main, &test_config()).expect("overlay");
        let graph = open_stacked_graph(&wt).expect("graph");
        assert!(calls(&graph).contains(fw.link), "{}: {:?}", fw.name, calls(&graph));
        assert!(contracts(&main).contains(fw.routes.0), "{}: main changed", fw.name);
    }
}

#[test]
fn a_mount_edit_in_a_worktree_moves_the_route_of_an_unchanged_handler() {
    for fw in FRAMEWORKS {
        let (_dir, main, wt) = with_worktree(fw.files);
        let (file, old, new) = fw.prefix;
        replace(&wt, file, old, new);
        let report = sync_worktree_overlay(&wt, &main, &test_config()).expect("overlay");
        assert_eq!(report.changed_files, 1, "{}", fw.name);
        let graph = open_stacked_graph(&wt).expect("graph");
        assert!(!routes(&graph).contains(fw.routes.0), "{}: stale {:?}", fw.name, routes(&graph));
        assert_eq!(routes(&graph).contains(fw.routes.1), fw.has_route_node, "{}", fw.name);
        assert!(!calls(&graph).contains(fw.link), "{}: the client calls the old URL", fw.name);
    }
}

/// (path, versions): each step of the property test writes one version or removes the file.
type Slots = &'static [(&'static str, &'static [&'static str])];

const PYTHON: Slots = &[
    (
        "server/config.py",
        &[
            "API_PREFIX = \"/api\"\n",
            "API_PREFIX = \"/v2\"\nOTHER = \"/other\"\n",
            "from .base import API_PREFIX\n",
        ],
    ),
    (
        "server/base.py",
        &["API_PREFIX = \"/base\"\n", "API_PREFIX = \"/base2\"\n", "from .ship import router\n"],
    ),
    (
        "server/main.py",
        &[
            "from fastapi import FastAPI\nfrom .config import API_PREFIX\nfrom .ship import router\napp = FastAPI()\napp.include_router(router, prefix=API_PREFIX)\n",
            "from fastapi import FastAPI\nfrom .base import router as shipping\nfrom . import users, config\napp = FastAPI()\napp.include_router(shipping, prefix=\"/ship\")\napp.include_router(users.router, prefix=config.API_PREFIX)\n",
            "from fastapi import FastAPI\nfrom .ship import router\nfrom .users import router as u\napp = FastAPI()\napp.include_router(router)\napp.include_router(u, prefix=\"/api\")\n",
        ],
    ),
    (
        "server/ship.py",
        &[
            "from fastapi import APIRouter\nrouter = APIRouter()\n\n@router.post(\"/ship\")\ndef create_ship():\n    return 1\n",
            "from fastapi import APIRouter\nfrom .users import router as users\nrouter = APIRouter(prefix=\"/in\")\nrouter.include_router(users, prefix=\"/users\")\n\n@router.post(\"/ship\")\ndef create_ship():\n    return 2\n",
            "from fastapi import APIRouter\nother = APIRouter()\n\n\n@other.post(\"/ship\")\ndef create_ship():\n    return 1\n",
        ],
    ),
    (
        "server/users.py",
        &[
            "from fastapi import APIRouter\nrouter = APIRouter()\n\n@router.get(\"/me\")\ndef me():\n    return 1\n",
            "from fastapi import APIRouter\nrouter = APIRouter(prefix=\"/u\")\n\n@router.get(\"/me\")\ndef me():\n    return 1\n\n@router.get(\"/all\")\ndef everyone():\n    return me()\n",
        ],
    ),
    (
        "web/api.ts",
        &[
            "export function ship() { return fetch('/api/ship', { method: 'POST' }); }\nexport function me() { return fetch('/api/me'); }\n",
            "export function ship() { return fetch('/base/ship', { method: 'POST' }); }\nexport function me() { return fetch('/in/users/me'); }\n",
            "export function ship() { return fetch('/ship/ship', { method: 'POST' }); }\nexport function me() { return fetch('/api/u/me'); }\n",
        ],
    ),
];

const JS: Slots = &[
    (
        "server/app.ts",
        &[
            "import express from 'express';\nimport { users } from './users';\nconst app = express();\napp.use('/api', users);\n",
            "import express from 'express';\nimport { users } from './routes';\nimport { BASE } from './paths';\nconst app = express();\napp.use(BASE, users);\n",
            "import express from 'express';\nconst app = express();\napp.get('/api/all', () => 1);\n",
        ],
    ),
    (
        "server/routes/index.ts",
        &[
            "import { users } from '../users';\nexport { users };\n",
            "import { Router } from 'express';\nexport const users = Router();\nusers.get('/all', () => 2);\n",
        ],
    ),
    ("server/paths.ts", &["export const BASE = '/base';\n", "export const BASE = '/api';\n"]),
    (
        "server/users.ts",
        &[
            "import { Router } from 'express';\nexport const users = Router();\nexport function listAll() {}\nusers.get('/all', listAll);\n",
            "import { Router } from 'express';\nexport const users = Router();\nexport function listAll() {}\n\nusers.get('/all', listAll);\nusers.post('/all', listAll);\n",
        ],
    ),
    (
        "web/client.ts",
        &[
            "import axios from 'axios';\nexport const api = axios.create({ baseURL: '/api' });\n",
            "import axios from 'axios';\nexport const api = axios.create({ baseURL: '/base' });\n",
            "export { api } from './other';\n",
        ],
    ),
    (
        "web/load.ts",
        &[
            "import { api } from './client';\nexport function load() { return api.get('/all'); }\n",
            "import { api } from './client';\nexport function load() { return api.post('/all'); }\nexport function raw() { return fetch('/base/all'); }\n",
        ],
    ),
];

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

fn check_steps(files: Slots, manifests: bool, start: &[usize], steps: &[(usize, usize)]) {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    write_file(root, "server/__init__.py", "");
    if manifests {
        write_file(root, "requirements.txt", "fastapi\n");
        write_file(root, "package.json", "{\"dependencies\":{\"express\":\"4\",\"axios\":\"1\"}}\n");
    }
    for (slot, &version) in start.iter().enumerate() {
        write_version(root, files, slot, version);
    }
    index_project(root, &test_config(), &IndexOptions::default()).expect("index");
    for &(slot, version) in steps {
        write_version(root, files, slot, version);
        sync(root);
        assert_like_fresh_index(root, &format!("start {start:?} steps {steps:?}, at {} v{version}", files[slot].0));
    }
}

fn steps_of(files: Slots) -> impl Strategy<Value = (Vec<usize>, Vec<(usize, usize)>)> {
    (
        prop::collection::vec(0usize..4, files.len()),
        prop::collection::vec((0..files.len(), 0usize..4), 1..=6),
    )
}

#[test]
fn python_non_barrel_reexport_survives_compaction_and_deletes() {
    check_steps(PYTHON, false, &[1, 3, 0, 0, 0, 0], &[(2, 2), (3, 1), (0, 0)]);
    check_steps(PYTHON, false, &[3, 1, 1, 1, 0, 0], &[(3, 0)]);
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::with_cases(64) })]

    #[test]
    fn python_routes_survive_random_edits((start, steps) in steps_of(PYTHON), manifests: bool) {
        check_steps(PYTHON, manifests, &start, &steps);
    }

    #[test]
    fn js_routes_and_clients_survive_random_edits((start, steps) in steps_of(JS), manifests: bool) {
        check_steps(JS, manifests, &start, &steps);
    }
}
