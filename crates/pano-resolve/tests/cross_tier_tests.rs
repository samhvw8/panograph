//! Edges between a client and a server, and between React components, from source text to the
//! stored graph: JSX renders, `fetch` options in a variable, router prefixes in a constant, Django
//! class-based views.

mod common;

use std::collections::BTreeSet;
use std::path::Path;

use common::{index, test_config, write_file};
use pano_core::ContractKind;
use pano_resolve::{IndexOptions, SyncOptions, index_project, sync_project};
use tempfile::TempDir;

fn write_all(root: &Path, files: &[(&str, &str)]) {
    for (path, text) in files {
        write_file(root, path, text);
    }
}

/// `caller -> callee` for every `Calls` edge, read from the database.
fn call_edges(root: &Path) -> BTreeSet<String> {
    let db = rusqlite::Connection::open(root.join(".panograph/panograph.db")).expect("db");
    let mut stmt = db
        .prepare(
            "SELECT s.name, d.name FROM edges e JOIN nodes s ON s.nid = e.src
             JOIN nodes d ON d.nid = e.dst WHERE e.kind = ?1",
        )
        .expect("sql");
    stmt.query_map([pano_core::EdgeKind::Calls as u8], |r| {
        Ok(format!("{} -> {}", r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })
    .expect("query")
    .collect::<Result<_, _>>()
    .expect("rows")
}

fn indexed(files: &[(&str, &str)]) -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    write_all(dir.path(), files);
    index(dir.path());
    dir
}

fn assert_edges(root: &Path, present: &[&str], absent: &[&str]) {
    let edges = call_edges(root);
    for want in present {
        assert!(edges.contains(*want), "missing {want}: {edges:#?}");
    }
    for bad in absent {
        assert!(!edges.contains(*bad), "unexpected {bad}: {edges:#?}");
    }
}

/// Contract key stored on the cross-tier edges that leave the function `caller`.
fn cross_tier_keys(root: &Path, caller: &str) -> BTreeSet<String> {
    let db = rusqlite::Connection::open(root.join(".panograph/panograph.db")).expect("db");
    let mut stmt = db
        .prepare(
            "SELECT m.metadata_json FROM edges e JOIN nodes s ON s.nid = e.src
             JOIN edge_meta m ON m.meta_id = e.meta_id
             WHERE s.name = ?1 AND m.synth_by LIKE 'pano-contracts:%'",
        )
        .expect("sql");
    stmt.query_map([caller], |r| r.get::<_, String>(0))
        .expect("query")
        .map(|row| {
            let meta: serde_json::Value =
                serde_json::from_str(&row.expect("row")).expect("metadata is JSON");
            meta["contract_key"].as_str().expect("contract key").to_owned()
        })
        .collect()
}

/// HTTP contract keys of one role (0 = producer, 1 = consumer).
fn http_keys(root: &Path, role: u8) -> BTreeSet<String> {
    let db = rusqlite::Connection::open(root.join(".panograph/panograph.db")).expect("db");
    let mut stmt = db
        .prepare("SELECT key FROM contracts WHERE contract_type = ?1 AND role = ?2")
        .expect("sql");
    stmt.query_map([ContractKind::Http as u8, role], |r| r.get(0))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows")
}

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn a_component_is_rendered_whatever_its_props_are() {
    for tag in [
        "<Header title=\"Orders\" />",
        "<Header title=\"Orders\" subtitle=\"Today\" />",
        "<Header title={title} />",
        "<Header />",
        "<Header title=\"Orders\">x</Header>",
    ] {
        let page = format!(
            "import {{ Header }} from './Header';\n\nexport function OrdersPage({{ title }}: {{ title: string }}) {{\n  return {tag};\n}}\n"
        );
        let dir = indexed(&[
            ("package.json", "{\"dependencies\":{\"react\":\"19\"}}"),
            (
                "src/Header.tsx",
                "export function Header(props: { title?: string }) {\n  return <h1>{props.title}</h1>;\n}\n",
            ),
            ("src/OrdersPage.tsx", &page),
        ]);
        let edges = call_edges(dir.path());
        assert!(edges.contains("OrdersPage -> Header"), "{tag}: {edges:#?}");
    }
}

#[test]
fn a_component_of_a_namespace_is_rendered_with_a_string_prop() {
    let dir = indexed(&[
        ("package.json", "{\"dependencies\":{\"react\":\"19\"}}"),
        (
            "src/Menu.tsx",
            "export function Item(props: { label: string }) {\n  return <li>{props.label}</li>;\n}\n",
        ),
        (
            "src/OrdersPage.tsx",
            "import * as Menu from './Menu';\n\nexport function OrdersPage() {\n  return <Menu.Item label=\"Save\" />;\n}\n",
        ),
    ]);
    assert_edges(dir.path(), &["OrdersPage -> Item"], &[]);
}

#[test]
fn fetch_options_in_a_variable_decide_the_method() {
    let dir = indexed(&[
        ("package.json", "{\"dependencies\":{\"express\":\"4\"}}"),
        (
            "src/server.ts",
            "import express from 'express';\nconst app = express();\nexport function createOrder() {}\napp.post('/api/orders', createOrder);\n",
        ),
        (
            "web/client.ts",
            "export function replace() {\n  const opts = { method: 'PUT' };\n  return fetch('/api/orders', opts);\n}\nexport function create() {\n  const opts = { method: 'POST' };\n  return fetch('/api/orders', opts);\n}\nexport function dynamic(init: RequestInit) {\n  return fetch('/api/orders', init);\n}\n",
        ),
    ]);
    assert_eq!(
        http_keys(dir.path(), 1),
        set(&[
            "http::ANY::/api/orders",
            "http::POST::/api/orders",
            "http::PUT::/api/orders",
        ])
    );
    assert_edges(
        dir.path(),
        &["create -> createOrder", "dynamic -> createOrder"],
        &["replace -> createOrder"],
    );
    assert_eq!(cross_tier_keys(dir.path(), "create"), set(&["http::POST::/api/orders"]));
    // The client does not state a method, so the edge must not claim that it sends POST.
    assert_eq!(
        cross_tier_keys(dir.path(), "dynamic"),
        set(&["http::ANY->POST::/api/orders"])
    );
}

const ORDERS_PY: &str = "from fastapi import APIRouter\n\nrouter = APIRouter(prefix=\"/orders\")\n\n@router.get(\"/recent\")\ndef recent_orders():\n    return []\n";
const CLIENT_TS: &str =
    "export function loadOrders() {\n  return fetch('/api/orders/recent');\n}\n";

#[test]
fn a_router_prefix_in_an_imported_constant_links_the_client() {
    let dir = indexed(&[
        ("requirements.txt", "fastapi\n"),
        ("api/config.py", "API_PREFIX = \"/api\"\n"),
        ("api/orders.py", ORDERS_PY),
        (
            "api/main.py",
            "from fastapi import FastAPI\nfrom api.config import API_PREFIX\nfrom api.orders import router\n\napp = FastAPI()\napp.include_router(router, prefix=API_PREFIX)\n",
        ),
        ("web/client.ts", CLIENT_TS),
    ]);
    assert_eq!(http_keys(dir.path(), 0), set(&["http::GET::/api/orders/recent"]));
    assert_edges(dir.path(), &["loadOrders -> recent_orders"], &[]);
}

#[test]
fn a_prefix_that_no_file_states_stays_visible_in_the_path() {
    for prefix in ["get_prefix()", "UNKNOWN_VAR", "settings.API_PREFIX", "os.environ.get(\"P\", \"/x\")"] {
        let main = format!(
            "from fastapi import FastAPI\nfrom api.orders import router\nfrom api.config import settings\n\napp = FastAPI()\napp.include_router(router, prefix={prefix})\n"
        );
        let dir = indexed(&[
            ("requirements.txt", "fastapi\n"),
            ("api/orders.py", ORDERS_PY),
            ("api/main.py", &main),
        ]);
        assert_eq!(
            http_keys(dir.path(), 0),
            set(&["http::GET::/{unresolved_prefix}/orders/recent"]),
            "prefix={prefix}"
        );
    }
}

const VIEWS_PY: &str = "from django.views import View\n\n\nclass InvoiceView(View):\n    def get(self, request):\n        return self.render()\n\n    def post(self, request):\n        return self.render()\n\n    def render(self):\n        return 1\n";
const INVOICE_CLIENT: &str = "export function loadInvoices() {\n  return fetch('/invoices/');\n}\nexport function addInvoice() {\n  return fetch('/invoices/', { method: 'POST' });\n}\n";

fn django_files<'a>(import: &'a str, client: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("requirements.txt", "django\n"),
        ("shop/views.py", VIEWS_PY),
        ("shop/urls.py", import),
        ("web/client.ts", client),
    ]
}

const URLS_BY_NAME: &str = "from django.urls import path\nfrom .views import InvoiceView\n\nurlpatterns = [\n    path(\"invoices/\", InvoiceView.as_view()),\n]\n";
const URLS_BY_MODULE: &str = "from django.urls import path\nfrom . import views\n\nurlpatterns = [\n    path(\"invoices/\", views.InvoiceView.as_view()),\n]\n";

const URLS_BY_ALIAS: &str = "from django.urls import path\nfrom .views import InvoiceView as Bills\n\nurlpatterns = [\n    path(\"invoices/\", Bills.as_view()),\n]\n";

#[test]
fn a_client_reaches_a_class_based_view_and_the_method_for_its_verb() {
    for urls in [URLS_BY_NAME, URLS_BY_MODULE, URLS_BY_ALIAS] {
        let dir = indexed(&django_files(urls, INVOICE_CLIENT));
        assert_edges(
            dir.path(),
            &[
                "ANY /invoices -> InvoiceView",
                "InvoiceView -> get",
                "InvoiceView -> post",
                "loadInvoices -> InvoiceView",
                "loadInvoices -> get",
                "addInvoice -> InvoiceView",
                "addInvoice -> post",
            ],
            &[
                "InvoiceView -> render",
                "loadInvoices -> post",
                "addInvoice -> get",
                "loadInvoices -> urlpatterns",
            ],
        );
    }
}

#[test]
fn two_apps_with_a_view_of_one_name_keep_their_own() {
    let billing_urls = "from django.urls import path\nfrom . import views\n\nurlpatterns = [\n    path(\"bills/\", views.InvoiceView.as_view()),\n]\n";
    let mut files = django_files(URLS_BY_MODULE, INVOICE_CLIENT);
    files.push(("billing/views.py", VIEWS_PY));
    files.push(("billing/urls.py", billing_urls));
    let dir = indexed(&files);
    let db = rusqlite::Connection::open(dir.path().join(".panograph/panograph.db")).expect("db");
    let path: Vec<String> = db
        .prepare(
            "SELECT f.path FROM edges e JOIN nodes s ON s.nid = e.src
             JOIN nodes d ON d.nid = e.dst JOIN files f ON f.file_id = d.file_id
             WHERE s.name = 'loadInvoices' AND d.name = 'InvoiceView'",
        )
        .expect("sql")
        .query_map([], |r| r.get(0))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    assert_eq!(path, ["shop/views.py"]);
}

/// A sync after an edit of any one file gives the edges that a full index of the result gives.
fn check_sync(files: &[(&str, &str)]) {
    for (path, text) in files.iter().filter(|(p, _)| p.ends_with(".py") || p.ends_with(".ts")) {
        let dir = indexed(files);
        let before = call_edges(dir.path());
        let comment = if path.ends_with(".py") { "#" } else { "//" };
        write_file(dir.path(), path, &format!("{text}{comment} edited\n"));
        sync_project(dir.path(), &test_config(), &SyncOptions::default()).expect("sync");
        assert_eq!(call_edges(dir.path()), before, "after an edit of {path}");
        index_project(dir.path(), &test_config(), &IndexOptions::default()).expect("index");
        assert_eq!(call_edges(dir.path()), before, "after a full index with {path} edited");
    }
}

#[test]
fn a_sync_keeps_the_edges_of_a_class_based_view() {
    for urls in [URLS_BY_NAME, URLS_BY_MODULE, URLS_BY_ALIAS] {
        check_sync(&django_files(urls, INVOICE_CLIENT));
    }
}

#[test]
fn a_sync_keeps_the_edge_to_a_handler_imported_under_another_name() {
    let files = [
        ("package.json", "{\"dependencies\":{\"express\":\"4\"}}"),
        ("src/handlers.ts", "export function createOrder() {}\n"),
        ("src/other.ts", "export function make() {}\n"),
        (
            "src/server.ts",
            "import express from 'express';\nimport { createOrder as make } from './handlers';\nconst app = express();\napp.post('/api/orders', make);\n",
        ),
        (
            "web/client.ts",
            "export function save() {\n  return fetch('/api/orders', { method: 'POST' });\n}\n",
        ),
    ];
    let dir = indexed(&files);
    assert_edges(dir.path(), &["save -> createOrder", "POST /api/orders -> createOrder"], &["save -> make"]);
    check_sync(&files);
}

#[test]
fn a_handler_name_without_an_import_does_not_reach_another_file() {
    let dir = indexed(&[
        ("package.json", "{\"dependencies\":{\"express\":\"4\"}}"),
        ("src/other.ts", "export function createOrder() {}\n"),
        (
            "src/server.ts",
            "import express from 'express';\nconst app = express();\napp.post('/api/orders', createOrder);\n",
        ),
        (
            "web/client.ts",
            "export function save() {\n  return fetch('/api/orders', { method: 'POST' });\n}\n",
        ),
    ]);
    assert_edges(dir.path(), &[], &["save -> createOrder"]);
}

#[test]
fn go_handlers_of_the_same_directory_and_of_an_imported_package_are_reached() {
    let dir = indexed(&[
        ("go.mod", "module shop\n\nrequire github.com/gin-gonic/gin v1.9.0\n"),
        ("api/orders.go", "package api\n\nfunc CreateOrder(c *gin.Context) {}\n"),
        ("bills/bills.go", "package bills\n\nfunc ListBills(c *gin.Context) {}\n"),
        (
            "api/router.go",
            "package api\n\nimport (\n\t\"github.com/gin-gonic/gin\"\n\t\"shop/bills\"\n)\n\nfunc Routes(r *gin.Engine) {\n\tr.POST(\"/orders\", CreateOrder)\n\tr.GET(\"/bills\", bills.ListBills)\n}\n",
        ),
        (
            "web/client.ts",
            "export function save() {\n  return fetch('/orders', { method: 'POST' });\n}\nexport function load() {\n  return fetch('/bills');\n}\n",
        ),
    ]);
    assert_edges(
        dir.path(),
        &["save -> CreateOrder", "load -> ListBills"],
        &["save -> Routes", "load -> Routes"],
    );
}

#[test]
fn a_method_drift_names_every_producer_of_the_path() {
    let router = "from fastapi import APIRouter\nrouter = APIRouter(prefix=\"/orders\")\n\n@router.get(\"\")\ndef list_orders():\n    return []\n\n@router.post(\"\")\ndef create_order():\n    return 1\n";
    let client = "export function saveOrder() {\n  return fetch('/orders', { method: 'PUT' });\n}\n";
    let facts: Vec<_> = [("api/orders.py", router), ("web/client.ts", client)]
        .iter()
        .enumerate()
        .map(|(i, (path, text))| {
            let mut facts = pano_extract::extract_file(path, text.as_bytes()).expect("extract").file_facts;
            facts.file_id = pano_core::FileId(u32::try_from(i + 1).expect("small"));
            facts
        })
        .collect();
    let deps = pano_contracts::DependencySet::from_deps(["fastapi"]);
    let report = pano_contracts::ContractEngine::with_defaults()
        .expect("engine")
        .evaluate(&facts, &deps);
    let drift: Vec<_> = report
        .drift_warnings
        .iter()
        .filter(|w| w.key == "http::PUT::/orders")
        .collect();
    assert_eq!(drift.len(), 1, "{:?}", report.drift_warnings);
    let named: BTreeSet<_> =
        drift[0].contracts.iter().filter_map(|c| c.symbol_name.as_deref()).collect();
    assert_eq!(named, BTreeSet::from(["create_order", "list_orders", "saveOrder"]));
}
