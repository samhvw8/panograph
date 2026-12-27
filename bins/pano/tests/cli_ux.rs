//! CLI and MCP behavior that agents and scripts depend on, checked through the real binary:
//! simulate verdicts, selector warnings, line reads, session dedup, and list truncation.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

mod support;
use support::ChildGuard;

const ROUTES_PY: &str = r#"from fastapi import FastAPI

app = FastAPI()


@app.post("/api/orders")
def create_order(payload: dict):
    return save_order(payload)


def save_order(payload: dict):
    db.execute("INSERT INTO orders (id, total_cents) VALUES (?, ?)", payload)
    row = db.execute("SELECT id, total_cents FROM orders WHERE id = ?", payload)
    return row


def purge_orders(cutoff: int):
    db.execute("DELETE FROM orders WHERE total_cents < ?", cutoff)


def reprice_order(order_id: int, cents: int):
    db.execute("UPDATE orders SET total_cents = ? WHERE id = ?", cents, order_id)


def list_customers():
    return db.execute("SELECT id, total_cents FROM customers")


@app.post("/api/v9/orders")
def create_order_v9(payload: dict):
    return payload
"#;

const TEST_PY: &str = r#"from api.routes import create_order, save_order


class FakeDb:
    def seed(self):
        return save_order({"id": 1})


def make_payload():
    return save_order({"id": 2})


def test_create_order():
    assert create_order({"id": 1})


def test_save_order():
    assert save_order({"id": 1})
"#;

fn long_function(name: &str, body_lines: usize) -> String {
    let mut src = format!("export function {name}(input: number[]): number {{\n  let acc = 0;\n");
    for i in 0..body_lines {
        src.push_str(&format!("  acc += input[{i}] ?? {i};\n"));
    }
    src.push_str("  return acc;\n}\n");
    src
}

struct Repo {
    dir: TempDir,
}

impl Repo {
    fn new() -> Self {
        let repo = Self {
            dir: TempDir::new().unwrap(),
        };
        fs::create_dir_all(repo.home()).unwrap();
        for (path, text) in [
            ("api/routes.py", ROUTES_PY.to_string()),
            ("tests/test_orders.py", TEST_PY.to_string()),
            (
                "db/schema.sql",
                "CREATE TABLE orders (\n  id INTEGER PRIMARY KEY,\n  total_cents INTEGER NOT NULL\n);\n\nCREATE TABLE customers (\n  id INTEGER PRIMARY KEY,\n  total_cents INTEGER\n);\n".to_string(),
            ),
            (
                "web/client.ts",
                "export async function submitOrder(body: unknown) {\n  const res = await fetch('/api/orders', { method: 'POST', body: JSON.stringify(body) });\n  return res.json();\n}\n".to_string(),
            ),
            ("web/bell.ts", long_function("notificationBell", 137)),
            ("web/huge.ts", long_function("hugeReducer", 400)),
            (
                "web/chain.ts",
                "export function stepOne() {\n  stepTwo();\n  return stepTwo();\n}\nexport function stepTwo() {\n  return stepThree();\n}\nexport function stepThree() {\n  return stepFour();\n}\nexport function stepFour() {\n  return process.env.CHAIN_SECRET;\n}\n".to_string(),
            ),
            (
                "web/chain.test.ts",
                "import { stepTwo } from './chain';\nexport function testChain() {\n  return stepTwo();\n}\n".to_string(),
            ),
            ("package.json", "{\"private\":true,\"workspaces\":[\"pkgs/*\"]}".to_string()),
            ("pkgs/alpha/package.json", "{\"name\":\"alpha-pkg\"}".to_string()),
            ("pkgs/alpha/a.ts", "export function alphaOnly() {\n  return 1;\n}\n".to_string()),
            ("pkgs/beta/package.json", "{\"name\":\"beta-pkg\"}".to_string()),
            ("pkgs/beta/b.ts", "export function betaOnly() {\n  return 2;\n}\n".to_string()),
        ] {
            let full = repo.root().join(path);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(full, text).unwrap();
        }
        assert!(repo.pano(&["index"]).status.success());
        repo
    }

    fn root(&self) -> std::path::PathBuf {
        self.dir.path().join("repo")
    }

    fn home(&self) -> std::path::PathBuf {
        self.dir.path().join("home")
    }

    fn command(&self, args: &[&str]) -> Command {
        fs::create_dir_all(self.root()).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_pano"));
        cmd.current_dir(self.root())
            .env("HOME", self.home())
            .env("NO_COLOR", "1")
            .env_remove("XDG_CONFIG_HOME")
            .args(args);
        cmd
    }

    fn pano(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    /// Stdout of a command that must succeed.
    fn ok(&self, args: &[&str]) -> String {
        let out = self.pano(args);
        assert!(out.status.success(), "{args:?} failed: {}", text(&out));
        String::from_utf8(out.stdout).unwrap()
    }

    fn json(&self, args: &[&str]) -> Value {
        let mut args = args.to_vec();
        args.push("--json");
        serde_json::from_slice(&self.pano(&args).stdout).unwrap()
    }
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// One `pano mcp` stdio session.
struct Mcp {
    child: ChildGuard,
    reader: BufReader<std::process::ChildStdout>,
    next_id: u64,
}

impl Mcp {
    fn start(repo: &Repo) -> Self {
        let mut child = ChildGuard(
            repo.command(&["mcp"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let reader = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            reader,
            next_id: 1,
        }
    }

    fn call(&mut self, tool: &str, arguments: Value) -> (bool, String) {
        let req = json!({
            "jsonrpc": "2.0", "id": self.next_id, "method": "tools/call",
            "params": { "name": tool, "arguments": arguments },
        });
        self.next_id += 1;
        let stdin = self.child.stdin.as_mut().unwrap();
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        self.reader.read_line(&mut line).unwrap();
        let resp: Value = serde_json::from_str(&line).unwrap();
        (
            resp["result"]["isError"].as_bool().unwrap(),
            resp["result"]["content"][0]["text"].as_str().unwrap().to_string(),
        )
    }

    fn query(&mut self, arguments: Value) -> String {
        self.call("pano_query", arguments).1
    }
}

// ---------------------------------------------------------------------------------------------
// Simulate
// ---------------------------------------------------------------------------------------------

#[test]
fn simulate_never_reports_an_unresolved_target_as_safe() {
    let repo = Repo::new();
    for args in [
        vec!["nonexistent_fn", "--sim", "remove"],
        // Near misses: full-text search finds `create_order`, but the edit does not name it.
        vec!["create_ordr", "--sim", "remove"],
        vec!["nonexistent_fn", "--sim", "rename:other"],
        vec!["nonexistent_fn", "--sim", "change_sig:fn x()"],
        vec!["/api/nope", "--sim", "change_route:/x"],
        vec!["orders", "--sim", "change_route:/x"],
        vec!["no_table", "--sim", "drop_column:id"],
        vec!["orders", "--sim", "drop_column:no_such_column"],
    ] {
        let mut blast = vec!["blast"];
        blast.extend(&args);
        let out = repo.pano(&blast);
        let shown = text(&out);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {shown}");
        assert!(shown.contains("breaking=unknown"), "{args:?}: {shown}");
        assert!(shown.contains("target not resolved"), "{args:?}: {shown}");
        assert!(!shown.contains("breaking=false"), "{args:?}: {shown}");

        blast.push("--json");
        let out = repo.pano(&blast);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        let sim = &serde_json::from_slice::<Value>(&out.stdout).unwrap()["data"]["simulation"];
        assert_eq!(sim["target_resolved"], false, "{args:?}");
        assert!(sim["is_breaking"].is_null(), "{args:?}: {sim}");
    }

    // A resolved target with no callers is a real "false".
    let safe = repo.ok(&["blast", "reprice_order", "--sim", "remove"]);
    assert!(safe.contains("breaking=false"), "{safe}");
}

#[test]
fn change_route_gives_one_answer_for_the_handler_and_the_route() {
    let repo = Repo::new();
    let answer = |target: &str| {
        let v = repo.json(&["blast", target, "--sim", "change_route", "--to", "/api/v2/orders"]);
        let sim = &v["data"]["simulation"];
        assert_eq!(sim["is_breaking"], true, "{target}: {sim}");
        (sim["broken_callers"].clone(), sim["drifted_contracts"].clone())
    };
    let by_handler = answer("create_order");
    assert_eq!(by_handler.1.as_array().unwrap().len(), 1);
    assert_eq!(by_handler.1[0]["consumer_file"], "web/client.ts");
    for route in ["/api/orders", "POST /api/orders", "api/orders", "/api/orders/"] {
        assert_eq!(answer(route), by_handler, "{route}");
    }

    // A route suffix is another route, and an unused route breaks nothing.
    let v9 = repo.json(&["blast", "create_order_v9", "--sim", "change_route:/x"]);
    assert_eq!(v9["data"]["simulation"]["target_resolved"], true);
    assert_eq!(v9["data"]["simulation"]["is_breaking"], false);
    let suffix = repo.json(&["blast", "/orders", "--sim", "change_route:/x"]);
    assert_eq!(suffix["data"]["simulation"]["target_resolved"], false);
}

#[test]
fn drop_column_reports_every_sql_callsite_once_for_both_table_spellings() {
    let repo = Repo::new();
    let sites = |table: &str| {
        let v = repo.json(&["blast", table, "--sim", "drop_column", "--to", "total_cents"]);
        let sim = v["data"]["simulation"].clone();
        assert_eq!(sim["is_breaking"], true, "{sim}");
        // One list holds every site, so a client that reads it sees them all.
        assert_eq!(sim["broken_callers"], json!([]));
        sim["drifted_contracts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                let name = table.trim_start_matches("table::");
                assert!(c["reason"].as_str().unwrap().contains(&format!("`{name}.total_cents`")));
                format!("{}:{}", c["consumer_file"].as_str().unwrap(), c["consumer_line"])
            })
            .collect::<Vec<_>>()
    };
    // INSERT, SELECT, DELETE, UPDATE. Line 26 reads the same column of `customers`.
    let expected = ["api/routes.py:12", "api/routes.py:13", "api/routes.py:18", "api/routes.py:22"];
    assert_eq!(sites("orders"), expected);
    assert_eq!(sites("table::orders"), expected);
    assert_eq!(sites("customers"), ["api/routes.py:26"]);

    let shown = repo.ok(&["blast", "orders.total_cents", "--sim", "drop_column"]);
    for site in expected {
        let rows = shown.lines().filter(|l| {
            (l.starts_with("  BROKEN") || l.starts_with("  DRIFT")) && l.contains(site)
        });
        assert_eq!(rows.count(), 1, "{site}: {shown}");
    }
}

/// A shop with two handlers on one path and SQL readers that share a table.
fn shop() -> Repo {
    let repo = Repo {
        dir: TempDir::new().unwrap(),
    };
    let callers: String = (0..18)
        .map(|i| format!("function caller{i}() {{ return loadOrders(); }}\n"))
        .collect();
    for (path, text) in [
        ("package.json", "{\"name\":\"shop\"}".to_string()),
        (
            "server/orders.js",
            "const express = require('express');\nconst db = require('./db');\nconst app = express();\n\nfunction listOrders(req, res) { res.json(db.loadOrders()); }\nfunction createOrder(req, res) { res.json(db.insertOrder(req.body)); }\n\napp.get('/api/orders', listOrders);\napp.post('/api/orders', createOrder);\napp.post('/api/refunds', createRefund);\n".to_string(),
        ),
        (
            "server/db.js",
            format!("const pool = require('./pool');\nfunction loadOrders() {{\n  return pool.query('SELECT id FROM orders');\n}}\nfunction loadStatuses() {{\n  return pool.query('SELECT id, status FROM orders');\n}}\nfunction dumpOrders() {{\n  return pool.query('SELECT * FROM orders');\n}}\nfunction insertOrder(o) {{\n  return pool.query('INSERT INTO orders (id, status) VALUES ($1, $2)', [o.id, o.status]);\n}}\n{callers}module.exports = {{ loadOrders, loadStatuses, dumpOrders, insertOrder }};\n"),
        ),
        (
            "db/migrations/001.sql",
            "CREATE TABLE orders (id INTEGER PRIMARY KEY, status TEXT);\n".to_string(),
        ),
        (
            "web/client.js",
            "export async function fetchOrders() {\n  return fetch('/api/orders');\n}\nexport async function submitOrder(o) {\n  return fetch('/api/orders', { method: 'POST', body: o });\n}\nexport async function refund(o) {\n  return fetch('/api/refunds', { method: 'POST', body: o });\n}\n".to_string(),
        ),
    ] {
        let full = repo.root().join(path);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, text).unwrap();
    }
    fs::create_dir_all(repo.home()).unwrap();
    assert!(repo.pano(&["index"]).status.success());
    repo
}

#[test]
fn kind_is_another_name_for_sim() {
    let repo = shop();
    let answer = |command: &str, flag: &str| {
        let mut v = repo.json(&[command, "createOrder", flag, "remove"]);
        v["data"]["simulation"]["elapsed_us"] = Value::Null;
        v["data"]["simulation"]["summary"] = Value::Null;
        v["data"].clone()
    };
    let want = answer("simulate", "--sim");
    assert_eq!(want["simulation"]["is_breaking"], true);
    for (command, flag) in [("simulate", "--kind"), ("blast", "--kind"), ("blast", "--sim")] {
        assert_eq!(answer(command, flag), want, "{command} {flag}");
    }
}

#[test]
fn blast_says_how_many_rows_it_hides() {
    let repo = shop();
    let rows = |out: &str, mark: &str| out.lines().filter(|l| l.starts_with(mark)).count();
    let total = repo.json(&["blast", "loadOrders"])["data"]["blast"]["direct_callers"]
        .as_array()
        .unwrap()
        .len();
    assert!(total > 15, "{total}");

    let hint = |hidden: usize| format!("  ... (+{hidden} more; pass --limit 0 for all)");
    for (args, shown) in [(vec![], total), (vec!["--limit", "4"], 4), (vec!["--limit", "0"], total)] {
        let mut command = vec!["blast", "loadOrders"];
        command.extend(&args);
        let out = repo.ok(&command);
        assert_eq!(rows(&out, "  <- "), shown, "{args:?}: {out}");
        assert_eq!(out.contains(&hint(total - shown)), shown < total, "{args:?}: {out}");
    }
    // Callees are rows too, not only a number.
    let out = repo.ok(&["blast", "createOrder"]);
    assert_eq!(rows(&out, "  -> insertOrder"), 1, "{out}");
    let out = repo.ok(&["simulate", "loadOrders", "--sim", "remove", "--limit", "2"]);
    assert_eq!(rows(&out, "  BROKEN"), 2, "{out}");
}

#[test]
fn blast_of_a_handler_lists_only_the_consumers_of_its_method() {
    let repo = shop();
    let consumers = |target: &str| {
        repo.json(&["blast", target])["data"]["blast"]["contract_consumers"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["contract_type"] == "http")
            .map(|c| c["consumer_name"].as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(consumers("createOrder"), ["submitOrder"]);
    assert_eq!(consumers("listOrders"), ["fetchOrders"]);
    // The file serves every route in it, also when the target is only its path.
    assert_eq!(consumers("file:server/orders.js").len(), 3);
    assert_eq!(consumers("server/orders.js").len(), 3);
}

#[test]
fn blast_of_a_path_starts_from_the_symbols_of_that_file_only() {
    let repo = Repo { dir: TempDir::new().unwrap() };
    fs::create_dir_all(repo.home()).unwrap();
    let beat = "package main\n\nfunc runHeartbeat() int {\n\treturn 1\n}\n";
    let test = "package main\n\nimport \"testing\"\n\nfunc TestBeat(t *testing.T) {\n\tif runHeartbeat() != 1 {\n\t\tt.Fatal(\"no beat\")\n\t}\n}\n";
    for dir in ["bot", "copy/bot"] {
        fs::create_dir_all(repo.root().join(dir)).unwrap();
        fs::write(repo.root().join(dir).join("go.mod"), "module example.com/bot\n\ngo 1.24\n").unwrap();
        fs::write(repo.root().join(dir).join("main.go"), beat).unwrap();
        fs::write(repo.root().join(dir).join("main_test.go"), test).unwrap();
    }
    repo.ok(&["index"]);
    let v = repo.json(&["blast", "bot/main.go", "--tests"]);
    let blast = &v["data"]["blast"];
    let paths = |list: &Value| {
        let mut paths: Vec<String> = list
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["file_path"].as_str().unwrap().to_string())
            .collect();
        paths.sort();
        paths.dedup();
        paths
    };
    assert_eq!(paths(&blast["affected_tests"]), ["bot/main_test.go"], "{blast}");
    assert_eq!(paths(&blast["seeds"]), ["bot/main.go"], "{blast}");
}

#[test]
fn drop_column_skips_queries_that_do_not_use_the_column() {
    let repo = shop();
    let v = repo.json(&["simulate", "orders", "--sim", "drop_column", "--to", "status"]);
    let names = |list: &Value| {
        let mut names: Vec<String> = list
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["name"].as_str().unwrap().to_string())
            .collect();
        names.sort();
        names
    };
    let sim = &v["data"]["simulation"];
    let sites = sim["drifted_contracts"].as_array().unwrap();
    let with = |severity: &str| {
        let mut names: Vec<&str> = sites
            .iter()
            .filter(|s| s["severity"] == severity)
            .map(|s| s["consumer_symbol"].as_str().unwrap())
            .collect();
        names.sort_unstable();
        names
    };
    assert_eq!(with("breaking"), ["insertOrder", "loadStatuses"]);
    // `SELECT *` reads the column without naming it, so it is only a warning.
    assert_eq!(with("warning"), ["dumpOrders"]);
    let using = ["dumpOrders", "insertOrder", "loadStatuses"];
    assert_eq!(names(&sim["resolved_targets"]), using);
    assert_eq!(names(&v["data"]["blast"]["seeds"]), using);
    let shown = repo.ok(&["simulate", "orders", "--sim", "drop_column", "--to", "status"]);
    assert!(shown.contains("in `insertOrder`: "), "{shown}");
    assert!(!shown.contains("seed: loadOrders"), "{shown}");
    assert!(!shown.contains("server/db.js:3)"), "{shown}");
}

/// An indexed repository with `files`.
fn repo_of(files: &[(&str, &str)]) -> Repo {
    let repo = Repo {
        dir: TempDir::new().unwrap(),
    };
    for (path, text) in files {
        let full = repo.root().join(path);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, text).unwrap();
    }
    fs::create_dir_all(repo.home()).unwrap();
    assert!(repo.pano(&["index"]).status.success());
    repo
}

/// Python handlers and TypeScript clients whose names differ only in case style, with a client of
/// unknown method, clients of a method that nobody serves, and a table without a handler.
fn polyglot() -> Repo {
    repo_of(&[
        (
            "svc/shipments.py",
            "from fastapi import FastAPI\n\napp = FastAPI()\n\n\n@app.get(\"/api/shipments\")\ndef list_shipments():\n    return []\n\n\n@app.post(\"/api/shipments\")\ndef create_shipment():\n    return {}\n",
        ),
        (
            "svc/orders.py",
            "from fastapi import FastAPI\nfrom svc.db import fetch_orders, insert_order\n\napp = FastAPI()\n\n\n@app.get(\"/api/orders\")\ndef list_orders():\n    return fetch_orders()\n\n\n@app.post(\"/api/orders\")\ndef create_order(payload: dict):\n    return insert_order(payload)\n\n\n@app.get(\"/api/unused\")\ndef unused_route():\n    return []\n",
        ),
        (
            "svc/db.py",
            "def fetch_orders():\n    return conn.execute(\"SELECT id, total FROM orders\")\n\n\ndef insert_order(o):\n    conn.execute(\"INSERT INTO orders (id, total) VALUES (?, ?)\", o)\n\n\ndef fetch_users():\n    return conn.execute(\"SELECT id FROM users\")\n\n\ndef read_all():\n    return conn.execute(\"SELECT id FROM ledger\")\n",
        ),
        (
            "svc/schema.sql",
            "CREATE TABLE orders (id INTEGER, total INTEGER);\nCREATE TABLE users (id INTEGER);\nCREATE TABLE ledger (id INTEGER);\n",
        ),
        (
            "tests/test_orders.py",
            "from svc.orders import create_order\n\n\ndef test_create_order():\n    create_order({\"id\": 1})\n",
        ),
        (
            "web/api.ts",
            "export async function createShipment() {\n  return fetch('/api/shipments', { method: 'POST' });\n}\nexport async function readShipments() {\n  return fetch('/api/shipments');\n}\nexport async function listOrders() {\n  return fetch('/api/orders');\n}\nexport async function saveOrder(o: unknown) {\n  return fetch('/api/orders', { method: 'PUT', body: JSON.stringify(o) });\n}\nexport async function sendDynamic(init: RequestInit) {\n  return fetch('/api/orders', init);\n}\n",
        ),
        (
            "web/page.ts",
            "import { createShipment, listOrders } from './api';\nexport function shipmentPage() {\n  return createShipment();\n}\nexport function orderPage() {\n  return listOrders();\n}\n",
        ),
    ])
}

/// Sorted `field` values of a JSON list.
fn field(list: &Value, field: &str) -> Vec<String> {
    let mut out: Vec<String> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v[field].as_str().unwrap_or_default().to_string())
        .collect();
    out.sort();
    out
}

#[test]
fn blast_keeps_the_consumer_that_differs_from_its_handler_only_in_case() {
    let repo = polyglot();
    let blast = repo.json(&["blast", "create_shipment"])["data"]["blast"].clone();
    assert_eq!(field(&blast["seeds"], "name"), ["create_shipment"], "{blast}");
    assert_eq!(field(&blast["contract_consumers"], "consumer_name"), ["createShipment"]);
    assert!(field(&blast["direct_callers"], "name").contains(&"createShipment".to_string()));
    assert_eq!(field(&blast["transitive_callers"], "name"), ["page.ts", "shipmentPage"]);

    // The other spelling is the client. With both as seeds, one still calls the other.
    let client = repo.json(&["blast", "createShipment"])["data"]["blast"].clone();
    assert_eq!(field(&client["seeds"], "name"), ["createShipment"]);
    let both = repo.json(&["blast", "create_shipment | createShipment"])["data"]["blast"].clone();
    assert_eq!(both["seeds"].as_array().unwrap().len(), 2);
    assert_eq!(field(&both["contract_consumers"], "consumer_name"), ["createShipment"]);
    assert!(field(&both["direct_callers"], "name").contains(&"createShipment".to_string()));

    let sim = repo.json(&["simulate", "create_shipment", "--sim", "remove"])["data"]["simulation"]
        .clone();
    assert!(field(&sim["broken_callers"], "name").contains(&"createShipment".to_string()), "{sim}");
}

/// A rename changes the name of a function and nothing else, so it breaks the code that spells the
/// name and leaves the clients of a URL, a table or a topic alone.
#[test]
fn a_rename_breaks_only_the_code_that_spells_the_name() {
    let repo = repo_of(&[
        (
            "svc/orders.py",
            "from fastapi import FastAPI\n\napp = FastAPI()\n\n\n@app.post(\"/api/orders\")\ndef create_order(payload: dict):\n    return payload\n\n\n@app.get(\"/api/orders\")\ndef list_orders():\n    return []\n\n\ndef first_order():\n    return list_orders()\n",
        ),
        (
            "web/server.js",
            "const express = require('express');\nconst app = express();\nfunction showCart(req, res) {}\napp.get('/cart', showCart);\n",
        ),
        (
            "web/api.ts",
            "import { invoke } from '@tauri-apps/api/core';\nexport function createOrder() {\n  return fetch('/api/orders', { method: 'POST' });\n}\nexport function readOrders() {\n  return fetch('/api/orders');\n}\nexport function saveFile() {\n  return invoke('save_file');\n}\nexport function readCart() {\n  return fetch('/cart');\n}\n",
        ),
        ("web/page.ts", "import { createOrder } from './api';\nexport function page() {\n  return createOrder();\n}\n"),
        (
            "src-tauri/src/main.rs",
            "#[tauri::command]\nfn save_file() -> bool {\n    true\n}\n",
        ),
    ]);
    let rename = |symbol: &str| {
        repo.json(&["simulate", symbol, "--sim", "rename", "--to", "x1"])["data"]["simulation"].clone()
    };
    for (symbol, broken, drifted) in [
        ("create_order", vec![], vec![]),
        ("list_orders", vec!["first_order"], vec![]),
        // The registration `app.get('/cart', showCart)` spells the name; the client does not.
        ("showCart", vec!["GET /cart", "server.js"], vec![]),
        ("save_file", vec!["saveFile"], vec!["saveFile"]),
    ] {
        let sim = rename(symbol);
        assert_eq!(field(&sim["broken_callers"], "name"), broken, "{symbol}: {sim}");
        assert_eq!(field(&sim["drifted_contracts"], "consumer_symbol"), drifted, "{symbol}: {sim}");
        assert_eq!(sim["is_breaking"], !broken.is_empty(), "{symbol}: {sim}");
    }
    // The page behind the client is not reached either.
    assert_eq!(rename("create_order")["transitive_impact"], json!([]));

    // Removing the handler still breaks the client.
    let removed = repo.json(&["simulate", "create_order", "--sim", "remove"])["data"]["simulation"].clone();
    assert_eq!(field(&removed["broken_callers"], "name"), ["POST /api/orders", "createOrder"], "{removed}");
    assert_eq!(removed["is_breaking"], true);
}

#[test]
fn blast_accepts_routes_contract_keys_and_tables() {
    let repo = polyglot();
    let blast = |target: &str| {
        let out = repo.pano(&["blast", target, "--json"]);
        assert_eq!(out.status.code(), Some(0), "{target}: {}", text(&out));
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["data"]["blast"].clone()
    };
    for (target, seeds, consumers) in [
        ("POST /api/shipments", vec!["create_shipment"], vec!["createShipment"]),
        ("http::POST::/api/shipments", vec!["create_shipment"], vec!["createShipment"]),
        (
            "/api/shipments",
            vec!["create_shipment", "list_shipments"],
            vec!["createShipment", "readShipments"],
        ),
        ("table::orders", vec!["schema.sql"], vec!["fetch_orders", "insert_order"]),
        ("table::users", vec!["schema.sql"], vec!["fetch_users"]),
        // No symbol has this name, so the bare word is the table.
        ("ledger", vec!["schema.sql"], vec!["read_all"]),
        ("/api/unused", vec!["unused_route"], vec![]),
        // Nobody serves PUT, so the clients are all there is.
        ("PUT /api/orders", vec![], vec!["saveOrder", "sendDynamic"]),
    ] {
        let got = blast(target);
        assert_eq!(field(&got["seeds"], "name"), seeds, "{target}");
        assert_eq!(field(&got["contract_consumers"], "consumer_name"), consumers, "{target}");
        let direct = field(&got["direct_callers"], "name");
        assert!(consumers.iter().all(|c| direct.contains(&c.to_string())), "{target}: {direct:?}");
    }
    // The file that defines `orders` also defines `users`.
    assert!(!field(&blast("table::orders")["direct_callers"], "name").contains(&"fetch_users".into()));
    assert!(field(&blast("/api/orders")["transitive_callers"], "name").contains(&"orderPage".into()));
    assert_eq!(field(&blast("table::orders")["affected_tests"], "test_name"), ["test_create_order"]);
    let tests = repo.ok(&["blast", "table::orders", "--tests"]);
    assert!(tests.contains("test_create_order"), "{tests}");
}

/// For each contract of the index, a blast of its key finds exactly the consumers that
/// `check --contracts` lists, and removing nothing else changes that.
#[test]
fn blast_of_every_contract_key_finds_the_consumers_of_that_contract() {
    let repo = polyglot();
    let report = repo.json(&["check", "--contracts"])["data"]["contracts"].clone();
    let groups = report["groups"].as_array().unwrap();
    assert!(groups.len() >= 7, "{report}");
    for group in groups {
        let key = group["key"].as_str().unwrap();
        let out = repo.pano(&["blast", key, "--json"]);
        assert_eq!(out.status.code(), Some(0), "{key}: {}", text(&out));
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        let mut found: Vec<(String, u64)> = v["data"]["blast"]["contract_consumers"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["key"] == key && c["contract_type"] == group["contract_type"])
            .map(|c| {
                (c["consumer_file"].as_str().unwrap().into(), c["consumer_line"].as_u64().unwrap())
            })
            .collect();
        let mut known: Vec<(String, u64)> = group["consumers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| (c["file_path"].as_str().unwrap().into(), c["line"].as_u64().unwrap()))
            .collect();
        found.sort();
        known.sort();
        assert_eq!(found, known, "{key}");
    }
}

#[test]
fn a_route_under_an_unknown_prefix_does_not_look_like_a_path_parameter() {
    let repo = Repo { dir: TempDir::new().unwrap() };
    fs::create_dir_all(repo.root()).unwrap();
    for (path, text) in [
        (
            "main.py",
            "import os\n\nfrom fastapi import FastAPI\n\nimport admin\n\napp = FastAPI()\napp.include_router(admin.router, prefix=os.environ[\"P\"])\n",
        ),
        (
            "admin.py",
            "from fastapi import APIRouter\n\nrouter = APIRouter()\n\n\n@router.get(\"/users/{user_id}\")\ndef one_user(user_id: str) -> dict:\n    return {}\n",
        ),
    ] {
        fs::write(repo.root().join(path), text).unwrap();
    }
    fs::create_dir_all(repo.home()).unwrap();
    repo.ok(&["index"]);
    let key = "http::GET::/{unresolved_prefix}/users/{param}";
    for args in [&["check", "--contracts"][..], &["find", "one_user"], &["check", "--contracts", "--json"]] {
        let shown = repo.ok(args);
        assert!(shown.contains(key), "{args:?}: {shown}");
        assert!(!shown.contains("/{param}/users"), "{args:?}: {shown}");
    }
    for target in [key, "GET /{unresolved_prefix}/users/{user_id}"] {
        assert!(repo.ok(&["blast", target]).contains("one_user"), "{target}");
    }
    // Without the prefix the path is one that the server does not serve.
    assert_eq!(repo.pano(&["blast", "GET /users/{user_id}"]).status.code(), Some(1));
}

#[test]
fn blast_of_an_unknown_target_fails() {
    let repo = polyglot();
    for target in ["nonexistent_xyz", "/api/nope", "GET /api/nope/{id}", "table::nope", "file:no.py"] {
        let out = repo.pano(&["blast", target]);
        assert_eq!(out.status.code(), Some(1), "{target}: {}", text(&out));
        assert!(text(&out).contains(&format!("MISSING: {target}")), "{}", text(&out));
        let out = repo.pano(&["blast", target, "--json"]);
        assert_eq!(out.status.code(), Some(1), "{target}");
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(v["warnings"][0].as_str().unwrap().starts_with("MISSING: "), "{v}");
    }
    // Known names with an empty answer are no miss.
    for target in ["create_order & kind:class", "diff:", "cycles:", "GET /api/unused"] {
        let shown = repo.ok(&["blast", target]);
        assert!(!shown.contains("MISSING"), "{target}: {shown}");
    }
}

#[test]
fn a_client_of_unknown_method_breaks_only_when_its_path_has_no_handler_left() {
    let repo = polyglot();
    fs::write(
        repo.root().join("web/unused.ts"),
        "export async function sendUnused(init: RequestInit) {\n  return fetch('/api/unused', init);\n}\n",
    )
    .unwrap();
    repo.ok(&["index"]);
    for (args, client, path_is_served) in [
        // The GET handler stays on the path.
        (&["create_order", "--sim", "remove"][..], "sendDynamic", true),
        (&["POST /api/orders", "--sim", "change_route", "--to", "/api/v2/orders"][..], "sendDynamic", true),
        (&["GET /api/unused", "--sim", "change_route", "--to", "POST /api/unused"][..], "sendUnused", true),
        // No handler stays on the path.
        (&["/api/orders", "--sim", "change_route", "--to", "/api/v2/orders"][..], "sendDynamic", false),
        (&["/api/unused", "--sim", "change_route", "--to", "/api/v2/unused"][..], "sendUnused", false),
        (&["unused_route", "--sim", "remove"][..], "sendUnused", false),
    ] {
        let mut command = vec!["simulate"];
        command.extend_from_slice(args);
        let sim = repo.json(&command)["data"]["simulation"].clone();
        let mut seen = 0;
        let mut breaks = false;
        for (list, name) in [("broken_callers", "name"), ("drifted_contracts", "consumer_symbol")] {
            for site in sim[list].as_array().unwrap() {
                let dynamic = site[name] == client;
                seen += u32::from(dynamic);
                breaks |= site["severity"] == "breaking";
                let warned = dynamic && path_is_served;
                assert_eq!(site["severity"] == "warning", warned, "{args:?}: {site}");
                let marked = site["reason"].as_str().unwrap().contains("[Dynamic method]");
                assert_eq!(marked, warned, "{args:?}: {site}");
            }
        }
        assert_eq!(sim["is_breaking"], breaks, "{args:?}: {sim}");
        assert!(seen >= 2, "{args:?}: {sim}");
    }
    // The PUT client is broken already. The POST handler never served it.
    let sim = repo.json(&["simulate", "create_order", "--sim", "remove"])["data"]["simulation"]
        .clone();
    assert!(!sim.to_string().contains("saveOrder"), "{sim}");
}

#[test]
fn find_shows_only_the_contract_flows_of_its_matches() {
    let repo = polyglot();
    let flows = |query: &str| -> Vec<String> {
        let shown = repo.ok(&["find", query]);
        shown
            .lines()
            .filter(|l| l.contains("-[cross-tier"))
            .map(|l| {
                let to = l.split("]-> ").nth(1).unwrap();
                let name = |s: &str| s.trim().split(' ').next().unwrap().to_string();
                format!("{} {}", name(l), name(to))
            })
            .collect()
    };
    let only = ["createShipment create_shipment"];
    for query in ["create_shipment <-1", "http::POST::/api/shipments", "POST /api/shipments"] {
        assert_eq!(flows(query), only, "{query}");
    }
    assert!(!flows("create_shipment").iter().any(|f| f.contains("rder")));

    let first_contract = |query: &str| -> String {
        let shown = repo.ok(&["find", query]);
        let at = shown.lines().position(|l| l == "CONTRACTS:");
        let at = at.unwrap_or_else(|| panic!("{query}: {shown}"));
        shown.lines().nth(at + 1).unwrap().to_string()
    };
    assert!(first_contract("listOrders ~> list_orders").contains("http::GET::/api/orders "));
    assert!(first_contract("http::POST::/api/shipments").contains("http::POST::/api/shipments "));

    // Both handlers of the path are on the other side of the drift.
    for handler in ["list_orders", "create_order"] {
        let shown = repo.ok(&["find", &format!("saveOrder ~> {handler}")]);
        assert!(shown.contains("PUT /api/orders (drift)]-> "), "{shown}");
        assert!(shown.contains(&format!("(drift)]-> {handler} ")), "{shown}");
    }
}

#[test]
fn status_in_a_linked_worktree_reports_the_index_it_reads() {
    let repo = polyglot();
    let git = |dir: &Path, args: &[&str]| {
        let out = Command::new("git").current_dir(dir).args(args).output().unwrap();
        assert!(out.status.success(), "{args:?}: {}", text(&out));
    };
    git(&repo.root(), &["init", "-q", "-b", "main"]);
    fs::write(repo.root().join(".gitignore"), ".panograph/\n").unwrap();
    git(&repo.root(), &["add", "-A"]);
    git(&repo.root(), &["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init"]);
    let linked = repo.dir.path().join("linked");
    git(&repo.root(), &["worktree", "add", "-q", "-b", "side", linked.to_str().unwrap()]);
    let at = linked.to_str().unwrap();

    // No index anywhere: a worktree does not hide that.
    fs::rename(repo.root().join(".panograph"), repo.dir.path().join("kept")).unwrap();
    assert!(repo.ok(&["-C", at, "status"]).contains("index: not_indexed"));
    fs::rename(repo.dir.path().join("kept"), repo.root().join(".panograph")).unwrap();
    assert!(repo.pano(&["index"]).status.success());

    let status = || {
        let v = repo.json(&["-C", at, "status"]);
        assert_eq!(v["data"]["index"]["kind"], "panograph", "{v}");
        assert_eq!(v["data"]["worktree_overlay"], true);
        assert_eq!(v["freshness"]["worktree_overlay"], true);
        v
    };
    let fresh = status();
    assert!(fresh["data"]["index"]["worktree_manifest"].is_null());
    assert_eq!(fresh["data"]["index"]["overlay_present"], false);
    assert!(!linked.join(".panograph").exists(), "status must not write");

    fs::write(linked.join("web/late.ts"), "export function onlyLinked() {\n  return 1;\n}\n").unwrap();
    let found = repo.json(&["-C", at, "find", "onlyLinked"]);
    let used = status();
    assert_eq!(used["data"]["index"]["overlay_present"], true);
    assert_eq!(used["snapshot_epoch"], found["snapshot_epoch"]);
    assert!(repo.ok(&["-C", at, "status"]).contains("index: panograph (worktree overlay on "));
    assert!(repo.ok(&["status"]).contains("index: panograph (.panograph/)"));
}

#[test]
fn why_ignored_says_when_the_path_does_not_exist() {
    let repo = polyglot();
    fs::write(repo.root().join(".panographignore"), "*.log\n").unwrap();
    let result = |path: &str| {
        let shown = repo.ok(&["check", "--why-ignored", path]);
        shown.lines().find_map(|l| l.strip_prefix("result: ")).unwrap().to_string()
    };
    assert_eq!(result("svc/db.py"), "INCLUDED");
    assert_eq!(
        result("svc/nope.py"),
        "NOT FOUND (path does not exist on disk; would be INCLUDED if created)"
    );
    assert_eq!(result("svc/nope.log"), "IGNORED");
    let v = repo.json(&["check", "--why-ignored", "svc/nope.py"]);
    assert_eq!(v["data"]["exists"], false);
}

#[test]
fn a_fastapi_app_is_not_dead_code() {
    let repo = Repo::new();
    let out = repo.ok(&["check", "--dead", "--limit", "0"]);
    assert!(!out.contains("  app ("), "{out}");
    assert!(out.contains("  list_customers ("), "{out}");
}

#[test]
fn simulate_and_status_forward_to_blast_and_check() {
    let repo = Repo::new();
    let strip = |mut v: Value| {
        v["data"]["simulation"]["elapsed_us"] = Value::Null;
        v["data"]["simulation"]["summary"] = Value::Null;
        v["data"].clone()
    };
    assert_eq!(
        strip(repo.json(&["simulate", "create_order", "--sim", "remove"])),
        strip(repo.json(&["blast", "create_order", "--sim", "remove"])),
    );
    assert_eq!(repo.pano(&["simulate", "nope_fn", "--sim", "remove"]).status.code(), Some(1));
    let status = repo.json(&["status"]);
    assert_eq!(status["command"], "check");
    assert_eq!(status["data"]["index"], repo.json(&["check", "--status"])["data"]["index"]);
}

// ---------------------------------------------------------------------------------------------
// Find
// ---------------------------------------------------------------------------------------------

#[test]
fn find_lines_prints_the_exact_range() {
    let repo = Repo::new();
    let source = fs::read_to_string(repo.root().join("web/huge.ts")).unwrap();
    let want: String = source
        .lines()
        .enumerate()
        .skip(99)
        .take(5)
        .map(|(i, l)| format!("{}\t{l}\n", i + 1))
        .collect();
    for args in [
        ["find", "web/huge.ts", "--lines", "100..104"],
        ["find", "./web/huge.ts", "--lines", "100-104"],
    ] {
        assert_eq!(repo.ok(&args), format!("READ: web/huge.ts:100-104\n{want}"));
    }
    // The range is cut at the end of the file, and the header says so.
    assert!(repo.ok(&["find", "web/huge.ts", "--lines", "404..900"]).starts_with("READ: web/huge.ts:404-404\n"));

    for (args, message) in [
        (vec!["web/huge.ts", "--lines", "9000..9001"], "404 line(s)"),
        (vec!["web/nope.ts", "--lines", "1..2"], "not an indexed file"),
        (vec!["../home", "--lines", "1..2"], "not an indexed file"),
        (vec!["web/huge.ts", "--lines", "9..3"], "after end line"),
        (vec!["web/huge.ts", "--lines", "0..3"], "START..END"),
        (vec!["web/huge.ts", "--lines", "1..2", "--mode", "map"], "cannot be used"),
    ] {
        let mut full = vec!["find"];
        full.extend(&args);
        let out = repo.pano(&full);
        assert!(!out.status.success(), "{args:?}");
        assert!(text(&out).contains(message), "{args:?}: {}", text(&out));
    }
}

#[test]
fn omitted_line_hints_can_be_run_as_printed() {
    let repo = Repo::new();
    let shown = repo.ok(&["find", "hugeReducer"]);
    let hint = shown
        .lines()
        .find_map(|l| l.split_once("omitted — pano ").map(|(_, r)| r.trim_end_matches(']')))
        .unwrap_or_else(|| panic!("no hint: {shown}"));
    let args: Vec<&str> = hint.split(' ').collect();
    assert!(repo.ok(&args).starts_with("READ: web/huge.ts:"), "{hint}");
}

#[test]
fn top_ranked_body_stays_whole_up_to_200_lines() {
    let repo = Repo::new();
    let bell = repo.ok(&["find", "notificationBell"]);
    assert!(bell.contains("(notificationBell, full):"), "{bell}");
    assert!(!bell.contains("omitted"), "{bell}");
    // One named function gets the budget that nothing else needs, up to 400 lines.
    let huge = repo.ok(&["find", "hugeReducer"]);
    let lines = huge.lines().filter(|l| l.contains("acc += input[")).count();
    assert!(lines > 300 && huge.len() <= 22_000, "{lines} lines, {} chars", huge.len());
    assert!(huge.contains("return acc;") && huge.contains("omitted"), "the end stays: {huge}");
    // Two whole bodies must not push the other files out of the output.
    let bag = repo.ok(&["find", "notificationBell hugeReducer submitOrder stepOne"]);
    assert!(bag.len() <= 22_000);
    for name in ["notificationBell", "hugeReducer, sliced", "submitOrder, full", "stepOne, full"] {
        assert!(bag.contains(name), "missing {name}: {bag}");
    }
}

#[test]
fn malformed_selectors_warn_first_and_plain_language_does_not() {
    let repo = Repo::new();
    for query in [
        "(unclosed",
        "create_order)",
        "kind:banana",
        "foo:bar",
        "create_order ~>",
        "create_order & ",
        "file:api/* & (create_order",
    ] {
        for format in ["tree", "raw", "tty"] {
            let shown = repo.ok(&["find", query, "--format", format]);
            let top = shown.trim_start_matches("```\n");
            assert!(
                top.starts_with("WARNING: selector syntax error"),
                "{query} ({format}): {shown}"
            );
            assert_eq!(shown.matches("WARNING: selector").count(), 1, "{shown}");
        }
        let v = repo.json(&["find", query]);
        assert!(v["warnings"][0].as_str().unwrap().starts_with("WARNING: selector syntax error"));
        // Matches for the words of a broken selector would pass for its answer.
        let shown = repo.ok(&["find", query]);
        assert!(shown.contains("| 0 match(es) "), "{query}: {shown}");
        for section in ["SRC:", "FLOW:", "OUTLINE:", "MISSING:"] {
            assert!(!shown.contains(section), "{query}: {shown}");
        }
        assert_eq!(repo.pano(&["find", query, "--strict-selector"]).status.code(), Some(1));
    }
    for query in [
        "How does Gin's Context bind JSON?",
        "notification bell component: Unread and All views",
        "How does FastAPI resolve Depends()?",
        "where is foo:bar parsed",
        "std::vec::Vec",
        "localhost:8080",
        "web/client.ts:2",
        "https://example.com/a",
        "create_order <-1",
        "(create_order | save_order) & ~test:",
    ] {
        let shown = repo.ok(&["find", query]);
        assert!(!shown.contains("WARNING"), "{query}: {shown}");
    }
}

#[test]
fn flow_queries_name_missing_symbols_and_absent_paths() {
    let repo = Repo::new();
    for query in [
        "doesNotExistXyz",
        "doesnotexistxyz",
        "create_order ~> doesNotExistXyz",
        "doesNotExistXyz ~> create_order",
        "doesNotExistXyz <-2",
        "(create_order | doesNotExistXyz) & ~test:",
    ] {
        let shown = repo.ok(&["find", query]);
        let missing = shown.lines().find(|l| l.starts_with("MISSING: "));
        assert_eq!(
            missing.map(str::to_ascii_lowercase).as_deref(),
            Some("missing: doesnotexistxyz"),
            "{query}: {shown}"
        );
    }
    // An excluded name is not a miss.
    assert!(!repo.ok(&["find", "create_order & ~doesNotExistXyz"]).contains("MISSING"));

    for args in [
        vec!["purge_orders ~> create_order"],
        vec!["purge_orders ~>2 create_order"],
        vec!["create_order ~> doesNotExistXyz"],
        vec!["purge_orders list_customers", "--mode", "flow"],
    ] {
        let mut full = vec!["find"];
        full.extend(&args);
        let shown = repo.ok(&full);
        if !shown.contains("FLOW:") {
            assert!(shown.contains("no path found"), "{args:?}: {shown}");
        }
    }
    let found = repo.ok(&["find", "create_order ~> save_order"]);
    assert!(!found.contains("no path found"), "{found}");
}

#[test]
fn repeated_callsites_give_one_flow() {
    let repo = Repo::new();
    // `stepOne` calls `stepTwo` on two lines.
    let v = repo.json(&["find", "stepOne ~> stepFour"]);
    let flows = v["data"]["result"]["flows"].as_array().unwrap();
    assert_eq!(flows.len(), 1, "{flows:?}");
    assert_eq!(flows[0]["nodes"].as_array().unwrap().len(), 4);
}

#[test]
fn undefined_contracts_show_only_when_asked_for() {
    let repo = Repo::new();
    let plain = repo.ok(&["find", "stepFour"]);
    assert!(!plain.contains("[Undef]"), "{plain}");
    let asked = repo.ok(&["find", "contract:env | stepFour"]);
    assert!(asked.contains("CHAIN_SECRET") && asked.contains("[Undef]"), "{asked}");
}

#[test]
fn find_header_shows_index_freshness() {
    let repo = Repo::new();
    let first = |args: &[&str]| repo.ok(args).lines().next().unwrap().to_string();
    assert!(first(&["find", "save_order"]).ends_with("· [fresh]"));
    assert!(first(&["find", "save_order", "--no-sync"]).ends_with("· [not synced]"));
    fs::write(repo.root().join("web/new.ts"), "export function brandNew() {}\n").unwrap();
    let synced = first(&["find", "brandNew"]);
    assert!(synced.contains("· [synced 1 file(s) in "), "{synced}");
    // The tag counts against the character budget.
    assert!(repo.ok(&["find", "save_order", "--max-chars", "700"]).len() <= 700);
}

#[test]
fn find_help_teaches_selectors_and_does_not_promise_a_sync_time() {
    let out = Command::new(env!("CARGO_BIN_EXE_pano")).args(["find", "--help"]).output().unwrap();
    let help = text(&out);
    for op in ["~>", "~>4", "<-2", "->2", "&", "|", "~test:", "file:", "literal:"] {
        assert!(help.contains(op), "missing {op}: {help}");
    }
    assert!(!help.contains("<6 ms"), "{help}");
    // Every example parses in strict mode.
    let repo = Repo::new();
    let examples: Vec<&str> = help
        .lines()
        .filter_map(|l| l.trim().strip_prefix("pano find '")?.split_once('\'').map(|(q, _)| q))
        .collect();
    assert_eq!(examples.len(), 6, "{help}");
    for query in examples {
        repo.ok(&["find", query, "--strict-selector"]);
    }
}

// ---------------------------------------------------------------------------------------------
// Tests, lists and viz
// ---------------------------------------------------------------------------------------------

#[test]
fn affected_tests_lists_test_cases_and_not_helpers() {
    let repo = Repo::new();
    let v = repo.json(&["blast", "save_order", "--tests"]);
    let names: Vec<&str> = v["data"]["tia"]["affected_tests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["test_name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["test_save_order", "test_create_order"]);
}

#[test]
fn blast_tests_json_preserves_full_blast_and_tia_schema() {
    let repo = Repo::new();
    let raw = repo.ok(&["blast", "save_order", "--tests", "--json"]);
    assert_eq!(raw.trim_end().lines().count(), 1, "JSON is compact: {raw}");
    let tests = repo.json(&["blast", "save_order", "--tests"]);
    let full = repo.json(&["blast", "save_order"]);
    let (picked, all) = (&tests["data"]["blast"], &full["data"]["blast"]);
    for list in [
        "seeds",
        "direct_callers",
        "transitive_callers",
        "callees",
        "contract_consumers",
        "affected_tests",
    ] {
        assert!(picked[list].is_array(), "{list} missing or non-array: {picked}");
        assert_eq!(picked[list], all[list], "{list}");
    }
    let names = |rows: &Value| -> Vec<String> {
        rows.as_array().unwrap().iter().map(|t| t["test_name"].as_str().unwrap().into()).collect()
    };
    assert_eq!(names(&picked["affected_tests"]), names(&tests["data"]["tia"]["affected_tests"]));
    // Every TIA row preserves canonical AffectedTest fields without omitting zero hit_count or file_path.
    for row in tests["data"]["tia"]["affected_tests"].as_array().unwrap() {
        assert!(row["test_name"].is_string(), "{row}");
        assert!(row["file_path"].is_string(), "{row}");
        assert_eq!(row["evidence"], "static", "{row}");
        assert!(row["hit_count"].is_u64(), "{row}");
        assert!(row["distance"].is_u64(), "{row}");
        assert!(row["covered_targets"].is_array(), "{row}");
    }
    let sim = repo.json(&["blast", "save_order", "--tests", "--sim", "remove"]);
    assert!(sim["data"]["blast"]["direct_callers"].is_array());
}

#[test]
fn affected_tests_keeps_attribute_marked_and_callback_style_tests() {
    let repo = Repo::new();
    for (path, text) in [
        ("rs/lib.rs", "pub fn encode() -> u8 { 1 }\n"),
        (
            "tests/codec.rs",
            "use rs::encode;\n\nstruct Harness;\n\nimpl Harness {\n    fn prepare(&self) -> u8 { encode() }\n}\n\n#[cfg(test)]\nfn helper() -> u8 { encode() }\n\n#[test]\nfn roundtrip() { assert_eq!(encode(), 1); }\n",
        ),
        (
            "web/chain.spec.ts",
            "import { stepTwo } from './chain';\ndescribe('chain', () => {\n  it('runs', () => { stepTwo(); });\n});\n",
        ),
        (
            "tests/conftest.py",
            "from api.routes import save_order\n\n\nclass Seeder:\n    def run(self):\n        return save_order({})\n",
        ),
    ] {
        let full = repo.root().join(path);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, text).unwrap();
    }
    let names = |target: &str| {
        let v = repo.json(&["blast", target, "--tests"]);
        let mut names: Vec<String> = v["data"]["tia"]["affected_tests"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["test_name"].as_str().unwrap().to_string())
            .collect();
        names.sort();
        names
    };
    assert_eq!(names("encode"), ["roundtrip"]);
    // `it(...)` cases have no symbol of their own, so their file stands for them.
    assert_eq!(names("stepTwo"), ["testChain", "web/chain.spec.ts"]);
    // `conftest.py` holds fixtures, not tests.
    assert_eq!(names("save_order"), ["test_create_order", "test_save_order"]);
}

#[test]
fn check_lists_say_how_many_rows_they_cut() {
    let repo = Repo::new();
    let many: String = (0..30).map(|i| format!("function unusedHelper{i}() {{ return {i}; }}\n")).collect();
    fs::write(repo.root().join("web/dead.ts"), many).unwrap();
    let rows = |out: &str| out.lines().filter(|l| l.contains("unusedHelper")).count();

    let cut = repo.ok(&["check", "--dead"]);
    let total: usize = cut.split("DEAD CODE: ").nth(1).unwrap().split(' ').next().unwrap().parse().unwrap();
    assert!(total >= 30, "{cut}");
    assert!(cut.contains(&format!("... (+{} more; pass --limit 0 for all)", total - 20)), "{cut}");
    let all = repo.ok(&["check", "--dead", "--limit", "0"]);
    assert_eq!(rows(&all), 30, "{all}");
    assert!(!all.contains("more; pass"), "{all}");
    assert!(repo.ok(&["check", "--contracts", "--limit", "1"]).contains("more; pass --limit 0 for all)"));
    assert!(!repo.ok(&["check", "--contracts"]).contains("more; pass"));
}

#[test]
fn viz_refuses_empty_graphs_and_keeps_the_whole_flow_path_bright() {
    let repo = Repo::new();
    let svg = repo.dir.path().join("out.svg");
    let svg_arg = svg.to_str().unwrap();
    for query in ["doesNotExistXyz", "(unclosedXyz"] {
        let out = repo.pano(&["viz", query, "--out", svg_arg]);
        assert_eq!(out.status.code(), Some(1));
        assert!(text(&out).contains("nothing was rendered"), "{}", text(&out));
        assert!(!svg.exists(), "an empty graph must not write a file");
    }

    repo.ok(&["viz", "stepOne ~> stepFour", "--mode", "flow", "--out", svg_arg]);
    let drawn = fs::read_to_string(&svg).unwrap();
    for name in ["stepOne", "stepTwo", "stepThree", "stepFour"] {
        assert!(drawn.contains(name), "{name} is not drawn");
    }
    assert!(!drawn.contains("opacity=\"0.85\""), "a card on the path is dimmed");
    assert!(!drawn.contains("opacity=\"0.08\""), "an edge on the path is dimmed");

    // An overview has no focus, so nothing in it is dimmed.
    repo.ok(&["viz", "--out", svg_arg]);
    let drawn = fs::read_to_string(&svg).unwrap();
    assert!(drawn.contains("opacity=\"1.00\""), "{drawn}");
    for dimmed in ["opacity=\"0.85\"", "opacity=\"0.08\""] {
        assert!(!drawn.contains(dimmed), "the overview has {dimmed}");
    }

    repo.ok(&["viz", "alphaOnly", "--out", svg_arg]);
    let drawn = fs::read_to_string(&svg).unwrap();
    assert!(drawn.contains("alpha-pkg"), "{drawn}");
    assert!(!drawn.contains("beta-pkg"), "a package without a match has a box");
}

#[test]
fn a_wrong_name_or_value_gets_the_next_step() {
    let repo = Repo::new();
    let hint = "did you mean: notificationBell";
    for args in [
        &["find", "notificatonBell"][..],
        &["blast", "notificatonBell"],
        &["check", "--impl", "notificatonBell"],
    ] {
        let shown = text(&repo.pano(args));
        assert!(shown.contains(hint), "{args:?}: {shown}");
    }
    assert!(!text(&repo.pano(&["blast", "zzqqxxyy"])).contains("did you mean"));
    assert!(repo.ok(&["find", "kind:clas"]).contains("did you mean `class`?"));
    assert!(repo.ok(&["check", "--contracts", "zzz"]).contains("nothing matches `zzz`"));

    for (args, code, message) in [
        (&["blast", "stepTwo", "--depth", "0"][..], 2, "0 is not in 1..=16"),
        (&["viz", "stepTwo", "--out", "x.png"], 2, "must end in `.svg` or `.html`"),
        (&["tui"], 1, "needs a terminal"),
        (&["-C", "no/such/dir", "status"], 1, "is not a directory"),
    ] {
        let out = repo.pano(args);
        assert_eq!(out.status.code(), Some(code), "{args:?}: {}", text(&out));
        assert!(text(&out).contains(message), "{args:?}: {}", text(&out));
    }
    let empty = TempDir::new().unwrap();
    let out = repo.pano(&["-C", empty.path().to_str().unwrap(), "find", "x"]);
    assert!(
        text(&out).contains("pano init") && text(&out).contains("pano index"),
        "{}",
        text(&out)
    );
}

#[test]
fn blast_no_sync_reads_the_index_as_it_is() {
    let repo = Repo::new();
    fs::write(
        repo.root().join("web/late.ts"),
        "import { stepFour } from './chain';\nexport function lateCaller() {\n  return stepFour();\n}\n",
    )
    .unwrap();
    assert!(!repo.ok(&["blast", "stepFour", "--no-sync"]).contains("lateCaller"));
    let simulated = repo.ok(&["simulate", "stepFour", "--sim", "remove", "--no-sync"]);
    assert!(!simulated.contains("lateCaller"), "{simulated}");
    assert!(repo.ok(&["blast", "stepFour"]).contains("lateCaller"));
}

// ---------------------------------------------------------------------------------------------
// MCP
// ---------------------------------------------------------------------------------------------

#[test]
fn mcp_compresses_bodies_sent_before_the_first_epoch() {
    let repo = Repo::new();
    let mut mcp = Mcp::start(&repo);
    let body = "INSERT INTO orders";
    let first = mcp.query(json!({ "query": "save_order" }));
    assert!(first.contains(body) && !first.contains("@seen"), "{first}");
    // Without `epoch` the caller still gets full bodies.
    let again = mcp.query(json!({ "query": "save_order" }));
    assert!(again.contains(body) && !again.contains("@seen"), "{again}");
    let second = mcp.query(json!({ "query": "save_order", "epoch": 1 }));
    assert!(second.contains("@seen") && !second.contains(body), "{second}");
    // A body this session never received is sent in full.
    let other = mcp.query(json!({ "query": "alphaOnly", "epoch": 1 }));
    assert!(other.contains("return 1;"), "{other}");

    // A new session starts empty.
    let mut fresh = Mcp::start(&repo);
    let text = fresh.query(json!({ "query": "save_order", "epoch": 1 }));
    assert!(text.contains(body), "{text}");
}

#[test]
fn mcp_omitted_line_hints_are_valid_tool_calls() {
    let repo = Repo::new();
    let mut mcp = Mcp::start(&repo);
    let shown = mcp.query(json!({ "query": "hugeReducer" }));
    assert!(!shown.contains("--lines"), "{shown}");
    let hint = shown
        .split("pano_query(query=\"web/huge.ts\", mode=\"read\", offset=")
        .nth(1)
        .unwrap_or_else(|| panic!("no hint: {shown}"));
    let (offset, rest) = hint.split_once(", limit=").unwrap();
    let offset: u64 = offset.parse().unwrap();
    let limit: u64 = rest.split_once(')').unwrap().0.parse().unwrap();
    let read = mcp.query(json!({ "query": "web/huge.ts", "mode": "read", "offset": offset, "limit": limit }));
    assert!(read.starts_with(&format!("READ: web/huge.ts:{offset}-{}", offset + limit - 1)), "{read}");
}

#[test]
fn mcp_reports_syntax_errors_misses_and_unresolved_simulations() {
    let repo = Repo::new();
    let mut mcp = Mcp::start(&repo);
    for query in ["(unclosedXyz", "kind:bananaXyz"] {
        let text = mcp.query(json!({ "query": query }));
        assert!(text.starts_with("WARNING: selector syntax error"), "{text}");
        assert!(!text.contains("No symbols matched"), "{text}");
    }
    let flow = mcp.query(json!({ "query": "create_order ~> doesNotExistXyz", "mode": "flow" }));
    assert!(flow.contains("MISSING: doesNotExistXyz") && flow.contains("no path found"), "{flow}");

    let (is_error, text) = mcp.call(
        "pano_impact",
        json!({ "action": "simulate", "target": "nope_fn", "edit": { "kind": "remove" } }),
    );
    // Recoverable states keep `isError: false`; the text carries the error.
    assert!(!is_error);
    assert!(text.starts_with("ERROR: SIMULATE target not resolved, breaking=unknown"), "{text}");
    let (_, text) = mcp.call(
        "pano_impact",
        json!({ "action": "simulate", "target": "create_order", "edit": { "kind": "change_route", "new_route": "/x" } }),
    );
    assert!(text.contains("breaking=true"), "{text}");
}

#[test]
fn mcp_tests_default_depth_matches_the_cli() {
    let repo = Repo::new();
    let mut mcp = Mcp::start(&repo);
    // testChain -> stepTwo -> stepThree -> stepFour is three hops.
    let (_, text) = mcp.call("pano_impact", json!({ "action": "tests", "target": "stepFour" }));
    assert!(text.contains("within depth 3"), "{text}");
    assert!(text.contains("testChain"), "{text}");
    let cli = repo.ok(&["blast", "stepFour", "--tests"]);
    assert!(cli.contains("within depth 3") && cli.contains("testChain"), "{cli}");
}

#[cfg(unix)]
#[test]
fn child_guard_stops_the_server_when_a_test_panics() {
    let repo = Repo::new();
    let port_file = repo.dir.path().join("port");
    let pid = std::panic::catch_unwind(|| {
        let server = ChildGuard(
            repo.command(&["mcp", "--sse", "--listen", "127.0.0.1:0", "--port-file"])
                .arg(Path::new(&port_file))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        std::panic::panic_any(server.id());
    })
    .unwrap_err()
    .downcast::<u32>()
    .unwrap();
    let alive = Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success();
    assert!(!alive, "server {pid} outlived its guard");
}

// ---------------------------------------------------------------------------------------------
// Repo-local framework packs
// ---------------------------------------------------------------------------------------------

#[test]
fn index_runs_the_ts_query_rules_of_a_repo_local_pack() {
    let repo = Repo::new();
    fs::write(
        repo.root().join("web/gate.ts"),
        "import { gate } from 'acme';\nexport function refund(id: string) {\n  return id;\n}\ngate.expose('/api/refunds', refund);\n",
    )
    .unwrap();
    let pack = repo.root().join(".panograph/frameworks/custom.toml");
    fs::create_dir_all(pack.parent().unwrap()).unwrap();
    let rule = "schema_version = 1\nid = \"acme\"\nname = \"Acme\"\nlanguages = [\"typescript\"]\n\n[[rules]]\nid = \"expose\"\nprimitive = \"ts_query\"\nemit = \"route\"\ndefault_method = \"POST\"\nquery = '(call_expression function: (member_expression property: (property_identifier) @_e) arguments: (arguments . (string) @route.path . (identifier) @route.handler) (#eq? @_e \"expose\"))'\n";
    fs::write(&pack, rule).unwrap();
    repo.ok(&["index"]);
    let flow = repo.ok(&["find", "POST /api/refunds"]);
    assert!(flow.contains("refund") && flow.contains("web/gate.ts"), "{flow}");

    // A query that cannot run stops the index and names the rule.
    fs::write(&pack, rule.replace("(call_expression", "(call_expresion")).unwrap();
    let out = repo.pano(&["index"]);
    assert!(!out.status.success());
    assert!(text(&out).contains("acme/expose"), "{}", text(&out));
}

#[test]
fn find_says_that_a_symbol_does_not_exist_although_its_words_do() {
    let repo = repo_of(&[
        ("src/orders.py", "def no_order_symbol_left(x):\n    return x\n\ndef load_orders():\n    return 1\n"),
        ("src/env.py", "import os\n\ndef secret():\n    return os.environ['ORDER_KEY_V2']\n"),
    ]);
    for absent in ["NoSuchOrderSymbol", "ordersLoadEngine", "order_left_symbol", "loadOrders9"] {
        let shown = repo.ok(&["find", absent]);
        assert!(shown.contains(&format!("MISSING: {absent}\n")), "{absent}: {shown}");
    }
    // A name in another case style, a part of a name, a word in the text and plain English.
    for present in ["loadOrders", "LoadOrders", "order_symbol", "orderSymbolLeft", "ORDER_KEY_V2", "symbol"] {
        let shown = repo.ok(&["find", present]);
        assert!(!shown.contains("MISSING"), "{present}: {shown}");
    }
}

#[test]
fn outline_rows_keep_the_name_of_the_symbol() {
    let members: String = ["db", "conn", "id"]
        .iter()
        .map(|n| format!("{n} = sqlite3.connect(\"app.{n}\")\n"))
        .collect();
    let repo = repo_of(&[(
        "store.py",
        &format!("import sqlite3\n\n{members}\ndef order(order):\n    return order\n\ndef load_rows():\n    return db.execute(conn, id)\n"),
    )]);
    let shown = repo.ok(&["find", "load_rows"]);
    for name in ["db", "conn", "id"] {
        assert!(shown.contains(&format!("variable {name} = sqlite3.connect(")), "{name}: {shown}");
    }
    assert!(!shown.contains("variable ="), "{shown}");
}

#[test]
fn a_larger_budget_prints_a_larger_body_whole() {
    let body: String = (0..500)
        .map(|i| format!("  acc += input[{i}] ?? {i}; // step {i} of the reducer\n"))
        .collect();
    let big = format!("export function giantReducer(input: number[]) {{\n  let acc = 0;\n{body}  return acc;\n}}\n");
    assert!(big.len() > 22_000);
    let repo = repo_of(&[("web/giant.ts", &big)]);
    let steps = |shown: &str| shown.lines().filter(|l| l.contains("acc += input[")).count();
    let default = repo.ok(&["find", "giantReducer"]);
    assert!(default.len() <= 22_000 && default.contains("omitted"), "{}", default.len());
    let whole = repo.ok(&["find", "--max-chars", "60000", "giantReducer"]);
    assert_eq!(steps(&whole), 500, "{}", whole.len());
    assert!(!whole.contains("omitted") && whole.len() <= 60_000);
}

#[test]
fn contracts_stay_inside_the_file_filter() {
    let repo = polyglot();
    let endpoints = |query: &str| -> Vec<String> {
        let v = repo.json(&["find", query]);
        let groups = v["data"]["result"]["contracts"].as_array().unwrap_or_else(|| panic!("{v}"));
        groups.iter().map(ToString::to_string).collect()
    };
    let all = endpoints("file:web/* | file:api/*");
    assert!(!all.is_empty());
    for (query, dir) in [("file:web/*", "web/"), ("file:api/*", "api/"), ("/api/orders file:web/*", "web/")] {
        for group in endpoints(query) {
            assert!(group.contains(&format!("\"file_path\":\"{dir}")), "{query}: {group}");
        }
    }
}

#[test]
fn a_contract_row_names_the_endpoint_inside_the_file_filter() {
    let page = "export default function Page() {\n  return null;\n}\n";
    let next = "{\"dependencies\":{\"next\":\"15.0.0\"}}";
    let repo = repo_of(&[
        ("package.json", next),
        ("alpha/src/app/home/page.tsx", page),
        ("beta/src/app/home/page.tsx", page),
    ]);
    for app in ["alpha", "beta"] {
        let shown = repo.ok(&["find", &format!("file:{app}* & kind:route")]);
        let row = shown.lines().find(|l| l.contains("/home -> ")).unwrap_or_else(|| panic!("{shown}"));
        let paths = shown.lines().find(|l| l.starts_with("PATHS")).unwrap_or("");
        assert!(row.contains(app) || (row.contains("@1") && paths.contains(app)), "{shown}");
        assert!(!shown.contains(if app == "alpha" { "beta/" } else { "alpha/" }), "{shown}");
    }
}

#[test]
fn a_worktree_shows_its_own_signatures_and_the_state_of_its_index() {
    let repo = repo_of(&[("lib/work.py", "def work1(x):\n    return x\n")]);
    let git = |dir: &Path, args: &[&str]| {
        let out = Command::new("git").current_dir(dir).args(args).output().unwrap();
        assert!(out.status.success(), "{args:?}: {}", text(&out));
    };
    git(&repo.root(), &["init", "-q", "-b", "main"]);
    fs::write(repo.root().join(".gitignore"), ".panograph/\n").unwrap();
    git(&repo.root(), &["add", "-A"]);
    git(&repo.root(), &["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init"]);
    let linked = repo.dir.path().join("linked");
    git(&repo.root(), &["worktree", "add", "-q", "-b", "side", linked.to_str().unwrap()]);
    let at = linked.to_str().unwrap();
    assert!(repo.pano(&["index"]).status.success());
    assert!(!repo.ok(&["status"]).contains("delta:"));

    let edited = "import functools\n\n@functools.cache\ndef work5(left: int, *, right: str = \"a\") -> str:\n    \"\"\"Join both.\"\"\"\n    return work1(left)\n\ndef work1(x, extra):\n    return x\n";
    fs::write(linked.join("lib/work.py"), edited).unwrap();
    let nodes = |args: &[&str]| -> Vec<(String, Value, Value)> {
        let v = repo.json(args);
        let matches = v["data"]["result"]["matches"].as_array().unwrap_or_else(|| panic!("{v}")).clone();
        matches
            .iter()
            .map(|m| &m["detail"])
            .filter(|d| d["kind"] == "function")
            .map(|d| (d["name"].as_str().unwrap().to_owned(), d["signature"].clone(), d["docstring"].clone()))
            .collect()
    };
    let mut in_worktree = nodes(&["-C", at, "find", "work1 work5"]);
    let shown = repo.ok(&["-C", at, "find", "work1"]);
    assert!(shown.contains("function work5(left: int, *, right: str = \"a\") -> str"), "{shown}");

    // The main index has the same texts once it holds the same source.
    fs::write(repo.root().join("lib/work.py"), edited).unwrap();
    let mut in_main = nodes(&["find", "work1 work5"]);
    in_worktree.sort_by_key(|n| n.0.clone());
    in_main.sort_by_key(|n| n.0.clone());
    assert_eq!(in_worktree.len(), 2);
    assert!(in_worktree.iter().all(|n| n.1.is_string()), "{in_worktree:?}");
    assert_eq!(in_worktree, in_main);

    let status = repo.ok(&["status"]);
    let delta = status.lines().find(|l| l.starts_with("delta: seq ")).unwrap_or_else(|| panic!("{status}"));
    assert!(delta.ends_with(" tombstoned)") && !delta.contains("(0 added"), "{delta}");

    let mut mcp = Mcp::start(&repo);
    let health = |mcp: &mut Mcp, path: &str| {
        mcp.call("pano_audit", json!({ "action": "health", "project_path": path })).1
    };
    assert!(health(&mut mcp, at).contains("worktree_overlay: true"));
    assert!(!health(&mut mcp, repo.root().to_str().unwrap()).contains("worktree_overlay"));
}

#[test]
fn worktree_overlay_keeps_contracts_signature_callers_missing_and_cold_mcp() {
    let repo = repo_of(&[
        (
            "api/server.js",
            "const app = require('express')();\nfunction getOrders(req, res) { res.json([]); }\napp.get('/api/orders', getOrders);\n",
        ),
        (
            "web/client.ts",
            "export const loadOrders = () => fetch('/api/orders');\n",
        ),
        (
            "lib/core.py",
            "def compute(x):\n    return x + 1\n",
        ),
        (
            "lib/caller.py",
            "from core import compute\ndef run():\n    return compute(1)\n",
        ),
        (
            "lib/gone.py",
            "def deleted_in_wt():\n    return 42\n",
        ),
    ]);
    let git = |dir: &Path, args: &[&str]| {
        let out = Command::new("git").current_dir(dir).args(args).output().unwrap();
        assert!(out.status.success(), "{args:?}: {}", text(&out));
    };
    git(&repo.root(), &["init", "-q", "-b", "main"]);
    fs::write(repo.root().join(".gitignore"), ".panograph/\n").unwrap();
    git(&repo.root(), &["add", "-A"]);
    git(&repo.root(), &["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init"]);
    let linked = repo.dir.path().join("linked-wt");
    git(&repo.root(), &["worktree", "add", "-q", "-b", "wt-feat", linked.to_str().unwrap()]);
    let at = linked.to_str().unwrap();

    // Index main checkout only; linked worktree has NO overlay yet.
    assert!(repo.pano(&["index"]).status.success());

    // P1-7: Cold MCP open on linked worktree with zero prior CLI sync must succeed!
    let mut mcp = Mcp::start(&repo);
    let (is_err, cold_out) =
        mcp.call("pano_query", json!({ "query": "compute", "project_path": at }));
    assert!(!is_err && cold_out.contains("def compute"), "cold MCP worktree failed: {cold_out}");

    // Now edit linked worktree:
    // 1. Add a route + client in worktree (P0-1)
    fs::write(
        linked.join("api/server.js"),
        "const app = require('express')();\nfunction getOrders(req, res) { res.json([]); }\nfunction getInvoices(req, res) { res.json([]); }\napp.get('/api/orders', getOrders);\napp.get('/api/invoices', getInvoices);\n",
    )
    .unwrap();
    fs::write(
        linked.join("web/client.ts"),
        "export const loadOrders = () => fetch('/api/orders');\nexport const loadInvoices = () => fetch('/api/invoices');\n",
    )
    .unwrap();
    // 2. Change arity/signature of `compute` in worktree while `lib/caller.py` is untouched (P0-2)
    fs::write(
        linked.join("lib/core.py"),
        "def compute(x, y=0):\n    return x + y\n",
    )
    .unwrap();
    // 3. Delete `lib/gone.py` in worktree and add a main-only file in main (P1-8)
    fs::remove_file(linked.join("lib/gone.py")).unwrap();
    fs::write(repo.root().join("lib/main_only.py"), "def only_in_main():\n    return 99\n").unwrap();
    let _ = repo.ok(&["find", "only_in_main"]); // triggers main delta sync

    // Verify P0-1: new worktree contract links `loadInvoices` -> `getInvoices`.
    let blast_inv = repo.ok(&["-C", at, "blast", "getInvoices"]);
    assert!(blast_inv.contains("loadInvoices"), "worktree contract missing: {blast_inv}");
    let sim_inv = repo.ok(&["-C", at, "simulate", "getInvoices", "--sim", "change_route", "--to", "/api/v2/invoices"]);
    assert!(sim_inv.contains("breaking=true") && sim_inv.contains("loadInvoices"), "worktree simulate missed contract: {sim_inv}");

    // Verify P0-2: untouched base caller `run` survives signature/arity edit in worktree.
    let blast_compute = repo.ok(&["-C", at, "blast", "compute"]);
    assert!(blast_compute.contains("run"), "worktree signature edit dropped incoming caller: {blast_compute}");

    // Verify P1-8: deleted file and main-only delta file are MISSING in worktree.
    let miss_del = repo.ok(&["-C", at, "find", "deleted_in_wt"]);
    assert!(miss_del.contains("MISSING: deleted_in_wt"), "deleted worktree symbol leaked: {miss_del}");
    let miss_main = repo.ok(&["-C", at, "find", "only_in_main"]);
    assert!(miss_main.contains("MISSING: only_in_main"), "main-only delta symbol leaked into worktree: {miss_main}");
}

#[test]
fn ts_client_constant_url_prefixes_link_to_prefixed_route_only() {
    let repo = repo_of(&[
        (
            "api/server.js",
            "const app = require('express')();\nfunction getItem(req, res) { res.json({}); }\nfunction getApiItem(req, res) { res.json({}); }\nfunction getApiUsers(req, res) { res.json({}); }\nfunction getApiOrders(req, res) { res.json({}); }\napp.get('/items/:id', getItem);\napp.get('/api/v1/items/:id', getApiItem);\napp.get('/api/v1/users', getApiUsers);\napp.get('/api/v1/orders', getApiOrders);\n",
        ),
        (
            "web/config.ts",
            "export const API_BASE = '/api/v1';\nexport const USERS_URL = '/api/v1/users';\n",
        ),
        (
            "web/same_file.ts",
            "const BASE = '/api/v1';\nexport const loadSame = (id: number) => fetch(`${BASE}/items/${id}`);\n",
        ),
        (
            "web/imported.ts",
            "import axios from 'axios';\nimport { API_BASE, USERS_URL } from './config';\nconst api = axios.create({ baseURL: API_BASE });\nexport const loadImported = (id: number) => fetch(`${API_BASE}/items/${id}`);\nexport const loadUsers = () => fetch(USERS_URL);\nexport const loadOrders = () => api.get('/orders');\n",
        ),
    ]);
    let blast_unprefixed = repo.ok(&["blast", "getItem"]);
    assert!(
        !blast_unprefixed.contains("loadSame") && !blast_unprefixed.contains("loadImported"),
        "prefixed client falsely linked to /items/:id:\n{blast_unprefixed}"
    );
    let blast_prefixed = repo.ok(&["blast", "getApiItem"]);
    assert!(
        blast_prefixed.contains("loadSame") && blast_prefixed.contains("loadImported"),
        "prefixed clients missing on getApiItem:\n{blast_prefixed}"
    );
    let blast_users = repo.ok(&["blast", "getApiUsers"]);
    assert!(blast_users.contains("loadUsers"), "bare constant fetch(USERS_URL) missing:\n{blast_users}");
    let blast_orders = repo.ok(&["blast", "getApiOrders"]);
    assert!(blast_orders.contains("loadOrders"), "axios.create({{ baseURL: API_BASE }}) missing:\n{blast_orders}");
}

#[test]
fn simulate_includes_test_callers_warns_on_optional_param_and_catches_route_collision() {
    let repo = repo_of(&[
        ("pkg/util.py", "def only_tested(a):\n    return a\n"),
        ("tests/test_util.py", "from pkg.util import only_tested\ndef test_it():\n    assert only_tested(1) == 1\n"),
        (
            "api/server.js",
            "const app = require('express')();\nfunction getA(req, res) { res.json({}); }\nfunction getB(req, res) { res.json({}); }\napp.get('/a', getA);\napp.get('/b', getB);\n",
        ),
        ("web/client.ts", "export const callA = () => fetch('/a');\n"),
    ]);

    // P1-2: test-only caller must make remove and rename breaking=true.
    let sim_rm = repo.ok(&["simulate", "only_tested", "--sim", "remove"]);
    assert!(sim_rm.contains("breaking=true") && sim_rm.contains("test_it"), "{sim_rm}");
    let sim_rn = repo.ok(&["simulate", "only_tested", "--sim", "rename", "--to", "renamed_fn"]);
    assert!(sim_rn.contains("breaking=true") && sim_rn.contains("test_it"), "{sim_rn}");

    // P2-1: adding an optional trailing parameter is Warning (breaking=false), and changing a
    // handler signature does not invent HTTP contract drift.
    let sim_opt = repo.ok(&["simulate", "only_tested", "--sim", "change_sig", "--to", "def only_tested(a, b=None)"]);
    assert!(sim_opt.contains("breaking=false"), "optional param should warn, not break: {sim_opt}");
    let sim_handler_sig = repo.ok(&["simulate", "getA", "--sim", "change_sig", "--to", "function getA(req, res, next)"]);
    let sim_part = &sim_handler_sig[sim_handler_sig.find("SIMULATION").unwrap_or(0)..];
    assert!(!sim_part.contains("DRIFTED CONTRACTS") && !sim_part.contains("callA"), "{sim_handler_sig}");

    // P2-2: moving `/a` onto existing `/b` detects a route collision (`breaking=true`).
    let sim_col = repo.ok(&["simulate", "/a", "--sim", "change_route", "--to", "/b"]);
    assert!(sim_col.contains("breaking=true") && sim_col.contains("COLLISION"), "{sim_col}");
}

#[test]
fn enum_member_and_class_attribute_references_across_rust_ts_and_python() {
    let repo = repo_of(&[
        (
            "Cargo.toml",
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
        (
            "src/lib.rs",
            "pub enum Mode { Fast, Slow(u8) }\npub enum SchemaName { Default, Custom }\npub struct Other;\nimpl Default for Other { fn default() -> Self { Other } }\npub fn pick() -> Mode { Mode::Fast }\npub fn check_macro(m: Mode) -> bool { matches!(m, Mode::Fast) }\npub fn schema_ref() -> SchemaName { SchemaName::Default }\n",
        ),
        (
            "web/colors.ts",
            "export enum Color { Red = 'red', Blue = 'blue' }\nexport function paint() { return Color.Red; }\n",
        ),
        (
            "web/use_color.ts",
            "import { Color } from './colors';\nexport function accent() { return Color.Red; }\n",
        ),
        (
            "py/kinds.py",
            "class Kind:\n    A = 'a'\n    B = 'b'\n",
        ),
        (
            "py/use_kind.py",
            "from kinds import Kind\ndef pick_kind():\n    return Kind.A\n",
        ),
    ]);

    // Rust unit enum variant references (direct + inside matches! macro)
    let sim_fast = repo.ok(&["simulate", "Mode::Fast", "--sim", "remove"]);
    assert!(
        sim_fast.contains("breaking=true") && sim_fast.contains("pick") && sim_fast.contains("check_macro"),
        "{sim_fast}"
    );
    // SchemaName::Default links to schema_ref and NEVER to `impl Default for Other`.
    let blast_default = repo.ok(&["blast", "SchemaName::Default"]);
    assert!(blast_default.contains("schema_ref"), "{blast_default}");
    assert!(!blast_default.contains("Other"), "impl Default falsely linked to SchemaName::Default: {blast_default}");

    // TypeScript Color.Red (same-file + cross-file)
    let sim_red = repo.ok(&["simulate", "Color.Red", "--sim", "remove"]);
    assert!(
        sim_red.contains("breaking=true") && sim_red.contains("paint") && sim_red.contains("accent"),
        "{sim_red}"
    );

    // Python Kind.A -> removing Kind must report pick_kind as breaking=true
    let sim_kind = repo.ok(&["simulate", "Kind", "--sim", "remove"]);
    assert!(sim_kind.contains("breaking=true") && sim_kind.contains("pick_kind"), "{sim_kind}");
}

#[test]
fn python_ts_cjs_aliased_multiline_and_subdir_imports_flag_callers() {
    let repo = repo_of(&[
        ("util.py", "def helper():\n    return 1\n"),
        (
            "b.py",
            "from util import (\n    helper as h2,\n)\n\ndef py_caller():\n    return h2()\n",
        ),
        ("backend/pkg/__init__.py", ""),
        ("backend/pkg/util.py", "def sub_helper():\n    return 2\n"),
        (
            "backend/pkg/reg.py",
            "from pkg.util import sub_helper\n\ndef reg_caller():\n    return sub_helper()\n",
        ),
        ("web/t.ts", "export function tsHelper() { return 1; }\n"),
        (
            "web/use_t.ts",
            "import { tsHelper as h } from './t';\nexport function tsCaller() { return h(); }\n",
        ),
        ("web/j.js", "function jsHelper() { return 1; }\nmodule.exports = { jsHelper };\n"),
        (
            "web/use_j.js",
            "const { jsHelper: j } = require('./j');\nfunction cjsCaller() { return j(); }\n",
        ),
    ]);

    let sim_py = repo.ok(&["simulate", "helper", "--sim", "remove"]);
    assert!(sim_py.contains("breaking=true") && sim_py.contains("py_caller"), "{sim_py}");
    let sim_sub = repo.ok(&["simulate", "sub_helper", "--sim", "remove"]);
    assert!(sim_sub.contains("breaking=true") && sim_sub.contains("reg_caller"), "{sim_sub}");
    let sim_ts = repo.ok(&["simulate", "tsHelper", "--sim", "remove"]);
    assert!(sim_ts.contains("breaking=true") && sim_ts.contains("tsCaller"), "{sim_ts}");
    let sim_cjs = repo.ok(&["simulate", "jsHelper", "--sim", "remove"]);
    assert!(sim_cjs.contains("breaking=true") && sim_cjs.contains("cjsCaller"), "{sim_cjs}");
}

#[test]
fn check_impl_subtypes_missing_and_no_sync_json_freshness() {
    let repo = repo_of(&[
        (
            "m.py",
            "class Repo:\n    def load(self):\n        pass\n\nclass UserRepo(Repo):\n    def load(self):\n        return 1\n",
        ),
        ("src/a.rs", "pub fn alpha() -> i32 { 1 }\n"),
    ]);

    // P1-5 / P0-3: UserRepo must appear as a subtype of Repo, not a target.
    let impl_out = repo.ok(&["check", "--impl", "Repo"]);
    assert!(
        impl_out.contains("1 target(s)") && impl_out.contains("1 subtype(s)") && impl_out.contains("UserRepo"),
        "{impl_out}"
    );

    // P2-7: check --impl on a missing symbol exits 1 and reports MISSING:.
    let miss_impl = repo.pano(&["check", "--impl", "NoSuchBaseTrait"]);
    assert!(!miss_impl.status.success(), "expected exit 1 on missing --impl target");
    let miss_impl_txt = text(&miss_impl);
    assert!(miss_impl_txt.contains("MISSING: NoSuchBaseTrait"), "{miss_impl_txt}");

    // P2-4 & P2-5: find on a missing bare symbol prints MISSING: and 0 unrelated bodies.
    let miss_find = repo.ok(&["find", "NoSuchSymbolXyz"]);
    assert!(miss_find.contains("MISSING: NoSuchSymbolXyz"), "{miss_find}");
    assert!(!miss_find.contains("pub fn alpha"), "unrelated body leaked: {miss_find}");

    // P1-6: --no-sync --json reports freshness.mode = "not_synced".
    let j = repo.json(&["find", "--no-sync", "alpha"]);
    assert_eq!(j["freshness"]["mode"], "not_synced", "{j}");
}

#[test]
fn registered_at_survives_constant_edit_and_peer_file_delete() {
    let repo = repo_of(&[
        (
            "server/app.ts",
            "import express from 'express';\nconst app = express();\nexport function getItemV1(req: any, res: any) { res.json({}); }\napp.get('/api/v1/items/:id', getItemV1);\n",
        ),
        ("web/config.ts", "export const API_BASE = '/api/v1';\n"),
        (
            "web/aaa.ts",
            "import { API_BASE } from './config';\nexport async function aaa(id: string) { return fetch(`${API_BASE}/items/${id}`); }\n",
        ),
        (
            "web/bbb.ts",
            "export async function bbb(id: string) { return fetch(`/api/v1/items/${id}`); }\n",
        ),
    ]);

    // Edit config.ts -> aaa.ts moves to /api/v3, bbb.ts still calls /api/v1.
    fs::write(repo.root().join("web/config.ts"), "export const API_BASE = '/api/v3';\n").unwrap();
    assert!(repo.pano(&["sync"]).status.success());
    let after_edit = repo.json(&["find", "bbb", "--no-sync"]);
    assert!(
        after_edit.to_string().contains("\"registered_at\":\"web/bbb.ts\""),
        "after constant edit + sync, registered_at leaked peer file: {after_edit}"
    );

    // Delete aaa.ts -> bbb.ts must still keep its own registered_at!
    fs::remove_file(repo.root().join("web/aaa.ts")).unwrap();
    assert!(repo.pano(&["sync"]).status.success());
    let after_del = repo.json(&["find", "bbb", "--no-sync"]);
    assert!(
        after_del.to_string().contains("\"registered_at\":\"web/bbb.ts\""),
        "after aaa.ts delete + sync, registered_at disappeared: {after_del}"
    );
}

#[test]
fn express_routers_work_under_arbitrary_variable_names() {
    for var_name in ["r", "users", "billing", "v1"] {
        let server = format!(
            "const express = require('express');\nfunction getItem(req, res) {{ res.json({{}}); }}\nconst app = express();\nconst {var_name} = express.Router();\n{var_name}.get('/items/:id', getItem);\napp.use('/api/v1', {var_name});\n"
        );
        let repo = repo_of(&[
            ("s.js", &server),
            ("w.ts", "export async function c(id: string) { return fetch(`/api/v1/items/${id}`); }\n"),
        ]);
        let contracts = repo.ok(&["check", "--contracts"]);
        assert!(
            contracts.contains("[Matched] http http::GET::/api/v1/items/{param}"),
            "var `{var_name}` failed to match contract:\n{contracts}"
        );
        let sim = repo.ok(&["simulate", "getItem", "--sim", "change_route", "--to", "/x/:id"]);
        assert!(
            sim.contains("breaking=true") && sim.contains("c (w.ts:1)"),
            "var `{var_name}` failed simulate change_route:\n{sim}"
        );
    }
}

#[test]
fn client_url_bases_composed_default_reexport_and_unresolved_safety() {
    let repo = repo_of(&[
        (
            "s.js",
            "const express = require('express');\nconst app = express();\nfunction bare(req, res) { res.json({}); }\nfunction v1(req, res) { res.json({}); }\napp.get('/items/:id', bare);\napp.get('/api/v1/items/:id', v1);\n",
        ),
        (
            "cfg.ts",
            "const ROOT = '/api';\nexport const V1 = `${ROOT}/v1`;\nexport const PLUS = ROOT + '/v1';\nexport const URLS = { base: '/api/v1' };\nexport const FALLBACK = process.env.API_URL || '/api/v1';\nexport const FULL = 'http://api.example.com/api/v1';\nexport let MUTABLE = '/api/v1';\nexport default '/api/v1';\n",
        ),
        ("reexp.ts", "export * from './cfg';\n"),
        (
            "c_static.ts",
            "import defBase, { V1, PLUS, URLS, FALLBACK, FULL } from './cfg';\nimport { V1 as ALIAS_V1 } from './reexp';\nexport const cTpl = (id: string) => fetch(`${V1}/items/${id}`);\nexport const cPlus = (id: string) => fetch(`${PLUS}/items/${id}`);\nexport const cObj = (id: string) => fetch(`${URLS.base}/items/${id}`);\nexport const cFb = (id: string) => fetch(`${FALLBACK}/items/${id}`);\nexport const cFull = (id: string) => fetch(`${FULL}/items/${id}`);\nexport const cDef = (id: string) => fetch(`${defBase}/items/${id}`);\nexport const cReexp = (id: string) => fetch(`${ALIAS_V1}/items/${id}`);\n",
        ),
        (
            "c_dyn.ts",
            "import { MUTABLE, V1 } from './cfg';\nexport const cMut = (id: string) => fetch(`${MUTABLE}/items/${id}`);\nexport const cParam = (base: string, id: string) => fetch(`${base}/items/${id}`);\nexport const cShadow = (V1: string, id: string) => fetch(`${V1}/items/${id}`);\n",
        ),
    ]);

    // None of the prefixed or dynamic clients may link to bare `/items/:id`.
    let blast_bare = repo.ok(&["blast", "bare"]);
    for fn_name in ["cTpl", "cPlus", "cObj", "cFb", "cFull", "cDef", "cReexp", "cMut", "cParam", "cShadow"] {
        assert!(
            !blast_bare.contains(fn_name),
            "{fn_name} falsely linked to bare /items/:id:\n{blast_bare}"
        );
    }

    // All 7 static base forms must link to `v1` (`/api/v1/items/:id`).
    let blast_v1 = repo.ok(&["blast", "v1"]);
    for fn_name in ["cTpl", "cPlus", "cObj", "cFb", "cFull", "cDef", "cReexp"] {
        assert!(
            blast_v1.contains(fn_name),
            "static client {fn_name} missing on v1:\n{blast_v1}"
        );
    }

    // A repo with ONLY unresolved/mutable base clients must still break on `change_route` (P1-2).
    let dyn_only = repo_of(&[
        (
            "s.js",
            "const express = require('express');\nconst app = express();\nfunction v1(req, res) { res.json({}); }\napp.get('/api/v1/items/:id', v1);\n",
        ),
        ("cfg.ts", "export let MUTABLE = '/api/v1';\n"),
        (
            "c.ts",
            "import { MUTABLE } from './cfg';\nexport const cMut = (id: string) => fetch(`${MUTABLE}/items/${id}`);\n",
        ),
    ]);
    let sim = dyn_only.ok(&["simulate", "v1", "--sim", "change_route", "--to", "/api/v2/items/:id"]);
    assert!(
        sim.contains("breaking=true") && sim.contains("cMut"),
        "unresolved base URL client did not break change_route:\n{sim}"
    );
}

#[test]
fn status_json_reports_not_synced_when_stale_and_worktree_flow_keeps_route_label() {
    let repo = repo_of(&[
        ("a.py", "def one():\n    return 1\n"),
        (
            "api/server.js",
            "const app = require('express')();\nfunction getA(req, res) { res.json({}); }\napp.get('/api/a/:id', getA);\n",
        ),
        ("web/c.ts", "export const callA = (id: string) => fetch(`/api/a/${id}`);\n"),
    ]);
    // Immediately after index: status --json must say "fresh".
    let fresh = repo.json(&["status"]);
    assert_eq!(fresh["freshness"]["mode"], "fresh", "{fresh}");

    // Modify a.py and add b.py without syncing: status --json & check --status --json must say "not_synced".
    fs::write(repo.root().join("a.py"), "def zero():\n    return 0\n\ndef one():\n    return 1\n").unwrap();
    fs::write(repo.root().join("b.py"), "x = 1\n").unwrap();
    let stale_status = repo.json(&["status"]);
    assert_eq!(stale_status["freshness"]["mode"], "not_synced", "{stale_status}");
    let stale_check = repo.json(&["check", "--status"]);
    assert_eq!(stale_check["freshness"]["mode"], "not_synced", "{stale_check}");

    // After sync: status --json is "fresh" again.
    assert!(repo.pano(&["sync"]).status.success());
    let synced = repo.json(&["status"]);
    assert_eq!(synced["freshness"]["mode"], "fresh", "{synced}");

    // Worktree FLOW keeps `cross-tier HTTP GET /api/a/{p1}` route label (P2-2).
    let git = |dir: &Path, args: &[&str]| {
        let out = Command::new("git").current_dir(dir).args(args).output().unwrap();
        assert!(out.status.success(), "{args:?}: {}", text(&out));
    };
    git(&repo.root(), &["init", "-q", "-b", "main"]);
    fs::write(repo.root().join(".gitignore"), ".panograph/\n").unwrap();
    git(&repo.root(), &["add", "-A"]);
    git(&repo.root(), &["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init"]);
    assert!(repo.pano(&["index"]).status.success());
    let linked = repo.dir.path().join("wt-flow");
    git(&repo.root(), &["worktree", "add", "-q", "-b", "wt-flow", linked.to_str().unwrap()]);
    fs::write(
        linked.join("web/c.ts"),
        "export const callA = (id: string) => fetch(`/api/a/${id}`); // edited\n",
    )
    .unwrap();
    let wt_find = repo.ok(&["-C", linked.to_str().unwrap(), "find", "callA"]);
    assert!(
        wt_find.contains("cross-tier HTTP GET /api/a/{p1}"),
        "worktree FLOW lost route label:\n{wt_find}"
    );
}

#[test]
fn qa_v7_p0_1_wildcard_reexport_barrels_sync_matches_fresh_index() {
    // 1. Single-level TS `export *` retarget and removal.
    let repo = repo_of(&[
        (
            "server/app.ts",
            "import express from 'express';\nconst app = express();\nexport function getThing(req: any, res: any) { res.json({}); }\napp.get('/api/things/:id', getThing);\n",
        ),
        ("web/one.ts", "export const V1 = '/api';\n"),
        ("web/two.ts", "export const V1 = '/other';\n"),
        ("web/barrel.ts", "export * from './two';\n"),
        (
            "web/c.ts",
            "import { V1 } from './barrel';\nexport function cl(id: string) {\n  return fetch(`${V1}/things/${id}`);\n}\n",
        ),
    ]);
    let before = repo.ok(&["simulate", "getThing", "--sim", "change_route", "--to", "/n/:id"]);
    assert!(before.contains("breaking=false"), "expected initially unlinked:\n{before}");

    fs::write(repo.root().join("web/barrel.ts"), "export * from './one';\n").unwrap();
    assert!(repo.pano(&["sync"]).status.success());
    let after_retarget =
        repo.ok(&["simulate", "getThing", "--sim", "change_route", "--to", "/n/:id"]);
    assert!(
        after_retarget.contains("breaking=true")
            && after_retarget.contains("cl (")
            && after_retarget.contains("c.ts:"),
        "sync missed 1-level `export *` retarget:\n{after_retarget}"
    );

    fs::write(repo.root().join("web/barrel.ts"), "// empty\n").unwrap();
    assert!(repo.pano(&["sync"]).status.success());
    let after_remove =
        repo.ok(&["simulate", "getThing", "--sim", "change_route", "--to", "/n/:id"]);
    assert!(
        after_remove.contains("Unresolved base URL") || after_remove.contains("breaking=true"),
        "removing `export *` should not silently keep stale `/api` match or drop unresolved prefix:\n{after_remove}"
    );

    // 2. Two-level TS `export *` chain retargeted in the middle barrel.
    let chain = repo_of(&[
        (
            "server/app.ts",
            "import express from 'express';\nconst app = express();\nexport function getThing(req: any, res: any) { res.json({}); }\napp.get('/api/things/:id', getThing);\n",
        ),
        ("web/one.ts", "export const V1 = '/api';\n"),
        ("web/two.ts", "export const V1 = '/other';\n"),
        ("web/b2.ts", "export * from './two';\n"),
        ("web/b1.ts", "export * from './b2';\n"),
        (
            "web/c.ts",
            "import { V1 } from './b1';\nexport function cl(id: string) { return fetch(`${V1}/things/${id}`); }\n",
        ),
    ]);
    fs::write(chain.root().join("web/b2.ts"), "export * from './one';\n").unwrap();
    assert!(chain.pano(&["sync"]).status.success());
    let chain_sim =
        chain.ok(&["simulate", "getThing", "--sim", "change_route", "--to", "/n/:id"]);
    assert!(
        chain_sim.contains("breaking=true")
            && chain_sim.contains("cl (")
            && chain_sim.contains("c.ts:"),
        "sync missed 2-level `export *` retarget:\n{chain_sim}"
    );

    // 3. Python `from api.two import *` retargeted to `from api.one import *` (FastAPI prefix=P).
    let py = repo_of(&[
        ("api/__init__.py", ""),
        ("api/one.py", "P = '/api/v1'\n"),
        ("api/two.py", "P = '/api/v9'\n"),
        ("api/barrel.py", "from api.two import *\n"),
        (
            "api/items.py",
            "from fastapi import APIRouter\nrouter = APIRouter()\n@router.get('/items/{item_id}')\ndef get_item(item_id: str):\n    return item_id\n",
        ),
        (
            "api/main.py",
            "from fastapi import FastAPI\nfrom api.barrel import P\nfrom api.items import router\napp = FastAPI()\napp.include_router(router, prefix=P)\n",
        ),
        (
            "web/c.ts",
            "export function fetchItem(id: string) { return fetch(`/api/v1/items/${id}`); }\n",
        ),
    ]);
    fs::write(py.root().join("api/barrel.py"), "from api.one import *\n").unwrap();
    assert!(py.pano(&["sync"]).status.success());
    let py_contracts = py.ok(&["check", "--contracts"]);
    assert!(
        py_contracts.contains("[Matched] http http::GET::/api/v1/items/{param}"),
        "sync missed Python `import *` retarget:\n{py_contracts}"
    );
}

#[test]
fn qa_v7_p0_2_worktree_overlay_after_main_sync_never_revives_cross_tier() {
    let repo = repo_of(&[
        ("backend/config.py", "API_PREFIX = \"/api/v1\"\n"),
        (
            "backend/main.py",
            "from fastapi import FastAPI\nfrom backend.config import API_PREFIX\nfrom backend.items import router\napp = FastAPI()\napp.include_router(router, prefix=API_PREFIX)\n",
        ),
        (
            "backend/items.py",
            "from fastapi import APIRouter\nrouter = APIRouter()\n@router.get(\"/items/{item_id}\")\ndef get_item(item_id: str):\n    return item_id\n",
        ),
        (
            "web/aaa.ts",
            "export async function fetchItemA(id: string) {\n  return fetch(`/api/v1/items/${id}`);\n}\n",
        ),
    ]);
    let git = |dir: &Path, args: &[&str]| {
        let out = Command::new("git").current_dir(dir).args(args).output().unwrap();
        assert!(out.status.success(), "{args:?}: {}", text(&out));
    };
    git(&repo.root(), &["init", "-q", "-b", "main"]);
    fs::write(repo.root().join(".gitignore"), ".panograph/\n").unwrap();
    git(&repo.root(), &["add", "-A"]);
    git(&repo.root(), &["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init"]);
    assert!(repo.pano(&["index"]).status.success());

    let linked = repo.dir.path().join("wt-p02");
    git(&repo.root(), &["worktree", "add", "-q", "-b", "feat-p02", linked.to_str().unwrap()]);
    let linked_str = linked.to_str().unwrap();

    // First verify editing handler body without changing prefix keeps route label on base caller.
    fs::write(
        linked.join("backend/items.py"),
        "from fastapi import APIRouter\nrouter = APIRouter()\n@router.get(\"/items/{item_id}\")\ndef get_item(item_id: str):\n    return item_id.strip()\n",
    )
    .unwrap();
    let wt_same_prefix = repo.ok(&["-C", linked_str, "find", "get_item"]);
    assert!(
        wt_same_prefix.contains("fetchItemA")
            && wt_same_prefix.contains("cross-tier HTTP GET /api/v1/items/{p1}"),
        "untouched base caller lost route label when worktree edited handler:\n{wt_same_prefix}"
    );

    // Now reproduce QA v7 P0-2: worktree changes prefix to /api/v2, then main changes to /api/v7 & syncs.
    fs::write(linked.join("backend/config.py"), "API_PREFIX = \"/api/v2\"\n").unwrap();
    assert!(repo.pano(&["-C", linked_str, "sync"]).status.success());
    fs::write(repo.root().join("backend/config.py"), "API_PREFIX = \"/api/v7\"\n").unwrap();
    assert!(repo.pano(&["sync"]).status.success());

    let wt_blast = repo.ok(&["-C", linked_str, "blast", "get_item"]);
    assert!(
        !wt_blast.contains("fetchItemA"),
        "worktree overlay revived stale cross-tier caller after main sync:\n{wt_blast}"
    );
    let wt_find = repo.ok(&["-C", linked_str, "find", "get_item"]);
    assert!(
        !wt_find.contains("fetchItemA"),
        "worktree find revived stale cross-tier caller after main sync:\n{wt_find}"
    );
    let wt_sim = repo.ok(&["-C", linked_str, "simulate", "get_item", "--sim", "remove"]);
    assert!(
        !wt_sim.contains("fetchItemA"),
        "worktree simulate --sim remove revived stale caller:\n{wt_sim}"
    );
}

#[test]
fn qa_v7_p0_3_incremental_sync_find_has_no_extra_file_match() {
    let repo = repo_of(&[
        (
            "server/app.ts",
            "import express from 'express';\nconst app = express();\nexport function v1Item(req: any, res: any) { res.json({}); }\napp.get('/api/v1/items/:id', v1Item);\n",
        ),
        (
            "web/consts.ts",
            "export const ROOT = '/api';\nexport const V1 = ROOT + '/v1';\n",
        ),
        (
            "web/c_tpl.ts",
            "import { V1 } from './consts';\nexport function cTpl(id: string) {\n  return fetch(V1 + \"/items/\" + id);\n}\n",
        ),
    ]);
    fs::write(
        repo.root().join("web/consts.ts"),
        "export const ROOT = '/apx';\nexport const V1 = ROOT + '/v1';\n",
    )
    .unwrap();
    assert!(repo.pano(&["sync"]).status.success());
    let after_sync = repo.ok(&["find", "cTpl"]);
    assert!(
        after_sync.contains("1 match(es)") && !after_sync.contains("file web/c_tpl.ts"),
        "incremental sync find returned extra file row:\n{after_sync}"
    );
    assert!(repo.pano(&["index"]).status.success());
    let after_index = repo.ok(&["find", "cTpl"]);
    assert!(
        after_index.contains("1 match(es)") && !after_index.contains("file web/c_tpl.ts"),
        "fresh index find mismatch:\n{after_index}"
    );
}

#[test]
fn qa_v7_p1_1_axios_chained_create_and_defaults_base_url() {
    let repo = repo_of(&[
        (
            "server/app.ts",
            "import express from 'express';\nconst app = express();\nexport function getThing(req: any, res: any) { res.json({}); }\nexport function bare(req: any, res: any) { res.json({}); }\napp.get('/api/things/:id', getThing);\napp.get('/things/:id', bare);\n",
        ),
        (
            "web/chain.ts",
            "import axios from 'axios';\nexport function chain(id: string) {\n  return axios.create({ baseURL: '/api' }).get(`/things/${id}`);\n}\nexport function notHttp(m: Map<string, string>) {\n  return getMap(m).get('/things/1');\n}\nfunction getMap(m: Map<string, string>) { return m; }\n",
        ),
        (
            "web/defaults.ts",
            "import axios from 'axios';\naxios.defaults.baseURL = '/api';\nexport function viaDefaults(id: string) {\n  return axios.get(`/things/${id}`);\n}\n",
        ),
    ]);

    let contracts = repo.ok(&["check", "--contracts"]);
    assert!(
        contracts.contains("[Matched] http http::GET::/api/things/{param}"),
        "axios forms did not match /api/things/{{param}}:\n{contracts}"
    );
    let blast_bare = repo.ok(&["blast", "bare"]);
    assert!(
        !blast_bare.contains("chain")
            && !blast_bare.contains("viaDefaults")
            && !blast_bare.contains("notHttp"),
        "axios client or non-HTTP call falsely linked to bare /things/:id:\n{blast_bare}"
    );
    let sim = repo.ok(&["simulate", "getThing", "--sim", "change_route", "--to", "/n/:id"]);
    assert!(
        sim.contains("breaking=true") && sim.contains("chain") && sim.contains("viaDefaults"),
        "simulate change_route missed chained axios.create or axios.defaults.baseURL:\n{sim}"
    );
}

#[test]
fn qa_v7_p1_2_local_const_url_new_url_and_http_wrapper() {
    let repo = repo_of(&[
        (
            "server/app.ts",
            "import express from 'express';\nconst app = express();\nexport function getThing(req: any, res: any) { res.json({}); }\napp.get('/api/things/:id', getThing);\n",
        ),
        (
            "web/c.ts",
            "export function viaVar(id: string) {\n  const u = `/api/things/${id}`;\n  return fetch(u);\n}\nexport function viaNewUrl(id: string) {\n  return fetch(new URL(`/api/things/${id}`, location.origin));\n}\nconst request = (p: string) => fetch('/api' + p);\nexport function viaHelper(id: string) {\n  return request(`/things/${id}`);\n}\n",
        ),
    ]);

    let contracts = repo.ok(&["check", "--contracts"]);
    assert!(
        contracts.contains("[Matched] http http::GET::/api/things/{param}")
            && !contracts.contains("/api{param}")
            && !contracts.contains("/api{p1}"),
        "unexpected contracts for local const / new URL / thin wrapper:\n{contracts}"
    );
    let sim = repo.ok(&["simulate", "getThing", "--sim", "change_route", "--to", "/n/:id"]);
    assert!(
        sim.contains("breaking=true")
            && sim.contains("viaVar")
            && sim.contains("viaNewUrl")
            && sim.contains("viaHelper"),
        "simulate change_route missed one of viaVar/viaNewUrl/viaHelper:\n{sim}"
    );
}

#[test]
fn qa_v7_p2_2_and_p2_3_dedup_broken_callers_and_human_status_freshness() {
    let repo = repo_of(&[(
        "src/lib.rs",
        "pub enum Mode { Fast, Slow }\npub fn use_mode(x: Mode) -> bool {\n    match x { Mode::Fast => true, Mode::Slow => false }\n}\n",
    )]);
    let sim = repo.ok(&["simulate", "Mode", "--sim", "remove"]);
    assert!(
        sim.contains("breaking=true") && sim.contains("1 broken caller(s)"),
        "enum referenced twice in one function should report 1 broken caller:\n{sim}"
    );

    let fresh_status = repo.ok(&["status"]);
    assert!(
        fresh_status.contains("freshness: fresh"),
        "plain status missing freshness: fresh:\n{fresh_status}"
    );
    fs::write(
        repo.root().join("src/lib.rs"),
        "pub enum Mode { Fast, Slow }\npub fn use_mode(x: Mode) -> bool {\n    matches!(x, Mode::Fast)\n}\n",
    )
    .unwrap();
    let stale_status = repo.ok(&["status"]);
    assert!(
        stale_status.contains("freshness: not_synced"),
        "plain status hid staleness:\n{stale_status}"
    );
    assert!(repo.pano(&["sync"]).status.success());
    let resynced = repo.ok(&["status"]);
    assert!(
        resynced.contains("freshness: fresh"),
        "plain status not fresh after sync:\n{resynced}"
    );
}

#[test]
fn qa_v8_p1_and_p2_regressions() {
    // 1. P1-1 (all 5 URL shapes) + P2-6 (cross-file alias const B = API_BASE) + P2-5 (simulate route remove)
    let repo = repo_of(&[
        (
            "server/app.ts",
            "import express from 'express';\nconst app = express();\nexport function getThing(req: any, res: any) { res.json({}); }\nexport function getOther(req: any, res: any) { res.json({}); }\nexport function bareThing(req: any, res: any) { res.json({}); }\napp.get('/api/things/:id', getThing);\napp.get('/api/other', getOther);\napp.get('/things/:id', bareThing);\n",
        ),
        ("web/consts.ts", "export const API_BASE = '/api';\n"),
        (
            "web/clients.ts",
            concat!(
                "import axios from 'axios';\n",
                "import { API_BASE } from './consts';\n",
                "const B = API_BASE;\n",
                "const aliasedClient = axios.create({ baseURL: B });\n",
                "export function viaAlias(id: string) { return aliasedClient.get(`/things/${id}`); }\n",
                "export function viaLet(id: string) { let u = `/api/things/${id}`; return fetch(u); }\n",
                "export function viaReassign(id: string, alt: boolean) { let u = `/api/things/${id}`; if (alt) { u = '/api/other'; } return fetch(u); }\n",
                "export function viaPlusEq(id: string) { let u = `/api/things/${id}`; u += '?active=1'; return fetch(u); }\n",
                "export function viaTernary(id: string, alt: boolean) { return fetch(alt ? '/api/other' : `/api/things/${id}`); }\n",
                "const thingUrl = (id: string) => `/api/things/${id}`;\n",
                "export function viaHelper(id: string) { return fetch(thingUrl(id)); }\n",
                "function getMap(m: Map<string, string>) { return m; }\n",
                "export function falseMaps(m: Map<string, string>, s: any) {\n",
                "  getMap(m).get('/things/1');\n",
                "  new Map().get('/things/1');\n",
                "  s.getMap().delete('/things/1');\n",
                "  s.getStore().get('/things/1');\n",
                "}\n",
            ),
        ),
        (
            "tests/missing_only.test.ts",
            "export function checkMissing() { return 'NoSuchSymbolXyz'; }\n",
        ),
        (
            "src/users.ts",
            "export function doomed_user() { return 1; }\n",
        ),
    ]);

    let sim_route = repo.ok(&["simulate", "getThing", "--sim", "change_route", "--to", "/v2/things/:id"]);
    for caller in ["viaAlias", "viaLet", "viaReassign", "viaPlusEq", "viaTernary", "viaHelper"] {
        assert!(
            sim_route.contains("breaking=true") && sim_route.contains(caller),
            "P1-1/P2-6: simulate change_route missed `{caller}`:\n{sim_route}"
        );
    }
    let sim_other = repo.ok(&["simulate", "getOther", "--sim", "change_route", "--to", "/v2/other"]);
    assert!(
        sim_other.contains("viaReassign") && sim_other.contains("viaTernary"),
        "P1-1: reassigned/ternary alt branch missed getOther:\n{sim_other}"
    );
    let contracts = repo.ok(&["check", "--contracts"]);
    assert!(
        !contracts.contains("{unresolved_prefix}"),
        "P2-6: aliased API_BASE fell back to unresolved_prefix:\n{contracts}"
    );
    let blast_bare = repo.ok(&["blast", "bareThing"]);
    assert!(
        !blast_bare.contains("falseMaps"),
        "P1-2: Map.get/delete falsely linked to Express /things/:id:\n{blast_bare}"
    );

    // P2-5: simulate route target with --sim remove succeeds like blast
    let sim_remove_route = repo.ok(&["simulate", "GET /api/things/:id", "--sim", "remove"]);
    assert!(
        sim_remove_route.contains("breaking=true") && sim_remove_route.contains("viaLet"),
        "P2-5: simulate route --sim remove failed:\n{sim_remove_route}"
    );

    // P1-3 + P2-8: test-only literal and completely absent symbol both emit MISSING with 0 bodies
    for absent in ["NoSuchSymbolXyz", "DoesNotExistAtAll"] {
        let out = repo.ok(&["find", absent]);
        assert!(
            out.contains(&format!("MISSING: {absent}"))
                && out.contains("0 match(es)")
                && !out.contains("\nSRC:\n"),
            "P1-3/P2-8: `find {absent}` hid MISSING or leaked bodies:\n{out}"
        );
    }

    // P2-1: blast on bare absent symbol must not silently substitute `doomed_user`
    let blast_doomed = repo.pano(&["blast", "doomed"]);
    let doomed_out = format!(
        "{}{}",
        String::from_utf8_lossy(&blast_doomed.stdout),
        String::from_utf8_lossy(&blast_doomed.stderr)
    );
    assert!(
        !doomed_out.contains("doomed_user"),
        "P2-1: `blast doomed` silently substituted `doomed_user`:\n{doomed_out}"
    );

    // P1-2 (Next.js pack): Map.get/delete in Next.js repo emits zero false HTTP contracts
    let next_repo = repo_of(&[
        ("package.json", r#"{"dependencies":{"next":"14.0.0"}}"#),
        (
            "app/api/things/[id]/route.ts",
            "export async function GET() { return Response.json({}); }\n",
        ),
        (
            "lib/cache.ts",
            "export function readCache(m: Map<string, string>, s: any) {\n  new Map().get('/api/things/1');\n  s.getStore().delete('/api/things/1');\n}\n",
        ),
    ]);
    let next_contracts = next_repo.ok(&["check", "--contracts"]);
    assert!(
        !next_contracts.contains("lib/cache.ts"),
        "P1-2: Next.js pack emitted false HTTP consumer for Map.get/delete:\n{next_contracts}"
    );

    // P2-2 + P2-3: 9 cross-tier callers all shown in FLOW:, bystanders hidden from CONTRACTS:
    let mut callers_src = String::new();
    for i in 1..=9 {
        callers_src.push_str(&format!(
            "export function callItem{i}(id: string) {{ return fetch(`/api/v1/items/${{id}}`); }}\n"
        ));
    }
    let multi_repo = repo_of(&[
        (
            "server/routes.ts",
            concat!(
                "import express from 'express';\n",
                "const app = express();\n",
                "export function apiItem(req: any, res: any) { res.json({}); }\n",
                "export function bystanderOne(req: any, res: any) { res.json({}); }\n",
                "export function bystanderTwo(req: any, res: any) { res.json({}); }\n",
                "app.get('/api/v1/items/:id', apiItem);\n",
                "app.get('/api/v1/bystander-one', bystanderOne);\n",
                "app.get('/api/v1/bystander-two', bystanderTwo);\n",
            ),
        ),
        ("web/callers.ts", &callers_src),
    ]);
    let find_item = multi_repo.ok(&["find", "apiItem"]);
    for i in 1..=9 {
        assert!(
            find_item.contains(&format!("callItem{i}")),
            "P2-2: `find apiItem` missed cross-tier caller callItem{i}:\n{find_item}"
        );
    }
    assert!(
        !find_item.contains("bystander-one") && !find_item.contains("bystander-two"),
        "P2-3: `find apiItem` printed unrelated bystander routes:\n{find_item}"
    );

    // P1-4: linked git worktree preserves dynamic_boundaries AND avoids APIRouter substring noise
    let wt_main = repo_of(&[
        (
            "api/orders.py",
            "from fastapi import APIRouter\nrouter = APIRouter()\n\ndef dispatch(obj, name):\n    return getattr(obj, name)()\n",
        ),
    ]);
    assert!(
        Command::new("git")
            .current_dir(wt_main.root())
            .args(["init", "-q"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(wt_main.root())
            .args(["config", "user.email", "t@example.com"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(wt_main.root())
            .args(["config", "user.name", "Test"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(wt_main.root())
            .args(["add", "."])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(wt_main.root())
            .args(["commit", "-q", "-m", "init"])
            .status()
            .unwrap()
            .success()
    );
    assert!(wt_main.pano(&["index"]).status.success());

    let wt_dir = wt_main.root().parent().unwrap().join("wt-qa-v8");
    let _ = fs::remove_dir_all(&wt_dir);
    assert!(
        Command::new("git")
            .current_dir(wt_main.root())
            .args(["worktree", "add", "-q", "-b", "qa-v8-wt", wt_dir.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    fs::write(
        wt_dir.join("api/orders.py"),
        "from fastapi import APIRouter\nrouter = APIRouter()\n\ndef dispatch(obj, name):\n    # edited in worktree\n    return getattr(obj, name)()\n",
    )
    .unwrap();
    let wt_sync = Command::new(env!("CARGO_BIN_EXE_pano"))
        .current_dir(&wt_dir)
        .args(["--no-daemon", "sync"])
        .output()
        .unwrap();
    assert!(wt_sync.status.success());

    let wt_dispatch_json = Command::new(env!("CARGO_BIN_EXE_pano"))
        .current_dir(&wt_dir)
        .args(["--no-daemon", "find", "dispatch", "--json"])
        .output()
        .unwrap();
    assert!(wt_dispatch_json.status.success());
    let wt_dispatch_str = String::from_utf8_lossy(&wt_dispatch_json.stdout);
    let wt_val: serde_json::Value = serde_json::from_str(&wt_dispatch_str).unwrap();
    let boundaries = wt_val["data"]["result"]["dynamic_boundaries"]
        .as_array()
        .map(Vec::len)
        .unwrap_or(0);
    assert!(
        boundaries > 0,
        "P1-4: worktree overlay dropped dynamic_boundaries:\n{wt_dispatch_str}"
    );

    let wt_router_json = Command::new(env!("CARGO_BIN_EXE_pano"))
        .current_dir(&wt_dir)
        .args(["--no-daemon", "find", "router", "--json"])
        .output()
        .unwrap();
    assert!(wt_router_json.status.success());
    let wt_router_val: serde_json::Value =
        serde_json::from_slice(&wt_router_json.stdout).unwrap();
    let wt_router_names: Vec<&str> = wt_router_val["data"]["result"]["matches"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|m| m["detail"]["name"].as_str())
        .collect();
    assert!(
        !wt_router_names.is_empty() && !wt_router_names.iter().any(|n| n.contains("APIRouter")),
        "P1-4: worktree overlay matched APIRouter on `find router`: {wt_router_names:?}"
    );
    let _ = Command::new("git")
        .current_dir(wt_main.root())
        .args(["worktree", "remove", "--force", wt_dir.to_str().unwrap()])
        .status();
}

#[test]
fn qa_v9_p0_p1_and_p2_regressions() {
    // 1. P0-1: linked worktree keeps callers after main moves a symbol's file and retargets barrel
    let m1 = repo_of(&[
        ("package.json", r#"{"name":"p01"}"#),
        ("src/lib/impl.ts", "export function calc(a: number) { return a; }\n"),
        ("src/lib/index.ts", "export * from './impl';\n"),
        ("src/use.ts", "import { calc } from './lib';\nexport function useCalc() { return calc(1); }\n"),
    ]);
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "t@example.com"],
        &["config", "user.name", "Test"],
        &["add", "."],
        &["commit", "-q", "-m", "init"],
    ] {
        assert!(Command::new("git").current_dir(m1.root()).args(args).status().unwrap().success());
    }
    assert!(m1.pano(&["index"]).status.success());
    let wt1 = m1.root().parent().unwrap().join("wt-qa-v9-p01");
    let _ = fs::remove_dir_all(&wt1);
    assert!(
        Command::new("git")
            .current_dir(m1.root())
            .args(["worktree", "add", "-q", "-b", "feat-p01", wt1.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new(env!("CARGO_BIN_EXE_pano"))
            .current_dir(&wt1)
            .args(["--no-daemon", "sync"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(m1.root())
            .args(["mv", "src/lib/impl.ts", "src/lib/impl2.ts"])
            .status()
            .unwrap()
            .success()
    );
    fs::write(m1.root().join("src/lib/index.ts"), "export * from './impl2';\n").unwrap();
    assert!(
        Command::new("git")
            .current_dir(m1.root())
            .args(["commit", "-qam", "mv"])
            .status()
            .unwrap()
            .success()
    );
    assert!(m1.pano(&["sync"]).status.success());
    let wt1_sim = Command::new(env!("CARGO_BIN_EXE_pano"))
        .current_dir(&wt1)
        .args(["--no-daemon", "simulate", "calc", "--sim", "remove"])
        .output()
        .unwrap();
    let wt1_sim_txt = String::from_utf8_lossy(&wt1_sim.stdout);
    assert!(
        wt1_sim.status.success() && wt1_sim_txt.contains("breaking=true") && wt1_sim_txt.contains("useCalc"),
        "P0-1: linked worktree lost callers after main moved impl.ts:\n{wt1_sim_txt}"
    );
    let _ = Command::new("git")
        .current_dir(m1.root())
        .args(["worktree", "remove", "--force", wt1.to_str().unwrap()])
        .status();

    // 2. P0-2: linked worktree keeps callers when it deletes a file defining a same-named symbol
    let m2 = repo_of(&[
        ("backend/api/one.py", "API_PREFIX = '/api/v1'\n"),
        ("backend/api/two.py", "API_PREFIX = '/api/v2'\n"),
        ("backend/config.py", "from api.one import *\n"),
        ("backend/main.py", "from config import API_PREFIX\ndef boot():\n    return API_PREFIX\nboot()\n"),
    ]);
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "t@example.com"],
        &["config", "user.name", "Test"],
        &["add", "."],
        &["commit", "-q", "-m", "init"],
    ] {
        assert!(Command::new("git").current_dir(m2.root()).args(args).status().unwrap().success());
    }
    assert!(m2.pano(&["index"]).status.success());
    let wt2 = m2.root().parent().unwrap().join("wt-qa-v9-p02");
    let _ = fs::remove_dir_all(&wt2);
    assert!(
        Command::new("git")
            .current_dir(m2.root())
            .args(["worktree", "add", "-q", "-b", "feat-p02", wt2.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    fs::remove_file(wt2.join("backend/api/two.py")).unwrap();
    assert!(
        Command::new(env!("CARGO_BIN_EXE_pano"))
            .current_dir(&wt2)
            .args(["--no-daemon", "sync"])
            .status()
            .unwrap()
            .success()
    );
    let wt2_sim = Command::new(env!("CARGO_BIN_EXE_pano"))
        .current_dir(&wt2)
        .args(["--no-daemon", "simulate", "API_PREFIX", "--sim", "remove"])
        .output()
        .unwrap();
    let wt2_sim_txt = String::from_utf8_lossy(&wt2_sim.stdout);
    assert!(
        wt2_sim.status.success() && wt2_sim_txt.contains("breaking=true") && wt2_sim_txt.contains("boot"),
        "P0-2: worktree lost API_PREFIX caller after deleting two.py:\n{wt2_sim_txt}"
    );
    let wt2_dead = Command::new(env!("CARGO_BIN_EXE_pano"))
        .current_dir(&wt2)
        .args(["--no-daemon", "check", "--dead"])
        .output()
        .unwrap();
    let wt2_dead_txt = String::from_utf8_lossy(&wt2_dead.stdout);
    assert!(
        !wt2_dead_txt.contains("API_PREFIX"),
        "P0-2: worktree falsely marked live API_PREFIX as dead:\n{wt2_dead_txt}"
    );
    let _ = Command::new("git")
        .current_dir(m2.root())
        .args(["worktree", "remove", "--force", wt2.to_str().unwrap()])
        .status();

    // 3. P0-3: plain `pano sync` keeps callers when barrel target file gains symbol
    let r3 = repo_of(&[
        ("use1.ts", "import { calc } from './a';\nexport function u1() { return calc(1); }\n"),
        ("a/index.ts", "export * from './lib2';\n"),
        ("a/lib.ts", "export function calc(a: number) { return a; }\n"),
        ("a/lib2.ts", "export function calc2() { return 1; }\n"),
    ]);
    fs::write(r3.root().join("a/lib2.ts"), "export function calc(a: number) { return a * 2; }\n").unwrap();
    assert!(r3.pano(&["sync"]).status.success());
    let sim3 = r3.ok(&["simulate", "calc", "--sim", "remove"]);
    assert!(
        sim3.contains("breaking=true") && sim3.contains("u1"),
        "P0-3: plain sync lost barrel caller when lib2.ts gained calc:\n{sim3}"
    );

    // 4. P0-4 + P1-2 + P2-4: `+` constant URL + shadowed param `+` URL + function-decl wrapper
    let r4 = repo_of(&[
        (
            "server/app.ts",
            "import express from 'express';\nconst app = express();\nexport function getItem(req: any, res: any) { res.json({}); }\nexport function bareItem(req: any, res: any) { res.json({}); }\napp.get('/api/v1/items/:id', getItem);\napp.get('/items/:id', bareItem);\n",
        ),
        (
            "web/c.ts",
            concat!(
                "const ROOT = '/api';\n",
                "const V1 = ROOT + '/v1';\n",
                "export const loadIt = (id: string) => fetch(V1 + '/items/' + id);\n",
                "export const loadDyn = (base: string, id: string) => fetch(base + '/items/' + id);\n",
                "function request(p: string) { return fetch(`/api${p}`); }\n",
                "export const loadWrap = (id: string) => request(`/v1/items/${id}`);\n",
            ),
        ),
    ]);
    let c4 = r4.ok(&["check", "--contracts"]);
    assert!(
        c4.contains("[Matched] http http::GET::/api/v1/items/{param}")
            && !c4.contains("/api{p1}"),
        "P0-4/P2-4: unexpected contracts:\n{c4}"
    );
    let sim4 = r4.ok(&["simulate", "GET /api/v1/items/:id", "--sim", "change_route", "--to", "GET /api/v2/items/:id"]);
    assert!(
        sim4.contains("breaking=true")
            && sim4.contains("loadIt")
            && sim4.contains("loadDyn")
            && sim4.contains("loadWrap"),
        "P0-4/P1-2/P2-4: change_route missed loadIt/loadDyn/loadWrap:\n{sim4}"
    );
    let bare4 = r4.ok(&["blast", "bareItem"]);
    assert!(
        !bare4.contains("loadIt") && !bare4.contains("loadDyn"),
        "P0-4/P1-2: prefixed/param client falsely linked to bare /items/:id:\n{bare4}"
    );

    // 5. P0-5: registered_at provenance survives client delete + restore via sync
    let r5 = repo_of(&[
        (
            "server/app.ts",
            "import express from 'express';\nconst app = express();\nexport function apiItem(req: any, res: any) { res.json({}); }\napp.get('/api/items/:id', apiItem);\n",
        ),
        ("web/bbb.ts", "export function fetchB(id: string) { return fetch(`/api/items/${id}`); }\n"),
    ]);
    let bak = r5.root().parent().unwrap().join("bbb.ts.bak");
    fs::rename(r5.root().join("web/bbb.ts"), &bak).unwrap();
    assert!(r5.pano(&["sync"]).status.success());
    fs::rename(&bak, r5.root().join("web/bbb.ts")).unwrap();
    assert!(r5.pano(&["sync"]).status.success());
    let f5 = r5.ok(&["find", "apiItem", "--json"]);
    assert!(
        f5.contains("\"registered_at\":\"web/bbb.ts\""),
        "P0-5: registered_at lost after delete + restore sync:\n{f5}"
    );

    // 6. P1-1 + P2-6: renamed default imports (fn/const/class) + CJS `module.exports = makeSvc`
    let r6 = repo_of(&[
        ("src/t.ts", "export default function dflt() { return 1; }\n"),
        ("src/Btn.ts", "const Btn = () => 2;\nexport default Btn;\n"),
        ("src/Store.ts", "export default class Store { run() { return 3; } }\n"),
        ("src/svc.js", "function makeSvc() { return 4; }\nmodule.exports = makeSvc;\n"),
        (
            "src/app.ts",
            "import other from './t';\nimport PrimaryBtn from './Btn';\nimport AppStore from './Store';\nconst svc = require('./svc');\nexport function runAll() { other(); PrimaryBtn(); new AppStore().run(); svc(); }\n",
        ),
    ]);
    for sym in ["dflt", "Btn", "Store", "makeSvc"] {
        let s = r6.ok(&["simulate", sym, "--sim", "remove"]);
        assert!(
            s.contains("breaking=true") && s.contains("runAll"),
            "P1-1/P2-6: renamed default/CJS export `{sym}` missed caller runAll:\n{s}"
        );
    }

    // 7. P1-3: 24 HTTP callers report exact total omitted count (never silent, never wrong)
    let mut callers24 = String::new();
    for i in 1..=24 {
        callers24.push_str(&format!(
            "export function c{i}(id: string) {{ return fetch(`/api/many/${{id}}`); }}\n"
        ));
    }
    let r7 = repo_of(&[
        (
            "server/app.ts",
            "import express from 'express';\nconst app = express();\nexport function manyHandler(req: any, res: any) { res.json({}); }\napp.get('/api/many/:id', manyHandler);\n",
        ),
        ("web/callers.ts", &callers24),
        ("src/users.ts", "export function doomed_user() { return 1; }\n"),
    ]);
    let find24 = r7.ok(&["find", "manyHandler"]);
    let shown_count = find24.lines().filter(|l| l.contains("-[cross-tier")).count();
    let expected_omitted = 24usize.saturating_sub(shown_count);
    assert!(
        expected_omitted == 0 || find24.contains(&format!("(+{expected_omitted} more flow(s)")),
        "P1-3: expected (+{expected_omitted} more flow(s)) for 24 callers (shown={shown_count}):\n{find24}"
    );

    // P2-1: `blast doomed` exits 1 with `MISSING: doomed` in text and JSON
    let bd_txt = r7.pano(&["blast", "doomed"]);
    assert!(!bd_txt.status.success(), "P2-1: blast doomed should exit non-zero");
    assert!(
        String::from_utf8_lossy(&bd_txt.stdout).contains("MISSING: doomed"),
        "P2-1: blast doomed missing `MISSING: doomed`:\n{}",
        String::from_utf8_lossy(&bd_txt.stdout)
    );
    let bd_json = r7.pano(&["blast", "doomed", "--json"]);
    assert!(!bd_json.status.success(), "P2-1: blast doomed --json should exit non-zero");
    assert!(
        String::from_utf8_lossy(&bd_json.stdout).contains("MISSING: doomed"),
        "P2-1: blast doomed --json missing warning:\n{}",
        String::from_utf8_lossy(&bd_json.stdout)
    );

    // 8. P1-4: `find V1` in edited linked worktree matches fresh index count (including Import rows)
    let m8 = repo_of(&[
        ("web/consts.ts", "export const V1 = '/api/v1';\n"),
        ("web/barrel2.ts", "export { V1 } from './consts';\n"),
        ("web/client.ts", "import { V1 } from './barrel2';\nexport function go() { return fetch(V1 + '/x'); }\n"),
    ]);
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "t@example.com"],
        &["config", "user.name", "Test"],
        &["add", "."],
        &["commit", "-q", "-m", "init"],
    ] {
        assert!(Command::new("git").current_dir(m8.root()).args(args).status().unwrap().success());
    }
    assert!(m8.pano(&["index"]).status.success());
    let main_v1: Value = serde_json::from_str(&m8.ok(&["find", "V1", "--json"])).unwrap();
    let main_v1_len = main_v1["data"]["result"]["matches"].as_array().map(Vec::len).unwrap_or(0);
    let wt8 = m8.root().parent().unwrap().join("wt-qa-v9-p14");
    let _ = fs::remove_dir_all(&wt8);
    assert!(
        Command::new("git")
            .current_dir(m8.root())
            .args(["worktree", "add", "-q", "-b", "feat-p14", wt8.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    fs::write(
        wt8.join("web/client.ts"),
        "import { V1 } from './barrel2';\n// edited\nexport function go() { return fetch(V1 + '/x'); }\n",
    )
    .unwrap();
    fs::write(
        wt8.join("web/barrel2.ts"),
        "// edited\nexport { V1 } from './consts';\n",
    )
    .unwrap();
    assert!(
        Command::new(env!("CARGO_BIN_EXE_pano"))
            .current_dir(&wt8)
            .args(["--no-daemon", "sync"])
            .status()
            .unwrap()
            .success()
    );
    let wt8_v1_out = Command::new(env!("CARGO_BIN_EXE_pano"))
        .current_dir(&wt8)
        .args(["--no-daemon", "find", "V1", "--json"])
        .output()
        .unwrap();
    let wt8_v1: Value = serde_json::from_slice(&wt8_v1_out.stdout).unwrap();
    let wt8_v1_len = wt8_v1["data"]["result"]["matches"].as_array().map(Vec::len).unwrap_or(0);
    assert_eq!(
        wt8_v1_len, main_v1_len,
        "P1-4: worktree `find V1` returned {wt8_v1_len} vs main {main_v1_len}"
    );
    let _ = Command::new("git")
        .current_dir(m8.root())
        .args(["worktree", "remove", "--force", wt8.to_str().unwrap()])
        .status();
}

#[test]
fn qa_v10_p0_p1_and_p2_regressions() {
    // 1. P0-1: default export transitions across sync, --force-compact, and linked worktree
    let r1 = repo_of(&[
        ("btn.tsx", "export const Btn = () => null;\n"),
        (
            "page.tsx",
            "import PrimaryBtn from './btn';\nexport function Page() { return <PrimaryBtn/>; }\n",
        ),
    ]);
    fs::write(r1.root().join("btn.tsx"), "const Btn = () => null;\nexport default Btn;\n").unwrap();
    assert!(r1.pano(&["sync"]).status.success());
    let sim1 = r1.ok(&["simulate", "Btn", "--sim", "remove"]);
    assert!(
        sim1.contains("breaking=true") && sim1.contains("Page"),
        "P0-1: sync missed gained default export:\n{sim1}"
    );

    // Reverse default-export swap across 5 import forms + --force-compact + worktree
    let r1b = repo_of(&[
        ("m.ts", "export function aa() { return 1; }\nexport function bb() { return 2; }\nexport default aa;\n"),
        ("b.ts", "export { default } from './m';\n"),
        ("u_def.ts", "import Primary from './m';\nexport function f1() { return Primary(); }\n"),
        ("u_q.ts", "import { default as q } from './m';\nexport function f2() { return q(); }\n"),
        ("u_bar.ts", "import FromB from './b';\nexport function f3() { return FromB(); }\n"),
        ("u_ns.ts", "import * as L from './m';\nexport function f4() { return L.default(); }\n"),
        ("u_cjs.js", "const cjs = require('./m');\nexport function f5() { return cjs(); }\n"),
    ]);
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "t@example.com"],
        &["config", "user.name", "Test"],
        &["add", "."],
        &["commit", "-q", "-m", "init"],
    ] {
        assert!(Command::new("git").current_dir(r1b.root()).args(args).status().unwrap().success());
    }
    assert!(r1b.pano(&["index"]).status.success());
    let wt1 = r1b.root().parent().unwrap().join("wt-qa-v10-p01");
    let _ = fs::remove_dir_all(&wt1);
    assert!(
        Command::new("git")
            .current_dir(r1b.root())
            .args(["worktree", "add", "-q", "-b", "feat-p01", wt1.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    let swapped = "export function aa() { return 1; }\nexport function bb() { return 2; }\nexport default bb;\n";
    fs::write(wt1.join("m.ts"), swapped).unwrap();
    assert!(
        Command::new(env!("CARGO_BIN_EXE_pano"))
            .current_dir(&wt1)
            .args(["--no-daemon", "sync"])
            .status()
            .unwrap()
            .success()
    );
    let wt_bb = Command::new(env!("CARGO_BIN_EXE_pano"))
        .current_dir(&wt1)
        .args(["--no-daemon", "simulate", "bb", "--sim", "remove"])
        .output()
        .unwrap();
    let wt_bb_txt = String::from_utf8_lossy(&wt_bb.stdout);
    for caller in ["f1", "f2", "f3", "f4", "f5"] {
        assert!(
            wt_bb_txt.contains(caller),
            "P0-1 worktree: swapped default bb missed caller {caller}:\n{wt_bb_txt}"
        );
    }
    let _ = Command::new("git")
        .current_dir(r1b.root())
        .args(["worktree", "remove", "--force", wt1.to_str().unwrap()])
        .status();

    fs::write(r1b.root().join("m.ts"), swapped).unwrap();
    assert!(r1b.pano(&["sync", "--force-compact"]).status.success());
    let sim_aa = r1b.ok(&["simulate", "aa", "--sim", "remove"]);
    let sim_bb = r1b.ok(&["simulate", "bb", "--sim", "remove"]);
    assert!(
        sim_aa.contains("breaking=false"),
        "P0-1 --force-compact: old default aa still breaking:\n{sim_aa}"
    );
    for caller in ["f1", "f2", "f3", "f4", "f5"] {
        assert!(
            sim_bb.contains(caller),
            "P0-1 --force-compact: new default bb missed caller {caller}:\n{sim_bb}"
        );
    }

    // 2. P0-2 + P2-4: non-index export * barrel + 2-level barrel with duplicate name + scoped simulate
    let r2 = repo_of(&[
        ("x.ts", "export function ff() { return 1; }\n"),
        ("y.ts", "export function ff() { return 2; }\n"),
        ("i.ts", "export * from './x';\n"),
        ("b/mid.ts", "export * from '../x';\n"),
        ("b/index.ts", "export * from './mid';\n"),
        ("uf.ts", "import { ff } from './i';\nexport function useF() { return ff(); }\n"),
        ("uf2.ts", "import { ff } from './b';\nexport function useF2() { return ff(); }\n"),
    ]);
    let sim2_rm = r2.ok(&["simulate", "ff", "--sim", "remove"]);
    assert!(
        sim2_rm.contains("breaking=true") && sim2_rm.contains("useF") && sim2_rm.contains("useF2"),
        "P0-2: export * barrels lost callers with duplicate y.ts:\n{sim2_rm}"
    );
    let sim2_sig = r2.ok(&["simulate", "ff", "--sim", "change_sig", "--to", "(a: number)"]);
    assert!(
        sim2_sig.contains("breaking=true") && sim2_sig.contains("useF") && sim2_sig.contains("useF2"),
        "P0-2: change_sig lost barrel callers:\n{sim2_sig}"
    );
    let sim2_scoped = r2.ok(&["simulate", "ff file:x.ts", "--sim", "remove"]);
    assert!(
        sim2_scoped.contains("breaking=true") && sim2_scoped.contains("useF"),
        "P2-4: simulate with file: selector failed:\n{sim2_scoped}"
    );
    let sim2_y = r2.ok(&["simulate", "ff file:y.ts", "--sim", "remove"]);
    assert!(
        sim2_y.contains("breaking=false"),
        "P2-4: simulate ff file:y.ts should have 0 callers:\n{sim2_y}"
    );

    // 3. P1-1: concrete HTTP path matches param route while exact static route wins first
    let r3 = repo_of(&[
        (
            "a.py",
            concat!(
                "from fastapi import FastAPI\n",
                "app = FastAPI()\n",
                "@app.get('/things/{id}')\n",
                "def thing(id: int):\n",
                "    return id\n",
                "@app.get('/u/me')\n",
                "def me():\n",
                "    return 'me'\n",
                "@app.get('/u/{id}')\n",
                "def user_by_id(id: str):\n",
                "    return id\n",
            ),
        ),
        (
            "c.ts",
            "export const litC = () => fetch('/things/1');\nexport const meC = () => fetch('/u/me');\n",
        ),
    ]);
    let c3 = r3.ok(&["check", "--contracts"]);
    assert!(
        c3.contains("matched=2") && !c3.contains("[Orphan] http http::GET::/things/1"),
        "P1-1: concrete /things/1 did not match /things/{{id}}:\n{c3}"
    );
    let sim3 = r3.ok(&["simulate", "thing", "--sim", "change_route", "--to", "/w/{id}"]);
    assert!(
        sim3.contains("breaking=true") && sim3.contains("litC"),
        "P1-1: change_route on /things/{{id}} missed concrete client litC:\n{sim3}"
    );
    let sim3_uid = r3.ok(&["simulate", "user_by_id", "--sim", "change_route", "--to", "/members/{id}"]);
    assert!(
        sim3_uid.contains("breaking=false"),
        "P1-1: exact static /u/me client falsely bound to /u/{{id}}:\n{sim3_uid}"
    );

    // 4. P1-2: dynamic import() and React.lazy
    let r4 = repo_of(&[
        ("Pg.tsx", "export default function Pg() { return <p/>; }\n"),
        (
            "r.tsx",
            "import React from 'react';\nconst L = React.lazy(() => import('./Pg'));\nexport function Routes() { return <L/>; }\n",
        ),
        ("h.ts", "export function lazyOnly() { return 1; }\n"),
        (
            "u1.ts",
            "export async function lazyNs() { const m = await import('./h'); return m.lazyOnly(); }\n",
        ),
        (
            "u2.ts",
            "export async function lazyDestr() { const { lazyOnly } = await import('./h'); return lazyOnly(); }\n",
        ),
    ]);
    let sim4_pg = r4.ok(&["simulate", "Pg", "--sim", "remove"]);
    assert!(
        sim4_pg.contains("breaking=true") && sim4_pg.contains("Routes"),
        "P1-2: React.lazy missed caller Routes:\n{sim4_pg}"
    );
    let sim4_h = r4.ok(&["simulate", "lazyOnly", "--sim", "remove"]);
    assert!(
        sim4_h.contains("breaking=true") && sim4_h.contains("lazyNs") && sim4_h.contains("lazyDestr"),
        "P1-2: dynamic import() missed callers:\n{sim4_h}"
    );

    // 5. P1-3: named / aliased / default re-exports (fresh index + incremental sync)
    let r5 = repo_of(&[
        ("t.ts", "export function nm() { return 1; }\nexport default function dnm() { return 2; }\n"),
        ("other.ts", "export function nm() { return 99; }\n"),
        ("r.ts", "export { nm as Again, default as DefAgain } from './t';\n"),
        (
            "u.ts",
            "import { Again, DefAgain } from './r';\nexport function callre() { return Again() + DefAgain(); }\n",
        ),
    ]);
    for sym in ["nm file:t.ts", "dnm"] {
        let s = r5.ok(&["simulate", sym, "--sim", "change_sig", "--to", "(a: number)"]);
        assert!(
            s.contains("breaking=true") && s.contains("callre"),
            "P1-3 fresh: change_sig on {sym} missed callre:\n{s}"
        );
    }
    fs::write(
        r5.root().join("t.ts"),
        "export function nm() { return 10; }\nexport default function dnm() { return 20; }\n",
    )
    .unwrap();
    assert!(r5.pano(&["sync"]).status.success());
    let s5_sync = r5.ok(&["simulate", "nm file:t.ts", "--sim", "change_sig", "--to", "(a: number)"]);
    assert!(
        s5_sync.contains("breaking=true") && s5_sync.contains("callre"),
        "P1-3 sync: change_sig on nm missed callre after sync:\n{s5_sync}"
    );

    // 6. P2-1 + P2-2 + P2-3: --max-chars notice/scaling, JSON truncated, and bystander filtering
    let mut callers30 = String::new();
    for i in 1..=30 {
        callers30.push_str(&format!(
            "export function c{i}() {{ return fetch('/api/hot'); }}\n"
        ));
    }
    let r6 = repo_of(&[
        (
            "server/app.ts",
            concat!(
                "import express from 'express';\n",
                "const app = express();\n",
                "export function hot(req: any, res: any) { res.json({}); }\n",
                "export function bystander(req: any, res: any) { res.json({}); }\n",
                "app.get('/api/hot', hot);\n",
                "app.get('/api/bystander', bystander);\n",
            ),
        ),
        ("web/callers.ts", &callers30),
    ]);
    let f6_def = r6.ok(&["find", "hot"]);
    assert!(
        f6_def.contains("raise --max-chars") && !f6_def.contains("--budget"),
        "P2-1: expected --max-chars in overflow notice:\n{f6_def}"
    );
    let f6_big = r6.ok(&["find", "hot", "--max-chars", "60000"]);
    let big_flows = f6_big.lines().filter(|l| l.contains("-[cross-tier")).count();
    assert_eq!(
        big_flows, 30,
        "P2-1: expected all 30 flows with --max-chars 60000 (got {big_flows}):\n{f6_big}"
    );
    let f6_json = r6.json(&["find", "hot"]);
    assert_eq!(
        f6_json["truncated"], true,
        "P2-2: find hot --json should report truncated=true when flows are omitted"
    );
    let json_contracts = serde_json::to_string(&f6_json["data"]["result"]["contracts"]).unwrap();
    assert!(
        !json_contracts.contains("/api/bystander"),
        "P2-3: find hot --json leaked bystander route:\n{json_contracts}"
    );

    // 7. P2-5 + P2-6 + P2-9: check --no-sync, Python Enum Kind.A, and Next.js page.tsx symbol
    let r7 = repo_of(&[
        ("package.json", "{\"dependencies\":{\"next\":\"15.0.0\"}}\n"),
        ("lib/m.ts", "export const x = 1;\n"),
        (
            "app/page.tsx",
            "import { x } from '../lib/m';\nexport default function HomePage() { return x; }\n",
        ),
        (
            "kinds.py",
            "from enum import Enum\nclass Kind(Enum):\n    A = 1\ndef use_k():\n    return Kind.A\n",
        ),
    ]);
    let sim7_ka = r7.ok(&["simulate", "Kind.A", "--sim", "remove"]);
    assert!(
        sim7_ka.contains("breaking=true") && sim7_ka.contains("use_k"),
        "P2-6: simulate Kind.A missed use_k:\n{sim7_ka}"
    );
    let sim7_k = r7.ok(&["simulate", "Kind", "--sim", "remove"]);
    assert!(
        sim7_k.contains("breaking=true") && sim7_k.contains("use_k"),
        "P2-6: simulate Kind missed use_k:\n{sim7_k}"
    );
    let c7 = r7.json(&["check", "--contracts"]);
    let c7_str = serde_json::to_string(&c7).unwrap();
    assert!(
        !c7_str.contains("\"../lib/m\""),
        "P2-9: Next.js page.tsx route bound to import symbol ../lib/m:\n{c7_str}"
    );
    let manifest_before = fs::read(r7.root().join(".panograph/current.manifest")).unwrap();
    fs::write(r7.root().join("lib/m.ts"), "export const x = 2;\n").unwrap();
    let chk_ns = r7.json(&["check", "--no-sync", "--cycles"]);
    assert_eq!(
        chk_ns["freshness"]["mode"], "not_synced",
        "P2-5: check --no-sync should report not_synced"
    );
    let manifest_after = fs::read(r7.root().join(".panograph/current.manifest")).unwrap();
    assert_eq!(
        manifest_before, manifest_after,
        "P2-5: check --no-sync mutated current.manifest"
    );

    // 8. P2-8: worktree orphan deleted on main keeps language and node_count > 0
    let m8 = repo_of(&[
        ("src/main.ts", "export function main() { return 1; }\n"),
        ("src/extra.ts", "export function unusedExtra() { return 2; }\n"),
    ]);
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "t@example.com"],
        &["config", "user.name", "Test"],
        &["add", "."],
        &["commit", "-q", "-m", "init"],
    ] {
        assert!(Command::new("git").current_dir(m8.root()).args(args).status().unwrap().success());
    }
    assert!(m8.pano(&["index"]).status.success());
    let wt8 = m8.root().parent().unwrap().join("wt-qa-v10-p28");
    let _ = fs::remove_dir_all(&wt8);
    assert!(
        Command::new("git")
            .current_dir(m8.root())
            .args(["worktree", "add", "-q", "-b", "feat-p28", wt8.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    fs::remove_file(m8.root().join("src/extra.ts")).unwrap();
    assert!(m8.pano(&["sync"]).status.success());
    assert!(
        Command::new(env!("CARGO_BIN_EXE_pano"))
            .current_dir(&wt8)
            .args(["--no-daemon", "sync"])
            .status()
            .unwrap()
            .success()
    );
    let wt8_orph = Command::new(env!("CARGO_BIN_EXE_pano"))
        .current_dir(&wt8)
        .args(["--no-daemon", "check", "--orphans", "--json"])
        .output()
        .unwrap();
    let wt8_json: Value = serde_json::from_slice(&wt8_orph.stdout).unwrap();
    let extra_row = wt8_json["data"]["orphans"]["orphans"]
        .as_array()
        .and_then(|arr| arr.iter().find(|o| o["path"] == "src/extra.ts"))
        .unwrap_or_else(|| panic!("P2-8: src/extra.ts missing from worktree orphans:\n{wt8_json}"));
    assert_eq!(
        extra_row["language"], "typescript",
        "P2-8: worktree orphan language was empty: {extra_row}"
    );
    assert!(
        extra_row["node_count"].as_u64().unwrap_or(0) > 0,
        "P2-8: worktree orphan node_count was 0: {extra_row}"
    );
    let _ = Command::new("git")
        .current_dir(m8.root())
        .args(["worktree", "remove", "--force", wt8.to_str().unwrap()])
        .status();
}

#[test]
fn qa_v11_p0_p1_and_p2_regressions() {
    // P0-1: Consumer-only edit must preserve callers through 2-step import-then-export barrels
    // (`export { nm as Again }`, `export default nm`, `export { nm }`) on sync, --force-compact,
    // and linked git worktree.
    let m1 = repo_of(&[
        ("t.ts", "export function nm() { return 1; }\n"),
        (
            "re.ts",
            "import { nm } from './t';\nexport { nm as Again };\n",
        ),
        (
            "re_def.ts",
            "import { nm } from './t';\nexport default nm;\n",
        ),
        (
            "re_same.ts",
            "import { nm } from './t';\nexport { nm };\n",
        ),
        (
            "use.ts",
            "import { Again } from './re';\nimport DefNm from './re_def';\nimport { nm as SameNm } from './re_same';\nexport function callre() { return Again() + DefNm() + SameNm(); }\n",
        ),
    ]);
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "t@example.com"],
        &["config", "user.name", "Test"],
        &["add", "."],
        &["commit", "-q", "-m", "init"],
    ] {
        assert!(Command::new("git").current_dir(m1.root()).args(args).status().unwrap().success());
    }
    assert!(m1.pano(&["index", "--force"]).status.success());
    fs::write(
        m1.root().join("use.ts"),
        "import { Again } from './re';\nimport DefNm from './re_def';\nimport { nm as SameNm } from './re_same';\nexport function callre() { return Again() + DefNm() + SameNm(); }\n// comment\n",
    )
    .unwrap();
    assert!(m1.pano(&["sync"]).status.success());
    let sim1_sync = m1.pano(&["simulate", "nm", "--sim", "change_sig", "--to", "(a: number)", "--json"]);
    let j1_sync: Value = serde_json::from_slice(&sim1_sync.stdout).unwrap();
    assert_eq!(j1_sync["data"]["simulation"]["is_breaking"], true, "P0-1 sync: {j1_sync}");
    assert!(
        j1_sync["data"]["simulation"]["broken_callers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["name"] == "callre"),
        "P0-1 sync missing callre: {j1_sync}"
    );
    assert!(m1.pano(&["sync", "--force-compact"]).status.success());
    let sim1_cmp = m1.pano(&["simulate", "nm", "--sim", "change_sig", "--to", "(a: number)", "--json"]);
    let j1_cmp: Value = serde_json::from_slice(&sim1_cmp.stdout).unwrap();
    assert_eq!(j1_cmp["data"]["simulation"]["is_breaking"], true, "P0-1 compact: {j1_cmp}");
    assert!(
        j1_cmp["data"]["simulation"]["broken_callers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["name"] == "callre"),
        "P0-1 compact missing callre: {j1_cmp}"
    );
    let wt1 = m1.root().parent().unwrap().join("wt-qa-v11-p01");
    let _ = fs::remove_dir_all(&wt1);
    assert!(
        Command::new("git")
            .current_dir(m1.root())
            .args(["worktree", "add", "-q", "-b", "feat-p01", wt1.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    fs::write(
        wt1.join("use.ts"),
        "import { Again } from './re';\nimport DefNm from './re_def';\nimport { nm as SameNm } from './re_same';\nexport function callre() { return Again() + DefNm() + SameNm(); }\n// wt comment\n",
    )
    .unwrap();
    let wt1_sim = Command::new(env!("CARGO_BIN_EXE_pano"))
        .current_dir(&wt1)
        .args(["--no-daemon", "simulate", "nm", "--sim", "change_sig", "--to", "(a: number)", "--json"])
        .output()
        .unwrap();
    let j1_wt: Value = serde_json::from_slice(&wt1_sim.stdout).unwrap();
    assert_eq!(j1_wt["data"]["simulation"]["is_breaking"], true, "P0-1 worktree: {j1_wt}");
    assert!(
        j1_wt["data"]["simulation"]["broken_callers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["name"] == "callre"),
        "P0-1 worktree missing callre: {j1_wt}"
    );
    let _ = Command::new("git")
        .current_dir(m1.root())
        .args(["worktree", "remove", "--force", wt1.to_str().unwrap()])
        .status();

    // P0-2: Rename symbol away and back: aliased TS and Python importers recover on sync.
    let m2 = repo_of(&[
        ("t.ts", "export function nm() { return 1; }\n"),
        (
            "use.ts",
            "import { nm as z } from './t';\nexport function callre() { return z(); }\n",
        ),
        ("pt.py", "def pnm():\n    return 1\n"),
        ("puse.py", "from pt import pnm as pz\ndef pcall():\n    return pz()\n"),
    ]);
    fs::write(m2.root().join("t.ts"), "export function nm2() { return 1; }\n").unwrap();
    fs::write(m2.root().join("pt.py"), "def pnm2():\n    return 1\n").unwrap();
    assert!(m2.pano(&["sync"]).status.success());
    fs::write(m2.root().join("t.ts"), "export function nm() { return 1; }\n").unwrap();
    fs::write(m2.root().join("pt.py"), "def pnm():\n    return 1\n").unwrap();
    assert!(m2.pano(&["sync"]).status.success());
    let j2_ts: Value = serde_json::from_slice(&m2.pano(&["simulate", "nm", "--sim", "remove", "--json"]).stdout).unwrap();
    assert_eq!(j2_ts["data"]["simulation"]["is_breaking"], true, "P0-2 TS: {j2_ts}");
    assert!(
        j2_ts["data"]["simulation"]["broken_callers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["name"] == "callre"),
        "P0-2 TS missing callre: {j2_ts}"
    );
    let j2_py: Value = serde_json::from_slice(&m2.pano(&["simulate", "pnm", "--sim", "remove", "--json"]).stdout).unwrap();
    assert_eq!(j2_py["data"]["simulation"]["is_breaking"], true, "P0-2 Python: {j2_py}");
    assert!(
        j2_py["data"]["simulation"]["broken_callers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["name"] == "pcall"),
        "P0-2 Python missing pcall: {j2_py}"
    );

    // P0-3: Delete and restore leaf file (and create leaf after index) behind re-export barrels.
    let m3 = repo_of(&[
        ("t.ts", "export function nm() { return 1; }\nexport default function dnm() { return 2; }\n"),
        ("re.ts", "export { nm as Again, default } from './t';\n"),
        (
            "use.ts",
            "import Def, { Again } from './re';\nexport function callre() { return Again() + Def(); }\n",
        ),
        ("late_re.ts", "export { lateFn as LateAlias } from './late';\n"),
        (
            "late_use.ts",
            "import { LateAlias } from './late_re';\nexport function callLate() { return LateAlias(); }\n",
        ),
    ]);
    fs::remove_file(m3.root().join("t.ts")).unwrap();
    assert!(m3.pano(&["sync"]).status.success());
    fs::write(
        m3.root().join("t.ts"),
        "export function nm() { return 1; }\nexport default function dnm() { return 2; }\n",
    )
    .unwrap();
    fs::write(m3.root().join("late.ts"), "export function lateFn() { return 3; }\n").unwrap();
    assert!(m3.pano(&["sync"]).status.success());
    let j3_nm: Value = serde_json::from_slice(
        &m3.pano(&["simulate", "nm", "--sim", "change_sig", "--to", "(a: number)", "--json"]).stdout,
    )
    .unwrap();
    assert_eq!(j3_nm["data"]["simulation"]["is_breaking"], true, "P0-3 nm: {j3_nm}");
    assert!(
        j3_nm["data"]["simulation"]["broken_callers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["name"] == "callre"),
        "P0-3 nm missing callre: {j3_nm}"
    );
    let j3_dnm: Value = serde_json::from_slice(
        &m3.pano(&["simulate", "dnm", "--sim", "change_sig", "--to", "(a: number)", "--json"]).stdout,
    )
    .unwrap();
    assert_eq!(j3_dnm["data"]["simulation"]["is_breaking"], true, "P0-3 dnm: {j3_dnm}");
    let j3_late: Value = serde_json::from_slice(
        &m3.pano(&["simulate", "lateFn", "--sim", "remove", "--json"]).stdout,
    )
    .unwrap();
    assert_eq!(j3_late["data"]["simulation"]["is_breaking"], true, "P0-3 late: {j3_late}");
    assert!(
        j3_late["data"]["simulation"]["broken_callers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["name"] == "callLate"),
        "P0-3 late missing callLate: {j3_late}"
    );

    // P0-4: Affected tests (`blast h0 --tests`) survive sync edits in a 12-route FastAPI app.
    let mut main_py = String::from("from fastapi import FastAPI\napp = FastAPI()\n");
    for i in 0..12 {
        main_py.push_str(&format!(
            "@app.get('/r{i}/{{id}}')\ndef h{i}(id: int):\n    return id\n"
        ));
    }
    let m4 = repo_of(&[
        ("main.py", &main_py),
        (
            "test_api.py",
            "from fastapi.testclient import TestClient\nfrom main import app\nclient = TestClient(app)\ndef test_t():\n    assert client.get('/r0/1').status_code == 200\n",
        ),
    ]);
    let b4_before = String::from_utf8_lossy(&m4.pano(&["blast", "h0", "--tests"]).stdout).into_owned();
    assert!(b4_before.contains("test_api.py"), "P0-4 baseline missing test_api.py:\n{b4_before}");
    main_py.push_str("# comment\n");
    fs::write(m4.root().join("main.py"), &main_py).unwrap();
    let b4_after = String::from_utf8_lossy(&m4.pano(&["blast", "h0", "--tests"]).stdout).into_owned();
    assert!(
        b4_after.contains("test_api.py"),
        "P0-4 after sync lost test_api.py:\n{b4_after}"
    );

    // P0-5: Mixed barrel (`export * from './m'; export { default } from './n';`) must not add
    // false import/call edges to `n.ts::bb` after a consumer edit + sync.
    let m5 = repo_of(&[
        ("m.ts", "export function bb() { return 1; }\n"),
        ("n.ts", "export function bb() { return 2; }\nexport default function ndef() { return 3; }\n"),
        ("r.ts", "export * from './m';\nexport { default } from './n';\n"),
        (
            "u.ts",
            "import { bb } from './r';\nimport * as L from './r';\nexport function useBb() { return bb() + L.bb(); }\n",
        ),
    ]);
    fs::write(
        m5.root().join("u.ts"),
        "import { bb } from './r';\nimport * as L from './r';\nexport function useBb() { return bb() + L.bb(); }\n// edit\n",
    )
    .unwrap();
    assert!(m5.pano(&["sync"]).status.success());
    let j5_n: Value = serde_json::from_slice(&m5.pano(&["simulate", "bb file:n.ts", "--sim", "remove", "--json"]).stdout).unwrap();
    let j5_m: Value = serde_json::from_slice(&m5.pano(&["simulate", "bb file:m.ts", "--sim", "remove", "--json"]).stdout).unwrap();
    assert_eq!(j5_n["data"]["simulation"]["is_breaking"], false, "P0-5 n.ts false positive: {j5_n}");
    assert_eq!(j5_m["data"]["simulation"]["is_breaking"], true, "P0-5 m.ts missing caller: {j5_m}");

    // P0-6: `blast 'aa file:m.ts'` includes method seed `aa::run` immediately after sync before compaction.
    let m6 = repo_of(&[("m.ts", "export function aa() { return 1; }\n")]);
    fs::write(m6.root().join("m.ts"), "export default class aa { run() { return 1; } }\n").unwrap();
    assert!(m6.pano(&["sync"]).status.success());
    let j6: Value = serde_json::from_slice(&m6.pano(&["blast", "aa file:m.ts", "--json"]).stdout).unwrap();
    let seed_qnames: Vec<String> = j6["data"]["blast"]["seeds"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["qualified_name"].as_str().map(ToString::to_string))
        .collect();
    assert!(
        seed_qnames.iter().any(|q| q.ends_with("aa::run") || q.ends_with("aa.run")),
        "P0-6 missing aa::run seed before compaction: {seed_qnames:?}"
    );

    // P1-1: Chained dynamic imports (`import().then(m => ...)`, `import().then(({ lazyOnly }) => ...)`,
    // and `(await import('./h')).lazyOnly()`).
    let m7 = repo_of(&[
        ("h.ts", "export function lazyOnly() { return 1; }\nexport default function unusedDef() { return 2; }\n"),
        (
            "c.ts",
            "export function c1() { return import('./h').then(m => m.lazyOnly()); }\nexport function c2() { return import('./h').then(({ lazyOnly }) => lazyOnly()); }\nexport async function c3() { return (await import('./h')).lazyOnly(); }\n",
        ),
    ]);
    let j7: Value = serde_json::from_slice(&m7.pano(&["simulate", "lazyOnly", "--sim", "remove", "--json"]).stdout).unwrap();
    let callers7: Vec<&str> = j7["data"]["simulation"]["broken_callers"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|b| b["name"].as_str())
        .collect();
    assert_eq!(j7["data"]["simulation"]["is_breaking"], true, "P1-1: {j7}");
    for expected in ["c1", "c2", "c3"] {
        assert!(callers7.contains(&expected), "P1-1 missing {expected} in {callers7:?}");
    }
    let j7_def: Value = serde_json::from_slice(&m7.pano(&["simulate", "unusedDef", "--sim", "remove", "--json"]).stdout).unwrap();
    assert_eq!(j7_def["data"]["simulation"]["is_breaking"], false, "P1-1 __import leaked to default: {j7_def}");

    // P1-2: Split repo with `frontend/package.json` (`next`) and no root `package.json`.
    let m8 = repo_of(&[
        ("frontend/package.json", r#"{"name":"web","dependencies":{"next":"15.0.0"}}"#),
        (
            "frontend/app/api/items/[id]/route.ts",
            "export async function GET() { return Response.json({}); }\n",
        ),
        (
            "frontend/client.ts",
            "export const loadItem = () => fetch('/api/items/7');\n",
        ),
    ]);
    let c8 = String::from_utf8_lossy(&m8.pano(&["check", "--contracts"]).stdout).into_owned();
    assert!(
        c8.contains("matched=1") && !c8.contains("[Orphan]"),
        "P1-2 split-repo Next.js contract not matched:\n{c8}"
    );
    let sim8 = m8.pano(&["simulate", "GET", "--sim", "change_route", "--to", "/api/v2/items/{id}", "--json"]);
    assert!(sim8.status.success(), "P1-2 simulate GET failed: {}", String::from_utf8_lossy(&sim8.stderr));
    let j8: Value = serde_json::from_slice(&sim8.stdout).unwrap();
    assert_eq!(j8["data"]["simulation"]["is_breaking"], true, "P1-2 change_route: {j8}");

    // P2-2: Deleting `base.py` while `sub.py` still imports `from base import Base` must not
    // resolve `simulate Base` against the dangling Import node or suggest `base` in closest hints.
    let m9 = repo_of(&[
        ("base.py", "class Base:\n    def run(self):\n        return 1\n"),
        ("sub.py", "from base import Base\nclass Sub(Base):\n    pass\n"),
    ]);
    fs::remove_file(m9.root().join("base.py")).unwrap();
    assert!(m9.pano(&["sync"]).status.success());
    let s9_base = m9.pano(&["simulate", "Base", "--sim", "remove"]);
    assert!(!s9_base.status.success(), "P2-2: deleted Base should exit 1, got stdout:\n{}", String::from_utf8_lossy(&s9_base.stdout));
    let s9_err = String::from_utf8_lossy(&s9_base.stderr);
    assert!(!s9_err.contains("closest: `base`"), "P2-2: stale closest base hint: {s9_err}");
}

#[test]
fn qa_v12_p0_p1_and_p2_regressions() {
    // P0-1: Same-file aliased local export survives unrelated file delete + sync and --force-compact.
    let m1 = repo_of(&[
        ("a.ts", "function a() { return 1; }\nexport { a as ax };\n"),
        ("u.ts", "import { ax } from './a';\nexport function useA() { return ax(); }\n"),
        ("z.ts", "export const z = 1;\n"),
    ]);
    fs::remove_file(m1.root().join("z.ts")).unwrap();
    assert!(m1.pano(&["sync"]).status.success());
    let s1_sync = m1.ok(&["simulate", "a", "--sim", "remove"]);
    assert!(
        s1_sync.contains("breaking=true") && s1_sync.contains("useA"),
        "P0-1 sync lost useA:\n{s1_sync}"
    );
    assert!(m1.pano(&["sync", "--force-compact"]).status.success());
    let s1_cmp = m1.ok(&["simulate", "a", "--sim", "remove"]);
    assert!(
        s1_cmp.contains("breaking=true") && s1_cmp.contains("useA"),
        "P0-1 --force-compact lost useA:\n{s1_cmp}"
    );

    // P0-2: Deleting middle default barrel wakes multi-hop consumer and restoring recovers it.
    let m2 = repo_of(&[
        ("leaf.ts", "export default function lf() { return 1; }\n"),
        ("b1.ts", "export { default } from './leaf';\n"),
        ("b2.ts", "export { default } from './b1';\n"),
        ("u0.ts", "import g from './b2';\nexport function callG() { return g(); }\n"),
    ]);
    fs::remove_file(m2.root().join("b2.ts")).unwrap();
    assert!(m2.pano(&["sync"]).status.success());
    let s2_del = m2.ok(&["simulate", "lf", "--sim", "remove"]);
    assert!(
        !s2_del.contains("callG"),
        "P0-2 deleted b2.ts left stale caller callG:\n{s2_del}"
    );
    fs::write(m2.root().join("b2.ts"), "export { default } from './b1';\n").unwrap();
    assert!(m2.pano(&["sync"]).status.success());
    let s2_rest = m2.ok(&["simulate", "lf", "--sim", "remove"]);
    assert!(
        s2_rest.contains("breaking=true") && s2_rest.contains("callG"),
        "P0-2 restored b2.ts missed callG:\n{s2_rest}"
    );

    // P0-3 + P2-1 + P2-4: Scoped .then() dynamic imports (main + linked worktree),
    // `const m = await import('./h')` no default leak, and saved-promise `p.then(...)`.
    let m3 = repo_of(&[
        ("a.ts", "export function shared() { return 1; }\nexport default function defA() { return 10; }\n"),
        ("b.ts", "export function shared() { return 2; }\nexport default function defB() { return 20; }\n"),
        (
            "c.ts",
            concat!(
                "export function u1() { return import('./a').then(m => m.shared()); }\n",
                "export function u2() { return import('./b').then(m => m.shared()); }\n",
                "export function u3() { return import('./a').then(({ shared }) => shared()); }\n",
                "export function u4() { return import('./b').then(({ shared }) => shared()); }\n",
                "export async function u5() { const m = await import('./a'); return m.shared(); }\n",
                "export function u6() { const p = import('./b'); return p.then(m => m.shared()); }\n",
            ),
        ),
    ]);
    assert!(Command::new("git").current_dir(m3.root()).args(["init", "-q"]).status().unwrap().success());
    assert!(Command::new("git").current_dir(m3.root()).args(["config", "user.email", "t@t.io"]).status().unwrap().success());
    assert!(Command::new("git").current_dir(m3.root()).args(["config", "user.name", "t"]).status().unwrap().success());
    assert!(Command::new("git").current_dir(m3.root()).args(["add", "-A"]).status().unwrap().success());
    assert!(Command::new("git").current_dir(m3.root()).args(["commit", "-q", "-m", "base"]).status().unwrap().success());
    assert!(m3.pano(&["index"]).status.success());

    let names_of = |json: &Value| -> Vec<String> {
        let mut out: Vec<String> = json["data"]["simulation"]["broken_callers"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|b| b["edge_kind"].as_str() == Some("calls"))
            .filter_map(|b| b["name"].as_str().map(ToString::to_string))
            .collect();
        out.sort();
        out
    };
    let j3_a: Value = serde_json::from_slice(&m3.pano(&["simulate", "shared file:a.ts", "--sim", "remove", "--json"]).stdout).unwrap();
    let j3_b: Value = serde_json::from_slice(&m3.pano(&["simulate", "shared file:b.ts", "--sim", "remove", "--json"]).stdout).unwrap();
    assert_eq!(names_of(&j3_a), vec!["u1", "u3", "u5"], "P0-3/P2-1 main a.ts mismatch: {j3_a}");
    assert_eq!(names_of(&j3_b), vec!["u2", "u4", "u6"], "P0-3/P2-4 main b.ts mismatch: {j3_b}");
    let j3_da: Value = serde_json::from_slice(&m3.pano(&["simulate", "defA", "--sim", "remove", "--json"]).stdout).unwrap();
    let j3_db: Value = serde_json::from_slice(&m3.pano(&["simulate", "defB", "--sim", "remove", "--json"]).stdout).unwrap();
    assert_eq!(j3_da["data"]["simulation"]["is_breaking"], false, "P2-1 defA leaked: {j3_da}");
    assert_eq!(j3_db["data"]["simulation"]["is_breaking"], false, "P2-4 defB leaked: {j3_db}");

    let wt3 = m3.root().parent().unwrap().join("qa-v12-wt3");
    let _ = fs::remove_dir_all(&wt3);
    assert!(
        Command::new("git")
            .current_dir(m3.root())
            .args(["worktree", "add", "-q", "-b", "feat", wt3.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    fs::write(
        wt3.join("c.ts"),
        concat!(
            "export function u1() { return import('./a').then(m => m.shared()); }\n",
            "export function u2() { return import('./b').then(m => m.shared()); }\n",
            "export function u3() { return import('./a').then(({ shared }) => shared()); }\n",
            "export function u4() { return import('./b').then(({ shared }) => shared()); }\n",
            "export async function u5() { const m = await import('./a'); return m.shared(); }\n",
            "export function u6() { const p = import('./b'); return p.then(m => m.shared()); }\n",
            "// wt edit\n",
        ),
    )
    .unwrap();
    let wt_sync = Command::new(env!("CARGO_BIN_EXE_pano"))
        .current_dir(&wt3)
        .args(["--no-daemon", "sync"])
        .output()
        .unwrap();
    assert!(wt_sync.status.success(), "wt3 sync failed: {}", String::from_utf8_lossy(&wt_sync.stderr));
    let wt3_a: Value = serde_json::from_slice(
        &Command::new(env!("CARGO_BIN_EXE_pano"))
            .current_dir(&wt3)
            .args(["--no-daemon", "simulate", "shared file:a.ts", "--sim", "remove", "--json"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let wt3_b: Value = serde_json::from_slice(
        &Command::new(env!("CARGO_BIN_EXE_pano"))
            .current_dir(&wt3)
            .args(["--no-daemon", "simulate", "shared file:b.ts", "--sim", "remove", "--json"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert_eq!(names_of(&wt3_a), vec!["u1", "u3", "u5"], "P0-3 worktree a.ts mismatch: {wt3_a}");
    assert_eq!(names_of(&wt3_b), vec!["u2", "u4", "u6"], "P0-3 worktree b.ts mismatch: {wt3_b}");
    let _ = Command::new("git")
        .current_dir(m3.root())
        .args(["worktree", "remove", "--force", wt3.to_str().unwrap()])
        .status();

    // P1-1 + P1-2: Python aliased re-export barrel + 2-step TS namespace re-exports (3 forms) across sync.
    let m4 = repo_of(&[
        ("pt.py", "def nm():\n    return 1\n"),
        ("pr.py", "from pt import nm as again\n"),
        ("pu.py", "from pr import again\ndef call_py():\n    return again()\n"),
        ("leaf.ts", "export function fn() { return 1; }\n"),
        ("mid1.ts", "export * as N1 from './leaf';\n"),
        ("top1.ts", "export { N1 } from './mid1';\n"),
        ("u1.ts", "import { N1 } from './top1';\nexport function c1() { return N1.fn(); }\n"),
        ("mid2.ts", "import * as N2 from './leaf';\nexport { N2 };\n"),
        ("top2.ts", "export { N2 } from './mid2';\n"),
        ("u2.ts", "import { N2 } from './top2';\nexport function c2() { return N2.fn(); }\n"),
        ("mid3.ts", "export * as N3 from './leaf';\n"),
        ("top3.ts", "export * from './mid3';\n"),
        ("u3.ts", "import { N3 } from './top3';\nexport function c3() { return N3.fn(); }\n"),
    ]);
    let s4_py_init = m4.ok(&["simulate", "nm", "--sim", "remove"]);
    assert!(
        s4_py_init.contains("breaking=true") && s4_py_init.contains("call_py"),
        "P1-1 fresh index missed call_py:\n{s4_py_init}"
    );
    let s4_ns_init = m4.ok(&["simulate", "fn", "--sim", "remove"]);
    for c in ["c1", "c2", "c3"] {
        assert!(s4_ns_init.contains(c), "P1-2 fresh index missed {c}:\n{s4_ns_init}");
    }
    fs::write(m4.root().join("pt.py"), "def nm():\n    return 2\n").unwrap();
    fs::write(m4.root().join("leaf.ts"), "export function fn() { return 2; }\n").unwrap();
    assert!(m4.pano(&["sync"]).status.success());
    let s4_py_sync = m4.ok(&["simulate", "nm", "--sim", "remove"]);
    assert!(
        s4_py_sync.contains("breaking=true") && s4_py_sync.contains("call_py"),
        "P1-1 sync missed call_py:\n{s4_py_sync}"
    );
    let s4_ns_sync = m4.ok(&["simulate", "fn", "--sim", "remove"]);
    for c in ["c1", "c2", "c3"] {
        assert!(s4_ns_sync.contains(c), "P1-2 sync missed {c}:\n{s4_ns_sync}");
    }

    // P1-3 + P2-2 + P2-3: Next.js app/page.tsx vs api GET, callsite-aware change_sig, blast deleted Base.
    let m5 = repo_of(&[
        ("package.json", r#"{"name":"web","dependencies":{"next":"15.0.0"}}"#),
        ("app/page.tsx", "export default function Page() { return <main/>; }\n"),
        ("app/api/items/route.ts", "export async function GET() { return Response.json({}); }\n"),
        ("client.ts", "export const goHome = () => fetch('/');\nexport const getItems = () => fetch('/api/items');\n"),
        ("sig.ts", "export function f(a: number, b?: string): number { return a; }\nexport function useF() { return f(1); }\n"),
        ("sig2.ts", "export function g(a: number, b?: string): number { return a; }\nexport function useG() { return g(1) + g(1, 'b'); }\n"),
        ("base.py", "class Base:\n    def run(self):\n        return 1\n"),
        ("sub.py", "from base import Base\nclass Sub(Base):\n    pass\n"),
    ]);
    fs::remove_file(m5.root().join("base.py")).unwrap();
    assert!(m5.pano(&["sync"]).status.success());

    let b_page = m5.ok(&["blast", "Page"]);
    let b_get = m5.ok(&["blast", "GET"]);
    assert!(b_page.contains("goHome"), "P1-3 blast Page missed goHome:\n{b_page}");
    assert!(
        b_get.contains("getItems") && !b_get.contains("goHome"),
        "P1-3 blast GET hijacked page route or missed getItems:\n{b_get}"
    );

    let sig_drop = m5.ok(&["simulate", "f", "--sim", "change_sig", "--to", "(a: number)"]);
    assert!(sig_drop.contains("breaking=false"), "P2-2 narrowing optional should not break f(1):\n{sig_drop}");
    let sig_rest = m5.ok(&["simulate", "f", "--sim", "change_sig", "--to", "(...xs: any[])"]);
    assert!(sig_rest.contains("breaking=false"), "P2-2 rest param should not break f(1):\n{sig_rest}");
    let sig_req = m5.ok(&["simulate", "f", "--sim", "change_sig", "--to", "(a: number, b: string)"]);
    assert!(sig_req.contains("breaking=true"), "P2-2 required 2nd param must break f(1):\n{sig_req}");
    let sig_type = m5.ok(&["simulate", "f", "--sim", "change_sig", "--to", "(a: string, b?: string)"]);
    assert!(sig_type.contains("breaking=true"), "P2-2 prefix type change must break f(1):\n{sig_type}");
    let sig_ret = m5.ok(&["simulate", "f", "--sim", "change_sig", "--to", "(a: number, b?: string): boolean"]);
    assert!(sig_ret.contains("breaking=true"), "P2-2 return type change must break f(1):\n{sig_ret}");
    let sig_multi = m5.ok(&["simulate", "g", "--sim", "change_sig", "--to", "(a: number)"]);
    assert!(sig_multi.contains("breaking=true"), "P2-2 second call g(1, 'b') on same line must break:\n{sig_multi}");

    let b_del = m5.pano(&["blast", "Base"]);
    assert!(
        !b_del.status.success(),
        "P2-3 blast deleted Base should exit 1, got stdout:\n{}",
        String::from_utf8_lossy(&b_del.stdout)
    );
    assert!(
        String::from_utf8_lossy(&b_del.stdout).contains("MISSING: Base"),
        "P2-3 blast deleted Base missing MISSING message:\n{}",
        String::from_utf8_lossy(&b_del.stdout)
    );
}

#[test]
fn qa_v13_p0_p1_and_p2_regressions() {
    // P0-1 Repro A: Python PEP 562 lazy module (`from pk.m2 import foo as z0`) must not promote
    // to a wildcard re-export on `sync` or `sync --force-compact` when `class baz` is added to `m2.py`.
    let ma = repo_of(&[
        ("pk/__init__.py", "from .lazy import baz\n"),
        ("pk/lazy.py", "from pk.m2 import foo as z0\ndef __getattr__(name):\n    return z0\n"),
        ("pk/m2.py", "def foo():\n    return 1\n"),
    ]);
    fs::write(ma.root().join("pk/m2.py"), "def foo():\n    return 1\nclass baz:\n    pass\n").unwrap();
    assert!(ma.pano(&["sync"]).status.success());
    let sa_sync = ma.ok(&["simulate", "baz", "--sim", "remove", "--no-sync"]);
    assert!(
        sa_sync.contains("breaking=false"),
        "P0-1 Repro A sync falsely flagged baz breaking:\n{sa_sync}"
    );
    assert!(ma.pano(&["sync", "--force-compact"]).status.success());
    let sa_cmp = ma.ok(&["simulate", "baz", "--sim", "remove", "--no-sync"]);
    assert!(
        sa_cmp.contains("breaking=false"),
        "P0-1 Repro A --force-compact falsely flagged baz breaking:\n{sa_cmp}"
    );

    // P0-1 Repro B: gitignored generated module `from pk.api_pb2 import *` must never fall back to `pk/__init__.py`.
    let mb = repo_of(&[
        (".gitignore", "*_pb2.py\n"),
        ("pk/__init__.py", ""),
        ("pk/app.py", ""),
        ("pk/api_pb2.py", "class User:\n    pass\n"),
        ("pk/types.py", "from pk.api_pb2 import *\n"),
    ]);
    fs::write(mb.root().join("pk/__init__.py"), "class User:\n    pass\n").unwrap();
    fs::write(mb.root().join("pk/app.py"), "from .types import User as ApiUser\n").unwrap();
    assert!(mb.pano(&["sync"]).status.success());
    let sb_sync = mb.ok(&["simulate", "User", "--sim", "remove", "--no-sync"]);
    assert!(
        sb_sync.contains("breaking=false"),
        "P0-1 Repro B sync falsely linked pk.User:\n{sb_sync}"
    );
    assert!(mb.pano(&["index", "--force"]).status.success());
    let sb_idx = mb.ok(&["simulate", "User", "--sim", "remove", "--no-sync"]);
    assert!(
        sb_idx.contains("breaking=false"),
        "P0-1 Repro B index --force falsely linked pk.User:\n{sb_idx}"
    );

    // P1-1: Env-based client prefixes (`process.env`, env wrapper, `axios.create({ baseURL: process.env.API })`,
    // and `process.env.X ?? 'http://localhost:8000'`) must break `change_route`.
    let m1 = repo_of(&[
        (
            "main.py",
            "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/things/{id}')\ndef thing(id: int):\n    return 1\n",
        ),
        (
            "cl_env.ts",
            "const API_URL = process.env.NEXT_PUBLIC_API_URL;\nexport const loadEnv = () => fetch(`${API_URL}/things/3`);\n",
        ),
        (
            "cl_wrap.ts",
            "const BASE = process.env.API_BASE;\nconst api = (p: string) => fetch(`${BASE}${p}`);\nexport const loadWrap = () => api('/things/4');\n",
        ),
        (
            "cl_axios.ts",
            "import axios from 'axios';\nconst http = axios.create({ baseURL: process.env.API });\nexport const loadAx = () => http.get('/things/5');\n",
        ),
        (
            "cl_nullish.ts",
            "const API_URL = process.env.X ?? 'http://localhost:8000';\nexport const loadNullish = () => fetch(`${API_URL}/things/6`);\n",
        ),
    ]);
    let s1 = m1.ok(&["simulate", "GET /things/{id}", "--sim", "change_route", "--to", "/v2/things/{id}"]);
    assert!(s1.contains("breaking=true"), "P1-1 change_route must break:\n{s1}");
    for caller in ["loadEnv", "loadWrap", "loadAx", "loadNullish"] {
        assert!(s1.contains(caller), "P1-1 change_route missed {caller}:\n{s1}");
    }

    // P1-2 + P2-4: pytest fixtures (FastAPI TestClient fixture + plain non-HTTP fixture) &
    // excluding unrelated `from main import app` test files (`test_dict.py`).
    let m2 = repo_of(&[
        (
            "main.py",
            concat!(
                "from fastapi import FastAPI\n",
                "app = FastAPI()\n",
                "@app.get('/things/{id}')\n",
                "def thing(id: int):\n",
                "    return 1\n",
                "@app.get('/u/me')\n",
                "def me():\n",
                "    return 'me'\n",
                "def plain_helper():\n",
                "    return 42\n",
            ),
        ),
        (
            "conftest.py",
            concat!(
                "import pytest\n",
                "from fastapi.testclient import TestClient\n",
                "from main import app, plain_helper\n",
                "@pytest.fixture\n",
                "def client():\n",
                "    return TestClient(app)\n",
                "@pytest.fixture\n",
                "def svc():\n",
                "    return plain_helper()\n",
            ),
        ),
        (
            "test_t.py",
            concat!(
                "def test_thing(client):\n",
                "    assert client.get('/things/1').status_code == 200\n",
                "def test_plain(svc):\n",
                "    assert svc == 42\n",
            ),
        ),
        (
            "test_dict.py",
            "from main import app\ndef test_dict():\n    assert {}.get('/k') is None\n",
        ),
    ]);
    let b2_thing = m2.ok(&["blast", "thing", "--tests"]);
    assert!(
        b2_thing.contains("test_thing") && !b2_thing.contains("test_dict"),
        "P1-2/P2-4 blast thing --tests expected test_thing and not test_dict:\n{b2_thing}"
    );
    let b2_plain = m2.ok(&["blast", "plain_helper", "--tests"]);
    assert!(
        b2_plain.contains("test_plain"),
        "P1-2 blast plain_helper --tests missed plain fixture test_plain:\n{b2_plain}"
    );
    let b2_me = m2.ok(&["blast", "me", "--tests"]);
    assert!(
        !b2_me.contains("test_thing") && !b2_me.contains("test_dict"),
        "P2-4 blast me --tests should not include /things/1 or test_dict:\n{b2_me}"
    );

    // P1-3: `find 'hot <-1'` & `find hot` report `MORE:` + warnings + `truncated: true`, and `--limit 0` returns all.
    let mut files3: Vec<(String, String)> = vec![
        ("hot.ts".to_owned(), "export function hot() { return 1; }\n".to_owned()),
    ];
    for i in 1..=60 {
        files3.push((
            format!("c{i:02}.ts"),
            format!("import {{ hot }} from './hot';\nexport function caller{i:02}() {{ return hot(); }}\n"),
        ));
    }
    let refs3: Vec<(&str, &str)> = files3.iter().map(|(p, s)| (p.as_str(), s.as_str())).collect();
    let m3 = repo_of(&refs3);
    let f3_def_json: Value = serde_json::from_slice(&m3.pano(&["find", "hot <-1", "--max-chars", "60000", "--json"]).stdout).unwrap();
    assert_eq!(f3_def_json["data"]["result"]["matches"].as_array().unwrap().len(), 25, "P1-3 default limit should be 25");
    assert_eq!(f3_def_json["truncated"], true, "P1-3 default find 'hot <-1' must report truncated=true: {f3_def_json}");
    assert!(!f3_def_json["warnings"].as_array().unwrap().is_empty(), "P1-3 default find 'hot <-1' must emit overflow warning");
    let f3_def_txt = m3.ok(&["find", "hot <-1"]);
    assert!(f3_def_txt.contains("MORE:"), "P1-3 text output missing MORE: section:\n{f3_def_txt}");
    let f3_all_json: Value = serde_json::from_slice(&m3.pano(&["find", "hot <-1", "--limit", "0", "--max-chars", "60000", "--json"]).stdout).unwrap();
    let caller_matches = f3_all_json["data"]["result"]["matches"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| {
            m["detail"]["name"]
                .as_str()
                .is_some_and(|n| n.starts_with("caller"))
        })
        .count();
    assert_eq!(caller_matches, 60, "P1-3 --limit 0 should return all 60 callers");
    assert!(
        f3_all_json["data"]["result"]["omitted_matches"].is_null(),
        "P1-3 --limit 0 should have 0 omitted_matches: {}",
        f3_all_json["data"]["result"]["omitted_matches"]
    );
    let f3_hot_json: Value = serde_json::from_slice(&m3.pano(&["find", "hot", "--json"]).stdout).unwrap();
    assert_eq!(f3_hot_json["truncated"], true, "P1-3 find hot with 60 callers (>40 cap) must report truncated=true");

    // P2-1: Scoped `blast 'foo file:v.ts'` when `foo` only exists as a dangling Import node in `u.ts`
    // exits 1 with `MISSING: foo` on fresh index AND MCP `pano_impact(action="tests", target="foo")` reports MISSING.
    let m4 = repo_of(&[
        ("a.ts", "export const other = 2;\n"),
        ("v.ts", "export const k = 1;\n"),
        ("u.ts", "import { foo } from './a';\nexport const u = () => foo();\n"),
    ]);
    let b4 = m4.pano(&["blast", "foo file:v.ts", "--no-sync"]);
    assert!(!b4.status.success(), "P2-1 fresh index blast 'foo file:v.ts' should exit 1");
    assert!(
        String::from_utf8_lossy(&b4.stdout).contains("MISSING: foo"),
        "P2-1 fresh index missing MISSING: foo:\n{}",
        String::from_utf8_lossy(&b4.stdout)
    );

    // P2-2: Worktree overlay route node retains `"signature": "GET /x/u/me"` in JSON.
    let m5 = repo_of(&[
        (".gitignore", ".panograph/\n"),
        ("app.py", "from fastapi import FastAPI\nfrom api import r\napp = FastAPI()\napp.include_router(r, prefix='/x')\n"),
        ("api.py", "from fastapi import APIRouter\nr = APIRouter()\n@r.get('/u/me')\ndef h0():\n    return 7\n@r.get('/u/me')\ndef h1():\n    return 4\n"),
    ]);
    assert!(Command::new("git").current_dir(m5.root()).args(["init", "-q"]).status().unwrap().success());
    assert!(Command::new("git").current_dir(m5.root()).args(["config", "user.email", "t@t.io"]).status().unwrap().success());
    assert!(Command::new("git").current_dir(m5.root()).args(["config", "user.name", "t"]).status().unwrap().success());
    assert!(Command::new("git").current_dir(m5.root()).args(["add", "-A"]).status().unwrap().success());
    assert!(Command::new("git").current_dir(m5.root()).args(["commit", "-q", "-m", "base"]).status().unwrap().success());
    assert!(m5.pano(&["index"]).status.success());
    let wt5 = m5.root().parent().unwrap().join("qa-v13-wt5");
    let _ = fs::remove_dir_all(&wt5);
    assert!(Command::new("git").current_dir(m5.root()).args(["worktree", "add", "-q", "--detach", wt5.to_str().unwrap()]).status().unwrap().success());
    fs::write(
        m5.root().join("api.py"),
        "from fastapi import APIRouter\nr = APIRouter(prefix='/api')\n@r.delete('/i')\ndef h0():\n    return 7\n@r.get('/u/me')\ndef h1():\n    return 8\n",
    )
    .unwrap();
    assert!(m5.pano(&["sync"]).status.success());
    assert!(
        Command::new(env!("CARGO_BIN_EXE_pano"))
            .current_dir(&wt5)
            .args(["--no-daemon", "sync"])
            .status()
            .unwrap()
            .success()
    );
    let wt5_json: Value = serde_json::from_slice(
        &Command::new(env!("CARGO_BIN_EXE_pano"))
            .current_dir(&wt5)
            .args(["--no-daemon", "blast", "h1", "--no-sync", "--json"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let route_sig = wt5_json["data"]["blast"]["direct_callers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"].as_str() == Some("GET /x/u/me"))
        .and_then(|c| c["signature"].as_str());
    assert_eq!(route_sig, Some("GET /x/u/me"), "P2-2 worktree route missing signature: {wt5_json}");
    let _ = Command::new("git").current_dir(m5.root()).args(["worktree", "remove", "--force", wt5.to_str().unwrap()]).status();

    // P2-3: `change_sig` with Python bare `*`, keyword args, `**kw`, and spread calls.
    let m6 = repo_of(&[
        ("k.py", "def kf(a=1, b='x'):\n    return a\ndef kg(*args, **kw):\n    return 1\n"),
        ("uk.py", "from k import kf, kg\ndef callK():\n    return kf(b='hi')\ndef callG1(xs):\n    return kg(*xs)\ndef callG2(d):\n    return kg(**d)\n"),
        ("kp.py", "def kpos(a=1, b='x'):\n    return a\ndef callPos():\n    return kpos(1, 'hi')\n"),
        ("s.ts", "export function s(...args: number[]) { return args.length; }\nexport function useS(xs: number[]) { return s(...xs); }\n"),
    ]);
    for to in ["(a=1, *, b='x')", "(b='x')", "(**kw)"] {
        let out = m6.ok(&["simulate", "kf", "--sim", "change_sig", "--to", to]);
        assert!(out.contains("breaking=false"), "P2-3 kf(b='hi') should be compatible with {to}:\n{out}");
    }
    let pos_break = m6.ok(&["simulate", "kpos", "--sim", "change_sig", "--to", "(a=1, *, b='x')"]);
    assert!(pos_break.contains("breaking=true"), "P2-3 positional kpos(1, 'hi') must break under bare *:\n{pos_break}");
    let kg_out = m6.ok(&["simulate", "kg", "--sim", "change_sig", "--to", "(*a, **k)"]);
    assert!(kg_out.contains("breaking=false"), "P2-3 kg(*xs)/(**d) should be compatible with (*a, **k):\n{kg_out}");
    let s_ok = m6.ok(&["simulate", "s", "--sim", "change_sig", "--to", "(...n: number[])"]);
    assert!(s_ok.contains("breaking=false"), "P2-3 s(...xs) should be compatible with (...n: number[]):\n{s_ok}");
    let s_bad = m6.ok(&["simulate", "s", "--sim", "change_sig", "--to", "(...n: string[])"]);
    assert!(s_bad.contains("breaking=true"), "P2-3 s(...xs) must break on (...n: string[]):\n{s_bad}");
}

#[test]
fn qa_v14_p1_and_p2_regressions() {
    // 1. P1-1 & P2-2: native framework route spellings (`[id]`, `[...slug]`, `<int:id>`,
    // `{id:path}`) work identically in `simulate`, `blast`, and `check --contracts` including
    // multi-segment catch-all matching (`/api/f/a/b` -> `/api/f/{*param}`).
    let r1 = repo_of(&[
        ("package.json", r#"{"name":"n","dependencies":{"next":"14"}}"#),
        (
            "app/api/things/[id]/route.ts",
            "export async function GET(){ return Response.json(1); }\n",
        ),
        (
            "app/api/f/[...slug]/route.ts",
            "export async function GET(){ return Response.json(2); }\n",
        ),
        (
            "app/page.tsx",
            "export default function Page(){ fetch('/api/things/1'); fetch('/api/f/a/b'); return null; }\n",
        ),
    ]);
    let sim_next_id = r1.ok(&["simulate", "GET /api/things/[id]", "--sim", "remove"]);
    assert!(
        sim_next_id.contains("breaking=true") && sim_next_id.contains("Page"),
        "P1-1 Next.js [id] remove should break Page:\n{sim_next_id}"
    );
    let blast_next_id = r1.ok(&["blast", "GET /api/things/[id]"]);
    assert!(
        !blast_next_id.contains("MISSING:") && blast_next_id.contains("Page"),
        "P1-1 blast GET /api/things/[id] should resolve and list Page:\n{blast_next_id}"
    );
    let contracts_next = r1.ok(&["check", "--contracts", "http"]);
    assert!(
        contracts_next.contains("[Matched] http http::GET::/api/f/{*param}")
            && !contracts_next.contains("[Orphan] http http::GET::/api/f/a/b"),
        "P2-2 catch-all [...slug] must match /api/f/a/b:\n{contracts_next}"
    );
    let sim_catch_all = r1.ok(&["simulate", "GET /api/f/[...slug]", "--sim", "remove"]);
    assert!(
        sim_catch_all.contains("breaking=true") && sim_catch_all.contains("Page"),
        "P1-1 + P2-2 catch-all GET /api/f/[...slug] remove should break Page:\n{sim_catch_all}"
    );
    let blast_missing_route = r1.pano(&["blast", "GET /no/such/route"]);
    assert_eq!(
        blast_missing_route.status.code(),
        Some(1),
        "Unserved route must exit 1 instead of matching unrelated GET handlers:\n{}",
        String::from_utf8_lossy(&blast_missing_route.stdout)
    );

    let r1b = repo_of(&[
        (
            "s.py",
            "from flask import Flask\napp = Flask(__name__)\n@app.route('/things/<int:id>')\ndef thing(id):\n    return 1\n",
        ),
        (
            "fa.py",
            "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/files/{id:path}')\ndef get_file(id: str):\n    return id\n",
        ),
        (
            "c.ts",
            "export function c(){ fetch('/things/1'); return fetch('/files/docs/readme.md'); }\n",
        ),
    ]);
    let sim_flask = r1b.ok(&["simulate", "GET /things/<int:id>", "--sim", "remove"]);
    assert!(
        sim_flask.contains("breaking=true") && sim_flask.contains("c ("),
        "P1-1 Flask <int:id> remove should break c:\n{sim_flask}"
    );
    let sim_fastapi_path = r1b.ok(&["simulate", "GET /files/{id:path}", "--sim", "remove"]);
    assert!(
        sim_fastapi_path.contains("breaking=true") && sim_fastapi_path.contains("c ("),
        "P1-1 + P2-2 FastAPI {{id:path}} remove should break c:\n{sim_fastapi_path}"
    );

    // 2. P1-2 & P2-3: saved `import()` promises awaited into variables, reassignment,
    // `Promise.all([import(...)])`, and zero-arg loader functions (`index`, `sync`, `--force-compact`).
    let r2 = repo_of(&[
        ("v.ts", "export function foo(){ return 1; }\n"),
        (
            "u.ts",
            "export async function b(){ const p = import('./v'); const m = await p; return m.foo(); }\n",
        ),
    ]);
    for (label, body) in [
        (
            "saved-promise-local",
            "export async function b(){ const p = import('./v'); const m = await p; return m.foo(); }\n",
        ),
        (
            "saved-promise-module",
            "const p = import('./v');\nexport async function b(){ const m = await p; return m.foo(); }\n",
        ),
        (
            "reassigned-await-import",
            "export async function b(){ let m: any; m = await import('./v'); return m.foo(); }\n",
        ),
        (
            "promise-all",
            "export async function b(){ const [m] = await Promise.all([import('./v')]); return m.foo(); }\n",
        ),
        (
            "loader-fn",
            "const load = () => import('./v');\nexport async function b(){ const m = await load(); return m.foo(); }\n",
        ),
    ] {
        fs::write(r2.root().join("u.ts"), body).unwrap();
        let sim_sync = r2.ok(&["simulate", "foo", "--sim", "remove"]);
        assert!(
            sim_sync.contains("breaking=true") && sim_sync.contains("b ("),
            "P1-2/P2-3 ({label}) sync should break b:\n{sim_sync}"
        );
        r2.ok(&["sync", "--force-compact"]);
        let sim_cmp = r2.ok(&["simulate", "foo", "--sim", "remove", "--no-sync"]);
        assert!(
            sim_cmp.contains("breaking=true") && sim_cmp.contains("b ("),
            "P1-2/P2-3 ({label}) compact should break b:\n{sim_cmp}"
        );
    }

    // 3. P1-3: pytest `@pytest.mark.usefixtures`, `pytestmark`, and `@pytest.fixture(autouse=True)`
    // across `index`, `sync`, and `sync --force-compact`.
    let r3 = repo_of(&[
        ("main.py", "def plain_helper():\n    return 3\n"),
        (
            "conftest.py",
            "import pytest\nfrom main import plain_helper\n@pytest.fixture\ndef svc():\n    return plain_helper()\n",
        ),
        (
            "test_a.py",
            "import pytest\n@pytest.mark.usefixtures('svc')\ndef test_uf():\n    pass\n",
        ),
        (
            "test_cls.py",
            "import pytest\n@pytest.mark.usefixtures('svc')\nclass TestBox:\n    def test_in_cls(self):\n        pass\n",
        ),
        (
            "test_mod.py",
            "import pytest\npytestmark = pytest.mark.usefixtures('svc')\ndef test_mod_mark():\n    pass\n",
        ),
    ]);
    let t3_uf = r3.ok(&["blast", "plain_helper", "--tests"]);
    assert!(
        t3_uf.contains("test_uf") && t3_uf.contains("test_in_cls") && t3_uf.contains("test_mod_mark"),
        "P1-3 usefixtures (fn/class/pytestmark) must appear in blast --tests:\n{t3_uf}"
    );
    // Compact after an unrelated edit to verify untouched test files keep their `usefixtures` edges.
    fs::write(r3.root().join("unrelated.py"), "X = 1\n").unwrap();
    r3.ok(&["sync", "--force-compact"]);
    let t3_cmp = r3.ok(&["blast", "plain_helper", "--tests", "--no-sync"]);
    assert!(
        t3_cmp.contains("test_uf") && t3_cmp.contains("test_in_cls") && t3_cmp.contains("test_mod_mark"),
        "P1-3 usefixtures must survive sync --force-compact:\n{t3_cmp}"
    );
    // Switch conftest.py to autouse=True and drop explicit markers on test_a.py.
    fs::write(
        r3.root().join("conftest.py"),
        "import pytest\nfrom main import plain_helper\n@pytest.fixture(autouse=True)\ndef svc():\n    return plain_helper()\n",
    )
    .unwrap();
    fs::write(r3.root().join("test_a.py"), "def test_auto():\n    pass\n").unwrap();
    let t3_auto = r3.ok(&["blast", "plain_helper", "--tests"]);
    assert!(
        t3_auto.contains("test_auto"),
        "P1-3 autouse=True fixture must link test_auto on sync:\n{t3_auto}"
    );
    r3.ok(&["sync", "--force-compact"]);
    let t3_auto_cmp = r3.ok(&["blast", "plain_helper", "--tests", "--no-sync"]);
    assert!(
        t3_auto_cmp.contains("test_auto"),
        "P1-3 autouse=True fixture must survive sync --force-compact:\n{t3_auto_cmp}"
    );

    // 4. P2-4 & P2-5: PEP 562 `__getattr__`/`__dir__` not flagged as dead code; no-op self-rename
    // `simulate foo --sim rename --to foo` reports `breaking=false` with `target_resolved: true`.
    let r4 = repo_of(&[
        ("v.ts", "export function foo(){ return 1; }\n"),
        ("u.ts", "import { foo } from './v';\nexport const z = foo();\n"),
        ("v2.py", "x = 1\n"),
        (
            "lazy.py",
            "import v2\ndef __getattr__(name):\n    return v2\ndef __dir__():\n    return ['v2']\n",
        ),
    ]);
    let dead = r4.ok(&["check", "--dead"]);
    assert!(
        !dead.contains("__getattr__") && !dead.contains("__dir__"),
        "P2-4 PEP 562 __getattr__/__dir__ must not be listed in check --dead:\n{dead}"
    );
    let self_rename_raw = r4.ok(&["simulate", "foo", "--sim", "rename", "--to", "foo", "--json"]);
    let self_rename: serde_json::Value =
        serde_json::from_str(&self_rename_raw).expect("valid JSON");
    assert_eq!(
        self_rename["data"]["simulation"]["is_breaking"],
        serde_json::json!(false),
        "P2-5 self-rename must not break: {self_rename}"
    );
    assert_eq!(
        self_rename["data"]["simulation"]["broken_callers"]
            .as_array()
            .map(Vec::len),
        Some(0),
        "P2-5 self-rename must have 0 broken callers: {self_rename}"
    );
    assert!(
        !self_rename["data"]["simulation"]["resolved_targets"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "P2-5 self-rename must still resolve target foo: {self_rename}"
    );
}

#[test]
fn qa_v15_p0_p1_and_p2_regressions() {
    use std::process::Command;

    let run_git = |dir: std::path::PathBuf, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&dir)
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
    let run_pano_in = |dir: &std::path::Path, args: &[&str]| -> String {
        let out = Command::new(env!("CARGO_BIN_EXE_pano"))
            .current_dir(dir)
            .arg("--no-daemon")
            .args(args)
            .output()
            .expect("run pano");
        assert!(
            out.status.success(),
            "pano {:?} failed in {}:\nstdout:{}\nstderr:{}",
            args,
            dir.display(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };

    // 1. P0-1 + P0-2 + P1-2: pytest autouse=True toggle (both directions across sync,
    // --force-compact, and linked worktree), class-level @pytest.mark.usefixtures surviving
    // conftest.py edits, and non-test-case helpers/fixtures under tests/ in blast direct_callers.
    let r1 = repo_of(&[
        ("pkg/__init__.py", ""),
        ("pkg/m2.py", "def plain_helper():\n    return 1\n"),
        (
            "tests/conftest.py",
            concat!(
                "import pytest\n",
                "from pkg.m2 import plain_helper\n",
                "@pytest.fixture\n",
                "def svc():\n",
                "    return plain_helper()\n",
            ),
        ),
        (
            "tests/util.py",
            "from pkg.m2 import plain_helper\ndef mk():\n    return plain_helper()\n",
        ),
        ("tests/test_a.py", "def test_x():\n    pass\n"),
        ("tests/test_dict.py", "def test_dict():\n    assert 1 == 1\n"),
        (
            "tests/test_cls.py",
            concat!(
                "import pytest\n",
                "@pytest.mark.usefixtures('svc')\n",
                "class TestC:\n",
                "    def test_in_c(self):\n",
                "        pass\n",
            ),
        ),
    ]);
    run_git(r1.root(), &["init", "-q"]);
    run_git(r1.root(), &["config", "user.email", "t@example.com"]);
    run_git(r1.root(), &["config", "user.name", "T"]);
    run_git(r1.root(), &["add", "."]);
    run_git(r1.root(), &["commit", "-q", "-m", "init"]);

    // P1-2: blast plain_helper includes non-test-case callers svc and mk under tests/.
    let b_helper = r1.ok(&["blast", "plain_helper"]);
    assert!(
        b_helper.contains("svc") && b_helper.contains("mk"),
        "P1-2 blast plain_helper must include fixture svc and helper mk:\n{b_helper}"
    );

    // P0-2: Appending an unrelated fixture to conftest.py keeps class-level usefixtures.
    fs::write(
        r1.root().join("tests/conftest.py"),
        concat!(
            "import pytest\n",
            "from pkg.m2 import plain_helper\n",
            "@pytest.fixture\n",
            "def svc():\n",
            "    return plain_helper()\n",
            "@pytest.fixture\n",
            "def extra():\n",
            "    return 2\n",
        ),
    )
    .unwrap();
    let t_cls_sync = r1.ok(&["blast", "plain_helper", "--tests"]);
    assert!(
        t_cls_sync.contains("test_in_c"),
        "P0-2 class usefixtures lost after conftest edit + sync:\n{t_cls_sync}"
    );
    r1.ok(&["sync", "--force-compact"]);
    let t_cls_cmp = r1.ok(&["blast", "plain_helper", "--tests", "--no-sync"]);
    assert!(
        t_cls_cmp.contains("test_in_c"),
        "P0-2 class usefixtures lost after --force-compact:\n{t_cls_cmp}"
    );

    // P0-1: Toggle @pytest.fixture -> @pytest.fixture(autouse=True) and back across sync,
    // --force-compact, and a linked worktree.
    let wt_tmp = tempfile::tempdir().unwrap();
    let wt_dir = wt_tmp.path().join("wt1");
    run_git(
        r1.root(),
        &["worktree", "add", "-q", "-b", "wt1", wt_dir.to_str().unwrap()],
    );
    // Add autouse=True in worktree first.
    fs::write(
        wt_dir.join("tests/conftest.py"),
        concat!(
            "import pytest\n",
            "from pkg.m2 import plain_helper\n",
            "@pytest.fixture(autouse=True)\n",
            "def svc():\n",
            "    return plain_helper()\n",
        ),
    )
    .unwrap();
    let wt_on = run_pano_in(&wt_dir, &["blast", "plain_helper", "--tests"]);
    assert!(
        wt_on.contains("test_x") && wt_on.contains("test_dict"),
        "P0-1 worktree adding autouse=True must include test_x and test_dict:\n{wt_on}"
    );

    // Now toggle autouse=True ON in main -> sync -> compact -> OFF -> sync -> compact.
    fs::write(
        r1.root().join("tests/conftest.py"),
        concat!(
            "import pytest\n",
            "from pkg.m2 import plain_helper\n",
            "@pytest.fixture(autouse=True)\n",
            "def svc():\n",
            "    return plain_helper()\n",
        ),
    )
    .unwrap();
    let main_on = r1.ok(&["blast", "plain_helper", "--tests"]);
    assert!(
        main_on.contains("test_x") && main_on.contains("test_dict"),
        "P0-1 main sync adding autouse=True missed test_x:\n{main_on}"
    );
    r1.ok(&["sync", "--force-compact"]);
    let main_on_cmp = r1.ok(&["blast", "plain_helper", "--tests", "--no-sync"]);
    assert!(
        main_on_cmp.contains("test_x"),
        "P0-1 compact adding autouse=True missed test_x:\n{main_on_cmp}"
    );

    // Toggle autouse=True OFF in worktree while main has it ON!
    fs::write(
        wt_dir.join("tests/conftest.py"),
        concat!(
            "import pytest\n",
            "from pkg.m2 import plain_helper\n",
            "@pytest.fixture\n",
            "def svc():\n",
            "    return plain_helper()\n",
        ),
    )
    .unwrap();
    let wt_off = run_pano_in(&wt_dir, &["blast", "plain_helper", "--tests"]);
    assert!(
        !wt_off.contains("test_x") && !wt_off.contains("test_dict") && wt_off.contains("test_in_c"),
        "P0-1 worktree removing autouse=True kept stale test_x/test_dict:\n{wt_off}"
    );

    // Toggle autouse=True OFF in main -> sync -> compact.
    fs::write(
        r1.root().join("tests/conftest.py"),
        concat!(
            "import pytest\n",
            "from pkg.m2 import plain_helper\n",
            "@pytest.fixture\n",
            "def svc():\n",
            "    return plain_helper()\n",
        ),
    )
    .unwrap();
    let main_off = r1.ok(&["blast", "plain_helper", "--tests"]);
    assert!(
        !main_off.contains("test_x") && !main_off.contains("test_dict") && main_off.contains("test_in_c"),
        "P0-1 main sync removing autouse=True kept stale test_x/test_dict:\n{main_off}"
    );
    r1.ok(&["sync", "--force-compact"]);
    let main_off_cmp = r1.ok(&["blast", "plain_helper", "--tests", "--no-sync"]);
    assert!(
        !main_off_cmp.contains("test_x") && !main_off_cmp.contains("test_dict") && main_off_cmp.contains("test_in_c"),
        "P0-1 compact removing autouse=True kept stale test_x/test_dict:\n{main_off_cmp}"
    );

    // 2. P0-3 + P1-3: `export { default as eps } from './m1'` shadows `export * from './m0'`.
    let r2 = repo_of(&[
        ("src/m1.ts", "export default function def1() { return 1; }\n"),
        (
            "src/index.ts",
            "export { default as eps } from './m1';\nexport * from './m0';\n",
        ),
        (
            "src/use.ts",
            "import { eps as q } from './index';\nexport function runUse() { return q(); }\n",
        ),
    ]);
    fs::write(r2.root().join("src/m0.ts"), "const dep = () => 0;\n").unwrap();
    r2.ok(&["sync"]);
    fs::write(
        r2.root().join("src/m0.ts"),
        "const dep = () => 0;\nexport function eps() { return dep(); }\n",
    )
    .unwrap();
    r2.ok(&["sync"]);
    let s_eps_sync = r2.ok(&["simulate", "eps", "--sim", "remove", "--no-sync"]);
    let s_def1_sync = r2.ok(&["simulate", "def1", "--sim", "remove", "--no-sync"]);
    r2.ok(&["index", "--force"]);
    let s_eps_idx = r2.ok(&["simulate", "eps", "--sim", "remove", "--no-sync"]);
    let s_def1_idx = r2.ok(&["simulate", "def1", "--sim", "remove", "--no-sync"]);
    assert!(
        s_eps_sync.contains("breaking=false") && s_eps_idx.contains("breaking=false"),
        "P0-3/P1-3 shadowed m0.eps must not break on sync or index:\nsync:{s_eps_sync}\nidx:{s_eps_idx}"
    );
    assert!(
        s_def1_sync.contains("breaking=true")
            && s_def1_sync.contains("runUse")
            && s_def1_idx.contains("breaking=true")
            && s_def1_idx.contains("runUse"),
        "P0-3/P1-3 def1 must break runUse on sync and index:\nsync:{s_def1_sync}\nidx:{s_def1_idx}"
    );

    // 3. P0-4: Python `from . import m0` without `__init__.py` never imports sibling `config.py`.
    let r3 = repo_of(&[
        ("pkg/m0.py", "PREFIX = '/v0'\n"),
        ("pkg/m1.py", "from . import m0\ndef go():\n    return m0.PREFIX\n"),
    ]);
    fs::write(r3.root().join("pkg/config.py"), "from .m0 import PREFIX\n").unwrap();
    r3.ok(&["sync"]);
    let b3_sync = r3.ok(&["blast", "PREFIX", "--no-sync"]);
    r3.ok(&["index", "--force"]);
    let b3_idx = r3.ok(&["blast", "PREFIX", "--no-sync"]);
    assert!(
        !b3_sync.contains("m1.py (imports)") && !b3_idx.contains("m1.py (imports)"),
        "P0-4 false m1.py -> config.py directory import:\nsync:{b3_sync}\nidx:{b3_idx}"
    );

    // 4. P0-5 + P2-6: `.ts` wins over `.js` deterministically across fresh index and linked worktree.
    let r4 = repo_of(&[
        ("src/m2.ts", "export function f() { return 1; }\n"),
        ("src/m2.js", "export function f() { return 2; }\n"),
        (
            "src/app.ts",
            "export async function run() { const m = await import('./m2'); return m.f(); }\n",
        ),
    ]);
    run_git(r4.root(), &["init", "-q"]);
    run_git(r4.root(), &["config", "user.email", "t@example.com"]);
    run_git(r4.root(), &["config", "user.name", "T"]);
    run_git(r4.root(), &["add", "."]);
    run_git(r4.root(), &["commit", "-q", "-m", "init"]);
    let orph_idx = r4.ok(&["check", "--orphans"]);
    assert!(
        orph_idx.contains("src/m2.js") && !orph_idx.contains("src/m2.ts"),
        "P2-6 .ts must win over .js:\n{orph_idx}"
    );
    let wt4_tmp = tempfile::tempdir().unwrap();
    let wt4_dir = wt4_tmp.path().join("wt4");
    run_git(
        r4.root(),
        &["worktree", "add", "-q", "-b", "wt4", wt4_dir.to_str().unwrap()],
    );
    fs::write(
        wt4_dir.join("src/app.ts"),
        "export async function run() { const m = await import('./m2'); return m.f() + 1; }\n",
    )
    .unwrap();
    let orph_wt = run_pano_in(&wt4_dir, &["check", "--orphans"]);
    assert!(
        orph_wt.contains("src/m2.js") && !orph_wt.contains("src/m2.ts"),
        "P0-5 worktree must match fresh index (.ts wins over .js):\n{orph_wt}"
    );

    // 5. P1-1 + P2-3 + P2-7: env-prefixed callers in blast + simulate remove, path-forwarding
    // wrapper (both ?? fallback and pure env) with zero orphan `/{param}`, and unconsumed route
    // remove must NOT count its own synthetic Route node as a broken caller.
    let r5 = repo_of(&[
        ("package.json", r#"{"name":"web","dependencies":{"next":"15.0.0"}}"#),
        (
            "app/api/items/route.ts",
            "export async function GET() { return Response.json([]); }\n",
        ),
        (
            "app/api/unused/route.ts",
            "export async function DELETE() { return Response.json({}); }\n",
        ),
        (
            "app/api/health/route.ts",
            "export async function GET() { return Response.json({ ok: true }); }\n",
        ),
        (
            "lib/a.ts",
            "export const loadItems = () => fetch(`${process.env.NEXT_PUBLIC_API_URL}/api/items`);\n",
        ),
        (
            "lib/wrap.ts",
            concat!(
                "const API = process.env.NEXT_PUBLIC_API_URL ?? 'http://localhost:8000';\n",
                "export function apiFetch(path: string) { return fetch(`${API}${path}`); }\n",
                "const ENV_API = process.env.API_BASE;\n",
                "export function envFetch(path: string) { return fetch(`${ENV_API}${path}`); }\n",
                "export const checkHealth = () => apiFetch('/api/health');\n",
                "export const checkHealthEnv = () => envFetch('/api/health');\n",
            ),
        ),
    ]);
    let b_items = r5.ok(&["blast", "GET /api/items"]);
    assert!(
        b_items.contains("loadItems"),
        "P1-1 blast GET /api/items missed env-prefixed loadItems:\n{b_items}"
    );
    let rm_items = r5.ok(&["simulate", "GET /api/items", "--sim", "remove"]);
    assert!(
        rm_items.contains("breaking=true") && rm_items.contains("loadItems"),
        "P1-1 simulate remove GET /api/items missed env-prefixed loadItems:\n{rm_items}"
    );
    let rm_unused = r5.ok(&["simulate", "DELETE /api/unused", "--sim", "remove"]);
    assert!(
        rm_unused.contains("breaking=false") && rm_unused.contains("0 broken caller(s)"),
        "P2-7 unused route remove must not count its own Route node as broken:\n{rm_unused}"
    );
    let c_http = r5.ok(&["check", "--contracts", "http"]);
    assert!(
        !c_http.contains("http::GET::/{param}"),
        "P2-3 wrapper leaked orphan http::GET::/{{param}}:\n{c_http}"
    );
    let mv_health = r5.ok(&[
        "simulate",
        "GET /api/health",
        "--sim",
        "change_route",
        "--to",
        "/api/v2/health",
    ]);
    assert!(
        mv_health.contains("breaking=true")
            && mv_health.contains("checkHealth")
            && mv_health.contains("checkHealthEnv"),
        "P2-3 change_route missed wrapper callers:\n{mv_health}"
    );

    // 6. P2-1 + P2-4 + P2-5: no-op change_sig with bare `*`, `??=` and destructured dynamic
    // import forms, and deterministic `(closest: ...)` hint across sync and index --force.
    let r6 = repo_of(&[
        (
            "py_sig.py",
            concat!(
                "def f(a, b=1, *, k=0):\n    return a + b + k\n",
                "def call_star(xs, d):\n    return f(*xs) + f(**d) + f(1, **d)\n",
            ),
        ),
        ("v.ts", "export function foo() { return 1; }\n"),
        (
            "u.ts",
            concat!(
                "let c: any;\n",
                "export async function useNullish() { c ??= await import('./v'); return c.foo(); }\n",
                "export async function useDestr() { const m = await import('./v'); const { foo } = m; return foo(); }\n",
            ),
        ),
        (
            "near.ts",
            "export function zetaTarget() { return 1; }\nexport function alphaTarget() { return 2; }\nexport function betaTarget() { return 3; }\nexport function gammaTarget() { return 4; }\n",
        ),
    ]);
    let s_noop = r6.ok(&[
        "simulate",
        "f",
        "--sim",
        "change_sig",
        "--to",
        "(a, b=1, *, k=0)",
    ]);
    assert!(
        s_noop.contains("breaking=false") && s_noop.contains("0 broken caller(s)"),
        "P2-1 no-op change_sig with bare `*` must not break:\n{s_noop}"
    );
    let s_dyn = r6.ok(&["simulate", "foo", "--sim", "remove"]);
    assert!(
        s_dyn.contains("breaking=true")
            && s_dyn.contains("useNullish")
            && s_dyn.contains("useDestr"),
        "P2-4 ??= and destructured dynamic import callers missed:\n{s_dyn}"
    );
    fs::write(
        r6.root().join("near.ts"),
        "export function zetaTarget() { return 10; }\nexport function alphaTarget() { return 2; }\nexport function betaTarget() { return 3; }\nexport function gammaTarget() { return 4; }\n",
    )
    .unwrap();
    r6.ok(&["sync"]);
    let miss_sync = r6.pano(&["simulate", "Target", "--sim", "remove", "--no-sync"]);
    r6.ok(&["index", "--force"]);
    let miss_idx = r6.pano(&["simulate", "Target", "--sim", "remove", "--no-sync"]);
    assert_eq!(
        String::from_utf8_lossy(&miss_sync.stderr),
        String::from_utf8_lossy(&miss_idx.stderr),
        "P2-5 closest hint must match between sync and index --force"
    );
}

#[test]
fn qa_v16_p0_p1_and_p2_regressions() {
    use std::process::Command;

    let run_git = |dir: std::path::PathBuf, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&dir)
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
    let run_pano_in = |dir: &std::path::Path, args: &[&str]| -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_pano"))
            .current_dir(dir)
            .arg("--no-daemon")
            .args(args)
            .output()
            .expect("run pano")
    };

    // 1. P0-1: Adding a higher-priority stem twin (`setup.ts` beside `setup.js`, `m1.ts` beside
    // `m1.tsx`) rebinds existing importers across sync, --force-compact, and linked worktree.
    let r1 = repo_of(&[
        ("src/setup.js", "globalThis.a = 1;\n"),
        ("src/index.ts", "import './setup';\n"),
        ("src/m1.tsx", "export function gamma() { return 1; }\n"),
        ("src/m0.test.ts", "import { beta as b } from './m1';\nexport const x = b;\n"),
    ]);
    run_git(r1.root(), &["init", "-q"]);
    run_git(r1.root(), &["config", "user.email", "t@example.com"]);
    run_git(r1.root(), &["config", "user.name", "T"]);
    run_git(r1.root(), &["add", "."]);
    run_git(r1.root(), &["commit", "-q", "-m", "init"]);
    r1.ok(&["index", "--force"]);

    // Test worktree first before mutating main.
    let wt1_tmp = tempfile::tempdir().unwrap();
    let wt1 = wt1_tmp.path().join("wt-p01");
    run_git(r1.root(), &["worktree", "add", "-q", "-b", "wt-p01", wt1.to_str().unwrap()]);
    fs::write(wt1.join("src/setup.ts"), "globalThis.a = 2;\n").unwrap();
    let wt1_orph = String::from_utf8_lossy(&run_pano_in(&wt1, &["check", "--orphans"]).stdout).into_owned();
    let wt1_blast = String::from_utf8_lossy(&run_pano_in(&wt1, &["blast", "src/setup.ts"]).stdout).into_owned();
    assert!(
        wt1_orph.contains("src/setup.js") && !wt1_orph.contains("src/setup.ts"),
        "P0-1 worktree check --orphans wrong:\n{wt1_orph}"
    );
    assert!(
        wt1_blast.contains("index.ts (imports)"),
        "P0-1 worktree blast src/setup.ts missed index.ts:\n{wt1_blast}"
    );

    // Now main sync + --force-compact.
    fs::write(r1.root().join("src/setup.ts"), "globalThis.a = 2;\n").unwrap();
    fs::write(r1.root().join("src/m1.ts"), "export function delta() { return 2; }\n").unwrap();
    r1.ok(&["sync"]);
    let orph_sync = r1.ok(&["check", "--orphans", "--no-sync"]);
    let blast_sync = r1.ok(&["blast", "src/setup.ts", "--no-sync"]);
    let gamma_tests_sync = r1.ok(&["blast", "gamma", "--tests", "--no-sync"]);
    assert!(
        orph_sync.contains("src/setup.js") && !orph_sync.contains("src/setup.ts"),
        "P0-1 sync orphans wrong:\n{orph_sync}"
    );
    assert!(
        blast_sync.contains("index.ts (imports)"),
        "P0-1 sync blast src/setup.ts missed index.ts:\n{blast_sync}"
    );
    assert!(
        !gamma_tests_sync.contains("m0.test.ts"),
        "P0-1 sync kept stale affected test m0.test.ts:\n{gamma_tests_sync}"
    );
    r1.ok(&["sync", "--force-compact"]);
    let orph_cmp = r1.ok(&["check", "--orphans", "--no-sync"]);
    assert!(
        orph_cmp.contains("src/setup.js") && !orph_cmp.contains("src/setup.ts"),
        "P0-1 compact orphans wrong:\n{orph_cmp}"
    );

    // 2. P0-2 & P2-2: Linked worktree retains reference-only lookups (`find 'alpha <-1'`) and
    // `(closest: ...)` hints after deleting/renaming symbols, and keeps deterministic `seed:` order.
    let r2 = repo_of(&[
        ("src/a.ts", "export function alpha() { return 1; }\nexport function dup() { return 1; }\n"),
        ("src/b.ts", "import { alpha } from './a';\nexport const x = alpha();\nexport function dup() { return 2; }\n"),
        ("tests/conftest.py", "import pytest\n@pytest.fixture\ndef svc():\n    return 1\n"),
        ("tests/test_b.py", "def test_b(svc):\n    assert svc == 1\n"),
    ]);
    run_git(r2.root(), &["init", "-q"]);
    run_git(r2.root(), &["config", "user.email", "t@example.com"]);
    run_git(r2.root(), &["config", "user.name", "T"]);
    run_git(r2.root(), &["add", "."]);
    run_git(r2.root(), &["commit", "-q", "-m", "init"]);
    r2.ok(&["index", "--force"]);

    let wt2_tmp = tempfile::tempdir().unwrap();
    let wt2 = wt2_tmp.path().join("wt-p02");
    run_git(r2.root(), &["worktree", "add", "-q", "-b", "wt-p02", wt2.to_str().unwrap()]);
    fs::write(wt2.join("src/a.ts"), "export function omega() { return 1; }\nexport function dup() { return 10; }\n").unwrap();
    fs::remove_file(wt2.join("tests/conftest.py")).unwrap();

    let wt2_find = String::from_utf8_lossy(&run_pano_in(&wt2, &["find", "alpha <-1"]).stdout).into_owned();
    assert!(
        (wt2_find.contains("src/b.ts")
            || (wt2_find.contains("@1=src") && wt2_find.contains("@1/b.ts")))
            && wt2_find.contains("import { alpha }"),
        "P0-2 worktree find 'alpha <-1' lost reference-only match:\n{wt2_find}"
    );
    let wt2_sim_svc = run_pano_in(&wt2, &["simulate", "svc", "--sim", "remove"]);
    assert!(!wt2_sim_svc.status.success());
    let wt2_svc_err = String::from_utf8_lossy(&wt2_sim_svc.stderr);
    assert!(
        wt2_svc_err.contains("closest: `test_b`"),
        "P0-2 worktree simulate svc missed closest test_b hint:\n{wt2_svc_err}"
    );
    let wt2_blast_dup = String::from_utf8_lossy(&run_pano_in(&wt2, &["blast", "dup"]).stdout).into_owned();
    let wt2_seed_lines: Vec<&str> = wt2_blast_dup
        .lines()
        .filter(|l| l.trim_start().starts_with("seed:"))
        .collect();
    assert_eq!(wt2_seed_lines.len(), 2, "expected 2 seeds:\n{wt2_blast_dup}");
    assert!(
        wt2_seed_lines[0].contains("src/a.ts") && wt2_seed_lines[1].contains("src/b.ts"),
        "P2-2 worktree seed order diverged from path order: {wt2_seed_lines:?}"
    );

    // 3. P1-1 & P2-5: Namespace / typed-instance member value reads, JSX `<h.Foo />`,
    // backtick ``import(`./v`)``, and `m['foo']()`.
    let r3 = repo_of(&[
        ("package.json", r#"{"name":"web","dependencies":{"react":"19.0.0","next":"15.0.0"}}"#),
        ("src/Chart.tsx", "export function Chart() { return null; }\nexport function Chart2() { return null; }\nexport function Chart3() { return null; }\n"),
        ("src/helpers.tsx", "export function save() { return 1; }\nexport function fn(x: number) { return x; }\nexport function Foo() { return null; }\n"),
        ("src/svc.ts", "export class Svc {\n  method(x: number) { return x + 1; }\n}\n"),
        ("src/v.ts", "export function tplFn() { return 1; }\nexport function bracketFn() { return 2; }\n"),
        (
            "src/page.tsx",
            concat!(
                "import dynamic from 'next/dynamic';\n",
                "import * as h from './helpers';\n",
                "import { Svc } from './svc';\n",
                "const C1 = dynamic(() => import('./Chart').then((m) => m.Chart), { ssr: false });\n",
                "export async function loadC2() { return (await import('./Chart')).Chart2; }\n",
                "export async function loadC3() { const m = await import('./Chart'); return m.Chart3; }\n",
                "export function Page(xs: number[], obj: Svc) {\n",
                "  const a = xs.map(h.fn);\n",
                "  const b = xs.map(obj.method);\n",
                "  return <div onClick={h.save}><C1 /><h.Foo />{a}{b}</div>;\n",
                "}\n",
                "export async function useTpl() { const m = await import(`./v`); return m.tplFn(); }\n",
                "export async function useBracket() { const m = await import('./v'); return m['bracketFn'](); }\n",
            ),
        ),
    ]);
    for sym in ["Chart", "Chart2", "Chart3", "save", "fn", "Foo", "Svc::method", "tplFn", "bracketFn"] {
        let sim = r3.ok(&["simulate", sym, "--sim", "remove"]);
        assert!(
            sim.contains("breaking=true"),
            "P1-1/P2-5 simulate {sym} --sim remove falsely returned breaking=false:\n{sim}"
        );
    }
    let dead3 = r3.ok(&["check", "--dead"]);
    assert!(
        !dead3.contains("Svc::method"),
        "P1-1 live Svc::method passed as xs.map(obj.method) flagged dead:\n{dead3}"
    );

    // 4. P1-2, P1-3, P2-6, P2-7: Express named-handler route removal, method wrappers,
    // route file without Next.js dep, and env-prefixed check --contracts status.
    let r4 = repo_of(&[
        ("package.json", r#"{"name":"api","dependencies":{"express":"4.19.0"}}"#),
        ("src/h.ts", "export function purge(req: any, res: any) { res.json({}); }\nexport function health(req: any, res: any) { res.json({}); }\nexport function items(req: any, res: any) { res.json([]); }\n"),
        (
            "src/app.ts",
            concat!(
                "import express from 'express';\n",
                "import { purge, health, items } from './h';\n",
                "const app = express();\n",
                "app.delete('/api/unused', purge);\n",
                "app.get('/api/health', health);\n",
                "app.get('/api/items', items);\n",
            ),
        ),
        (
            "src/client.ts",
            concat!(
                "export class ApiClient {\n",
                "  apiFetch(p: string) { return fetch(p); }\n",
                "  req(p: string) { return fetch(p); }\n",
                "  loadItems() { return this.req('/api/items'); }\n",
                "}\n",
                "export const client = new ApiClient();\n",
                "const c = { get: (p: string) => fetch(p) };\n",
                "export const callObj = () => c.get('/api/items');\n",
                "export const callEnv = () => fetch(`${process.env.API_URL}/api/items`);\n",
            ),
        ),
        (
            "src/use_client.ts",
            "import { client } from './client';\nexport const checkHealth = () => client.apiFetch('/api/health');\n",
        ),
    ]);
    let rm_unused = r4.ok(&["simulate", "DELETE /api/unused", "--sim", "remove"]);
    assert!(
        rm_unused.contains("breaking=false") && rm_unused.contains("0 broken caller(s)"),
        "P1-2 unconsumed Express route counted its own registration:\n{rm_unused}"
    );
    let rm_purge = r4.ok(&["simulate", "purge", "--sim", "remove"]);
    assert!(
        rm_purge.contains("breaking=true") && rm_purge.contains("app.ts"),
        "P1-2 removing handler purge itself must still break app.ts:\n{rm_purge}"
    );
    let rm_health = r4.ok(&["simulate", "GET /api/health", "--sim", "remove"]);
    assert!(
        rm_health.contains("breaking=true") && rm_health.contains("checkHealth"),
        "P1-3 client.apiFetch('/api/health') missed:\n{rm_health}"
    );
    let rm_items = r4.ok(&["simulate", "GET /api/items", "--sim", "remove"]);
    assert!(
        rm_items.contains("breaking=true")
            && rm_items.contains("loadItems")
            && rm_items.contains("callObj")
            && rm_items.contains("callEnv"),
        "P1-3 this.req / c.get / env callers missed:\n{rm_items}"
    );
    let c4 = r4.ok(&["check", "--contracts", "http"]);
    assert!(
        !c4.contains("[Orphan] http http::GET::/{unresolved_prefix}/api/items"),
        "P2-7 matched env-prefixed caller still marked [Orphan]:\n{c4}"
    );

    // P2-6: route.ts with NO Next.js dep/import -> simulate remove exits 1 (unknown), not breaking=false.
    let r4_no_next = repo_of(&[
        ("app/api/items/route.ts", "export async function GET() { return Response.json([]); }\n"),
        ("lib/a.ts", "export const loadItems = () => fetch('/api/items');\n"),
    ]);
    let rm_no_next = r4_no_next.pano(&["simulate", "GET /api/items", "--sim", "remove"]);
    assert!(
        !rm_no_next.status.success(),
        "P2-6 route.ts without Next.js evidence must exit 1 (unknown), got:\n{}",
        String::from_utf8_lossy(&rm_no_next.stdout)
    );

    // 5. P2-1, P2-4, P2-8: Class-scoped pytestmark, package.json/index.html/src/main.ts entrypoints,
    // and `A.go` method lookup (vs explicit `file:no.go`).
    let r5 = repo_of(&[
        ("pkg/__init__.py", ""),
        ("pkg/m.py", "def plain_helper():\n    return 1\n"),
        ("tests/conftest.py", "import pytest\nfrom pkg.m import plain_helper\n@pytest.fixture\ndef svc():\n    return plain_helper()\n"),
        (
            "tests/test_cls_mark.py",
            concat!(
                "import pytest\n",
                "class TestMarked:\n",
                "    pytestmark = pytest.mark.usefixtures('svc')\n",
                "    def test_m(self):\n",
                "        pass\n",
                "class TestOther:\n",
                "    def test_o(self):\n",
                "        pass\n",
                "def test_n():\n",
                "    pass\n",
            ),
        ),
        (
            "package.json",
            r#"{"name":"app","main":"src/boot.ts","bin":{"cli":"src/bin_entry.ts"}}"#,
        ),
        ("index.html", r#"<html><body><script type="module" src="/src/web_entry.ts"></script></body></html>"#),
        ("src/main.ts", "export const mainOk = 1;\n"),
        ("src/boot.ts", "export const bootOk = 1;\n"),
        ("src/bin_entry.ts", "export const binOk = 1;\n"),
        ("src/web_entry.ts", "export const webOk = 1;\n"),
        ("src/orphan_real.ts", "export const unused = 1;\n"),
        (
            "src/a_go.ts",
            "export class A {\n  go(x: number) { return x; }\n}\nexport function callA(a: A) { return a.go(1); }\n",
        ),
    ]);
    let t5 = r5.ok(&["blast", "plain_helper", "--tests"]);
    assert!(
        t5.contains("test_m") && !t5.contains("test_o") && !t5.contains("test_n"),
        "P2-1 class pytestmark leaked to module or sibling class:\n{t5}"
    );
    let orph5 = r5.ok(&["check", "--orphans"]);
    for live_entry in ["src/main.ts", "src/boot.ts", "src/bin_entry.ts", "src/web_entry.ts"] {
        assert!(
            !orph5.contains(live_entry),
            "P2-4 entrypoint {live_entry} flagged as orphan:\n{orph5}"
        );
    }
    assert!(orph5.contains("src/orphan_real.ts"), "expected real orphan:\n{orph5}");
    let blast_ago = r5.ok(&["blast", "A.go"]);
    assert!(blast_ago.contains("callA"), "P2-8 blast A.go missed callA:\n{blast_ago}");
    let sim_ago = r5.ok(&["simulate", "A.go", "--sim", "remove"]);
    assert!(
        sim_ago.contains("breaking=true") && sim_ago.contains("callA"),
        "P2-8 simulate A.go --sim remove missed callA:\n{sim_ago}"
    );
    let miss_file_go = r5.pano(&["blast", "file:no.go"]);
    assert!(!miss_file_go.status.success(), "explicit file:no.go must still fail");
}

#[test]
fn qa_v17_p0_p1_and_p2_regressions() {
    let run_git = |dir: std::path::PathBuf, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let run_pano_in = |dir: &Path, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_pano"))
            .current_dir(dir)
            .env("NO_COLOR", "1")
            .arg("--no-daemon")
            .args(args)
            .output()
            .expect("spawn pano")
    };

    // 1. P0-1 & P2-1: Linked worktree multi-file HTTP wrapper (`wrap.js` + `c.js` + `server.js`):
    // touching `server.js` must NOT drop `c.js`'s route consumer on `pano sync`, and `pano status`
    // in the synced worktree must report `freshness: fresh`.
    let r1 = repo_of(&[
        ("package.json", r#"{"name":"wt-http","dependencies":{"express":"4.19.0"}}"#),
        (
            "server.js",
            "const express = require('express');\nconst app = express();\napp.get('/api/items', function listItems(req, res) { res.json([]); });\n",
        ),
        (
            "wrap.js",
            "export function apiFetch(p) { return fetch(p); }\n",
        ),
        (
            "c.js",
            "import { apiFetch } from './wrap';\nexport function loadItems() { return apiFetch('/api/items'); }\n",
        ),
    ]);
    run_git(r1.root(), &["init", "-q"]);
    run_git(r1.root(), &["config", "user.email", "t@example.com"]);
    run_git(r1.root(), &["config", "user.name", "Test"]);
    run_git(r1.root(), &["add", "."]);
    run_git(r1.root(), &["commit", "-q", "-m", "init"]);
    r1.ok(&["index"]);

    let wt1_tmp = tempfile::tempdir().unwrap();
    let wt1 = wt1_tmp.path().join("wt-p01");
    run_git(r1.root(), &["worktree", "add", "-q", "-b", "wt-p01", wt1.to_str().unwrap()]);
    fs::write(
        wt1.join("server.js"),
        "const express = require('express');\nconst app = express();\n// touched in worktree\napp.get('/api/items', function listItems(req, res) { res.json([1]); });\n",
    )
    .unwrap();
    let wt1_sync = run_pano_in(&wt1, &["sync"]);
    assert!(wt1_sync.status.success(), "wt1 sync failed:\n{}", String::from_utf8_lossy(&wt1_sync.stderr));
    let wt1_sim = String::from_utf8_lossy(
        &run_pano_in(&wt1, &["simulate", "GET /api/items", "--sim", "remove"]).stdout,
    )
    .into_owned();
    assert!(
        wt1_sim.contains("breaking=true") && wt1_sim.contains("loadItems"),
        "P0-1 worktree sync lost HTTP wrapper consumer:\n{wt1_sim}"
    );
    let wt1_contracts = String::from_utf8_lossy(
        &run_pano_in(&wt1, &["check", "--contracts", "http"]).stdout,
    )
    .into_owned();
    assert!(
        wt1_contracts.contains("consumers=1"),
        "P0-1 worktree check --contracts lost consumer:\n{wt1_contracts}"
    );
    let wt1_status = String::from_utf8_lossy(&run_pano_in(&wt1, &["status"]).stdout).into_owned();
    assert!(
        wt1_status.contains("freshness: fresh"),
        "P2-1 worktree status stayed not_synced after pano sync:\n{wt1_status}"
    );

    // 2. P0-2: Config-only edits (`package.json` removing/adding `"next"`, `tsconfig.json` paths,
    // and `.panograph/frameworks/custom.toml`) must be picked up by `pano sync` in both main and worktree.
    let r2 = repo_of(&[
        ("package.json", r#"{"name":"cfg-app","dependencies":{"next":"15.0.0"}}"#),
        (
            "tsconfig.json",
            r#"{"compilerOptions":{"baseUrl":".","paths":{"@lib/*":["src/v1/*"]}}}"#,
        ),
        ("app/api/items/route.ts", "export async function GET() { return new Response('ok'); }\n"),
        ("src/v1/util.ts", "export function helperV1() { return 1; }\n"),
        ("src/v2/util.ts", "export function helperV2() { return 2; }\n"),
        ("src/use.ts", "import { helperV1 } from '@lib/util';\nexport function run() { return helperV1(); }\n"),
    ]);
    run_git(r2.root(), &["init", "-q"]);
    run_git(r2.root(), &["config", "user.email", "t@example.com"]);
    run_git(r2.root(), &["config", "user.name", "Test"]);
    run_git(r2.root(), &["add", "."]);
    run_git(r2.root(), &["commit", "-q", "-m", "init"]);
    r2.ok(&["index"]);

    let next_before = r2.ok(&["check", "--contracts", "http"]);
    assert!(next_before.contains("/api/items"), "expected Next route before:\n{next_before}");
    // Remove "next" from package.json only -> sync must drop Next route.
    fs::write(r2.root().join("package.json"), r#"{"name":"cfg-app","dependencies":{}}"#).unwrap();
    r2.ok(&["sync"]);
    let next_after = r2.ok(&["check", "--contracts", "http"]);
    assert!(
        !next_after.contains("/api/items"),
        "P0-2 config-only package.json edit was ignored by sync:\n{next_after}"
    );
    // Retarget tsconfig.json `@lib/*` to `src/v2/*` and re-add next in a linked worktree.
    let wt2_tmp = tempfile::tempdir().unwrap();
    let wt2 = wt2_tmp.path().join("wt-p02-cfg");
    run_git(r2.root(), &["worktree", "add", "-q", "-b", "wt-p02-cfg", wt2.to_str().unwrap()]);
    fs::write(
        wt2.join("package.json"),
        r#"{"name":"cfg-app","dependencies":{"next":"15.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        wt2.join("tsconfig.json"),
        r#"{"compilerOptions":{"baseUrl":".","paths":{"@lib/*":["src/v2/*"]}}}"#,
    )
    .unwrap();
    fs::write(
        wt2.join("src/v2/util.ts"),
        "export function helperV1() { return 22; }\n",
    )
    .unwrap();
    assert!(run_pano_in(&wt2, &["sync"]).status.success());
    let wt2_c = String::from_utf8_lossy(&run_pano_in(&wt2, &["check", "--contracts", "http"]).stdout).into_owned();
    assert!(
        wt2_c.contains("/api/items"),
        "P0-2 worktree package.json re-enabling next was ignored:\n{wt2_c}"
    );
    let wt2_bl = String::from_utf8_lossy(&run_pano_in(&wt2, &["blast", "helperV1 file:src/v2/util.ts"]).stdout).into_owned();
    assert!(
        wt2_bl.contains("run"),
        "P0-2 worktree tsconfig.json paths change was ignored:\n{wt2_bl}"
    );
    let wt2_st = String::from_utf8_lossy(&run_pano_in(&wt2, &["status"]).stdout).into_owned();
    assert!(wt2_st.contains("freshness: fresh"), "wt2 status not fresh:\n{wt2_st}");

    // 3. P0-3: Linked worktree infix `find ification` must return untouched base hits + edited
    // worktree hits in identical deterministic order to fresh index, and `name_collisions` deterministic.
    let r3 = repo_of(&[
        ("src/a_base.ts", "export function verificationAlpha() { return 1; }\nexport function dup() { return 1; }\nexport function clash() { return 1; }\n"),
        ("src/b_edit.ts", "export function notificationBeta() { return 2; }\nexport function dup() { return 2; }\nexport function clash() { return 2; }\n"),
        ("src/c_base.ts", "export function classificationGamma() { return 3; }\n"),
    ]);
    run_git(r3.root(), &["init", "-q"]);
    run_git(r3.root(), &["config", "user.email", "t@example.com"]);
    run_git(r3.root(), &["config", "user.name", "Test"]);
    run_git(r3.root(), &["add", "."]);
    run_git(r3.root(), &["commit", "-q", "-m", "init"]);
    r3.ok(&["index"]);

    let wt3_tmp = tempfile::tempdir().unwrap();
    let wt3 = wt3_tmp.path().join("wt-p03");
    run_git(r3.root(), &["worktree", "add", "-q", "-b", "wt-p03", wt3.to_str().unwrap()]);
    fs::write(
        wt3.join("src/b_edit.ts"),
        "export function notificationBeta() { return 222; }\nexport function dup() { return 222; }\nexport function clash() { return 222; }\n",
    )
    .unwrap();
    assert!(run_pano_in(&wt3, &["sync"]).status.success());
    let wt3_find = String::from_utf8_lossy(&run_pano_in(&wt3, &["find", "ification"]).stdout).into_owned();
    assert!(
        wt3_find.contains("verificationAlpha")
            && wt3_find.contains("notificationBeta")
            && wt3_find.contains("classificationGamma"),
        "P0-3 worktree infix find missed untouched base files:\n{wt3_find}"
    );
    let wt3_col = String::from_utf8_lossy(
        &run_pano_in(&wt3, &["simulate", "dup", "--sim", "rename", "--to", "clash", "--json"]).stdout,
    )
    .into_owned();
    let wt3_col_json: serde_json::Value = serde_json::from_str(&wt3_col).expect("valid json");
    let col_files: Vec<&str> = wt3_col_json["data"]["simulation"]["name_collisions"]
        .as_array()
        .unwrap_or_else(|| panic!("missing data.simulation.name_collisions:\n{wt3_col}"))
        .iter()
        .filter_map(|c| c["file_path"].as_str())
        .collect();
    assert_eq!(
        col_files,
        vec!["src/a_base.ts", "src/b_edit.ts"],
        "P0-3 name_collisions not sorted deterministically: {col_files:?}"
    );

    // 4. P1-1 & P2-7: Block-scoped dynamic `import()` and `require()` do not leak to sibling/outer blocks;
    // missing explicit named import does NOT guess unrelated symbol `c` in `m3.ts`.
    let r4 = repo_of(&[
        ("src/m0.ts", "export function present() { return 0; }\n"),
        ("src/m1.ts", "export function f() { return 1; }\n"),
        ("src/m2.ts", "export function f() { return 2; }\n"),
        ("src/m3.ts", "export function ghost() { return 3; }\n"),
        (
            "src/use.ts",
            concat!(
                "import { ghost } from './m0';\n",
                "export async function run(flag: boolean) {\n",
                "  const m = await import('./m1');\n",
                "  if (flag) {\n",
                "    const m = await import('./m2');\n",
                "    m.f();\n",
                "  }\n",
                "  return m.f() + ghost();\n",
                "}\n",
            ),
        ),
    ]);
    let sim_m1 = r4.ok(&["simulate", "f file:src/m1.ts", "--sim", "remove"]);
    assert!(
        sim_m1.contains("breaking=true") && sim_m1.contains("run"),
        "P1-1 outer block m.f() lost after inner if-block const m = await import('./m2'):\n{sim_m1}"
    );
    let sim_m2 = r4.ok(&["simulate", "f file:src/m2.ts", "--sim", "remove"]);
    assert!(
        sim_m2.contains("breaking=true") && sim_m2.contains("run"),
        "P1-1 inner block m.f() missed:\n{sim_m2}"
    );
    let sim_ghost = r4.ok(&["simulate", "ghost file:src/m3.ts", "--sim", "remove"]);
    assert!(
        sim_ghost.contains("breaking=false") && !sim_ghost.contains("run"),
        "P2-7 missing named import `import {{ ghost }} from './m0'` falsely bound to m3.ts:\n{sim_ghost}"
    );

    // 5. P1-2: Adjacent `@pytest.fixture(name='renamed')` on 2nd fixture must not steal 1st fixture's attr.
    let r5 = repo_of(&[
        (
            "conftest.py",
            concat!(
                "import pytest\n",
                "@pytest.fixture\n",
                "def base():\n",
                "    return 1\n",
                "@pytest.fixture(name='renamed')\n",
                "def _impl(base):\n",
                "    return base + 1\n",
            ),
        ),
        (
            "test_fx.py",
            "def test_ok(renamed):\n    assert renamed == 2\n",
        ),
    ]);
    let bl_base = r5.ok(&["blast", "base", "--tests"]);
    assert!(
        bl_base.contains("test_ok"),
        "P1-2 adjacent @pytest.fixture(name='renamed') failed to reach test_ok:\n{bl_base}"
    );

    // 6. P1-3 & P1-4: Cross-file subclass `class Api extends Base`, exported singleton `api.req('/api/items')`,
    // injected `constructor(private http: Client)` + `this.http.req(...)`, and Python `def req(p): return requests.get(p)`.
    let r6 = repo_of(&[
        ("package.json", r#"{"name":"wrap-test","dependencies":{"express":"4.19.0"}}"#),
        (
            "server.js",
            "const express = require('express');\nconst app = express();\napp.get('/api/items', function listItems(req, res) { res.json([]); });\napp.get('/api/injected', function listInj(req, res) { res.json([]); });\napp.get('/api/py', function listPy(req, res) { res.json([]); });\n",
        ),
        ("src/base.ts", "export class Base {\n  req(p: string) { return fetch(p); }\n}\n"),
        ("src/api.ts", "import { Base } from './base';\nexport class Api extends Base {}\nexport const api = new Api();\n"),
        ("src/client.ts", "export class Client {\n  req(p: string) { return fetch(p); }\n}\n"),
        (
            "src/use.ts",
            concat!(
                "import { api } from './api';\n",
                "import { Client } from './client';\n",
                "export function items() { return api.req('/api/items'); }\n",
                "export class Consumer {\n",
                "  constructor(private http: Client) {}\n",
                "  load() { return this.http.req('/api/injected'); }\n",
                "}\n",
            ),
        ),
        (
            "py_wrap.py",
            "import requests\ndef py_req(p):\n    return requests.get(p)\n",
        ),
        (
            "py_call.py",
            "from py_wrap import py_req\ndef fetch_py():\n    return py_req('/api/py')\n",
        ),
    ]);
    let rm_items = r6.ok(&["simulate", "GET /api/items", "--sim", "remove"]);
    assert!(
        rm_items.contains("breaking=true") && rm_items.contains("items"),
        "P1-3 subclass singleton api.req('/api/items') missed:\n{rm_items}"
    );
    let rm_inj = r6.ok(&["simulate", "GET /api/injected", "--sim", "remove"]);
    assert!(
        rm_inj.contains("breaking=true") && rm_inj.contains("load"),
        "P1-3 injected this.http.req('/api/injected') missed:\n{rm_inj}"
    );
    let rm_py = r6.ok(&["simulate", "GET /api/py", "--sim", "remove"]);
    assert!(
        rm_py.contains("breaking=true") && rm_py.contains("fetch_py"),
        "P1-3 Python wrapper py_req('/api/py') missed:\n{rm_py}"
    );
    let rm_req = r6.ok(&["simulate", "Base::req", "--sim", "remove"]);
    assert!(
        rm_req.contains("breaking=true") && rm_req.contains("items"),
        "P1-4 inherited method on exported singleton api.req missed:\n{rm_req}"
    );
    let dead6 = r6.ok(&["check", "--dead"]);
    assert!(
        !dead6.contains("Base::req"),
        "P1-4 live Base::req flagged as dead:\n{dead6}"
    );

    // 7. P1-5: Three TS typed member value read shapes (`this.s.im`, `const { other } = a`, `a: I`).
    let r7 = repo_of(&[
        (
            "src/impl.ts",
            concat!(
                "export interface I {\n",
                "  im(x: number): number;\n",
                "}\n",
                "export class Impl implements I {\n",
                "  im(x: number) { return x + 1; }\n",
                "  other() { return 42; }\n",
                "}\n",
            ),
        ),
        (
            "src/use.ts",
            concat!(
                "import { I, Impl } from './impl';\n",
                "export class Holder {\n",
                "  constructor(private s: Impl) {}\n",
                "  run1(xs: number[]) { return xs.map(this.s.im); }\n",
                "}\n",
                "export function run2(a: Impl) {\n",
                "  const { other } = a;\n",
                "  return other();\n",
                "}\n",
                "export function run3(a: I, xs: number[]) {\n",
                "  return xs.map(a.im);\n",
                "}\n",
            ),
        ),
    ]);
    let rm_im = r7.ok(&["simulate", "Impl::im", "--sim", "remove"]);
    assert!(
        rm_im.contains("breaking=true") && rm_im.contains("run1") && rm_im.contains("run3"),
        "P1-5 Impl::im missed this.s.im (run1) or a: I (run3):\n{rm_im}"
    );
    let rm_other = r7.ok(&["simulate", "Impl::other", "--sim", "remove"]);
    assert!(
        rm_other.contains("breaking=true") && rm_other.contains("run2"),
        "P1-5 Impl::other missed destructured const {{ other }} = a (run2):\n{rm_other}"
    );
    let dead7 = r7.ok(&["check", "--dead"]);
    assert!(
        !dead7.contains("Impl::im") && !dead7.contains("Impl::other"),
        "P1-5 live Impl methods flagged as dead:\n{dead7}"
    );

    // 8. P2-4, P2-5, P2-6, P2-8: env-prefixed producer `[Matched]`, unserved route/method exits 1
    // for both `remove` and `change_route`, and `--sim rename --to 1bad` emits a warning.
    let r8 = repo_of(&[
        ("package.json", r#"{"name":"p2-http","dependencies":{"express":"4.19.0"}}"#),
        (
            "server.js",
            "const express = require('express');\nconst app = express();\napp.get('/api/items', function listItems(req, res) { res.json([]); });\n",
        ),
        (
            "client.js",
            concat!(
                "const API = process.env.API_URL;\n",
                "export function getItems() { return fetch(`${API}/api/items`); }\n",
                "export function delItems() { return fetch('/api/items', { method: 'DELETE' }); }\n",
                "export function callUnserved() { return fetch('/api/missing'); }\n",
            ),
        ),
    ]);
    let c8 = r8.ok(&["check", "--contracts", "http"]);
    assert!(
        c8.contains("[Matched] http http::GET::/api/items"),
        "P2-4 env-prefixed producer GET /api/items stayed [Orphan]:\n{c8}"
    );
    let del_rm = r8.pano(&["simulate", "DELETE /api/items", "--sim", "remove"]);
    assert!(
        !del_rm.status.success(),
        "P2-5 unserved DELETE /api/items with caller must exit 1:\n{}",
        String::from_utf8_lossy(&del_rm.stdout)
    );
    let miss_rm = r8.pano(&["simulate", "GET /api/missing", "--sim", "remove"]);
    let miss_cr = r8.pano(&["simulate", "GET /api/missing", "--sim", "change_route:/api/v2/missing"]);
    assert!(
        !miss_rm.status.success() && !miss_cr.status.success(),
        "P2-6 remove and change_route must both exit 1 on unserved route with caller"
    );
    let bad_rn = r8.ok(&["simulate", "getItems", "--sim", "rename", "--to", "1bad"]);
    assert!(
        bad_rn.contains("WARNING:") && bad_rn.contains("not a valid identifier"),
        "P2-8 rename --to 1bad emitted no warning:\n{bad_rn}"
    );
}

#[test]
fn qa_v18_p0_p1_and_p2_regressions() {
    use std::path::PathBuf;
    use std::process::Command;

    let pano_bin = PathBuf::from(env!("CARGO_BIN_EXE_pano"));
    let run_git = |dir: &Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed:\n{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let run_pano_in = |dir: &Path, args: &[&str]| -> (bool, String, String) {
        let out = Command::new(&pano_bin)
            .current_dir(dir)
            .args(args)
            .output()
            .expect("pano");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };

    // 1. P0-1: Mounted Express route keeps `/api` prefix after editing another file sharing `list`.
    let r1 = repo_of(&[
        ("package.json", r#"{"name":"p0-1","dependencies":{"express":"4.19.0"}}"#),
        (
            "routes/items.js",
            concat!(
                "const router = require('express').Router();\n",
                "function list(req, res) { res.json([]); }\n",
                "router.get('/items', list);\n",
                "module.exports = router;\n",
                "module.exports.list = list;\n",
            ),
        ),
        (
            "server.js",
            "const app = require('express')();\napp.use('/api', require('./routes/items'));\n",
        ),
        (
            "legacy.js",
            "const app = require('express')();\nconst { list } = require('./routes/items');\napp.get('/legacy', list);\n",
        ),
        (
            "client.js",
            "export const load = () => fetch('/api/items');\n",
        ),
    ]);
    fs::write(
        r1.root().join("legacy.js"),
        "const app = require('express')();\nconst { list } = require('./routes/items');\napp.get('/old', list);\n",
    )
    .unwrap();
    r1.ok(&["sync"]);
    let sim1 = r1.ok(&["simulate", "GET /api/items", "--sim", "remove"]);
    assert!(
        sim1.contains("breaking=true") && sim1.contains("load"),
        "P0-1 sync dropped /api prefix on mounted route:\n{sim1}"
    );

    // 2. P0-2: Function-local Python `import helpers as h` links after creating `helpers.py`,
    // and function-local `from helpers import missing` preserves File->File Imports edge.
    let r2 = repo_of(&[
        (
            "caller.py",
            "def run():\n    import helpers as h\n    return h.calc()\n\ndef run_from():\n    from helpers import calc\n    return calc()\n",
        ),
        (
            "bad_from.py",
            "def f():\n    from helpers import missing\n    return 1\n",
        ),
    ]);
    fs::write(r2.root().join("helpers.py"), "def calc():\n    return 42\n").unwrap();
    r2.ok(&["sync"]);
    let sim2 = r2.ok(&["simulate", "calc", "--sim", "remove"]);
    assert!(
        sim2.contains("breaking=true") && sim2.contains("run") && sim2.contains("run_from"),
        "P0-2 function-local imports not linked after sync:\n{sim2}"
    );
    let blast2 = r2.ok(&["blast", "helpers.py"]);
    assert!(
        blast2.contains("caller.py") || blast2.contains("run"),
        "P0-2 helpers.py blast missed function-local importer:\n{blast2}"
    );

    // 3. P0-3: `conftest.py` fixture edit wakes non-standard Python test filenames (`tests.py`,
    // `app/tests.py`, `check_a.py`, `spec_a.py`).
    let r3 = repo_of(&[
        (
            "conftest.py",
            "import pytest\n@pytest.fixture\ndef db():\n    return 1\n",
        ),
        ("tests.py", "def test_root(db):\n    return db\n"),
        ("app/tests.py", "def test_app(db):\n    return db\n"),
        ("check_a.py", "def test_check(db):\n    return db\n"),
        ("spec_a.py", "def test_spec(db):\n    return db\n"),
    ]);
    fs::write(
        r3.root().join("conftest.py"),
        "import pytest\n@pytest.fixture\ndef db():\n    return 2\n@pytest.fixture\ndef cache():\n    return 3\n",
    )
    .unwrap();
    fs::write(
        r3.root().join("tests.py"),
        "def test_root(cache):\n    return cache\n",
    )
    .unwrap();
    r3.ok(&["sync"]);
    fs::write(
        r3.root().join("conftest.py"),
        "import pytest\n@pytest.fixture\ndef db():\n    return 9\n@pytest.fixture\ndef cache():\n    return 3\n",
    )
    .unwrap();
    r3.ok(&["sync"]);
    let sim3 = r3.ok(&["simulate", "db", "--sim", "remove"]);
    for expected in ["test_app", "test_check", "test_spec"] {
        assert!(
            sim3.contains(expected),
            "P0-3 conftest.py sync missed {expected}:\n{sim3}"
        );
    }

    // 4. P0-4: Multi-word `find` in edited linked git worktree matches fresh `pano index` ranking.
    let tmp4 = TempDir::new().unwrap();
    let main4 = tmp4.path().join("main");
    let wt4 = tmp4.path().join("wt");
    let fresh4 = tmp4.path().join("fresh");
    fs::create_dir_all(&main4).unwrap();
    fs::create_dir_all(&fresh4).unwrap();
    run_git(&main4, &["init", "-q"]);
    run_git(&main4, &["config", "user.email", "qa@example.com"]);
    run_git(&main4, &["config", "user.name", "QA"]);
    for i in 0..6 {
        let content = format!(
            "import {{ save }} from './core'\nexport function use{i}() {{ return save({i}); }}\n"
        );
        fs::write(main4.join(format!("m{i}.js")), &content).unwrap();
        fs::write(fresh4.join(format!("m{i}.js")), &content).unwrap();
    }
    let core_js = "export function save(x) { return x; }\n";
    fs::write(main4.join("core.js"), core_js).unwrap();
    fs::write(fresh4.join("core.js"), core_js).unwrap();
    run_git(&main4, &["add", "-A"]);
    run_git(&main4, &["commit", "-qm", "init"]);
    let (ok_idx, _, err_idx) = run_pano_in(&main4, &["index"]);
    assert!(ok_idx, "P0-4 main index failed: {err_idx}");
    run_git(&main4, &["worktree", "add", "--detach", wt4.to_str().unwrap()]);
    let n_js = "export class Repo { save() { return 1; } }\n";
    fs::write(wt4.join("n.js"), n_js).unwrap();
    fs::write(fresh4.join("n.js"), n_js).unwrap();
    let (ok_ws, _, err_ws) = run_pano_in(&wt4, &["sync"]);
    assert!(ok_ws, "P0-4 wt sync failed: {err_ws}");
    let (ok_fi, _, err_fi) = run_pano_in(&fresh4, &["index"]);
    assert!(ok_fi, "P0-4 fresh index failed: {err_fi}");
    let (ok_wf, wt_find_out, _) = run_pano_in(&wt4, &["find", "save data to repo", "--json"]);
    let (ok_ff, fr_find_out, _) = run_pano_in(&fresh4, &["find", "save data to repo", "--json"]);
    assert!(ok_wf && ok_ff);
    let wt_j: serde_json::Value = serde_json::from_str(&wt_find_out).unwrap();
    let fr_j: serde_json::Value = serde_json::from_str(&fr_find_out).unwrap();
    let names_of = |v: &serde_json::Value| -> Vec<(String, i64)> {
        v["data"]["result"]["matches"]
            .as_array()
            .unwrap()
            .iter()
            .take(5)
            .map(|m| {
                (
                    format!("{}:{}", m["file_path"].as_str().unwrap_or(""), m["name"].as_str().unwrap_or("")),
                    m["score"].as_i64().unwrap_or(0),
                )
            })
            .collect()
    };
    assert_eq!(
        names_of(&wt_j),
        names_of(&fr_j),
        "P0-4 worktree multi-word find ranking diverged from fresh index"
    );

    // 5. P0-5: Unimported inheritance does not bind to a Method or flip with edit history.
    let r5 = repo_of(&[(
        "c.ts",
        "export class run extends ification { ification() {} }\n",
    )]);
    fs::write(
        r5.root().join("a.ts"),
        "export class gamma extends v0.load { ification() {} }\n",
    )
    .unwrap();
    r5.ok(&["sync"]);
    let b5 = r5.ok(&["blast", "run", "--no-sync", "--json"]);
    let b5_j: serde_json::Value = serde_json::from_str(&b5).unwrap();
    assert_eq!(
        b5_j["data"]["blast"]["callees"].as_array().unwrap().len(),
        0,
        "P0-5 class extends ification must not bind to Method ification: {b5}"
    );

    // 6. P1-1 & P2-9: Malformed `.panograph/frameworks/m.toml` and held `write.lock` both return
    // quickly (`< 2 s`) with `not_synced`, `WARN:` in text, and non-empty JSON `warnings`.
    let r6 = repo_of(&[
        ("package.json", r#"{"name":"p1-1","dependencies":{"express":"4.19.0"}}"#),
        (
            "server.js",
            "const app = require('express')();\napp.get('/api/items', function list(req, res) { res.json([]); });\n",
        ),
    ]);
    // P2-9: hold write.lock while running `pano simulate` -> must return in < 2s with warning.
    {
        let _lock = pano_storage::manifest::WriteLock::acquire(&r6.root().join(".panograph"))
            .expect("acquire write.lock");
        let t0 = std::time::Instant::now();
        let (ok_lk, out_lk, _) =
            run_pano_in(&r6.root(), &["simulate", "GET /api/items", "--sim", "remove", "--json"]);
        let elapsed = t0.elapsed();
        assert!(ok_lk, "P2-9 simulate under held lock failed: {out_lk}");
        assert!(
            elapsed < std::time::Duration::from_secs(3),
            "P2-9 query blocked on write.lock for {elapsed:?}"
        );
        let j_lk: serde_json::Value = serde_json::from_str(&out_lk).unwrap();
        assert_eq!(j_lk["freshness"]["mode"], "not_synced", "{j_lk}");
        assert!(
            !j_lk["warnings"].as_array().unwrap().is_empty(),
            "P2-9 missing lock warning: {j_lk}"
        );
    }
    // P1-1: malformed framework pack -> simulate/blast/check emit `not_synced` + `WARN:`.
    fs::create_dir_all(r6.root().join(".panograph/frameworks")).unwrap();
    fs::write(r6.root().join(".panograph/frameworks/m.toml"), "bad = [\n").unwrap();
    fs::write(
        r6.root().join("c.js"),
        "export const n = () => fetch('/api/items');\n",
    )
    .unwrap();
    let sim6_j_raw = r6.ok(&["simulate", "GET /api/items", "--sim", "remove", "--json"]);
    let sim6_j: serde_json::Value = serde_json::from_str(&sim6_j_raw).unwrap();
    assert_eq!(sim6_j["freshness"]["mode"], "not_synced", "{sim6_j}");
    assert!(
        !sim6_j["warnings"].as_array().unwrap().is_empty(),
        "P1-1 missing auto-sync failure warning in JSON: {sim6_j}"
    );
    let sim6_txt = r6.ok(&["simulate", "GET /api/items", "--sim", "remove"]);
    assert!(
        sim6_txt.contains("WARN:"),
        "P1-1 missing WARN: in text output:\n{sim6_txt}"
    );

    // 7. P1-2 & P1-3: Python `from X import *` (module, relative, `__all__`) and dotted
    // `import app.utils; app.utils.total(1)` with twin `lib/utils.py`.
    let r7 = repo_of(&[
        (
            "totals.py",
            "__all__ = ['compute_total']\ndef compute_total(x):\n    return sum(x)\ndef _hidden():\n    return 0\n",
        ),
        (
            "main.py",
            "from totals import *\nprint(compute_total([1]))\n",
        ),
        ("app/__init__.py", ""),
        ("lib/__init__.py", ""),
        ("app/utils.py", "def total(x):\n    return x\n"),
        ("lib/utils.py", "def total(x):\n    return x\n"),
        (
            "use_dotted.py",
            "import app.utils\nprint(app.utils.total(1))\n",
        ),
    ]);
    let sim7_star = r7.ok(&["simulate", "compute_total", "--sim", "remove"]);
    assert!(
        sim7_star.contains("breaking=true") && sim7_star.contains("main.py"),
        "P1-2 Python `from totals import *` missed caller:\n{sim7_star}"
    );
    let sim7_dot = r7.ok(&["simulate", "total file:app/utils.py", "--sim", "remove"]);
    assert!(
        sim7_dot.contains("breaking=true") && sim7_dot.contains("use_dotted.py"),
        "P1-3 Python `import app.utils` missed caller:\n{sim7_dot}"
    );

    // 8. P1-4 & P1-5 (Python): Python HTTP client objects (`requests.Session()`, `self.session`,
    // `httpx.AsyncClient()`, `aiohttp.ClientSession()`) and Python f-string wrapper.
    let r8 = repo_of(&[
        ("requirements.txt", "fastapi\nhttpx\nrequests\naiohttp\n"),
        (
            "srv.py",
            concat!(
                "from fastapi import FastAPI\n",
                "app = FastAPI()\n",
                "@app.get('/api/items')\n",
                "def items():\n    return 1\n",
                "@app.get('/api/v2/orders')\n",
                "def orders():\n    return 2\n",
            ),
        ),
        (
            "c.py",
            concat!(
                "import httpx, requests, aiohttp\n",
                "BASE = '/api/v2'\n",
                "s = requests.Session()\n",
                "def a():\n    return s.get('/api/items')\n",
                "class Svc:\n    def __init__(self):\n        self.session = requests.Session()\n",
                "    def b(self):\n        return self.session.get('/api/items')\n",
                "async def c():\n    async with httpx.AsyncClient() as cli:\n        return await cli.get('/api/items')\n",
                "async def d():\n    async with aiohttp.ClientSession() as sess:\n        return await sess.get('/api/items')\n",
                "def wrap(p):\n    return requests.get(f'{BASE}{p}')\n",
                "def call_wrap():\n    return wrap('/orders')\n",
            ),
        ),
    ]);
    let sim8_items = r8.ok(&["simulate", "GET /api/items", "--sim", "remove"]);
    for expected in ["a", "b", "c", "d"] {
        assert!(
            sim8_items.contains("breaking=true") && sim8_items.contains(expected),
            "P1-4 Python HTTP client object missed `{expected}`:\n{sim8_items}"
        );
    }
    let sim8_orders = r8.ok(&["simulate", "GET /api/v2/orders", "--sim", "remove"]);
    assert!(
        sim8_orders.contains("breaking=true") && sim8_orders.contains("call_wrap"),
        "P1-5 Python f-string wrapper missed `call_wrap`:\n{sim8_orders}"
    );

    // 9. P1-5 (JS/TS): namespace import, `http = new Client()` field, `super.req`, arrow field,
    // `#req`, wrapper-calling-wrapper, 2nd-arg path, `{ url }`, anonymous default, CJS `module.exports`.
    let r9 = repo_of(&[
        ("package.json", r#"{"name":"p1-5-js","dependencies":{"express":"4.19.0"}}"#),
        (
            "server.js",
            concat!(
                "const app = require('express')();\n",
                "app.get('/api/items', (req, res) => res.json([]));\n",
                "app.post('/api/items', (req, res) => res.json({}));\n",
            ),
        ),
        (
            "client.js",
            "export function apiFetch(p) { return fetch(p); }\n",
        ),
        (
            "anon.js",
            "export default (p) => fetch(p);\n",
        ),
        (
            "cjs.js",
            "module.exports = { req(p) { return fetch(p); } };\n",
        ),
        (
            "use.ts",
            concat!(
                "import * as client from './client';\n",
                "import anonFetch from './anon';\n",
                "const cjs = require('./cjs');\n",
                "class Base { req(p: string) { return fetch(p); } }\n",
                "class Sub extends Base {\n",
                "  http = new Base();\n",
                "  arrowReq = (p: string) => fetch(p);\n",
                "  #privReq(p: string) { return fetch(p); }\n",
                "  useSuper() { return super.req('/api/items'); }\n",
                "  useField() { return this.http.req('/api/items'); }\n",
                "  useArrow() { return this.arrowReq('/api/items'); }\n",
                "  usePriv() { return this.#privReq('/api/items'); }\n",
                "}\n",
                "function w1(m: string, p: string) { return fetch(p, { method: m }); }\n",
                "function w2(p: string) { return w1('POST', p); }\n",
                "function wObj(cfg: { url: string }) { return fetch(cfg.url); }\n",
                "export function callNs() { return client.apiFetch('/api/items'); }\n",
                "export function callAnon() { return anonFetch('/api/items'); }\n",
                "export function callCjs() { return cjs.req('/api/items'); }\n",
                "export function callW2() { return w2('/api/items'); }\n",
                "export function callObj() { return wObj({ url: '/api/items' }); }\n",
            ),
        ),
    ]);
    let sim9_get = r9.ok(&["simulate", "GET /api/items", "--sim", "remove"]);
    for expected in [
        "useSuper", "useField", "useArrow", "usePriv", "callNs", "callAnon", "callCjs", "callObj",
    ] {
        assert!(
            sim9_get.contains(expected),
            "P1-5 JS/TS wrapper shape missed `{expected}`:\n{sim9_get}"
        );
    }
    let sim9_post = r9.ok(&["simulate", "POST /api/items", "--sim", "remove"]);
    assert!(
        sim9_post.contains("breaking=true") && sim9_post.contains("callW2"),
        "P1-5 wrapper-calling-wrapper / 2nd-arg path missed `callW2`:\n{sim9_post}"
    );

    // 10. P2-1, P2-2, P2-3, P2-4, P2-5, P2-6, P2-7, P2-8.
    let r10 = repo_of(&[
        (
            "package.json",
            r#"{"name":"p2-all","dependencies":{"express":"4.19.0"},"scripts":{"go":"node scripts/go.js"}}"#,
        ),
        ("scripts/go.js", "console.log('run');\n"),
        ("cli.py", "if __name__ == '__main__':\n    print('hi')\n"),
        ("m0.js", "export const ok = 1;\n"),
        ("m1.js", "export function f() { return 1; }\n"),
        ("m3.js", "export function ghost() { return 3; }\n"),
        (
            "shadow.js",
            concat!(
                "import { f } from './m1';\n",
                "import * as M from './m0';\n",
                "import ghost from './m0';\n",
                "export function uParam(f) { return f(); }\n",
                "export function uCatch() { try {} catch (f) { return f(); } }\n",
                "export function uGhost() { M.ghost(); return ghost(); }\n",
            ),
        ),
        (
            "ts_shapes.ts",
            concat!(
                "export class Impl { other() { return 1; } }\n",
                "export function mk(): Impl { return new Impl(); }\n",
                "export function foo(x: number) { return x + 1; }\n",
                "export function go({ other }: Impl) { return other; }\n",
                "export function useAll() { mk().other(); return [1].map(foo as any); }\n",
            ),
        ),
        (
            "srv.js",
            "const app = require('express')();\napp.get('/api/custom', (req, res) => res.json({}));\n",
        ),
        (
            "custom_client.js",
            "export function fetchCustom() { return myHttp.send('/api/custom'); }\nexport function callMissing() { return fetch('/api/missing'); }\n",
        ),
        (
            ".panograph/frameworks/custom.toml",
            concat!(
                "schema_version = 1\n",
                "id = \"my-custom\"\n",
                "name = \"My Custom\"\n",
                "languages = [\"javascript\"]\n",
                "[[rules]]\n",
                "id = \"my-http\"\n",
                "primitive = \"builder_call_route\"\n",
                "receivers = [\"myHttp\"]\n",
                "methods = [\"send\"]\n",
                "path_arg_index = 0\n",
                "http_method_override = \"GET\"\n",
                "role = \"consumer\"\n",
            ),
        ),
        ("go.mod", "module ex\ngo 1.22\n"),
        ("t/t.go", "package t\nfunc F() int { return 1 }\n"),
        (
            "main.go",
            "package main\nimport . \"ex/t\"\nfunc main() { _ = F() }\n",
        ),
        (
            "p/T.java",
            "package p;\npublic class T { public static int m() { return 1; } }\n",
        ),
        (
            "p/Use.java",
            "package p;\nimport static p.T.*;\npublic class Use { public static void main(String[] a) { m(); } }\n",
        ),
    ]);
    // P2-1: shadowed parameter/catch does not count as caller of m1::f.
    let sim_f = r10.ok(&["simulate", "f file:m1.js", "--sim", "remove"]);
    assert!(
        !sim_f.contains("uParam") && !sim_f.contains("uCatch"),
        "P2-1 shadowed local f counted as caller of m1::f:\n{sim_f}"
    );
    // P2-2: M.ghost() and missing default `import ghost from './m0'` do not guess m3::ghost.
    let sim_g = r10.ok(&["simulate", "ghost", "--sim", "remove"]);
    assert!(
        !sim_g.contains("uGhost"),
        "P2-2 missing namespace/default export guessed m3::ghost:\n{sim_g}"
    );
    // P2-3: `scripts/go.js` and Python `__main__` `cli.py` are not listed as orphans.
    let orph = r10.ok(&["check", "--orphans"]);
    assert!(
        !orph.contains("scripts/go.js") && !orph.contains("cli.py"),
        "P2-3 package.json script or Python __main__ listed as orphan:\n{orph}"
    );
    // P2-4: unserved route `simulate` has no circular `(closest: \`GET /api/missing\`)`.
    let miss_out = r10.pano(&[
        "simulate",
        "GET /api/missing",
        "--sim",
        "change_route:/api/v2/missing",
    ]);
    let miss_err = String::from_utf8_lossy(&miss_out.stderr);
    let miss_stdout = String::from_utf8_lossy(&miss_out.stdout);
    assert!(
        !miss_err.contains("closest: `GET /api/missing`")
            && !miss_stdout.contains("closest: `GET /api/missing`"),
        "P2-4 circular closest hint printed:\nstdout={miss_stdout}\nstderr={miss_err}"
    );
    // P2-5: `go({ other }: Impl)`, `mk().other()`, `[1].map(foo as any)`.
    let sim_other = r10.ok(&["simulate", "Impl::other", "--sim", "remove"]);
    assert!(
        sim_other.contains("go") && sim_other.contains("useAll"),
        "P2-5 TS destructured param or mk().other() missed:\n{sim_other}"
    );
    let sim_foo = r10.ok(&["simulate", "foo", "--sim", "remove"]);
    assert!(
        sim_foo.contains("useAll"),
        "P2-5 TS `foo as any` missed:\n{sim_foo}"
    );
    // P2-6: repo-local `builder_call_route` `role = "consumer"` links to `/api/custom`.
    let sim_custom = r10.ok(&["simulate", "GET /api/custom", "--sim", "remove"]);
    assert!(
        sim_custom.contains("breaking=true") && sim_custom.contains("fetchCustom"),
        "P2-6 repo-local consumer builder_call_route ignored:\n{sim_custom}"
    );
    // P2-7: Go dot import `import . "ex/t"` links `F`.
    let sim_go = r10.ok(&["simulate", "F file:t/t.go", "--sim", "remove"]);
    assert!(
        sim_go.contains("breaking=true") && sim_go.contains("main"),
        "P2-7 Go dot import missed caller:\n{sim_go}"
    );
    // P2-8: Java `import static p.T.*` links `m()` and does not flag class `T` as dead.
    let sim_java = r10.ok(&["simulate", "m file:p/T.java", "--sim", "remove"]);
    assert!(
        sim_java.contains("breaking=true") && sim_java.contains("main"),
        "P2-8 Java static star import missed caller:\n{sim_java}"
    );
    let dead_java = r10.ok(&["check", "--dead"]);
    assert!(
        !dead_java.contains("T (class)"),
        "P2-8 Java class T falsely flagged as dead:\n{dead_java}"
    );
}

#[test]
fn qa_v19_p0_p1_and_p2_regressions() {
    let run_git = |dir: &Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let run_pano_in = |dir: &Path, args: &[&str]| -> (bool, String, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_pano"))
            .current_dir(dir)
            .arg("--no-daemon")
            .args(args)
            .output()
            .expect("spawn pano");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };

    // 1. P0-1 + P2-11: Editing Python `__all__` (widen, narrow, remove) and `__all__ += [...]`
    //    converges across `sync` and `--force-compact`.
    let r1 = repo_of(&[
        (
            "totals.py",
            "__all__ = ['total']\ndef total():\n    return 1\ndef extra():\n    return 2\ndef more():\n    return 3\n",
        ),
        (
            "use.py",
            "from totals import *\ndef b():\n    return extra()\ndef c():\n    return total()\ndef d():\n    return more()\n",
        ),
    ]);
    let s1_before = r1.ok(&["simulate", "extra", "--sim", "remove"]);
    assert!(
        s1_before.contains("breaking=false"),
        "P0-1 baseline extra should not be exported:\n{s1_before}"
    );
    fs::write(
        r1.root().join("totals.py"),
        "__all__ = ['total', 'extra']\n__all__ += ['more']\ndef total():\n    return 1\ndef extra():\n    return 2\ndef more():\n    return 3\n",
    )
    .unwrap();
    r1.ok(&["sync"]);
    let s1_extra = r1.ok(&["simulate", "extra", "--sim", "remove"]);
    assert!(
        s1_extra.contains("breaking=true") && s1_extra.contains("b (use.py"),
        "P0-1 widening __all__ did not wake star-importer on sync:\n{s1_extra}"
    );
    let s1_more = r1.ok(&["simulate", "more", "--sim", "remove"]);
    assert!(
        s1_more.contains("breaking=true") && s1_more.contains("d (use.py"),
        "P2-11 __all__ += ['more'] missed caller d:\n{s1_more}"
    );
    // Narrow __all__ to drop `total`:
    fs::write(
        r1.root().join("totals.py"),
        "__all__ = ['extra']\ndef total():\n    return 1\ndef extra():\n    return 2\ndef more():\n    return 3\n",
    )
    .unwrap();
    r1.ok(&["sync"]);
    let s1_narrow = r1.ok(&["simulate", "total", "--sim", "remove"]);
    assert!(
        s1_narrow.contains("breaking=false"),
        "P0-1 narrowing __all__ left stale caller on sync:\n{s1_narrow}"
    );

    // 2. P0-2: Creating `handlers.js` after `server.js` + `client.js` preserves the HTTP client
    //    edge on incremental `sync`.
    let r2 = repo_of(&[
        ("package.json", r#"{"name":"p02","dependencies":{"express":"4.19.0"}}"#),
        (
            "server.js",
            "const { h0 } = require('./handlers');\nconst app = require('express')();\napp.get('/users', h0);\n",
        ),
        (
            "client.js",
            "export function load() { return fetch('/users'); }\n",
        ),
    ]);
    fs::write(
        r2.root().join("handlers.js"),
        "function h0(req, res) { res.json(1); }\nmodule.exports = { h0 };\n",
    )
    .unwrap();
    r2.ok(&["sync"]);
    let s2 = r2.ok(&["simulate", "h0", "--sim", "remove"]);
    assert!(
        s2.contains("breaking=true") && s2.contains("load (client.js"),
        "P0-2 late-created handler lost HTTP client caller on sync:\n{s2}"
    );

    // 3. P0-3 + P2-12 + P2-13: Linked-worktree multi-word `find` scores/order match fresh
    //    `pano index`, `find` scores are monotonically non-increasing, and `check --impl` target
    //    order is identical in main and worktree.
    let tmp3 = TempDir::new().unwrap();
    let main3 = tmp3.path().join("main");
    let wt3 = tmp3.path().join("wt");
    let fresh3 = tmp3.path().join("fresh");
    fs::create_dir_all(&main3).unwrap();
    fs::create_dir_all(&fresh3).unwrap();
    run_git(&main3, &["init", "-q"]);
    run_git(&main3, &["config", "user.email", "qa@example.com"]);
    run_git(&main3, &["config", "user.name", "QA"]);
    let item4 = "def load_cache():\n    return 1\nclass Base:\n    pass\n";
    let sync5 = "def a():\n    '''key path repo'''\ndef save_sync_load():\n    '''read load path'''\nclass Base:\n    pass\n";
    let key3 = "def b():\n    '''item load cache'''\nclass Base:\n    pass\n";
    for d in [&main3, &fresh3] {
        fs::write(d.join("item4.py"), item4).unwrap();
        fs::write(d.join("sync5.py"), sync5).unwrap();
    }
    fs::write(fresh3.join("key3.py"), key3).unwrap();
    run_git(&main3, &["add", "-A"]);
    run_git(&main3, &["commit", "-qm", "init"]);
    assert!(run_pano_in(&main3, &["index"]).0);
    run_git(&main3, &["worktree", "add", "--detach", wt3.to_str().unwrap()]);
    fs::write(wt3.join("key3.py"), key3).unwrap();
    assert!(run_pano_in(&wt3, &["sync"]).0);
    assert!(run_pano_in(&fresh3, &["index"]).0);
    let (_, wt_f_raw, _) = run_pano_in(&wt3, &["find", "cache user path", "--json"]);
    let (_, fr_f_raw, _) = run_pano_in(&fresh3, &["find", "cache user path", "--json"]);
    let wt_f: serde_json::Value = serde_json::from_str(&wt_f_raw).unwrap();
    let fr_f: serde_json::Value = serde_json::from_str(&fr_f_raw).unwrap();
    let extract_matches = |v: &serde_json::Value| -> Vec<(String, String, i64)> {
        v["data"]["result"]["matches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| {
                (
                    m["detail"]["file_path"].as_str().unwrap_or("").to_string(),
                    m["detail"]["name"].as_str().unwrap_or("").to_string(),
                    m["score"].as_i64().unwrap_or(0),
                )
            })
            .collect()
    };
    let wt_m = extract_matches(&wt_f);
    let fr_m = extract_matches(&fr_f);
    assert!(!wt_m.is_empty(), "P0-3 expected non-empty find matches");
    assert_eq!(wt_m, fr_m, "P0-3 worktree find scores/order diverged from fresh index");
    for w in wt_m.windows(2) {
        assert!(
            w[0].2 >= w[1].2,
            "P2-12 find scores not monotonic: {:?} before {:?}",
            w[0],
            w[1]
        );
    }
    let (_, wt_imp_raw, _) = run_pano_in(&wt3, &["check", "--impl", "Base", "--json"]);
    let (_, fr_imp_raw, _) = run_pano_in(&fresh3, &["check", "--impl", "Base", "--json"]);
    let wt_imp: serde_json::Value = serde_json::from_str(&wt_imp_raw).unwrap();
    let fr_imp: serde_json::Value = serde_json::from_str(&fr_imp_raw).unwrap();
    let target_paths = |v: &serde_json::Value| -> Vec<String> {
        v["data"]["implementations"]["targets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["file_path"].as_str().unwrap_or("").to_string())
            .collect()
    };
    assert_eq!(
        target_paths(&wt_imp),
        target_paths(&fr_imp),
        "P2-13 check --impl target order diverged in worktree"
    );

    // 4. P0-4: Go importer re-resolves when a package gains its first non-test file.
    let r4 = repo_of(&[
        ("go.mod", "module ex\n\ngo 1.22\n"),
        (
            "main.go",
            "package main\n\nimport \"ex/u\"\n\nfunc main() { var x u.T; _ = x }\n",
        ),
        (
            "u/u_test.go",
            "package u\n\nimport \"testing\"\n\nfunc TestT(t *testing.T) { _ = T{} }\n",
        ),
    ]);
    fs::write(r4.root().join("u/u.go"), "package u\n\ntype T struct{}\n").unwrap();
    r4.ok(&["sync"]);
    let b4 = r4.ok(&["blast", "u/u.go"]);
    assert!(
        b4.contains("direct callers: 1"),
        "P0-4 Go importer not re-resolved after u/u.go added:\n{b4}"
    );

    // 5. P0-5: Route handler used without an import is not reported dead after sync.
    let r5 = repo_of(&[
        ("package.json", r#"{"name":"p05","dependencies":{"express":"4.19.0"}}"#),
        (
            "server.js",
            "const app = require('express')();\napp.get('/users', h0);\n",
        ),
    ]);
    fs::write(
        r5.root().join("handlers.js"),
        "function h0(req, res) { res.json(1); }\n",
    )
    .unwrap();
    r5.ok(&["sync"]);
    let d5 = r5.ok(&["check", "--dead"]);
    assert!(
        !d5.contains("h0 (function)"),
        "P0-5 unimported route handler h0 falsely reported dead after sync:\n{d5}"
    );

    // 6. P1-1 + P1-2 + P1-3 + P2-14: JS `{ url, method }` / `o.url` / `axios({ url, method })`,
    //    Python `requests.request` / `Session().request` / trailing-slash `base_url` + relative
    //    `'orders'`, and FastAPI `app.add_api_route('/users', fn)`.
    let r6 = repo_of(&[
        ("package.json", r#"{"name":"p1","dependencies":{"express":"4.19.0","axios":"1.7.0"}}"#),
        ("requirements.txt", "fastapi\nhttpx\nrequests\naiohttp\n"),
        (
            "server.js",
            "const app = require('express')();\napp.get('/api/items', (req, res) => res.json([]));\n",
        ),
        (
            "wrap.js",
            concat!(
                "import axios from 'axios';\n",
                "export function send({ url, method }) { return fetch('/api' + url, { method }); }\n",
                "export function sendObj(o) { return fetch('/api' + o.url, { method: o.method }); }\n",
                "export function sendAx({ url, method }) { return axios({ url: '/api' + url, method }); }\n",
                "export function go1() { return send({ url: '/items', method: 'GET' }); }\n",
                "export function go2() { return sendObj({ url: '/items', method: 'GET' }); }\n",
                "export function go3() { return sendAx({ url: '/items', method: 'GET' }); }\n",
            ),
        ),
        (
            "api.py",
            concat!(
                "from fastapi import FastAPI\n",
                "app = FastAPI()\n",
                "def list_users():\n    return []\n",
                "app.add_api_route('/users', list_users)\n",
                "@app.get('/api/orders')\n",
                "def list_orders():\n    return []\n",
            ),
        ),
        (
            "py_clients.py",
            concat!(
                "import requests, httpx, aiohttp\n",
                "def c_req():\n    return requests.request('GET', '/users')\n",
                "def c_sess():\n    return requests.Session().request('GET', '/users')\n",
                "def c_httpx():\n    return httpx.Client(base_url='http://h/api/').get('orders')\n",
                "async def c_aio():\n    async with aiohttp.ClientSession('http://h/api/') as s:\n        return await s.get('orders')\n",
            ),
        ),
    ]);
    let s6_items = r6.ok(&["simulate", "GET /api/items", "--sim", "remove"]);
    for expected in ["go1", "go2", "go3"] {
        assert!(
            s6_items.contains(expected),
            "P1-1 JS object-arg wrapper missed {expected}:\n{s6_items}"
        );
    }
    let s6_users = r6.ok(&["simulate", "GET /users", "--sim", "remove"]);
    for expected in ["c_req", "c_sess"] {
        assert!(
            s6_users.contains(expected),
            "P1-2/P2-14 Python request() or FastAPI add_api_route missed {expected}:\n{s6_users}"
        );
    }
    let s6_orders = r6.ok(&["simulate", "GET /api/orders", "--sim", "remove"]);
    for expected in ["c_httpx", "c_aio"] {
        assert!(
            s6_orders.contains(expected),
            "P1-3 trailing-slash base_url + relative 'orders' missed {expected}:\n{s6_orders}"
        );
    }

    // 7. P2-1, P2-2, P2-4, P2-5, P2-10: Same-line bare block shadowing, `find` `WARN:` under lock,
    //    `viz` stale warning & deterministic SHA-256, and CJS/Python renamed exports.
    let r7 = repo_of(&[
        ("m.js", "export function f() { return 1; }\n"),
        (
            "u.js",
            "import { f } from './m';\nexport function u1() { { const f = () => 3; f(); } return f(); }\n",
        ),
        ("cjs_m.js", "function y() { return 1; }\nmodule.exports = { pub: y };\n"),
        (
            "cjs_u.js",
            "const { pub } = require('./cjs_m');\nexport function callPub() { return pub(); }\n",
        ),
        ("py_m.py", "def yp():\n    return 1\npubp = yp\n"),
        (
            "py_u.py",
            "from py_m import pubp\ndef call_pubp():\n    return pubp()\n",
        ),
    ]);
    let s7_f = r7.ok(&["simulate", "f file:m.js", "--sim", "remove"]);
    assert!(
        s7_f.contains("breaking=true") && s7_f.contains("u1"),
        "P2-1 same-line bare block shadowed real return f():\n{s7_f}"
    );
    let s7_y = r7.ok(&["simulate", "y file:cjs_m.js", "--sim", "remove"]);
    assert!(
        s7_y.contains("breaking=true") && s7_y.contains("callPub"),
        "P2-10 CJS module.exports = {{ pub: y }} missed caller callPub:\n{s7_y}"
    );
    let s7_yp = r7.ok(&["simulate", "yp file:py_m.py", "--sim", "remove"]);
    assert!(
        s7_yp.contains("breaking=true") && s7_yp.contains("call_pubp"),
        "P2-10 Python pubp = yp missed caller call_pubp:\n{s7_yp}"
    );
    // P2-5: 3 runs of `pano viz --out` produce byte-identical SHA-256.
    let svg_out = r7.root().join("out.svg");
    let mut shas = Vec::new();
    for _ in 0..3 {
        let j: serde_json::Value = serde_json::from_str(&r7.ok(&[
            "viz",
            "--out",
            svg_out.to_str().unwrap(),
            "--json",
        ]))
        .unwrap();
        shas.push(j["data"]["sha256"].as_str().unwrap().to_string());
    }
    assert!(
        shas.windows(2).all(|w| w[0] == w[1]),
        "P2-5 viz SVG not byte-stable across runs: {shas:?}"
    );
    // P2-2 + P2-4: held write.lock -> `find` prints `WARN:` and `viz --json` carries warnings.
    {
        let _lock = pano_storage::manifest::WriteLock::acquire(&r7.root().join(".panograph"))
            .expect("acquire write.lock");
        let f_txt = r7.ok(&["find", "u1"]);
        assert!(
            f_txt.contains("WARN:"),
            "P2-2 find text missing WARN: under held lock:\n{f_txt}"
        );
        let v_j: serde_json::Value = serde_json::from_str(&r7.ok(&[
            "viz",
            "--out",
            svg_out.to_str().unwrap(),
            "--json",
        ]))
        .unwrap();
        assert!(
            !v_j["warnings"].as_array().unwrap().is_empty(),
            "P2-4 viz --json missing warnings under held lock: {v_j}"
        );
    }
}

#[test]
fn qa_v20_p0_p1_and_p2_regressions() {
    let run_git = |dir: &Path, args: &[&str]| {
        let out = Command::new("git")
            .args([
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.com",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .current_dir(dir)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let run_pano_in = |dir: &Path, args: &[&str]| -> (i32, String, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_pano"))
            .arg("-C")
            .arg(dir)
            .arg("--no-daemon")
            .args(args)
            .output()
            .expect("spawn pano");
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };

    // 1. P0-1: 2-level inheritance base-class edit (add and remove `extends`) converges on
    //    `sync`, `--force-compact`, and linked worktree identically to fresh `index`.
    let r1 = repo_of(&[
        ("a.ts", "export class Aa { static make() { return 1; } }\n"),
        ("b.ts", "export class Bb {}\n"),
        ("d.ts", "import { Bb } from './b';\nexport class Dd extends Bb {}\n"),
        (
            "c.ts",
            "import { Dd } from './d';\nexport function go() { return Dd.make(); }\n",
        ),
    ]);
    let s1_before = r1.ok(&["simulate", "make", "--sim", "remove"]);
    assert!(
        s1_before.contains("breaking=false"),
        "P0-1 before extends edit should be false:\n{s1_before}"
    );
    fs::write(
        r1.root().join("b.ts"),
        "import { Aa } from './a';\nexport class Bb extends Aa {}\n",
    )
    .unwrap();
    r1.ok(&["sync"]);
    let s1_sync = r1.ok(&["simulate", "make", "--sim", "remove", "--no-sync"]);
    assert!(
        s1_sync.contains("breaking=true") && s1_sync.contains("go"),
        "P0-1 after adding extends + sync missed caller go:\n{s1_sync}"
    );
    let dead1 = r1.ok(&["check", "--dead", "--no-sync"]);
    assert!(
        !dead1.contains("Aa::make"),
        "P0-1 live inherited Aa::make flagged as dead after sync:\n{dead1}"
    );
    // Reverse: removing `extends Aa` must clear the edge on `sync`.
    fs::write(r1.root().join("b.ts"), "export class Bb {}\n").unwrap();
    r1.ok(&["sync"]);
    let s1_rev = r1.ok(&["simulate", "make", "--sim", "remove", "--no-sync"]);
    assert!(
        s1_rev.contains("breaking=false"),
        "P0-1 after removing extends + sync kept stale breaking=true:\n{s1_rev}"
    );

    // 2. P0-2: JS route `app.put('/users', gamma)` must NOT bind cross-language to `ph.py::gamma`
    //    on either `sync` or fresh `index`.
    let r2 = repo_of(&[
        ("r.js", "const { Router } = require('express');\n"),
        ("ph.py", "def gamma():\n    return 1\n"),
    ]);
    fs::write(
        r2.root().join("app.js"),
        "const express = require('express');\nconst app = express();\napp.put('/users', gamma);\n",
    )
    .unwrap();
    r2.ok(&["sync"]);
    let s2_sync = r2.ok(&["simulate", "gamma", "--sim", "remove", "--no-sync"]);
    r2.ok(&["index", "--force"]);
    let s2_fresh = r2.ok(&["simulate", "gamma", "--sim", "remove", "--no-sync"]);
    assert!(
        s2_sync.contains("breaking=false") && s2_fresh.contains("breaking=false"),
        "P0-2 JS route wrongly bound to Python gamma:\nsync={s2_sync}\nfresh={s2_fresh}"
    );

    // 3. P0-3 + P0-4: Linked worktree `find` scores/matches, `FLOW:` order, and `blast` edge
    //    kind match fresh `index` 100%.
    let wt_tmp = TempDir::new().unwrap();
    let wt_main = wt_tmp.path().join("main");
    let wt_link = wt_tmp.path().join("wt");
    let wt_fresh = wt_tmp.path().join("fresh");
    fs::create_dir_all(&wt_main).unwrap();
    fs::write(wt_main.join(".gitignore"), ".panograph/\n").unwrap();
    fs::write(wt_main.join("f2.ts"), "// x\n").unwrap();
    fs::write(
        wt_main.join("f4.js"),
        "function gamma(x, y) { return 1 + 'order user token'; }\nmodule.exports = { gamma, alpha };\n",
    )
    .unwrap();
    run_git(&wt_main, &["init", "-q", "-b", "main"]);
    run_git(&wt_main, &["add", "-A"]);
    run_git(&wt_main, &["commit", "-q", "-m", "init"]);
    assert_eq!(run_pano_in(&wt_main, &["index"]).0, 0);
    run_git(&wt_main, &["worktree", "add", "-q", wt_link.to_str().unwrap(), "-b", "wt"]);
    let f2_new = "export { omega as sigmaX } from './f1';\n";
    let f0_new = "export class Beta extends Sigma { betam() { return 1 + 2; } }\n";
    let f3_new = "function beta(x) { return delta() + beta(); }\nmodule.exports = { sigma, alpha, gamma: beta };\n";
    fs::write(wt_link.join("f2.ts"), f2_new).unwrap();
    fs::write(wt_link.join("f0.ts"), f0_new).unwrap();
    fs::write(wt_link.join("f3.js"), f3_new).unwrap();
    assert_eq!(run_pano_in(&wt_link, &["sync"]).0, 0);

    fs::create_dir_all(&wt_fresh).unwrap();
    fs::write(wt_fresh.join("f2.ts"), f2_new).unwrap();
    fs::write(wt_fresh.join("f0.ts"), f0_new).unwrap();
    fs::write(wt_fresh.join("f3.js"), f3_new).unwrap();
    fs::write(
        wt_fresh.join("f4.js"),
        "function gamma(x, y) { return 1 + 'order user token'; }\nmodule.exports = { gamma, alpha };\n",
    )
    .unwrap();
    assert_eq!(run_pano_in(&wt_fresh, &["index"]).0, 0);

    let wt_p03: serde_json::Value =
        serde_json::from_str(&run_pano_in(&wt_link, &["find", "--no-sync", "--json", "alpha sigma"]).1)
            .unwrap();
    let fr_p03: serde_json::Value =
        serde_json::from_str(&run_pano_in(&wt_fresh, &["find", "--no-sync", "--json", "alpha sigma"]).1)
            .unwrap();
    let extract_matches = |v: &serde_json::Value| -> Vec<(i64, String)> {
        v["data"]["result"]["matches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| {
                (
                    m["score"].as_i64().unwrap(),
                    m["detail"]["qualified_name"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    };
    assert_eq!(
        extract_matches(&wt_p03),
        extract_matches(&fr_p03),
        "P0-3 worktree find matches/scores drifted from fresh index"
    );
    let wt_p04: serde_json::Value =
        serde_json::from_str(&run_pano_in(&wt_link, &["find", "--no-sync", "--json", "alpha gamma"]).1)
            .unwrap();
    let fr_p04: serde_json::Value =
        serde_json::from_str(&run_pano_in(&wt_fresh, &["find", "--no-sync", "--json", "alpha gamma"]).1)
            .unwrap();
    let extract_flows = |v: &serde_json::Value| -> Vec<Vec<(String, String)>> {
        v["data"]["result"]["flows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| {
                f["hops"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|h| {
                        (
                            h["from_name"].as_str().unwrap().to_owned(),
                            h["to_name"].as_str().unwrap().to_owned(),
                        )
                    })
                    .collect()
            })
            .collect()
    };
    assert_eq!(
        extract_flows(&wt_p04),
        extract_flows(&fr_p04),
        "P0-4 worktree flow order drifted from fresh index"
    );

    // 4. P1-1 + P2-2 + P2-4: FastAPI add_api_route/api_route/keyword path=&endpoint= with
    //    methods=['POST'], Flask add_url_rule(..., methods=['POST']), and root route `GET /`.
    let r4 = repo_of(&[
        ("requirements.txt", "fastapi\nflask\nrequests\n"),
        (
            "srv.py",
            "from fastapi import FastAPI\napp = FastAPI()\n\ndef mk():\n    return []\n\ndef kw_ep():\n    return []\n\ndef root_h():\n    return 'ok'\n\napp.add_api_route('/api/items', mk, methods=['POST'])\napp.add_api_route(path='/api/kw', endpoint=kw_ep, methods=['PUT'])\napp.add_api_route('/', root_h, methods=['GET'])\n\n@app.api_route('/api/z', methods=['PATCH'])\ndef z_ep():\n    return 1\n",
        ),
        (
            "fl.py",
            "from flask import Flask\napp = Flask(__name__)\n\ndef fl_mk():\n    return 1\n\napp.add_url_rule('/flask/items', view_func=fl_mk, methods=['POST'])\n",
        ),
        (
            "cl.py",
            "import requests\ndef call(method, path):\n    return requests.request(method, 'http://h' + path)\ndef f1():\n    return requests.post('/api/items')\ndef f2():\n    return requests.put('/api/kw')\ndef f3():\n    return requests.patch('/api/z')\ndef f4():\n    return requests.get('/')\ndef f5():\n    return requests.post('/flask/items')\ndef f6():\n    return call('POST', '/api/items')\n",
        ),
    ]);
    for (route, caller) in [
        ("POST /api/items", "f1"),
        ("POST /api/items", "f6"),
        ("PUT /api/kw", "f2"),
        ("PATCH /api/z", "f3"),
        ("GET /", "f4"),
        ("POST /flask/items", "f5"),
    ] {
        let out = r4.ok(&["simulate", route, "--sim", "remove"]);
        assert!(
            out.contains("breaking=true") && out.contains(caller),
            "P1-1/P2-2/P2-3/P2-4 failed for {route} expecting {caller}:\n{out}"
        );
    }
    let root_sim = r4.ok(&["simulate", "GET /", "--sim", "remove"]);
    assert!(
        !root_sim.contains("call (cl.py"),
        "P2-3 Python wrapper `call(method, path)` leaked fake ANY / consumer:\n{root_sim}"
    );

    // 5. P1-2: JS cross-file fixed-verb wrappers (`send(url, body)`, `send({ url, body })`,
    //    `axios.post(url, body)`) preserve `POST` and do not mis-match `GET`.
    let r5 = repo_of(&[
        ("package.json", r#"{"name":"p12","dependencies":{"express":"4.19.0","axios":"1.7.0"}}"#),
        (
            "server.js",
            "const express = require('express');\nconst app = express();\napp.get('/api/items', function list(q,s){ s.json([]) });\napp.post('/api/items', function add(q,s){ s.json([]) });\n",
        ),
        (
            "w1.js",
            "export function sendPos(url, body) { return fetch(url, { method: 'POST', body }); }\nexport function sendObj({ url, body }) { return fetch(url, { method: 'POST', body }); }\nimport axios from 'axios';\nexport function sendAx(url, body) { return axios.post(url, body); }\n",
        ),
        (
            "use.js",
            "import { sendPos, sendObj, sendAx } from './w1';\nexport function mkPos() { return sendPos('/api/items', 1); }\nexport function mkObj() { return sendObj({ url: '/api/items' }); }\nexport function mkAx() { return sendAx('/api/items', 1); }\n",
        ),
    ]);
    let s5_post = r5.ok(&["simulate", "POST /api/items", "--sim", "remove"]);
    assert!(
        s5_post.contains("breaking=true")
            && s5_post.contains("mkPos")
            && s5_post.contains("mkObj")
            && s5_post.contains("mkAx"),
        "P1-2 fixed-verb JS wrappers missed POST callers:\n{s5_post}"
    );
    let s5_get = r5.ok(&["simulate", "GET /api/items", "--sim", "remove"]);
    assert!(
        s5_get.contains("breaking=false"),
        "P1-2 fixed-verb POST wrappers wrongly broke GET /api/items:\n{s5_get}"
    );

    // 6. P1-3: Java cross-file inherited instance calls (local, param, field receivers).
    let r6 = repo_of(&[
        ("p/A.java", "package p;\npublic class A {\n  int inst() { return 1; }\n}\n"),
        ("p/D.java", "package p;\npublic class D extends A {\n}\n"),
        (
            "p/C.java",
            "package p;\npublic class C {\n  private D fieldD;\n  int byLocal() { D d = new D(); return d.inst(); }\n  int byParam(D p) { return p.inst(); }\n  int byField() { return fieldD.inst(); }\n}\n",
        ),
    ]);
    let s6 = r6.ok(&["simulate", "inst", "--sim", "remove"]);
    assert!(
        s6.contains("breaking=true")
            && s6.contains("byLocal")
            && s6.contains("byParam")
            && s6.contains("byField"),
        "P1-3 Java inherited instance calls missed:\n{s6}"
    );
    let dead6 = r6.ok(&["check", "--dead"]);
    assert!(
        !dead6.contains("A::inst"),
        "P1-3 live Java A::inst flagged dead:\n{dead6}"
    );

    // 7. P2-1 + P2-7 + P2-10: Static Python `__all__` forms (`+`, `*_x`, `insert`, slice,
    //    `if` append, `remove`), CLI `--sim remove --to` rejection, TS `implements` of `type` alias.
    let r7 = repo_of(&[
        (
            "pm.py",
            "def a(): return 1\ndef b(): return 2\ndef c(): return 3\ndef d(): return 4\ndef e(): return 5\ndef drop(): return 6\n_x = ['c']\n__all__ = ['a', 'drop'] + ['b', *_x]\n__all__.insert(0, 'd')\nif True:\n    __all__.append('e')\n__all__.remove('drop')\n",
        ),
        (
            "pu.py",
            "from pm import *\ndef use_all():\n    return a() + b() + c() + d() + e() + drop()\n",
        ),
        (
            "shapes.ts",
            "export type Shape = { area(): number };\nexport class Sq implements Shape { area() { return 1; } }\n",
        ),
    ]);
    for exported in ["a", "b", "c", "d", "e"] {
        let out = r7.ok(&["simulate", &format!("{exported} file:pm.py"), "--sim", "remove"]);
        assert!(
            out.contains("breaking=true") && out.contains("use_all"),
            "P2-1 __all__ static form missed {exported}:\n{out}"
        );
    }
    let s7_drop = r7.ok(&["simulate", "drop file:pm.py", "--sim", "remove"]);
    assert!(
        s7_drop.contains("breaking=false"),
        "P2-1 __all__.remove('drop') still exported drop:\n{s7_drop}"
    );
    let (bad_code, _bad_out, bad_err) =
        run_pano_in(&r7.root(), &["simulate", "a file:pm.py", "--sim", "remove", "--to", "x"]);
    assert_eq!(
        bad_code, 1,
        "P2-7 CLI simulate --sim remove --to x must exit 1, stderr={bad_err}"
    );
    let impl7 = r7.ok(&["check", "--impl", "Shape"]);
    assert!(
        impl7.contains("Sq"),
        "P2-10 TS class Sq implements type alias Shape missed:\n{impl7}"
    );

    // 8. P2-6: Dirty read-only repo `status --json` includes warning and failed `sync --json`
    //    reports `read_only: true`, `mode: "read_only"`, non-zero epoch.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fn set_tree_ro(p: &Path, ro: bool) {
            let apply = |path: &Path| {
                let mode = if path.is_dir() {
                    if ro { 0o555 } else { 0o755 }
                } else if ro {
                    0o444
                } else {
                    0o644
                };
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
            };
            if !ro {
                apply(p);
            }
            if p.is_dir()
                && let Ok(rd) = fs::read_dir(p)
            {
                for entry in rd.flatten() {
                    set_tree_ro(&entry.path(), ro);
                }
            }
            if ro {
                apply(p);
            }
        }
        let r8 = repo_of(&[("a.py", "def alpha():\n    return 1\n")]);
        fs::write(r8.root().join("a.py"), "def alpha():\n    return 2\n").unwrap();
        let r8_root = r8.root();
        let pano_dir = r8_root.join(".panograph");
        set_tree_ro(&pano_dir, true);
        let _ = fs::set_permissions(&r8_root, fs::Permissions::from_mode(0o555));
        let (st_code, st_out, _) = run_pano_in(&r8_root, &["status", "--json"]);
        let (sy_code, sy_out, _) = run_pano_in(&r8_root, &["sync", "--json"]);
        // Restore write permissions before assertions so TempDir cleans up cleanly.
        let _ = fs::set_permissions(&r8_root, fs::Permissions::from_mode(0o755));
        set_tree_ro(&pano_dir, false);
        assert_eq!(st_code, 0, "status --json on dirty RO repo failed: {st_out}");
        let st_j: serde_json::Value = serde_json::from_str(&st_out).unwrap();
        assert!(
            !st_j["warnings"].as_array().unwrap().is_empty(),
            "P2-6 dirty RO status --json missing warning: {st_j}"
        );
        assert_eq!(sy_code, 1, "sync --json on RO repo must fail: {sy_out}");
        let sy_j: serde_json::Value = serde_json::from_str(&sy_out).unwrap();
        assert_eq!(sy_j["freshness"]["read_only"], serde_json::json!(true), "P2-6: {sy_j}");
        assert_eq!(sy_j["freshness"]["mode"], "read_only", "P2-6: {sy_j}");
        assert!(
            sy_j["snapshot_epoch"].as_u64().unwrap_or(0) >= 1,
            "P2-6 failed sync --json lost epoch: {sy_j}"
        );
    }
}

#[test]
fn qa_v21_p0_p1_and_p2_regressions() {
    let run_pano_in = |dir: &Path, args: &[&str]| -> (i32, String, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_pano"))
            .arg("--no-daemon")
            .current_dir(dir)
            .args(args)
            .output()
            .expect("spawn pano");
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    // 1. P0-1: Unimported Express route handler + comment-only edit of route file keeps
    //    `POST /a -> createItem` across `sync` and a subsequent `sync --force-compact`.
    let r1 = repo_of(&[
        (
            "routes.ts",
            "import express from 'express';\nconst app = express();\napp.post('/a', createItem);\n",
        ),
        (
            "create.ts",
            "export function createItem(req, res) { return { ok: true }; }\n",
        ),
    ]);
    let s1_before = r1.ok(&["simulate", "createItem", "--sim", "remove", "--no-sync"]);
    assert!(
        s1_before.contains("breaking=true") && s1_before.contains("POST /a"),
        "P0-1 before:\n{s1_before}"
    );
    fs::write(
        r1.root().join("routes.ts"),
        "import express from 'express';\nconst app = express();\napp.post('/a', createItem);\n// comment only\n",
    )
    .unwrap();
    r1.ok(&["sync"]);
    let s1_after = r1.ok(&["simulate", "createItem", "--sim", "remove", "--no-sync"]);
    assert!(
        s1_after.contains("breaking=true") && s1_after.contains("POST /a"),
        "P0-1 after incremental sync lost route->handler edge:\n{s1_after}"
    );
    r1.ok(&["sync", "--force-compact"]);
    let s1_compact = r1.ok(&["simulate", "createItem", "--sim", "remove", "--no-sync"]);
    assert!(
        s1_compact.contains("breaking=true") && s1_compact.contains("POST /a"),
        "P0-1 after later --force-compact lost route->handler edge:\n{s1_compact}"
    );

    // 2. P0-2: Linked worktree handler edit preserves HTTP frontend caller, contract drift,
    //    and producer `symbol_name` across both `sync` and worktree `index`.
    let r2 = repo_of(&[
        (
            "srv.py",
            "from fastapi import FastAPI\nfrom hp import pf\napp = FastAPI()\napp.add_api_route('/c', pf, methods=['GET'])\n",
        ),
        ("hp.py", "def pf():\n    return 1\n"),
        ("cl.ts", "export const k = () => fetch('/c');\n"),
    ]);
    let git = |dir: &Path, args: &[&str]| {
        let out = Command::new("git").arg("-C").arg(dir).args(args).output().unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    };
    git(&r2.root(), &["init", "-q", "-b", "main"]);
    git(&r2.root(), &["config", "user.email", "t@example.com"]);
    git(&r2.root(), &["config", "user.name", "Test"]);
    git(&r2.root(), &["add", "srv.py", "hp.py", "cl.ts"]);
    git(&r2.root(), &["commit", "-q", "-m", "init"]);
    r2.ok(&["index"]);
    let wt_dir = r2.root().parent().unwrap().join("qa21-wt");
    let _ = fs::remove_dir_all(&wt_dir);
    git(&r2.root(), &["worktree", "add", "-q", wt_dir.to_str().unwrap(), "-b", "w21"]);
    fs::write(wt_dir.join("hp.py"), "def pf():\n    return 2\n").unwrap();
    let (sc, so, se) = run_pano_in(&wt_dir, &["sync"]);
    assert_eq!(sc, 0, "worktree sync failed: {so}\n{se}");
    let (simc, sim_wt, sime) = run_pano_in(&wt_dir, &["simulate", "pf", "--sim", "remove", "--no-sync"]);
    assert_eq!(simc, 0, "worktree simulate failed: {sim_wt}\n{sime}");
    assert!(
        sim_wt.contains("cl.ts") && sim_wt.contains("DRIFT"),
        "P0-2 linked worktree lost HTTP consumer/drift after handler edit:\n{sim_wt}"
    );
    let (ic, io, ie) = run_pano_in(&wt_dir, &["index"]);
    assert_eq!(ic, 0, "worktree index failed: {io}\n{ie}");
    let (_, sim_wti, _) = run_pano_in(&wt_dir, &["simulate", "pf", "--sim", "remove", "--no-sync"]);
    assert!(
        sim_wti.contains("cl.ts") && sim_wti.contains("DRIFT"),
        "P0-2 linked worktree `pano index` lost HTTP consumer/drift:\n{sim_wti}"
    );
    let _ = fs::remove_dir_all(&wt_dir);

    // 3. P1-1 + P1-2 + P1-3 + P2-3 + P2-4: Python docstring route decoy, function-local import
    //    isolation, Python wrapper alias `pubp = yp` beside `aiohttp.ClientSession`, exact
    //    `blast 'order file:m.py'`, and default-argument call `def u(x=f()):`.
    let r3 = repo_of(&[
        ("doc.py", "\"\"\"\n@app.get(\"/api/doc-route\")\n\"\"\"\ndef live():\n    return 1\n"),
        (
            "m.py",
            "def f():\n    return 1\ndef uses_module_f():\n    return f()\ndef local_import():\n    from other import f\n    return f()\ndef order():\n    return 1\ndef create_order():\n    return 2\ndef caller():\n    return create_order()\n",
        ),
        ("other.py", "def f():\n    return 9\n"),
        ("n.py", "def g():\n    return 1\ndef u(x=g()):\n    return x\n"),
        (
            "srv.py",
            "from fastapi import FastAPI\napp = FastAPI()\n@app.post('/w/pubp')\ndef h():\n    return 1\n",
        ),
        (
            "cl.py",
            "import requests, aiohttp\nasync def p4():\n    async with aiohttp.ClientSession('http://h/api/') as s:\n        return await s.get('items')\ndef yp(url):\n    return requests.post(url)\npubp = yp\n",
        ),
        (
            "u.py",
            "from cl import pubp\ndef p5():\n    return pubp('http://h/w/pubp')\n",
        ),
    ]);
    let s3_live = r3.ok(&["simulate", "live", "--sim", "remove", "--no-sync"]);
    assert!(
        s3_live.contains("breaking=false"),
        "P1-1 docstring @app.get leaked fake caller on live():\n{s3_live}"
    );
    let s3_mf = r3.ok(&["simulate", "f file:m.py", "--sim", "remove", "--no-sync"]);
    assert!(
        s3_mf.contains("breaking=true") && s3_mf.contains("uses_module_f") && !s3_mf.contains("local_import"),
        "P1-2 function-local import hijacked uses_module_f:\n{s3_mf}"
    );
    let s3_of = r3.ok(&["simulate", "f file:other.py", "--sim", "remove", "--no-sync"]);
    assert!(
        s3_of.contains("breaking=true") && s3_of.contains("local_import") && !s3_of.contains("uses_module_f"),
        "P1-2 other.py::f should break local_import only, not uses_module_f:\n{s3_of}"
    );
    let c3 = r3.ok(&["check", "--contracts", "all", "--no-sync"]);
    assert!(
        c3.contains("[Matched] http http::POST::/w/pubp"),
        "P1-3 + P2-2 pubp alias or `check --contracts all` failed:\n{c3}"
    );
    let b3_ord = r3.ok(&["blast", "order file:m.py", "--no-sync"]);
    assert!(
        b3_ord.contains("1 seed(s)") && !b3_ord.contains("create_order"),
        "P2-3 `blast 'order file:m.py'` pulled in create_order:\n{b3_ord}"
    );
    let s3_defarg = r3.ok(&["simulate", "g file:n.py", "--sim", "remove", "--no-sync"]);
    assert!(
        s3_defarg.contains("breaking=true") && s3_defarg.contains("u (n.py"),
        "P2-4 default-argument call def u(x=g()) missed:\n{s3_defarg}"
    );

    // 4. P1-4 + P1-5 + P1-8: Table rename breaking, bare table/env remove isolation, and
    //    exact-case `DB_URL` env key beating case-folded Terraform `variable "db_url"`.
    let r4 = repo_of(&[
        (
            "schema.sql",
            "CREATE TABLE invoices (id INT);\nCREATE TABLE orders (id INT);\n",
        ),
        (
            "a.py",
            "def qi(db): return db.execute('SELECT id FROM invoices')\ndef qo(db): return db.execute('SELECT id FROM orders')\n",
        ),
        ("main.tf", "variable \"db_url\" {\n  type = string\n}\n"),
        (".env", "DB_URL=1\nOTHER_KEY=2\n"),
        (
            "env_use.ts",
            "export const a = () => process.env.DB_URL;\nexport const b = () => process.env.OTHER_KEY;\n",
        ),
    ]);
    let s4_ren = r4.ok(&["simulate", "table::invoices", "--sim", "rename", "--to", "bills", "--no-sync"]);
    assert!(
        s4_ren.contains("breaking=true") && s4_ren.contains("qi") && !s4_ren.contains("qo"),
        "P1-4 rename table::invoices must break qi only:\n{s4_ren}"
    );
    let s4_bare = r4.ok(&["simulate", "invoices", "--sim", "remove", "--no-sync"]);
    assert!(
        s4_bare.contains("breaking=true") && s4_bare.contains("qi") && !s4_bare.contains("qo") && !s4_bare.contains("table::orders"),
        "P1-5 bare `invoices` remove leaked sibling table `orders`:\n{s4_bare}"
    );
    let s4_env = r4.ok(&["simulate", "DB_URL", "--sim", "remove", "--no-sync"]);
    assert!(
        s4_env.contains("breaking=true") && s4_env.contains("env_use.ts") && !s4_env.contains("OTHER_KEY"),
        "P1-8 bare `DB_URL` hidden by Terraform `db_url` or leaked OTHER_KEY:\n{s4_env}"
    );

    // 5. P1-6: Inline constructor inherited method calls across files (Python, Java, 3-hop TS).
    let r5 = repo_of(&[
        ("a.py", "class Root:\n    def stop(self):\n        return 1\n"),
        ("b.py", "from a import Root\nclass Leaf(Root):\n    pass\n"),
        ("d.py", "from b import Leaf\ndef g1():\n    return Leaf().stop()\n"),
        ("Base.java", "public class Base { public int ping() { return 1; } }\n"),
        ("Sub.java", "public class Sub extends Base {}\n"),
        ("Use.java", "public class Use { int run() { return new Sub().ping(); } }\n"),
        ("t0.ts", "export class T0 { fire() { return 1; } }\n"),
        ("t1.ts", "import { T0 } from './t0';\nexport class T1 extends T0 {}\n"),
        ("t2.ts", "import { T1 } from './t1';\nexport class T2 extends T1 {}\n"),
        ("t3.ts", "import { T2 } from './t2';\nexport function go() { return new T2().fire(); }\n"),
    ]);
    let s5_py = r5.ok(&["simulate", "stop", "--sim", "remove", "--no-sync"]);
    assert!(s5_py.contains("breaking=true") && s5_py.contains("g1"), "P1-6 Python Leaf().stop():\n{s5_py}");
    let s5_java = r5.ok(&["simulate", "ping", "--sim", "remove", "--no-sync"]);
    assert!(s5_java.contains("breaking=true") && s5_java.contains("run"), "P1-6 Java new Sub().ping():\n{s5_java}");
    let s5_ts = r5.ok(&["simulate", "fire", "--sim", "remove", "--no-sync"]);
    assert!(s5_ts.contains("breaking=true") && s5_ts.contains("go"), "P1-6 TS new T2().fire():\n{s5_ts}");

    // 6. P1-7 + P2-1 + P2-6 + P2-7: HTML injection, single canonical GraphQL group (0 false orphan),
    //    strict unknown-key / invalid `inject_language` rejection, and capture list in error.
    let r6 = repo_of(&[
        (".env", "HK=1\n"),
        (
            ".panograph/frameworks/inject.toml",
            "schema_version = 1\nid = \"t\"\nname = \"t\"\nlanguages = [\"typescript\"]\n[[rules]]\nid = \"h\"\nprimitive = \"ts_query\"\nemit = \"inject\"\ninject_language = \"html\"\nquery = \"\"\"((call_expression function: (identifier) @_f arguments: (arguments (template_string) @inject.content)) (#eq? @_f \"rawHtml\"))\"\"\"\n",
        ),
        (
            ".panograph/frameworks/attr.toml",
            "schema_version = 1\nid = \"a\"\nname = \"a\"\nlanguages = [\"html\"]\n[[rules]]\nid = \"e\"\nprimitive = \"ts_query\"\nemit = \"env\"\nquery = \"\"\"(attribute_value) @env.key\"\"\"\n",
        ),
        ("h.ts", "export function h1() { return rawHtml(`<div data-env=\"HK\"></div>`); }\n"),
        ("s.graphql", "type Query { invoice: Int }\n"),
        ("g.ts", "import gql from 'graphql-tag';\nexport const Q = gql`query GetInvoice { invoice }`;\n"),
    ]);
    let c6 = r6.ok(&["check", "--contracts", "all", "--no-sync"]);
    assert!(
        c6.contains("[Matched] env env::HK"),
        "P1-7 HTML injection failed to match env::HK:\n{c6}"
    );
    assert!(
        c6.contains("[Matched] graphql graphql::Query::invoice") && !c6.contains("graphql::query.invoice"),
        "P2-1 GraphQL false orphan emitted:\n{c6}"
    );

    // P2-6: unknown top-level key, unknown rule key, and invalid `inject_language` rejected.
    fs::write(
        r6.root().join(".panograph/frameworks/bad_top.toml"),
        "schema_version = 1\nid = \"bt\"\nname = \"bt\"\ntypo_top = 1\n",
    )
    .unwrap();
    let (ec1, _, err1) = run_pano_in(&r6.root(), &["sync"]);
    assert_eq!(ec1, 1, "P2-6 unknown top-level key must fail sync");
    assert!(err1.contains("typo_top"), "P2-6 error missing key name: {err1}");
    let _ = fs::remove_file(r6.root().join(".panograph/frameworks/bad_top.toml"));

    fs::write(
        r6.root().join(".panograph/frameworks/bad_lang.toml"),
        "schema_version = 1\nid = \"bl\"\nname = \"bl\"\nlanguages = [\"typescript\"]\n[[rules]]\nid = \"r\"\nprimitive = \"ts_query\"\nemit = \"inject\"\ninject_language = \"zzz\"\nquery = \"(template_string) @inject.content\"\n",
    )
    .unwrap();
    let (ec2, _, err2) = run_pano_in(&r6.root(), &["sync"]);
    assert_eq!(ec2, 1, "P2-6 unknown inject_language must fail sync");
    assert!(err2.contains("zzz"), "P2-6 error missing bad inject_language: {err2}");
    let _ = fs::remove_file(r6.root().join(".panograph/frameworks/bad_lang.toml"));

    // P2-7: unknown capture error names optional captures (`@guard.target`).
    fs::write(
        r6.root().join(".panograph/frameworks/bad_cap.toml"),
        "schema_version = 1\nid = \"bc\"\nname = \"bc\"\nlanguages = [\"typescript\"]\n[[rules]]\nid = \"r\"\nprimitive = \"ts_query\"\nemit = \"guard\"\nquery = \"(call_expression function: (identifier) @guard.middleware arguments: (arguments (identifier) @guard.handler))\"\n",
    )
    .unwrap();
    let (ec3, _, err3) = run_pano_in(&r6.root(), &["sync"]);
    assert_eq!(ec3, 1, "P2-7 unknown capture must fail sync");
    assert!(
        err3.contains("@guard.target"),
        "P2-7 unknown capture error must list optional @guard.target: {err3}"
    );
}

#[test]
fn check_topology_communities_chokepoints_and_bridges_cli() {
    let repo = repo_of(&[
        ("package.json", r#"{"name":"cli-topo","version":"1.0.0"}"#),
        // Module A (`src/auth`): K3 clique
        (
            "src/auth/a0.ts",
            "import { a1 } from './a1';\nimport { a2 } from './a2';\nexport function a0() { return a1() + a2(); }\n",
        ),
        (
            "src/auth/a1.ts",
            "import { a2 } from './a2';\nexport function a1() { return a2() + 1; }\n",
        ),
        (
            "src/auth/a2.ts",
            "import { b0 } from '../billing/b0';\nexport function a2() { return b0() + 1; }\n",
        ),
        // Module B (`src/billing`): K3 clique linked to Module A via single bridge a2 -> b0
        (
            "src/billing/b0.ts",
            "import { b1 } from './b1';\nimport { b2 } from './b2';\nexport function b0() { return b1() + b2(); }\n",
        ),
        (
            "src/billing/b1.ts",
            "import { b2 } from './b2';\nexport function b1() { return b2() + 2; }\n",
        ),
        ("src/billing/b2.ts", "export function b2() { return 42; }\n"),
        // Isolated file (filtered by topology projections)
        ("src/unused.ts", "export const UNUSED = 1;\n"),
    ]);

    // 1. `--communities --gamma 0.5 --json`
    let comm_raw = repo.ok(&["check", "--communities", "--gamma", "0.5", "--json", "--no-sync"]);
    let comm_env: Value = serde_json::from_str(&comm_raw).expect("valid communities JSON");
    let comm = &comm_env["data"]["communities"];
    assert!((comm["gamma"].as_f64().unwrap() - 0.5).abs() < 1e-9);
    assert_eq!(comm["active_files"].as_u64(), Some(6));
    assert_eq!(comm["isolates_filtered"].as_u64(), Some(1));
    assert_eq!(comm["communities"].as_array().unwrap().len(), 2);
    assert!((comm["mojofm_vs_dirs"].as_f64().unwrap() - 100.0).abs() < 1e-6);
    assert!((comm["ari_vs_dirs"].as_f64().unwrap() - 1.0).abs() < 1e-6);

    // Text mode for `--communities`.
    let comm_txt = repo.ok(&["check", "--communities", "--gamma", "0.5", "--no-sync"]);
    assert!(comm_txt.contains("COMMUNITIES (Leiden, gamma=0.50)"), "{comm_txt}");

    // 2. `--chokepoints --json`
    let cp_raw = repo.ok(&["check", "--chokepoints", "--json", "--no-sync"]);
    let cp_env: Value = serde_json::from_str(&cp_raw).expect("valid chokepoints JSON");
    let cp = &cp_env["data"]["chokepoints"];
    assert_eq!(cp["active_files"].as_u64(), Some(6));
    assert_eq!(cp["reachable_files"].as_u64(), Some(6));
    let cps = cp["chokepoints"].as_array().unwrap();
    assert!(
        cps.iter()
            .any(|c| c["file"] == "src/billing/b0.ts" && c["dominated_count"] == 3),
        "expected src/billing/b0.ts chokepoint: {cps:?}"
    );

    // 3. `--bridges --json`
    let br_raw = repo.ok(&["check", "--bridges", "--json", "--no-sync"]);
    let br_env: Value = serde_json::from_str(&br_raw).expect("valid bridges JSON");
    let br = &br_env["data"]["bridges"];
    assert_eq!(br["active_files"].as_u64(), Some(6));
    assert_eq!(br["isolates_filtered"].as_u64(), Some(1));
    let bridges = br["bridges"].as_array().unwrap();
    assert_eq!(bridges, &vec![json!(["src/auth/a2.ts", "src/billing/b0.ts"])]);
    let aps = br["articulation_points"].as_array().unwrap();
    let ap_files: Vec<&str> = aps.iter().map(|a| a["file"].as_str().unwrap()).collect();
    assert!(ap_files.contains(&"src/auth/a2.ts"));
    assert!(ap_files.contains(&"src/billing/b0.ts"));

    // 4. Invalid `--gamma` values exit with code 2 and clear diagnostic message.
    for bad in ["-0.5", "0.01", "2.5", "NaN", "inf"] {
        let out = repo.pano(&["check", "--communities", "--gamma", bad, "--no-sync"]);
        let code = out.status.code().unwrap_or(-1);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            code, 2,
            "expected exit code 2 for --gamma {bad}, got {code}; stderr:\n{err}"
        );
        assert!(
            err.contains("gamma") || err.contains("0.05..=2.0"),
            "expected clear gamma error for {bad}, got:\n{err}"
        );
    }
}
