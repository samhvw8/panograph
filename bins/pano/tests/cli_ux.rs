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
        sim["drifted_contracts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| {
                let name = table.trim_start_matches("table::");
                assert_eq!(d["key"], format!("{name}.total_cents"));
                format!("{}:{}", d["consumer_file"].as_str().unwrap(), d["consumer_line"])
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
        assert!(shown.contains(site), "{shown}");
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
    for (args, shown) in [(vec![], 15), (vec!["--limit", "4"], 4), (vec!["--limit", "0"], total)] {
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
    // The file serves every route in it.
    assert_eq!(consumers("file:server/orders.js").len(), 3);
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
    assert_eq!(names(&sim["broken_callers"]), ["insertOrder", "loadStatuses"]);
    // `SELECT *` reads the column without naming it: a warning, not a broken caller.
    let using = ["dumpOrders", "insertOrder", "loadStatuses"];
    assert_eq!(names(&sim["resolved_targets"]), using);
    assert_eq!(names(&v["data"]["blast"]["seeds"]), using);
    assert_eq!(sim["drifted_contracts"].as_array().unwrap().len(), 3);
    let shown = repo.ok(&["simulate", "orders", "--sim", "drop_column", "--to", "status"]);
    assert!(!shown.contains("seed: loadOrders"), "{shown}");
    assert!(!shown.contains("server/db.js:3)"), "{shown}");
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
fn blast_tests_json_counts_callers_and_lists_tests() {
    let repo = Repo::new();
    let raw = repo.ok(&["blast", "save_order", "--tests", "--json"]);
    assert_eq!(raw.trim_end().lines().count(), 1, "JSON is compact: {raw}");
    let tests = repo.json(&["blast", "save_order", "--tests"]);
    let full = repo.json(&["blast", "save_order"]);
    let (picked, all) = (&tests["data"]["blast"], &full["data"]["blast"]);
    for (count, list) in [
        ("seed_count", "seeds"),
        ("direct_caller_count", "direct_callers"),
        ("transitive_caller_count", "transitive_callers"),
        ("callee_count", "callees"),
        ("contract_consumer_count", "contract_consumers"),
    ] {
        assert_eq!(picked[count], all[list].as_array().unwrap().len(), "{count}");
    }
    assert!(picked["direct_callers"].is_null() && all["direct_callers"].is_array());
    let names = |rows: &Value| -> Vec<String> {
        rows.as_array().unwrap().iter().map(|t| t["test_name"].as_str().unwrap().into()).collect()
    };
    assert_eq!(names(&picked["affected_tests"]), names(&tests["data"]["tia"]["affected_tests"]));
    // A row repeats nothing: no zero hit count, and no path when the file names the test.
    for row in tests["data"]["tia"]["affected_tests"].as_array().unwrap() {
        assert!(row["hit_count"].is_null() && row["evidence"] == "static", "{row}");
        assert_ne!(row["file_path"], row["test_name"], "{row}");
    }
    // A simulation needs the callers that it breaks.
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
    assert!(!drawn.contains("opacity=\"0.18\""), "a card on the path is dimmed");
    assert!(!drawn.contains("opacity=\"0.08\""), "an edge on the path is dimmed");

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
        assert!(repo.ok(args).contains(hint), "{args:?}: {}", repo.ok(args));
    }
    assert!(!repo.ok(&["blast", "zzqqxxyy"]).contains("did you mean"));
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
    assert!(text(&out).contains("run `pano index`"), "{}", text(&out));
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
