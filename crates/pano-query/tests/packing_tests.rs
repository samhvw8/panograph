//! What one `find` answer prints of each body: `@seen` honesty across edits and budgets, recovery
//! commands on every shortened body, whole-body slots, and `(drift)` on explicit flows.
//!
//! Every test indexes a real temporary repository and reads the packed text a caller gets.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use pano_core::{CliOverrides, EffectiveConfig, EnvOverrides, UserConfig};
use pano_query::{
    FindOptions, KnapsackOptions, KnapsackOutput, QueryEngine, SeenSession, WireFormat,
    knapsack::ReadHint, pack_find_result,
};
use pano_resolve::{IndexOptions, index_project};
use tempfile::TempDir;

fn index_repo(files: &[(&str, String)]) -> (TempDir, PathBuf) {
    let tmp = TempDir::new().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    for (rel, content) in files {
        let full = root.join(rel);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, content).unwrap();
    }
    let cfg = EffectiveConfig::resolve(
        &UserConfig::default(),
        None,
        &EnvOverrides::default(),
        &CliOverrides::default(),
    )
    .unwrap();
    index_project(&root, &cfg, &IndexOptions::default()).unwrap();
    (tmp, root)
}

fn ask(
    root: &Path,
    query: &str,
    opts: &KnapsackOptions,
    seen: Option<&mut SeenSession>,
) -> KnapsackOutput {
    let engine = QueryEngine::open(root).unwrap();
    let found = engine.find(query, &FindOptions::default()).unwrap();
    pack_find_result(&engine, &found, opts, seen)
}

fn budget(max_chars: usize) -> KnapsackOptions {
    KnapsackOptions {
        max_chars,
        ..KnapsackOptions::default()
    }
}

/// A TypeScript function `name` of `body_lines + 2` lines, each body line unique.
fn long_function(name: &str, body_lines: usize) -> String {
    let mut src = format!("export function {name}(input: number) {{\n");
    for i in 0..body_lines {
        writeln!(src, "  input += step(input, \"{name}-{i}\");").unwrap();
    }
    src.push_str("}\n");
    src
}

const FEE_FILE: &str = "export function computeFee(total: number) {\n  const fee = 1;\n  return total * fee;\n}\n";

// ============================================================================
// `@seen`
// ============================================================================

#[test]
fn edited_body_is_printed_again_at_the_same_epoch() {
    let (_tmp, root) = index_repo(&[("src/fee.ts", FEE_FILE.to_string())]);
    let mut sess = SeenSession::new(QueryEngine::open(&root).unwrap().snapshot_epoch());

    let first = ask(&root, "computeFee", &budget(22_000), Some(&mut sess));
    assert!(first.text.contains("const fee = 1;"), "{}", first.text);

    fs::write(root.join("src/fee.ts"), FEE_FILE.replace("fee = 1", "fee = 2")).unwrap();
    let second = ask(&root, "computeFee", &budget(22_000), Some(&mut sess));
    assert!(second.text.contains("const fee = 2;"), "{}", second.text);
    assert!(!second.text.contains("@seen"), "{}", second.text);

    let third = ask(&root, "computeFee", &budget(22_000), Some(&mut sess));
    assert!(third.text.contains("@seen"), "{}", third.text);
    assert!(!third.text.contains("const fee"), "{}", third.text);
}

#[test]
fn seen_line_tells_how_to_get_the_body_and_prints_the_epoch_of_the_caller() {
    let (_tmp, root) = index_repo(&[("src/fee.ts", FEE_FILE.to_string())]);
    let epoch = QueryEngine::open(&root).unwrap().snapshot_epoch();
    let mut sess = SeenSession::new(epoch);
    ask(&root, "computeFee", &budget(22_000), Some(&mut sess));

    let own = ask(&root, "computeFee", &budget(22_000), Some(&mut sess)).text;
    let hint = |token: &str| format!("[epoch {token} @seen — omit epoch for full body]");
    assert!(own.contains(&hint(&epoch.to_string())), "{own}");
    sess.display_epoch = Some("agent-a".to_string());
    let shown = ask(&root, "computeFee", &budget(22_000), Some(&mut sess)).text;
    assert!(shown.contains(&hint("agent-a")), "{shown}");
}

#[test]
fn shortened_body_is_not_seen_until_every_line_was_printed() {
    let (_tmp, root) = index_repo(&[("src/settle.ts", long_function("settleInvoice", 100))]);
    let mut sess = SeenSession::new(QueryEngine::open(&root).unwrap().snapshot_epoch());

    let tight = ask(&root, "settleInvoice", &budget(1_500), Some(&mut sess));
    assert!(tight.text.contains("settleInvoice-0\""), "{}", tight.text);
    assert!(!tight.text.contains("settleInvoice-99\""), "{}", tight.text);

    let full = ask(&root, "settleInvoice", &budget(22_000), Some(&mut sess));
    assert!(!full.text.contains("@seen"), "{}", full.text);
    for i in 0..100 {
        assert!(full.text.contains(&format!("settleInvoice-{i}\"")), "line {i}: {}", full.text);
    }

    for max_chars in [22_000, 1_500] {
        let again = ask(&root, "settleInvoice", &budget(max_chars), Some(&mut sess));
        assert!(again.text.contains("@seen"), "{}", again.text);
    }
}

// ============================================================================
// Recovery commands
// ============================================================================

/// One body of the `SRC:` section: header line, printed source lines, and the line ranges that
/// its recovery commands read.
struct PrintedBody {
    header: String,
    span: (u32, u32),
    shown: Vec<(u32, String)>,
    omitted: Vec<(u32, u32)>,
}

/// Parse tree-format output. `hint` names the command form that each omission must carry.
fn printed_bodies(text: &str, hint: ReadHint) -> Vec<PrintedBody> {
    let mut bodies: Vec<PrintedBody> = Vec::new();
    let src = text.split_once("\nSRC:\n").map_or("", |(_, rest)| rest);
    for line in src.lines().take_while(|l| l.starts_with("  ")) {
        let row = &line[2..];
        if let Some((num, code)) = row.split_once('\t')
            && let Ok(ln) = num.parse::<u32>()
        {
            bodies.last_mut().unwrap().shown.push((ln, code.to_string()));
        } else if let Some(rest) = row.strip_prefix("... [L") {
            let (range, how) = rest.split_once(" — ").expect("omission without a command");
            let mut nums = range
                .split(|c: char| !c.is_ascii_digit())
                .filter_map(|n| n.parse::<u32>().ok());
            let (lo, hi) = (nums.next().unwrap(), nums.next().unwrap());
            let expected = match hint {
                ReadHint::Cli => format!("--lines {lo}..{hi}]"),
                ReadHint::Mcp => {
                    format!("mode=\"read\", offset={lo}, limit={})]", (hi - lo + 1).min(500))
                }
            };
            assert!(how.ends_with(&expected), "{line}\nmust read L{lo}-L{hi}");
            bodies.last_mut().unwrap().omitted.push((lo, hi));
        } else if row.ends_with(", full):") || row.ends_with(", sliced):") {
            let loc = row.split(' ').next().unwrap();
            let (lo, hi) = loc.rsplit_once(':').unwrap().1.split_once('-').unwrap();
            bodies.push(PrintedBody {
                header: row.to_string(),
                span: (lo.parse().unwrap(), hi.parse().unwrap()),
                shown: Vec::new(),
                omitted: Vec::new(),
            });
        }
    }
    bodies
}

/// Every line of a body is either printed or readable with a printed command, exactly once.
fn assert_no_silent_loss(text: &str, hint: ReadHint) -> usize {
    let mut shortened = 0;
    for body in printed_bodies(text, hint) {
        let mut covered: Vec<u32> = body.shown.iter().map(|(ln, _)| *ln).collect();
        for (lo, hi) in &body.omitted {
            covered.extend(*lo..=*hi);
        }
        covered.sort_unstable();
        let expected: Vec<u32> = (body.span.0..=body.span.1).collect();
        assert_eq!(covered, expected, "{} loses or repeats lines in:\n{text}", body.header);
        assert_eq!(
            body.header.ends_with(", sliced):"),
            !body.omitted.is_empty(),
            "{} mislabels its body in:\n{text}",
            body.header
        );
        shortened += usize::from(!body.omitted.is_empty());
    }
    shortened
}

#[test]
fn clamped_body_names_the_command_that_reads_the_rest() {
    let (_tmp, root) = index_repo(&[("src/settle.ts", long_function("settleInvoice", 100))]);
    let cli = ask(&root, "settleInvoice", &budget(3_000), None).text;
    assert!(cli.contains("truncated to fit budget — pano find src/settle.ts --lines "), "{cli}");
    assert_eq!(assert_no_silent_loss(&cli, ReadHint::Cli), 1);

    let mcp_opts = KnapsackOptions {
        read_hint: ReadHint::Mcp,
        ..budget(3_000)
    };
    let mcp = ask(&root, "settleInvoice", &mcp_opts, None).text;
    assert!(
        mcp.contains("truncated to fit budget — pano_query(query=\"src/settle.ts\", mode=\"read\", offset="),
        "{mcp}"
    );
    assert_eq!(assert_no_silent_loss(&mcp, ReadHint::Mcp), 1);
}

#[test]
fn clamped_raw_body_closes_its_fence() {
    let (_tmp, root) = index_repo(&[("src/settle.ts", long_function("settleInvoice", 100))]);
    let opts = KnapsackOptions {
        format: WireFormat::Raw,
        ..budget(3_000)
    };
    let raw = ask(&root, "settleInvoice", &opts, None).text;
    assert!(raw.contains("truncated to fit budget — pano find"), "{raw}");
    assert_eq!(raw.matches("```").count() % 2, 0, "{raw}");
}

/// Small deterministic generator (xorshift), so a failure reproduces.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

/// Random budgets, queries, edits and sessions keep three promises: the answer fits, no body
/// loses lines without a command, and `@seen` appears only for text the session received.
#[test]
fn random_sessions_never_lose_lines_or_claim_unsent_text() {
    let sizes = [3usize, 20, 90, 119, 150, 215, 400];
    let names: Vec<String> = sizes.iter().map(|n| format!("settleBatch{n}")).collect();
    let mut files: Vec<(&str, String)> = Vec::new();
    let paths: Vec<String> = sizes.iter().map(|n| format!("src/batch{n}.ts")).collect();
    for ((path, name), size) in paths.iter().zip(&names).zip(sizes) {
        files.push((path, long_function(name, size)));
    }
    files.push((
        "src/ledger.ts",
        "export class SettleLedger {\n  open() {\n    return 1;\n  }\n  close() {\n    return 2;\n  }\n}\n".to_string(),
    ));
    let (_tmp, root) = index_repo(&files);
    let queries = [
        "settleBatch400",
        "settleBatch215 settleBatch150",
        "settleBatch90 settleBatch119 settleBatch3 settleBatch20",
        "SettleLedger open close settleBatch150 settleBatch215 settleBatch400",
    ];

    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let (mut shortened, mut deduped) = (0usize, 0usize);
    for _ in 0..12 {
        let mut sess = SeenSession::new(QueryEngine::open(&root).unwrap().snapshot_epoch());
        // Current text of each line that this session received, by file line span and line number.
        let mut received: BTreeMap<String, BTreeSet<(u32, String)>> = BTreeMap::new();
        for _ in 0..12 {
            if rng.below(3) == 0 {
                let path = root.join(&paths[rng.below(paths.len())]);
                let edited = fs::read_to_string(&path).unwrap().replacen("input +=", "input  +=", 1);
                fs::write(&path, edited).unwrap();
            }
            let opts = KnapsackOptions {
                compress_seen: rng.below(4) != 0,
                read_hint: if rng.below(2) == 0 { ReadHint::Cli } else { ReadHint::Mcp },
                ..budget(600 + rng.below(24_000))
            };
            let out = ask(&root, queries[rng.below(queries.len())], &opts, Some(&mut sess));
            assert!(out.text.len() <= opts.max_chars, "{} > {}", out.text.len(), opts.max_chars);
            shortened += assert_no_silent_loss(&out.text, opts.read_hint);

            for body in printed_bodies(&out.text, opts.read_hint) {
                let name = body.header.split(['(', ',']).nth(1).unwrap().to_string();
                received.entry(name).or_default().extend(body.shown);
            }
            for line in out.text.lines().filter(|l| l.contains(" @seen ")) {
                deduped += 1;
                let name = line.split_whitespace().nth(2).unwrap();
                let Some(i) = names.iter().position(|n| n == name) else {
                    continue;
                };
                // The first line is in every plan, so it must have arrived in its current form.
                let now = fs::read_to_string(root.join(&paths[i])).unwrap();
                let first_body_line = now.lines().nth(1).unwrap().to_string();
                assert!(
                    received.get(name).is_some_and(|got| got.contains(&(2, first_body_line))),
                    "{name} is @seen but its current text was never sent"
                );
            }
        }
    }
    assert!(shortened > 20, "the generator must reach shortened bodies, got {shortened}");
    assert!(deduped > 20, "the generator must reach @seen, got {deduped}");
}

// ============================================================================
// Whole-body slots and compound names
// ============================================================================

/// A `NotificationBell` component of about 140 lines next to one-word names that the same query
/// also matches, and a small `BellPort` whose method the query spells out. Many `bell` and
/// `notification` constants make those two words common, so the one-word names look rarer.
fn bell_repo() -> (TempDir, PathBuf) {
    let mut bell = String::from(
        "import { Row } from \"../views/row\";\nimport { DotArt } from \"../art/dot\";\n\nexport function NotificationBell() {\n  const all = feed();\n",
    );
    for i in 0..125 {
        writeln!(bell, "  const step{i} = all.filter((n) => n.id !== {i});").unwrap();
    }
    bell.push_str("  return (\n    <div>\n      <Row item={step1} />\n      <DotArt />\n      <button>Mark all as read</button>\n    </div>\n  );\n}\n");
    let mut tones = String::new();
    for i in 0..20 {
        writeln!(tones, "export const bellTone{i} = {i};").unwrap();
        writeln!(tones, "export const notificationTone{i} = {i};").unwrap();
    }
    index_repo(&[
        ("web/shell/topbar.tsx", bell),
        ("web/sound/tones.ts", tones),
        (
            "web/bell/domain/bell.ts",
            "export type BellPort = {\n  feed(): Promise<number>;\n  markRead(through: string): Promise<number>;\n};\n".to_string(),
        ),
        (
            "web/updates/domain/updates.ts",
            "export type Update = { id: string };\n".to_string(),
        ),
        (
            "web/views/row.tsx",
            "export function Row({ item }: { item: unknown }) {\n  return <li>{String(item)}</li>;\n}\n".to_string(),
        ),
        (
            "web/art/dot.tsx",
            "export function DotArt() {\n  return <i />;\n}\n".to_string(),
        ),
        ("web/live/live-page.tsx", long_function("LivePage", 70)),
        ("web/pages/page.tsx", long_function("Page", 60)),
    ])
}

const BELL_QUERY: &str = "~test: & (notification bell component Unread All views Mark all as read row opens its page live update)";

#[test]
fn small_matches_do_not_use_up_the_whole_body_slots() {
    let (_tmp, root) = index_repo(&[
        ("src/a.ts", long_function("openLedger", 1)),
        ("src/b.ts", long_function("closeLedger", 1)),
        ("src/c.ts", long_function("settleLedger", 140)),
    ]);
    let out = ask(&root, "openLedger closeLedger settleLedger", &budget(22_000), None).text;
    assert!(out.contains("(settleLedger, full):"), "{out}");
    assert!(out.contains("settleLedger-70\""), "{out}");
}

#[test]
fn child_of_a_printed_body_is_not_printed_twice() {
    let (_tmp, root) = bell_repo();
    let mut sess = SeenSession::new(QueryEngine::open(&root).unwrap().snapshot_epoch());
    let out = ask(&root, "BellPort markRead", &budget(22_000), Some(&mut sess)).text;
    assert!(
        out.lines()
            .any(|l| l.starts_with("  Also matched in the bodies above:") && l.contains("BellPort::feed:2")),
        "{out}"
    );
    assert_eq!(out.matches("\t  feed(): Promise<number>;").count(), 1, "{out}");
    // It arrived inside its parent, so the next turn does not print it on its own.
    let again = ask(&root, "BellPort markRead", &budget(22_000), Some(&mut sess)).text;
    assert!(again.contains("BellPort::feed [epoch"), "{again}");
    assert!(!again.contains("feed(): Promise<number>;"), "{again}");
}

#[test]
fn bell_component_is_printed_whole() {
    let (_tmp, root) = bell_repo();
    let out = ask(&root, BELL_QUERY, &budget(22_000), None).text;
    assert!(out.contains("(NotificationBell, full):"), "{out}");
    assert!(out.contains("<button>Mark all as read</button>"), "{out}");
}

#[test]
fn compound_name_outranks_one_word_names() {
    let (_tmp, root) = bell_repo();
    let engine = QueryEngine::open(&root).unwrap();
    let rank = |query: &str, name: &str| {
        let found = engine.find(query, &FindOptions::default()).unwrap();
        let names: Vec<String> = found.matches.iter().map(|m| m.detail.name.clone()).collect();
        names
            .iter()
            .position(|n| n == name)
            .unwrap_or_else(|| panic!("{name} is not in {names:?}"))
    };
    let bell = rank(BELL_QUERY, "NotificationBell");
    for generic in ["Update", "Row", "Page"] {
        assert!(bell < rank(BELL_QUERY, generic), "{generic} ranks above NotificationBell");
    }
    // A query for the one-word symbol still puts it first.
    for single in ["Update", "Row", "LivePage"] {
        assert_eq!(rank(single, single), 0, "{single}");
    }
}

// ============================================================================
// Method drift on explicit flows
// ============================================================================

/// Names of the ranked matches of `query`, best first.
fn ranked_names(root: &Path, query: &str) -> Vec<String> {
    let engine = QueryEngine::open(root).unwrap();
    let found = engine.find(query, &FindOptions::default()).unwrap();
    found.matches.iter().map(|m| m.detail.name.clone()).collect()
}

fn assert_ranked_before(names: &[String], first: &str, second: &str) {
    let at = |name: &str| {
        names
            .iter()
            .position(|n| n == name)
            .unwrap_or_else(|| panic!("{name} is missing in {names:?}"))
    };
    assert!(at(first) < at(second), "{second} ranks above {first}: {names:?}");
}

#[test]
fn one_phrase_takes_one_leading_slot() {
    // `MCPServer` spells out "mcp server" in full. `RemoveMCPServer` repeats that phrase, so it
    // must not push back the best match for the remaining word "start".
    let (_tmp, root) = index_repo(&[
        (
            "internal/mcp/server.go",
            "package mcp\n\ntype Server struct{ inner int }\n\nfunc (s *Server) MCPServer() int { return s.inner }\n".to_string(),
        ),
        (
            "internal/agents/mcp.go",
            "package agents\n\nfunc RemoveMCPServer(name string) bool { return name != \"\" }\n".to_string(),
        ),
        (
            "cmd/app/mcp.go",
            "package main\n\ntype embeddedMCPStart struct{ port int }\n".to_string(),
        ),
    ]);
    let names = ranked_names(&root, "MCP server start");
    assert_eq!(names[0], "MCPServer", "{names:?}");
    assert_ranked_before(&names, "embeddedMCPStart", "RemoveMCPServer");
}

#[test]
fn phrase_bonus_does_not_reach_the_neighbours_of_the_named_symbol() {
    // The query names `emitSavingsDashboard`, not the `Totals` that it takes. `Event` matches by its
    // path, which is direct evidence.
    let (_tmp, root) = index_repo(&[
        (
            "cmd/app/savings.go",
            "package main\n\nfunc emitSavingsDashboard(t *Totals) int {\n\treturn t.TokensSaved + loadTokensSaved()\n}\n".to_string(),
        ),
        (
            "cmd/app/store.go",
            "package main\n\ntype Totals struct{ TokensSaved int }\n\nfunc loadTokensSaved() int { return 1 }\n".to_string(),
        ),
        (
            "internal/savings/events.go",
            "package savings\n\nfunc BuildDashboard(days int) int { return days }\n".to_string(),
        ),
        (
            "internal/savings/event.go",
            "package savings\n\ntype Event struct{ Day int }\n\nfunc parseEvent(line string) Event { return Event{} }\n".to_string(),
        ),
        (
            "internal/tui/render.go",
            "package tui\n\nfunc renderFrame(width int) int { return width }\n\nfunc dashboardWidth() int { return 80 }\n".to_string(),
        ),
    ]);
    let names = ranked_names(&root, "savings dashboard rendering");
    assert_eq!(names[0], "emitSavingsDashboard", "{names:?}");
    assert_ranked_before(&names, "Event", "Totals");
}

#[test]
fn explicit_flow_marks_a_drifted_contract_hop() {
    let (_tmp, root) = index_repo(&[
        (
            "web/orders.ts",
            "export async function viaPut(order: unknown) {\n  return fetch(\"/api/orders\", { method: \"PUT\", body: JSON.stringify(order) });\n}\n\nexport async function viaPost(order: unknown) {\n  return fetch(\"/api/orders\", { method: \"POST\", body: JSON.stringify(order) });\n}\n".to_string(),
        ),
        (
            "api/orders.py",
            "from fastapi import APIRouter\n\nrouter = APIRouter()\n\n\n@router.post(\"/api/orders\")\ndef create_order(order: dict):\n    return {\"ok\": True}\n".to_string(),
        ),
    ]);
    let drift_hop = "-[cross-tier HTTP PUT /api/orders (drift)]-> create_order";
    for query in ["viaPut", "viaPut ~> create_order", "~test: & (viaPut ~> create_order)"] {
        let out = ask(&root, query, &budget(22_000), None).text;
        assert!(out.contains(drift_hop), "`{query}` hides the drift:\n{out}");
    }
    let matched = ask(&root, "viaPost ~> create_order", &budget(22_000), None).text;
    assert!(matched.contains("-[cross-tier HTTP POST /api/orders]-> create_order"), "{matched}");
}

// ============================================================================
// Which ranks print their source
// ============================================================================

/// `count` ledger functions in one file. Only the last one says "refund".
fn ledger_repo(count: usize) -> (TempDir, PathBuf) {
    let mut src = String::new();
    for i in 0..count {
        src.push_str(&long_function(&format!("ledgerEntry{i}"), 20));
    }
    src.push_str("export function ledgerExit(input: number) {\n  return refund(input);\n}\n");
    src.push_str("export function unrelatedHelper(input: number) {\n  return input;\n}\n");
    index_repo(&[("src/ledger.ts", src)])
}

fn body_names(out: &str) -> Vec<&str> {
    out.lines()
        .filter_map(|l| l.strip_suffix(", full):")?.rsplit_once('(').map(|(_, name)| name))
        .collect()
}

#[test]
fn ranked_matches_print_bodies_while_budget_has_room() {
    let (_tmp, root) = ledger_repo(10);
    let packed = ask(&root, "how does the ledger entry refund work", &budget(22_000), None);
    let out = &packed.text;
    let bodies = body_names(out);
    assert!(bodies.contains(&"ledgerExit"), "the body that says refund: {out}");
    assert!(bodies.len() >= 10, "expected lossless bodies under budget, got {bodies:?}\n{out}");
    for i in 0..10 {
        assert!(out.contains(&format!("ledgerEntry{i}")), "ledgerEntry{i} is gone: {out}");
    }
}

#[test]
fn printed_bodies_up_to_the_slice_threshold_stay_whole() {
    let (_tmp, root) = index_repo(&[
        ("src/a.ts", long_function("alphaLedger", 110)),
        ("src/b.ts", long_function("betaLedger", 110)),
        ("src/c.ts", long_function("gammaLedger", 60)),
    ]);
    let out = ask(&root, "alphaLedger betaLedger gammaLedger", &budget(40_000), None).text;
    assert!(!out.contains("omitted"), "{out}");
    assert_eq!(body_names(&out).len(), 3, "{out}");
}

#[test]
fn single_symbol_query_preserves_file_siblings_in_outline() {
    let (_tmp, root) = ledger_repo(4);
    let focused = ask(&root, "~test: & ledgerExit", &budget(22_000), None).text;
    assert!(focused.contains("ledgerExit"), "{focused}");
    assert!(focused.contains("unrelatedHelper"), "siblings stay visible in OUTLINE:\n{focused}");
    let broad = ask(&root, "how does the ledger exit work", &budget(22_000), None).text;
    assert!(broad.contains("unrelatedHelper"), "a broad query sketches the file: {broad}");
}

#[test]
fn tight_budget_lists_overflow_symbols_losslessly_in_more() {
    let (_tmp, root) = ledger_repo(80);
    let small = ask(&root, "how does the ledger entry refund work", &budget(2_500), None).text;
    assert!(small.len() <= 2_500, "{}", small.len());
    assert!(small.contains("MORE:"), "{small}");
}

#[test]
fn a_file_that_the_query_names_prints_a_body() {
    let mut files: Vec<(String, String)> = (0..8)
        .map(|i| (format!("src/part{i}.ts"), long_function(&format!("retryBudget{i}"), 30)))
        .collect();
    files.push(("src/limits.ts".into(), long_function("retryBudgetLimit", 30)));
    let files: Vec<(&str, String)> = files.iter().map(|(p, s)| (p.as_str(), s.clone())).collect();
    let (_tmp, root) = index_repo(&files);
    let out = ask(&root, "retry budget src/limits.ts", &budget(22_000), None).text;
    assert!(body_names(&out).contains(&"retryBudgetLimit"), "{out}");
}

/// A Go client whose transport sits behind a function field. The method that uses it matches the
/// question with its body only, below many functions that match by name.
fn client_repo() -> (TempDir, PathBuf) {
    let mut src = String::from(
        "package feed\n\n// FeedClient delivers prompts to the remote feed.\ntype FeedClient struct {\n\tsend func(req []byte) ([]byte, error)\n\tname string\n}\n",
    );
    src.push_str("\nfunc (c *FeedClient) Push(text string) error {\n");
    for i in 0..20 {
        writeln!(src, "\tstep{i} := len(text) + {i}\n\t_ = step{i}").unwrap();
    }
    src.push_str("\t// remote prompts\n\t_, err := c.send([]byte(`{\"envelope\":\"2.0\"}`))\n\treturn err\n}\n");
    src.push_str("\nfunc (c *FeedClient) Ping() error {\n\t_, err := c.send(nil)\n\treturn err\n}\n");
    src.push_str("\nfunc (c *FeedClient) Close(force bool) error {\n\treturn nil\n}\n");
    let mut files = vec![("feed/client.go".to_string(), src)];
    for i in 0..30 {
        files.push((
            format!("jobs/job{i}.go"),
            format!("package jobs\n\n// DeliverPrompts{i} delivers prompts to the remote feed.\nfunc DeliverPrompts{i}(remote string) string {{\n\treturn remote + \"{i}\"\n}}\n"),
        ));
    }
    let files: Vec<(&str, String)> = files.iter().map(|(p, s)| (p.as_str(), s.clone())).collect();
    index_repo(&files)
}

const CLIENT_QUESTION: &str = "how does the FeedClient struct deliver prompts to the remote feed";

#[test]
fn a_type_brings_the_method_that_calls_through_its_function_field() {
    let (_tmp, root) = client_repo();
    let out = ask(&root, CLIENT_QUESTION, &budget(22_000), None).text;
    assert!(out.contains("{\"envelope\":\"2.0\"}"), "{out}");
    // Querying the type name directly prints all matched type/method bodies while budget has room,
    // without duplicating already-emitted lines in the enclosing file body.
    let out = ask(&root, "FeedClient", &budget(22_000), None).text;
    assert_eq!(out.matches("{\"envelope\":\"2.0\"}").count(), 1, "{out}");
}

#[test]
fn methods_of_a_matched_type_keep_their_signatures() {
    let (_tmp, root) = client_repo();
    let out = ask(&root, CLIENT_QUESTION, &budget(22_000), None).text;
    assert!(out.contains("Close(force bool)"), "{out}");
}

#[test]
fn an_exact_name_answers_from_the_lexicon_without_symbols_that_only_mention_it() {
    let (_tmp, root) = index_repo(&[
        ("src/ledger.ts", "export class LedgerStore {\n  add() {}\n}\n".into()),
        ("src/report.ts", "/** Prints what LedgerStore holds. */\nexport function printReport() {}\n".into()),
        ("src/probe.test.ts", "export class LedgerProbe {}\n".into()),
        ("src/checks.ts", "/** Same rules as LedgerProbe. */\nexport function runChecks() {}\n".into()),
    ]);
    assert_eq!(ranked_names(&root, "LedgerStore")[0], "LedgerStore");
    assert!(!ranked_names(&root, "LedgerStore").contains(&"printReport".to_string()));
    // The only exact match is a test, which the answer leaves out. The mention still counts.
    assert!(ranked_names(&root, "LedgerProbe").contains(&"runChecks".to_string()));
    // Two words are a question, not a name.
    assert!(ranked_names(&root, "LedgerStore holds").contains(&"printReport".to_string()));
}

#[test]
fn one_engine_reads_an_edited_file_again() {
    let (_tmp, root) = index_repo(&[("src/fee.ts", FEE_FILE.to_string())]);
    let engine = QueryEngine::open(&root).unwrap();
    let line = |n: u32| engine.read_source_lines("src/fee.ts", n, n).unwrap();
    assert_eq!(line(2), [(2, "  const fee = 1;".to_string())]);
    fs::write(root.join("src/fee.ts"), "// moved\r\nlet fee = 2;").unwrap();
    assert_eq!(line(1), [(1, "// moved".to_string())]);
    assert_eq!(engine.read_source_lines("src/fee.ts", 2, 9).unwrap(), [(2, "let fee = 2;".to_string())]);
    assert!(line(3).is_empty());
    fs::remove_file(root.join("src/fee.ts")).unwrap();
    assert!(engine.read_source_lines("src/fee.ts", 1, 1).is_none());
}
