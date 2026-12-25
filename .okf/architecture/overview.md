---
type: Architecture
title: Panograph Architecture Overview
description: Layered 11-crate Rust workspace, zero-tokio CLI boundary, D1 hybrid storage engine, and unified local/MCP/remote surfaces.
tags: [architecture, workspace, d1-storage, zero-tokio, mcp]
keywords: [receiver gate, package links, module variable, value_reads, overlay.state, worktree, gitignore, conversation token, viz, crates, dag, pano-core, pano-storage, pano-workspace, pano-query, pano-mcp, mmap, rkyv, sqlite, roaring, fst, seen, epoch, ranking, blast, drop_column, dead code, orphans]
covers: ["Cargo.toml", "deny.toml", "crates/**", "bins/**", ".github/workflows/release.yml"]
status: stable
generated: { by: process:panograph-v3.6, at: "2026-12-25T12:52:00+07:00" }
---

# Overview

Panograph replaces a Node.js/TypeScript runtime, standing daemon, and browser-based viewer with a single static Rust binary (`panograph` package, `pano` executable). Every design choice optimizes for post-ship **infra**, **operational**, and **maintenance** cost rather than build effort.

Framework support is described in [Framework Packs and Dynamic Dispatch](framework-packs.md).

Related decisions:
- [D1 Storage and Daemon Policy](../decisions/2026-12-23-d1-storage-and-daemon-policy.md)
- [CLI, MCP, Ignore, Version-Lock, and Portable Snapshots](../decisions/2026-12-23-cli-mcp-ignore-and-version-lock.md)

# Workspace Dependency DAG

The Cargo workspace contains 11 library crates plus the thin binary package `bins/pano`:

| Layer | Crate | Path | Responsibility |
|---|---|---|---|
| 0 | `pano-core` | `crates/pano-core` | Pure domain types (`NodeId(u32)`, `FileId(u32)`, `PkgId(u16)`, `VersionEnvelope`, selector AST, errors). Zero I/O, zero async. |
| 1 | `pano-grammars` | `crates/pano-grammars` | Tree-sitter grammars, patched scanners, `require_signed_char()` build guard. |
| 1 | `pano-storage` | `crates/pano-storage` | D1 hybrid store: bundled SQLite (`panograph.db`), immutable `mmap` `graph.cg`, `delta.cg`, worktree `overlay.{db,cg}`, `0444`/`0555` RO fallback, `v18` `.codegraph/` RO adapter, migrations, portable `.tar.zst` snapshots. |
| 1 | `pano-workspace` | `crates/pano-workspace` | Monorepo manifest discovery, 5-layer BurntSushi `ignore` walker, `blake3` `ignore_fingerprint`, `--why-ignored` provenance, `gix` plumbing. |
| 2 | `pano-extract` | `crates/pano-extract` | Single-pass AST walkers and document extractors emitting `FileFacts` and high-signal literals. Runs the `ts_query` rules of all packs in the same pass. |
| 2 | `pano-contracts` | `crates/pano-contracts` | 7 declarative rule primitives (the 7th is `ts_query`), 34 built-in framework packs, the `.panograph/frameworks/*.toml` loader, and stateful escape hatches. |
| 3 | `pano-resolve` | `crates/pano-resolve` | 5-pass typed resolver, Roaring package gating, Salsa interface-hash early cutoff, DBSP incremental synthesis, 7 dynamic-dispatch synthesizers. |
| 4 | `pano-query` | `crates/pano-query` | Selector algebra parser, `mmap` CSR traversal, branch guards, Body-First 4-tier knapsack, FTS5+FST hybrid, dead-code, virtual `simulate`, output formatters. |
| 5 | `pano-viz` | `crates/pano-viz` | Pure-Rust Sugiyama compound port-graph renderer (inline Kitty/iTerm2/Sixel/Braille, `.svg`, offline `.html`, ephemeral `127.0.0.1:0` sync). |
| 5 | `pano-tui` | `crates/pano-tui` | 6-view synchronous `ratatui` TUI with WCAG AA tokens and Context-Packet Basket. |
| 5 | `pano-mcp` | `crates/pano-mcp` | Sole crate linking `tokio` (`current_thread`) and `hyper`/`axum`: dual `stdio` + `SSE`/Streamable HTTP MCP, `/v1/*` remote/CI routes, file watcher, and opt-in `pano daemon`. |
| Bin | `panograph` (`pano`) | `bins/pano` | Thin `clap` CLI router (`cli.rs`, `commands.rs`, `hooks.rs`, `setup.rs`, `remote.rs`) with synchronous `fn main() -> ExitCode`; boots `pano_mcp::run_current_thread` strictly inside `pano mcp` and `pano daemon`. |

# Zero-`tokio` Sync CLI Boundary

1. `pano-core`, `pano-grammars`, `pano-storage`, `pano-workspace`, `pano-extract`, `pano-contracts`, `pano-resolve`, `pano-query`, `pano-viz`, and `pano-tui` never depend on `tokio`, `hyper`, or `axum`.
2. `bins/pano` uses a synchronous `fn main() -> ExitCode` (never `#[tokio::main]`). Local CLI commands read `graph.cg` and `delta.cg` directly via `mmap` with zero daemon IPC and zero HTTP.
3. Only `pano mcp`, opt-in `pano daemon`, and `pano index --watch` enter the `tokio` `current_thread` runtime inside `pano-mcp`.
4. Enforced structurally by `deny.toml` (`[bans]` wrappers `["pano-mcp", "panograph"]`) and `mise run check-zero-tokio`.

# D1 Storage & Five Mandatory `rkyv`/`mmap` UB Guardrails

D1 pairs `panograph.db` (bundled SQLite WAL + FTS5 + canonical metadata, contracts, literals, observed edges) with immutable 64-byte-aligned `graph.cg` (`rkyv` flat Pod SoA + bidirectional CSR + Roaring bitmaps + 4 `fst` lexicons), `<6 ms` `delta.cg`, and stacked worktree `overlay.{db,cg}`.

1. **Never `MmapMut`:** Import only read-only `memmap2::Mmap::map`. Build `.cg` files via `BufWriter<File>` -> `sync_all()` -> atomic `rename`.
2. **Strict 64-Byte Alignment & Bounds:** Verify `(mmap.as_ptr() as usize) % 64 == 0`, every section offset `% 64 == 0`, and `offset + byte_len <= mmap.len()` before forming typed slices.
3. **Flat `ArchivedSoaRoot` + O(1) `bytecheck`:** Zero recursive pointers or nested `ArchivedVec`. Validate header magic, endian marker, format version, file length, and section counts in O(1); run full `xxh3_128` verification after writes, on bounds anomalies, and under `pano check --health`. Queries open the graph with `open_for_queries`: O(1) header checks, the checksum and the bitmaps, but **not** the full table scans, because the writer ran them on the same bytes. The checksum stays, because a damaged `fst` lexicon makes the `fst` crate panic.
4. **Clamped CSR Slices:** Guard every CSR slice with `start <= end && end <= col_dst.len()` via `.get()`. Corrupt `.cg` files return `Err(StorageError::CorruptSnapshot)` and fall back to `panograph.db` cleanly.
5. **`yoke` Lifetime Binding:** Wrap `GraphView` in `Yoke<GraphView<'static>, Arc<Mmap>>` so all zero-copy slices and `fst::Map` views borrow safely from `Arc<Mmap>` with zero hand-rolled self-referential `unsafe`.

# Index Directory and Linked Worktrees

## What git sees

`index`, `sync`, a worktree sync and `migrate` write `.panograph/.gitignore` when it is absent (`ensure_index_dir` in `pano-storage`). It hides every index file. Git still sees `config.toml`, `frameworks/` and the ignore file itself, because a team commits them. So the first index of a repository shows **one** new file, `.panograph/.gitignore`. An ignore file that exists is **never** changed.

## Repeat sync of a worktree

`overlay.state` holds one hash of everything that the overlay depends on: the epoch, nonce and `delta_seq` of the main index, the checked-out commit, the ignore rules, the framework packs, the package manifests, and the size and time of each file that differs from the main checkout. A sync with the same hash returns **without** a rebuild: about `4 ms` (`elapsed_ms`) on this repository with `60` changed files, where the first sync takes about `300 ms`. A missing or damaged state file means a rebuild, **not** an error.

`overlay.meta.json` persists the worktree's `OverlayMeta` (`base_epoch`, `overlay_seq`, `tombstoned_file_ids`, `added_files`, overlay `contracts`, and `edge_meta` annotations) atomically alongside `overlay.cg` and `WorktreeManifest` (`pinned_base_rel` plus optional `pinned_delta_rel` when main has an active `delta.<epoch>.<delta_seq>.cg`). Stacking all three layers (`StackedGraph(base, main_delta, overlay)`) keeps the worktree's graph aligned with main's `panograph.db` after main syncs without compaction, while Pass 4 emits contract-derived `CROSS_TIER` edges freshly (with `OverlayEdgeMeta` route labels) instead of rewiring stale base cross-tier edges. Rewiring surviving main callers into overlay nodes falls back to a unique `(file_id, kind, qualified_name)` match when a symbol's signature or arity changes. Both CLI queries and `pano mcp` open and auto-sync un-synced linked worktrees directly against the main checkout's pinned snapshot layers. `PanoDb::intern_edge_meta` hashes `(metadata_json, synth_by, registered_at)` together so edges from distinct client files never share a `registered_at` row across incremental syncs or deletions.

## Status

`pano status` and the MCP action `pano_audit(action="health")` give one report. Both plain text (`freshness: fresh` / `freshness: not_synced` / `freshness: read_only`) and JSON report live workspace freshness via a read-only dirty check (`has_unsynced_changes`). In a linked worktree it names the index of the main checkout, the pinned base epoch, `worktree_overlay: true`, and the state of its own overlay. When a delta is active (`delta_seq > 0`), it also shows the delta sequence and added/tombstoned node counts. It writes nothing. The overlay does not exist before the first query.

# How a Call Binds to a Symbol

A name alone is weak evidence, because `filter_map`, `Contains` and `post` exist in every standard library. `ReceiverGate` in `pano-resolve` checks each candidate that was found by name. A call without a candidate that passes stays unresolved.

1. **Reach.** The caller can name the candidate at all. Rust follows `Cargo.toml` and JS/TS follows `package.json`, also through other workspace packages (`package_links.rs`). Split polyglot repositories without a root workspace manifest (`frontend/package.json`, `backend/pyproject.toml`, `services/api/go.mod`) also discover standalone manifests up to depth `3` (skipping VCS/build/vendor directories while preserving explicit root workspace `exclude` lists) so nested packages activate their framework packs automatically. Dev-dependencies count for test code **only**. A package without a manifest has no limit. A symbol inside the body of another function is out of reach.
2. **Receiver.** A bare call reaches functions. A call on a module reaches the functions of that module. A call on a value reaches a method **only** when its declared type (including Rust associated constructors such as `DeltaGraphBuilder::new_overlay(...)` and Python module globals such as `router = APIRouter()`) or its name points at the owner. Generic variable nouns (`builder`, `mode`, `tokens`, `ef`) do **not** prove a type for common standard-library method names without type evidence. A receiver whose declared type is outside the repository (such as Go `strings` or Python `APIRouter`) reaches nothing, including same-file class methods.
3. **Traits and enum variants.** Rust standard traits (`Default`, `Drop`, `Clone`, `Debug`, etc.) on `impl` blocks bind **only** to an in-scope trait, never to a workspace struct, enum, or `EnumMember` variant. Unit Rust enum variants (`Mode::Fast`, `SchemaName::Default`, including inside expression macros) emit qualified `References` edges gated strictly on the matching enum owner, Python `Enum`/`Flag` subclasses emit `NodeKind::Enum` + `NodeKind::EnumMember` nodes (so both `simulate Kind.A` and `simulate Kind` work without changing ordinary Python classes), and TS/Python `Enum.Member` / `Class.Attr` value reads (`Color.Red`, `Kind.A`) resolve to both the enclosing type and member.

- **Keywords** are checked per language, so a Python function named `go` has callers.
- **Python packages, JS/TS re-exports, default exports, and dynamic imports:** an import of `a.b.c` also imports `a/__init__.py` and `a/b/__init__.py`, and extensionless stems rank direct files over directory barrels and `.ts`/`.tsx` over `.js`/`.jsx` deterministically across full index, `sync`, and linked worktrees (`files_by_dir` directory-level import fallback applies strictly to Go packages; adding a higher-priority stem twin such as `setup.ts` beside `setup.js` or `m1.ts` beside `m1.tsx` wakes existing importers of shadowed twins via `importers_of_shadowed_stem_twins`). Python dotted and single-segment imports walk ancestor directories of the importing file (e.g. `backend/pkg/reg.py` -> `backend/pkg/util.py`), and Python re-export barrels (`from t import nm as again`) populate `ModuleExportGraph` alongside untouched-file hydration (`populate_py_module_surface`, preserving `imports` with exact line numbers, `*` wildcards, `local_key`/`parent_key` alignment for class-level `@pytest.mark.usefixtures`, and `@pytest.fixture` / `@pytest.mark.usefixtures` / column-0 module vs class-scoped `pytestmark` attrs across `sync` and compaction). Python `wildcard_reexports` come strictly from explicit `from mod import *` targeting a resolved module (never falling back to parent packages on missing/gitignored modules and never promoting named imports or SQLite-hydrated `Exports` edges to wildcards). Pass 3b synthesizes `Calls` edges from Python `test_*` and fixture functions to visible `@pytest.fixture` providers matching parameter names, `@pytest.mark.usefixtures(...)` (function, class, class-indented `pytestmark`, or column-0 module `pytestmark`), or `autouse=True` scope (same file > deepest ancestor `conftest.py` > imported fixture); `compute_interface_hash` hashes sorted attribute `named_args` so toggling `@pytest.fixture` <-> `@pytest.fixture(autouse=True)` invalidates Salsa early cutoff in both directions. Single-pass `import_bindings` and `ReexportFact` drive aliased, multiline (`from util import (\n helper as h2,\n)`), CommonJS destructured (`const { jsHelper: j } = require('./j')`), dynamic `import()` (including static backtick ``import(`./v`)``) / `React.lazy` / `next/dynamic` bindings (including `const m = await import('./h')` as a namespace without default-export leakage, subsequent destructuring `const { foo } = m`, bare and nullish/logical reassignments `m =` / `m ??=` / `m ||= await import('./h')`, saved-promise `const p = import('./h'); const m = await p` / `p.then(...)`, zero-arg loader functions `const load = () => import('./h'); const m = await load()`, `const [m] = await Promise.all([import('./h')])`, line-scoped `.then(m => ...)` / `.then(({ a }) => ...)` callbacks via `scope_lines` so multiple `.then(...)` handlers in one file never collide across modules, expression-level `(await import('./Chart')).Chart`, and `(await import('./h')).fn()`), namespace and typed-instance member value reads (`m.Chart`, `h.save`, `xs.map(h.fn)`, `xs.map(obj.method)`, `<h.Foo />` via `nested_identifier`/`member_expression`, and `m['foo']()`), and a unified `ModuleExportGraph` resolving `export default` (`NODE_FLAG_DEFAULT_EXPORT`), `{ default as q }`, `export *` across arbitrary barrel filenames (with explicit `named_reexports` shadowing `wildcard_reexports` on the same module, matching ESM semantics), same-file aliased exports (`export { a as ax }` hydrated even when untouched during deletes or `--force-compact`), 2-step import-then-export barrels (`import { nm } from './t'; export { nm as Again };` / `export default nm;` / `export { nm };`), multi-step namespace re-exports (`export * as N from './t'`, `import * as N from './t'; export { N }`, re-exported via `export { N } from './mid'` or `export * from './mid'`), named/aliased/default re-exports (`export { nm as Again, default as DefAgain } from './t'`), and `import * as L` (`L.default()` / `L.ff()`). Ambiguous symbol tie-breaking (`pick_best_candidate`), `BlastResult.seeds`, `SimulationReport.resolved_targets`, and TIA `covered_targets` sort by `(rel_path, start_line, qualified_name, nid)` rather than raw `NodeId` so Bit-31 worktree overlays stay parity-identical with a fresh index. File-convention HTTP routes (such as Next.js `app/page.tsx`) bind strictly to their own file's handler or default export and never hijack an unrelated `app/api/.../route.ts` `GET` function. Default-export, re-export, `conftest.py`, and deleted-barrel changes invalidate `compute_interface_hash`, record unresolved original import/re-export/star-import names (`module:<orig>`) for aliased/missing targets, and expand transitive reverse importers in `impact::affected_files` (including on file deletions) so `sync`, `sync --force-compact`, and linked worktree overlays match a fresh `pano index`.
- **Module variables:** a function that reads a module-level variable has a `References` edge to it, with the line of the read (`crates/pano-extract/src/value_reads.rs`, for Python, TS/JS and Go). A parameter or a local declaration with the same name hides the variable. So `simulate logger --sim remove` lists the readers.
- A manifest edit that changes what a package can link starts a full index.

# Query, Session and Hygiene Behavior

## `@seen` freshness

The stored bodies belong to one conversation, **not** to the server. A `pano_query` call without `epoch` starts a conversation and prints its token (`PANO: epoch=N`). The next call passes that token back.

- An unknown number returns full bodies, a `WARN` line and a new token.
- A session name keeps its own table from its first call.
- A boolean, a negative number, a float, an array, an object or an empty string returns guidance with `isError: false`.
- One counter serves all repositories, so a token **never** names a conversation in another one. The counter starts at `1` with the server, so a token from before a restart can name a new conversation.
- The server keeps the `128` most recently used conversations. An older one gets full bodies again.
- The `@seen` line prints the token of its conversation. The index epoch is printed as `snapshot`.

A conversation stores `(body_hash, covered_ranges)` for each printed body, **not** only its node id. An incremental sync keeps the epoch, so the epoch alone cannot show that a body changed. A body becomes a one-line `@seen` reference **only** when both conditions hold:

- The content hash is the same as before.
- Every line that would print now was printed before.

So an edited body prints again under the same `epoch`. A body that a small `max_chars` cut prints its missing lines when the budget grows.

## Ranking and packing

- **Compound phrases:** `notification bell` ranks `NotificationBell` above one-word matches such as `update` or `row`. The score depends on how much of the name the query covers. Each phrase gets one leading slot, so `RemoveMCPServer` does not take a second slot for `mcp server` after `MCPServer`. The bonus stays with the named symbol and does **not** raise its graph neighbors.
- **Lossless token presentation invariant:** token reduction comes **strictly** from presentation — `PATHS: @N=dir` prefix aliasing (unused/single-use dirs pruned), per-file grouping, enclosed-child deduplication when a child's full span was already printed verbatim inside a parent body above, and MCP `@seen` cross-turn deduplication keyed on `(node_id, body_hash, emitted_line_range)`. Ranked `SRC:` bodies are **never** demoted while Tier 1 budget has room, `OUTLINE:` keeps full single-line signatures and file siblings with lossless `MORE:` overflow pointers when budget fills, and `NOTE:` ("Where the graph stops") keeps `file:line` locations for all dynamic boundaries (grouping multiple no-candidate boundaries in the same file and reason on one line with every `symbol:line`).
- **Methods behind a function field:** when a type ranks first in a broad question, up to `2` methods that call through its function-typed fields (`rpc func(...)`) are included in the Tier 1 spine. They hold the request that the type sends. A query of one symbol does **not** add them.
- **Enclosed children:** symbols inside a body that is already printed share one line (`Also matched in the bodies above`).
- **Whole bodies:** the two top-ranked large bodies print whole up to `220` lines and `7,500` characters, if the budget allows. A query for one function prints up to `400` lines or `14,000` characters of it. Increasing `--max-chars` above the `22,000` default scales the per-body line and character caps proportionally. A printed body of up to `120` lines is **never** sliced. A longer body is sliced around callsites and query-quoted lines (keeping the opening `18` lines and closing `12` lines when no callsite is pinned), and each gap names the command that reads the missing lines.
- **Missing single identifier:** when a bare single-token identifier query (`NoSuchSymbolXyz`) has zero exact or separator-folded symbol matches and zero exact-case non-test literal hits, `find` prints `MISSING: <name>` and clears unrelated fallback matches (on both D1 and legacy read-only indexes) instead of letting partial sub-word hits masquerade as a match.
- **Not-synced freshness:** `--no-sync --json` reports `freshness.mode = "not_synced"` (matching the `[not synced]` text badge) when auto-sync was skipped on a writable repository, and `status --json` / `check --status --json` run a read-only dirty check (`has_unsynced_changes`) so stale repositories report `"not_synced"` instead of `"fresh"`.
- **Scoped contracts:** when a query carries positive `file:` filters, `CONTRACTS:` shows only groups with an endpoint inside that file scope.

## Query speed

- **Exact names:** when the query is one identifier and the index has a symbol with that name in scope, `find` answers from the name lexicon and skips both SQLite full-text search and Bit-31 overlay substring scans so incremental `sync`, worktree overlays, and fresh `index` return identical matches. If the only exact match is out of scope (a test, for example), the full-text and overlay scans still run.
- **Late texts:** ranking reads the graph only. Signatures, docstrings and decorators come from SQLite for the matches that print.
- **Parallel reads:** `check --dead`, `check --orphans` and the source scan for a word that the index does not have read files on scoped standard-library threads (`crates/pano-query/src/parallel.rs`), so `pano-query` has no thread-pool dependency. `find` and `blast` **never** run the dead-code scan.
- **Caches:** one engine keeps its contract groups and up to `64` source files. A source file is read again when its size or modification time changes.

## `blast` and `simulate`

- **Targets:** a symbol, a scoped Selector Algebra expression (`ff file:lib/x.ts`), a file path (bare slash-less tokens such as `A.go` that match no file in the repository automatically fall back to qualified symbol lookup while explicit `file:no.go` stays a file selector), a route (`/api/orders`, `POST /api/orders`, or any native framework route spelling such as `GET /api/things/[id]`, `GET /api/f/[...slug]`, `GET /things/<int:id>`, `GET /files/{id:path}`), a contract key (`http::POST::/api/shipments`) or a table (`table::orders`). Both `blast` and `simulate` normalize native framework route targets via `normalize_http_path` and resolve contract-shaped targets strictly via `contract_target_groups` (returning unresolved exit `1` when no producer/schema exists instead of falling back to an uncontracted `NodeKind::Route`). `lookup_symbol_nodes` applies identical `split_identifier_segments` matching across `graph.cg` and `delta.cg` `delta_nodes` plus a Bit-31 worktree overlay FTS fallback across `name`/`qualified_name`/`signature`/`docstring` (so reference-only queries like `find 'alpha <-1'` and `(closest: ...)` match a fresh index after worktree symbol edits/deletes), `file_node_id` looks up `NodeKind::File` directly without arbitrary node caps so `blast --tests` survives `sync` on multi-route files, `tia_for_symbols` skips the file-level import bridge when a test file explicitly imports only unrelated symbols from the target file, `caller_radius` retains non-test-case helpers and fixtures under `tests/` (`!is_test_case`) in `direct_callers`/`transitive_callers` while routing actual test cases to `affected_tests`, both bare/scoped `blast` (`collect_missing_symbols`), MCP `pano_impact(action="tests")`, and `simulate` exclude `File`/`Import`/`Export` plumbing nodes from targets (and sort `(closest: ...)` hints lexicographically), and single bare non-glob symbol targets require exact/cross-case/qualified-suffix `fold_symbol` matches so `blast doomed` never silently substitutes `doomed_user` (instead printing `MISSING: doomed` in text and JSON warnings and exiting `1`). `pano find` and MCP `pano_query` (`format: "tree" | "raw" | "json"`, `tools/list` `limit.minimum: 0`, `max_chars.maximum: 200000`) support `--limit <N>` (`default 25`, `0 = unlimited`), reject out-of-range `limit`/`max_chars`/`depth` with recoverable validation errors, strictly enforce explicit `max_chars` budgets in JSON (measuring the exact final envelope with duplicated warnings, trimming neighbors -> auxiliary sections -> matches/metadata down to `<= max_chars`) and text modes (`tree`/`raw` reserve header headroom), and emit `MORE:` + top-level JSON `warnings` + `"truncated": true` whenever matches, neighbors, or budgets are capped. Streamable HTTP `/mcp` returns `404 Not Found` on `POST`/`GET`/`DELETE` for unknown or terminated `Mcp-Session-Id` headers. MCP `pano_impact` defaults to `limit: 0` (all callers, consumers, and tests with zero silent truncation, printing explicit `MORE:` lines when a positive `limit` is passed). `pano check` also accepts `--no-sync` so read-only audits never mutate the index, and `check --orphans` seeds roots from `src/main.*`, `package.json` (`main`/`module`/`source`/`bin`/`exports`), and `index.html` `<script src>` tags.
- **File:** a path starts from **every** symbol of that one file, because callers link to symbols and not to files. A file with the same name in another folder does not count.
- **Case:** an exact spelling wins, so `blast create_shipment` has one seed and lists the client `createShipment`. Without an exact spelling, every case form is a seed.
- **Unknown target:** the CLI prints `MISSING:` and exits with `1`, in text and in JSON. The MCP tool prints the same line, and the JSON form has it as a warning. A known name with an empty answer is no miss. In `find`, a bare absent identifier ignores test-only string literals (unless `--tests` is set) and clears pre-computed split-word `flows` alongside `ranked` so `MISSING:` never prints unrelated `SRC:` bodies.
- **`FLOW:` & `CONTRACTS:`** `FLOW:` shows **only** the contract flows of the matches, or of the contract that the query names, folding up to `12` direct matched cross-tier callers (`priority == 0`) at default `--max-chars` (scaling proportionally when `--max-chars` is raised above `22,000`) with an exact `omitted_flows` overflow notice (`raise --max-chars or run \`pano blast\``) and `truncated: true` in both `packed` and the top-level `pano.v1` JSON envelope whenever flows or bodies are omitted. When a symbol query has a direct contract (`contract_relevance <= 1`), both text `CONTRACTS:` and JSON `result.contracts` omit unrelated file-mate bystanders (`contract_relevance == 2`).
- **Worktree overlay & import parity:** `sync_worktree_overlay` runs `impact::affected_files` over files added, modified, or deleted relative to `main` (re-resolving unchanged worktree callers when `main` moves/deletes a symbol's file or the worktree deletes a same-named file), `OverlayMeta` persists `unresolved_refs` for worktree-edited files (`dynamic_boundaries` parity), overlay `FileEntry` records hydrate `language`, `pkg_id`, `flags`, and `node_count` from `overlay.cg` `delta_nodes`, `load_texts` populates `signature = Some(detail.name)` for Pass-4 synthesized overlay `NodeKind::Route` nodes, overlay FTS fallback uses `unicode61`-consistent whole-word matching for all token lengths (matching short tokens like `V1` while excluding `APIRouter` on `find router`), and JS/TS/CJS renamed default imports (`import other from './t'`, `const svc = require('./svc')`) resolve via `NODE_FLAG_DEFAULT_EXPORT` and `ModuleExportGraph`.
- `blast` of an HTTP handler lists **only** the consumers of the method and path that it serves. An `ANY` side matches every method.
- **Clients of unknown method** (`fetch(url, init)`): `remove` and `change_route` report them as a `[Dynamic method]` warning while another handler stays on the path. When **no** handler is left, they break.
- `pano_impact` takes `to` or `value` for `new_name`, `new_sig`, `new_route` and `column`, and `tools/list` describes each field of `edit`.
- `drop_column` lists each SQL site **once**, in `drifted_contracts`, and the reason names the symbol around it. `broken_callers` stays empty. It skips a query that names its columns **without** the dropped one. `SELECT *` and a positional `INSERT` stay as warnings.
- **Rename, remove, signature, and route simulation:** `simulate <handler> --sim rename --to <new>` breaks same-tier callers and cross-tier contracts whose wire key embeds the function name (such as Tauri `invoke` or RPC commands), **not** URL-only HTTP `fetch`, SQL table, or topic consumers whose wire key does not change when a handler identifier is renamed; a no-op self-rename (`simulate foo --sim rename --to foo`) resolves `foo` and reports `breaking=false` with `0` broken callers. `simulate --sim remove` on a contract/route target breaks **only** cross-tier consumers and `[Unresolved base URL]` clients of that contract (skipping the route's own `NodeKind::Route` node and Express/framework handler registration edges such as `app.delete('/api/unused', purge)` so unconsumed routes report `0 broken caller(s)` and `breaking=false`, while removing the handler function `purge` directly still reports its broken registrations). Direct test callers are included in `broken_callers` across `rename`, `remove`, and `change_sig`, and `broken_callers` is deduplicated per caller symbol (`nid`, preferring `Breaking` over `Warning` and earliest callsite line). `change_sig` excludes `CROSS_TIER` HTTP edges and non-RPC contracts, treats identical or parsed-equal signatures as a no-op (`breaking=false`, ignoring Python bare `*`/`/` separators in arity calculation), downgrades pure optional trailing-parameter additions to `Warning` (displayed as `WARN [Warning]` and counted separately from breaking callers in the summary), and skips callsites whose observed arguments remain valid under the new signature (`ParsedSig`: positional counts, Python `*`/`/` keyword-only & positional-only separators, named keyword args, `**kwargs`, variadic/spread calls, parameter types, and explicit return types). `change_route` reports a `NameCollision` (`breaking=true`) when `new_route` collides with an existing producer route, and `blast`, `simulate --sim remove`, and `simulate --sim change_route` match `/{unresolved_prefix}/...` client suffixes against producer route templates via `http_template_specificity` (with `blast` and `remove` requiring the producer to have the maximum path-segment depth among matching routes so a bare `/items/:id` route is never falsely claimed when a prefixed `/api/v1/items/:id` twin exists) so unresolved env-based client base URLs never falsely report `breaking=false` or `0` consumers.
- **`check --impl`:** resolves exact target matches first so subtypes whose name contains the base name (e.g. `UserRepo` for `Repo`) remain in `subtypes` rather than `targets`; exits `1` with `MISSING: <symbol>` when no target matches.
- `--limit <N>` sets an opt-in cap on rows per list (`default 0` = all rows, zero hidden rows by default); when an explicit positive `--limit` hides rows, the output says how many rows are hidden. Text output compacts repeated directories losslessly with `PATHS: @N=dir` and per-file grouping (`@N/file:` + `:line1,line2`). JSON is one compact line (`pano.v1`), ignores `--limit`, omits `None` optional metadata fields, and preserves the full `BlastResult` arrays (`seeds`, `direct_callers`, `transitive_callers`, `callees`, `contract_consumers`, `affected_tests`) and every `TiaReport` `AffectedTest` field (`file_path`, `hit_count`, `evidence`, `distance`, `covered_targets`) with or without `--tests`.
- `--kind` is an alias of `--sim`.

## `viz`

- An edge label stays on the midpoint of its edge. When that place is taken, the edge takes another route.
- With a query, the first match has the focus. Unrelated cards use opacity `0.85`, so their text keeps a contrast of at least `4.5:1`, and unrelated edges use `0.08`.
- The overview (`viz` without a query) has **no** focus, so nothing in it is dimmed.

## `check --dead` and `check --orphans`

The resolver drops references to short Rust names and does not read attributes or format strings. So a Rust symbol without an edge is looked up in the Rust sources before it is reported: calls, values, paths, imports, attributes, and format captures such as `{name}`.

- `pub(crate)` and `pub(super)` do **not** count as public API.
- Generated files, tree-sitter grammars, and C code that a build script or an `extern` block uses are left out of both checks.
- A server object such as `app = FastAPI()` is an entrypoint, because the server loads it by name.
- Python PEP 562 module hooks (`__getattr__`, `__dir__`) and standard Python dunder protocol methods are excluded from `check --dead`.

# v3.5 Verification Baseline

Measured on macOS arm64 with the release binary built from `5c1e498` (2026-12-25):

- **Gates:** `cargo test --workspace --offline` passes **`612`** tests, clippy reports `0` warnings, `mise run check-zero-tokio` passes `10/10` crates, and no `pano mcp --sse` process stays behind.
- **130-case 4-arm run:** `3` `PANO+OP WINS`, `14` `PANO WINS`, `111` `TIE`, `2` `705F WINS` (`A01`, `axum-002`), and `0` arm-level regressions against `v3.4`.
- **Beyond-Benchmark v2:** `15/15` checks pass. On the nine fix checks `B7–B15`, `v3.4` passes `0/9` and `705f0fe1` passes `2/9`.
- **Limit of these numbers:** gate cases `D5` and `D7` score on counts, so wrong extra output can look like a win. Check the extra rows before you report such a win.

# Phase 3 Chaos Verification & Cross-Platform Release CI

Measured on macOS arm64 (`--offline`, real compiled `pano` binary, `cargo test --workspace --offline` passing **`447/447`** tests across `33` test suites, `cargo clippy --workspace --offline --all-targets -- -D warnings` with `0` warnings, `mise run check-zero-tokio` `10/10` sync crates PASS, `spock check --exact --no-cache formal/storage_concurrency.spock` `72,558` distinct states / depth `21` / `0` violations):

- **16-Worktree Concurrent Stress (`chaos_16_worktree_concurrent_stress`):** `16` linked git worktrees mutating TS/Rust/Python/Go files and running `pano index --json` simultaneously behind a `Barrier(16)` — `0` errors, `0` `SIGBUS`/`SQLITE_CORRUPT`/`SQLITE_BUSY`, median **`130.87 ms/worktree`** (min `77.68 ms`, max `141.57 ms`), aggregate `overlay.cg` size **`6,864` bytes** (`< 8 MiB` ceiling), main `.panograph/panograph.db` and `current.manifest` SHA-256 byte-for-byte unchanged, and `pano find --no-sync` resolved each worktree's mutated symbol via `QueryEngine::open_d1` read-only fallback to main `panograph.db`.
- **`SIGKILL` Crash-Injection & Multi-Client Concurrent SSE + Local CLI `mmap` Chaos (`chaos_sigkill_crash_injection_and_concurrent_sse_mmap`):**
  - Live concurrent `/mcp` + `/sse` + `/v1/query` clients alongside `32` local CLI zero-IPC `mmap` reads and `5` concurrent `pano sync` mutations (`0` errors).
  - **`30`** real subprocess `SIGKILL` kills (`20` active `pano sync` + `10` active `pano mcp --sse`) — `0` wedged `mmap` reads, immediate `WriteLock::try_acquire` kernel `flock` release, `0` corrupt DBs (`PRAGMA integrity_check = ok`).
  - **`500`** in-process atomic manifest/delta/lock/shadow-abort crash-recovery iterations under `46,339` concurrent reader checks — `0` torn reads, immutable `graph.<epoch>.cg` SHA-256 unchanged.
- **`0444`/`0555` Non-Empty `-wal` Concurrent RO Chaos (`chaos_0444_0555_nonempty_wal_concurrent_ro`):** `8` concurrent processes (`4` `pano find` + `4` `pano check --status`) against an active `4,152 B` uncheckpointed `-wal` under `0444`/`0555` permissions — `0` errors, `0` source bytes written (`.db` and `-wal` SHA-256 identical, zero extra directory entries).
- **Live Ignore-File Reload Chaos (`chaos_live_ignore_file_reload`):** `2` full exact-path and glob `.panographignore` ignore/un-ignore cycles with `19` concurrent background `pano find` reads — `meta.ignore_fingerprint` updated live, ignored symbols disappeared, and un-ignoring restored them with zero manual `pano index --force`.
- **Cross-Platform `mise` Release Workflow (`.github/workflows/release.yml`, local-only until publish):** 5-target matrix (`aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl` with `CFLAGS_aarch64_unknown_linux_musl=-fsigned-char`, `x86_64-pc-windows-msvc` with `-C target-feature=+crt-static`), smoke-testing `pano --version` + `pano check --self-test`, packaging `panograph-v<version>-<target>.tar.gz` / `.zip` + `SHA256SUMS`, and signing via `actions/attest-build-provenance@v2` (SLSA Build Level 3) for `mise use -g github:samhvw8/panograph`.

# Phase 2 Verification Baseline

Measured on macOS arm64 (`--release`, thin LTO, stripped, `pano-grammars` `opt-level = "s"`, `--offline`, `bins/pano` wired with all 15 visible subcommands + hidden `<5 ms` `pano hook`, `pano-viz`, `pano-tui`, and `pano-mcp` enabled by default):

- **Zero-`tokio` gate (`mise run check-zero-tokio`):** `0` `tokio`, `hyper`, or `axum` dependencies across all `10` sync library crates (`pano-core`, `pano-grammars`, `pano-storage`, `pano-workspace`, `pano-extract`, `pano-contracts`, `pano-resolve`, `pano-query`, `pano-viz`, `pano-tui`). `bins/pano` keeps a synchronous `fn main() -> ExitCode` and instantiates `pano_mcp::run_current_thread` strictly inside `pano mcp` and `pano daemon`; `pano publish` and `--remote` queries use a zero-`tokio` std `TcpStream` HTTP/1.1 client.
- **Workspace verification:** `cargo clippy --workspace --offline --all-targets -- -D warnings` clean (`0` warnings); `cargo test --workspace --offline` passing **`443`** tests (`18` `pano-contracts`, `21` `pano-core`, `309` `pano-extract`, `7` `pano-grammars`, `5` `pano-mcp`, `13` `pano-query`, `13` `pano-resolve`, `12` `pano-storage`, `6` `pano-tui`, `8` `pano-viz`, `13` `pano-workspace`, `18` `panograph` CLI E2E).
- **Release binary size (`target/release/pano`):** `90,928,640` bytes (`86.72 MiB`) bundling all 31 tree-sitter code grammars, CFML tags, bundled SQLite, zstd, rkyv, FST, Roaring, `pano-viz`, `ratatui` TUI, and dual-transport `pano-mcp`.
- **Cold-boot & prompt-hook latency (20 runs, `std::process::Command`):**
  - `./target/release/pano version`: median **`4.339 ms`** (min `4.077 ms`, p95 `4.980 ms`).
  - `./target/release/pano hook --harness claude` (indexed `mmap` miss, zero SQLite open): median **`4.597 ms`** (min `4.250 ms`, p95 `5.327 ms`).
  - `./target/release/pano hook --harness agy` (`invocationNum: 1` skip): median **`4.487 ms`** (min `4.180 ms`, p95 `5.224 ms`).
  - `./target/release/pano hook --harness claude` (unindexed): median **`4.911 ms`** (min `4.424 ms`, p95 `5.364 ms`).
  - `./target/release/pano hook --harness claude` (indexed hit with O(1) SQLite 1-hop skeleton + TIA, `207` B `<= 1.5 KB`): median **`6.024 ms`** (min `5.705 ms`, p95 `6.427 ms`).
- **Real-binary E2E coverage (`bins/pano/tests/cli_e2e.rs`):** bare piped help, `pano find` (tree `@1=`, `--format raw`, `--json`, Selector Algebra `->1`), `pano blast --sim remove --tests`, combined `pano check --dead --orphans --contracts --cycles --impl`, `pano map`, `pano viz` (`.svg`, `.html`, `--inline`), `pano setup` (`--dry-run`, hordo symlink protection, non-clobbering global ignore across all 6 harnesses), `pano hook` (`claude`, `agy` `invocationNum: 0`/`1`, unindexed/malformed/`PANO_NO_HOOK=1` exit-`0`), live `pano mcp` (`stdio` JSON-RPC 3-tool round-trip + `SSE` `--port-file` + `pano publish` `.tar.zst` + `pano find --remote --remote-mode remote-only` + `SIGTERM` port-file cleanup), and `pano daemon` opt-out refusal (`--no-daemon`, `PANO_DAEMON=0`, `status`, `install`).

# Phase 1 Verification & Real-World Benchmark Baseline

Measured on macOS arm64 (`--release`, thin LTO, stripped, `pano-grammars` `opt-level = "s"`, `--offline`, `bins/pano` wired with `pano-resolve` + `pano-grammars` and `pano-mcp` gated behind optional `mcp` feature):

- **Zero-`tokio` gate (`mise run check-zero-tokio`):** `0` `tokio`, `hyper`, or `axum` dependencies in both `pano-query` and `panograph`.
- **Workspace verification:** `cargo clippy --workspace --offline --all-targets -- -D warnings` clean (`0` errors); `cargo test --workspace --offline` passing **`408`** tests (`18` `pano-contracts`, `21` `pano-core`, `309` `pano-extract`, `7` `pano-grammars`, `3` `pano-query`, `13` `pano-resolve`, `12` `pano-storage`, `13` `pano-workspace`, `12` `bins/pano` CLI E2E).
- **Release binary size (`target/release/pano`):** `87,332,000` bytes (`83.29 MiB`) bundling all 31 tree-sitter code grammars, CFML tag grammar, bundled SQLite, zstd, rkyv, FST, and Roaring.
- **Cold-boot & self-test latency:**
  - `./target/release/pano version` (20 runs): median **`3.968 ms`** (min `3.604 ms`, p95 `4.472 ms`).
  - `./target/release/pano check --self-test --json` (10 runs): median **`10.769 ms`** wall-clock verifying `31/31` grammars, CFML tags, and `1,408` B `graph.cg` mmap round-trip.
- **Real-world corpora after optimization pass (staged clean copies vs read-only legacy `.codegraph/codegraph.db`):**
  - `voxtract-git` (`645` files): **`0.61 s`** index (down from `3.89 s`, `6.4x`), `160.3 MiB` peak RSS (vs legacy `663.4 MiB`, `4.14x` less), `9,260` nodes / `27,917` edges / `1,226` contracts (`1,688` links); D1 `15.21 MiB` (**`0.41x`** legacy `36.83 MiB`); `6.15 MiB` portable `.tar.zst` in `672 ms`; linked git worktree overlay **`43.7 ms`** wall / **`36 ms`** internal (`4,840` B `overlay.cg`, main untouched).
  - `voxtract` non-git (`652` files, `516` nested `.claude/worktrees/` files pruned): **`0.61 s`** index (down from `28.80 s`, `47.6x`), `165.4 MiB` RSS, `9,490` nodes / `29,191` edges; D1 `15.75 MiB` (**`0.42x`** legacy `37.91 MiB`).
  - `backoffice` (`571` files): **`0.57 s`** index (down from `7.11 s`, `12.5x`), `136.3 MiB` RSS, `11,283` nodes / `31,297` edges / `361` contracts; D1 `16.58 MiB` (**`0.44x`** legacy `37.79 MiB`).
  - `talotrace` (`566` files): **`0.51 s`** index (down from `5.51 s`, `10.7x`), `113.0 MiB` RSS, `8,996` nodes / **`21,085`** edges (vs `22,850` legacy = `92.3%` parity after Go single-anchor package import fix) / `38` contracts; D1 `12.28 MiB` (**`0.45x`** legacy `27.38 MiB`).
  - `nexus-be` (`1,210` files): **`0.96 s`** index (down from `66.23 s`, **`68.7x`**), `219.6 MiB` RSS, `20,789` nodes / `49,660` edges / `1,279` contracts; D1 `29.32 MiB` (**`0.47x`** legacy `62.72 MiB`).
  - Incremental `pano sync`: Salsa early-cutoff `1/1` on every repo (`delta.cg` `0.6–4.3 KiB`), **`3–8 ms`** internal no-op (down from `16–100 ms`) and **`16–47 ms`** internal 1-file delta (down from `94–338 ms`, with `1.6–2.8 ms` pure compute plus macOS APFS `sync_all()`/`sync_data()` floor).

# Phase 0 Verification Baseline

Measured on macOS arm64 (`--release`, thin LTO, stripped, `bins/pano` with `pano-mcp` gated behind the optional `mcp` feature):

- **Zero-`tokio` gate (`mise run check-zero-tokio`):** `0` `tokio`, `hyper`, or `axum` dependencies in both `pano-query` and `panograph`.
- **Release binary size (`target/release/pano`):** `4,377,456` bytes (`4.2 MiB`).
- **Cold-boot wall-clock latency (20 runs, `std::process` spawn):**
  - `./target/release/pano version`: median `3.440 ms` (min `3.201 ms`, p95 `3.779 ms`).
  - `./target/release/pano check --worktree` (git detection + 12 Cargo packages): median `4.080 ms` (min `3.732 ms`, p95 `4.365 ms`; internal git detection `0.80 ms`).
- **Workspace verification:** `cargo clippy --workspace --offline --all-targets -- -D warnings` clean (`0` errors); `cargo test --workspace --offline` passing `51` tests (`21` `pano-core`, `12` `pano-storage`, `9` `pano-workspace`, `3` `pano-query`, `6` `bins/pano` CLI E2E).
