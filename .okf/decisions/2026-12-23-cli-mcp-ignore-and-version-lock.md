---
type: Decision
title: CLI, MCP, Ignore Stack, Version-Lock, and Portable Snapshots
description: Locks owner decisions D1 through D6, 5-layer BurntSushi ignore precedence, dual stdio/SSE MCP with /v1/* HTTP routes, Version-Lock plus pano migrate, and portable commit-keyed snapshots.
tags: [decision, cli, mcp, sse, ignore, version-lock, migrate, snapshots, d1-d6]
keywords: [simulate, status, verbs, d1, d2, d3, d4, d5, d6, selector-algebra, panographignore, ignore-fingerprint, stdio, streamable-http, v1, version-envelope, pano-migrate, portable-snapshot, remote, publish]
covers: ["crates/pano-workspace/**", "crates/pano-query/**", "crates/pano-mcp/**", "bins/pano/**"]
status: stable
generated: { by: process:panograph-v3.5, at: "2026-12-25T00:52:00+07:00" }
---

# Context

Phase 0 locks the user-facing CLI grammar, legacy migration behavior, MCP and remote HTTP transports, file discovery/ignore semantics, upgrade safety, and repository layout before implementation begins.

# Decision

## 1. Locked Owner Decisions (`D1`-`D6`, Approved 2026-12-23)

| ID | Area | Locked Choice |
|---|---|---|
| `D1` | CLI Paradigm & Bare `pano` | Hybrid core intent verbs + 1 opt-in `daemon` verb + 1 hidden `hook`, sharing one Selector Algebra. `v3.5` shows 17 verbs: `version`, `find`, `blast`, `simulate`, `check`, `status`, `map`, `viz`, `tui`, `setup`, `index`, `sync`, `migrate`, `config`, `publish`, `mcp`, `daemon`. `simulate` is `blast --sim` and `status` is `check --status` under a shorter name; bare `pano` opens the 6-view TUI on a TTY and prints compact help on a pipe. |
| `D2` | `.panograph/` vs `.codegraph/` | Always write `.panograph/`; open legacy `.codegraph/codegraph.db` (`v18`) strictly read-only with a 1-line TTY hint until explicit `pano migrate` / `pano index --migrate`. |
| `D3` | MCP Surface & Prompt Hooks | All 3 orthogonal MCP tools (`pano_query`, `pano_impact`, `pano_audit`) enabled by default over dual transport (`stdio` default + `SSE`/Streamable HTTP), plus `<5 ms` daemonless prompt hooks across 6 harnesses (`--no-hooks` opt-out). |
| `D4` | TUI & Visual Sync Defaults | Vim-primary keymap (`j/k/h/l`, `/`, `Space`, `y`, `e`, `v`, `g`) with arrow/mouse parity (`keymap = "vim"\|"cua"`), OSC 11 auto-theme (Dark fallback), on-demand `v` inline preview, zero-`tokio` `127.0.0.1:0` HTTP+SSE+POST live sync on `g`. |
| `D5` | Git Plumbing | Pure-Rust minimal `gix` crates (`gix-discover`, `gix-index`, `gix-odb`) instead of shelling out to `git` subprocesses, preserving the `<4 ms` cold CLI budget. |
| `D6` | Repository Location | `/Users/samhv/workspace/tools/panograph` (own CLI tools live under `~/workspace/tools/`; `/Users/samhv/workspace/oss/codegraph` stays frozen read-only as differential oracle). |

## 2. Deterministic 5-Layer Ignore Stack

`pano-workspace` uses BurntSushi's `ignore` crate (`ripgrep` gitignore/globset engine, zero custom regex walker) with strict precedence from lowest to highest:

1. **Safety defaults:** `.git/`, `.panograph/`, `.codegraph/`, and standard dependency/build directories (`node_modules/`, `target/`, `dist/`, `vendor/`, `__pycache__/`, `.venv/`). Repository metadata dirs remain excluded even under `--no-ignore`.
2. **Git ignore stack:** `.gitignore` (root + nested), `.git/info/exclude`, and `core.excludesFile` when `respect_gitignore = true`.
3. **User-global ignore:** `~/.config/panograph/ignore` (or `ignore.global_file`), supporting `!` negation across repos; `pano setup` creates a starter file only when absent.
4. **Project ignore:** `.panographignore` at repo root and nested monorepo packages (with automatic read-only fallback to `.codegraphignore` when `.panographignore` is absent).
5. **One-shot CLI flags:** `--ignore-file <path>`, `--exclude <glob>`, and `--no-ignore`.

`panograph.db` stores a `blake3` `ignore_fingerprint` in `project_metadata`. Any edit to an active ignore file triggers automatic incremental `delta.cg` reconciliation (tombstoning newly ignored files and indexing newly un-ignored files) on the next read and in active watchers without manual `--force`. `pano check --why-ignored <path>` reports exact layer, file path, line number, and matched rule.

## 3. Dual-Transport MCP (`stdio` + `SSE`) and `/v1/*` Remote/CI HTTP

One `pano-mcp` core (sole `tokio` + `hyper`/`axum` boundary; zero gRPC) serves two clean route prefixes on one loopback port (`127.0.0.1:7521` default):

- **MCP transports:** Default PPID-bound `stdio` (`pano mcp`), plus Streamable HTTP+SSE (`POST`/`GET`/`DELETE /mcp`), legacy HTTP+SSE (`GET /sse` + `POST /message?sessionId=<id>`), and `GET /healthz`. Security defaults enforce loopback-only binds (refusing non-loopback without both `--allow-remote` and `--token`), constant-time Bearer token auth when configured, strict loopback `Origin`/`Host` allowlist (`403` on foreign origin), `25s` `: ping` heartbeats, `Last-Event-ID` replay, and clean `SIGTERM`/`SIGINT` drain.
- **Plain HTTP `/v1/*` for CLI `--remote`, TUI, and CI:** `POST /v1/query`, `GET /v1/snapshots/{repo}/{commit}`, `PUT /v1/snapshots/{repo}/{commit}`, and `GET /v1/events`. Configured via `[remote]` in `~/.config/panograph/config.toml` (`url`, `mode = "hybrid" | "remote-only"`, `token_env`) with automatic offline fallback to local indexing.

## 4. Unified Version-Lock & `pano migrate` Contract

- `.panograph/current.manifest` carries a structured `VersionEnvelope`: `(binary_semver, min_reader_ver, db_schema_ver, cg_format_ver, extractor_abi_ver, framework_dsl_ver, cli_json_ver, mcp_schema_ver)` plus `(repo_fingerprint, base_commit_oid)`.
- Top-level `schema_version = 1` is required on `~/.config/panograph/config.toml`, `.panograph/config.toml`, and `.panograph/frameworks/*.toml`.
- Four deterministic upgrade classes:
  1. `cg_format_ver`-only bump: zero re-parse; recompile `graph.cg` from `panograph.db` in `<200 ms` via shadow build + atomic rename.
  2. Additive `db_schema_ver` bump: transactional SQLite `vN -> vN+1` under `flock` + shadow `graph.cg`.
  3. Breaking `extractor_abi_ver` or breaking schema bump: serve prior `graph.<epoch>.cg` read-only while shadow-rebuilding `.panograph/rebuild.<ver>/`, then atomically flip `current.manifest`.
  4. Newer index opened by older `pano` (`min_reader_ver > binary_ver`): refuse writes cleanly and instruct `mise up github:samhvw8/panograph`.
- Idempotent `pano migrate [--dry-run] [--check] [--prune-legacy]` executes a versioned Rust migration registry (`pano-core` + `pano-storage`) and writes `.bak.<timestamp>` backups before modifying user TOML configs or databases, unifying `.codegraph/` -> `.panograph/` and future upgrades.

## 5. Portable Commit-Keyed Snapshots & CI Publishing

- `panograph.db` and `graph.cg` store **repo-relative POSIX paths only**; absolute filesystem paths are rejected at build and publish time.
- Snapshots embed `(repo_fingerprint, base_commit_oid, extractor_abi_ver)` headers so CI artifacts produced via `pano index --portable --commit "$GITHUB_SHA" --out pano-snapshot.tar.zst && pano publish ...` `mmap` identically on any developer workstation without re-indexing.

# Consequences

- Local CLI reads never depend on network, HTTP, or a standing daemon while still sharing one snapshot format with CI and remote servers.
- Config schemas, binary formats, and legacy migrations follow one versioned contract from Day 1.
