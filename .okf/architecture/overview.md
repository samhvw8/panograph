---
type: Architecture
title: Panograph Architecture Overview
description: Layered 11-crate Rust workspace, zero-tokio CLI boundary, D1 hybrid storage engine, and unified local/MCP/remote surfaces.
tags: [architecture, workspace, d1-storage, zero-tokio, mcp]
keywords: [crates, dag, pano-core, pano-storage, pano-workspace, pano-query, pano-mcp, mmap, rkyv, sqlite, roaring, fst]
covers: ["Cargo.toml", "deny.toml", "crates/**", "bins/**"]
status: stable
generated: { by: process:panograph-phase0, at: "2026-12-23T17:34:00Z" }
---

# Overview

Panograph replaces a Node.js/TypeScript runtime, standing daemon, and browser-based viewer with a single static Rust binary (`panograph` package, `pano` executable). Every design choice optimizes for post-ship **infra**, **operational**, and **maintenance** cost rather than build effort.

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
| 2 | `pano-extract` | `crates/pano-extract` | Single-pass AST walkers and document extractors emitting `FileFacts` and high-signal literals. |
| 2 | `pano-contracts` | `crates/pano-contracts` | 6 declarative rule primitives plus `.panograph/frameworks/*.toml` loader and stateful escape hatches. |
| 3 | `pano-resolve` | `crates/pano-resolve` | 5-pass typed resolver, Roaring package gating, Salsa interface-hash early cutoff, DBSP incremental synthesis. |
| 4 | `pano-query` | `crates/pano-query` | Selector algebra parser, `mmap` CSR traversal, branch guards, Body-First 4-tier knapsack, FTS5+FST hybrid, dead-code, virtual `simulate`, output formatters. |
| 5 | `pano-viz` | `crates/pano-viz` | Pure-Rust Sugiyama compound port-graph renderer (inline Kitty/iTerm2/Sixel/Braille, `.svg`, offline `.html`, ephemeral `127.0.0.1:0` sync). |
| 5 | `pano-tui` | `crates/pano-tui` | 6-view synchronous `ratatui` TUI with WCAG AA tokens and Context-Packet Basket. |
| 5 | `pano-mcp` | `crates/pano-mcp` | Sole crate linking `tokio` (`current_thread`) and `hyper`/`axum`: dual `stdio` + `SSE`/Streamable HTTP MCP, `/v1/*` remote/CI routes, file watcher, and opt-in `pano daemon`. |
| Bin | `panograph` (`pano`) | `bins/pano` | Thin `clap` CLI router with synchronous `fn main() -> ExitCode`. |

# Zero-`tokio` Sync CLI Boundary

1. `pano-core`, `pano-grammars`, `pano-storage`, `pano-workspace`, `pano-extract`, `pano-contracts`, `pano-resolve`, `pano-query`, `pano-viz`, and `pano-tui` never depend on `tokio`, `hyper`, or `axum`.
2. `bins/pano` uses a synchronous `fn main() -> ExitCode` (never `#[tokio::main]`). Local CLI commands read `graph.cg` and `delta.cg` directly via `mmap` with zero daemon IPC and zero HTTP.
3. Only `pano mcp`, opt-in `pano daemon`, and `pano index --watch` enter the `tokio` `current_thread` runtime inside `pano-mcp`.
4. Enforced structurally by `deny.toml` (`[bans]` wrappers `["pano-mcp", "panograph"]`) and `mise run check-zero-tokio`.

# D1 Storage & Five Mandatory `rkyv`/`mmap` UB Guardrails

D1 pairs `panograph.db` (bundled SQLite WAL + FTS5 + canonical metadata, contracts, literals, observed edges) with immutable 64-byte-aligned `graph.cg` (`rkyv` flat Pod SoA + bidirectional CSR + Roaring bitmaps + 4 `fst` lexicons), `<6 ms` `delta.cg`, and stacked worktree `overlay.{db,cg}`.

1. **Never `MmapMut`:** Import only read-only `memmap2::Mmap::map`. Build `.cg` files via `BufWriter<File>` -> `sync_all()` -> atomic `rename`.
2. **Strict 64-Byte Alignment & Bounds:** Verify `(mmap.as_ptr() as usize) % 64 == 0`, every section offset `% 64 == 0`, and `offset + byte_len <= mmap.len()` before forming typed slices.
3. **Flat `ArchivedSoaRoot` + O(1) `bytecheck`:** Zero recursive pointers or nested `ArchivedVec`. Validate header magic, endian marker, format version, file length, and section counts in O(1); run full `xxh3_128` verification after writes, on bounds anomalies, and under `pano check --health`.
4. **Clamped CSR Slices:** Guard every CSR slice with `start <= end && end <= col_dst.len()` via `.get()`. Corrupt `.cg` files return `Err(StorageError::CorruptSnapshot)` and fall back to `panograph.db` cleanly.
5. **`yoke` Lifetime Binding:** Wrap `GraphView` in `Yoke<GraphView<'static>, Arc<Mmap>>` so all zero-copy slices and `fst::Map` views borrow safely from `Arc<Mmap>` with zero hand-rolled self-referential `unsafe`.

# Phase 0 Verification Baseline

Measured on macOS arm64 (`--release`, thin LTO, stripped, `bins/pano` with `pano-mcp` gated behind the optional `mcp` feature):

- **Zero-`tokio` gate (`mise run check-zero-tokio`):** `0` `tokio`, `hyper`, or `axum` dependencies in both `pano-query` and `panograph`.
- **Release binary size (`target/release/pano`):** `4,377,456` bytes (`4.2 MiB`).
- **Cold-boot wall-clock latency (20 runs, `std::process` spawn):**
  - `./target/release/pano version`: median `3.440 ms` (min `3.201 ms`, p95 `3.779 ms`).
  - `./target/release/pano check --worktree` (git detection + 12 Cargo packages): median `4.080 ms` (min `3.732 ms`, p95 `4.365 ms`; internal git detection `0.80 ms`).
- **Workspace verification:** `cargo clippy --workspace --offline --all-targets -- -D warnings` clean (`0` errors); `cargo test --workspace --offline` passing `51` tests (`21` `pano-core`, `12` `pano-storage`, `9` `pano-workspace`, `3` `pano-query`, `6` `bins/pano` CLI E2E).
