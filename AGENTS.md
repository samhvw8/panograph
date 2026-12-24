# AGENTS.md

Canonical project guidance for Panograph (`pano`).

Project knowledge lives in .okf/. Update it in the same change as the code it describes, and run the validator.

## Project Overview

Panograph is a local-first, single-binary Rust code intelligence tool (`panograph` package, `pano` CLI binary, `.panograph/` index directory). It indexes multi-language repositories into a hybrid SQLite + memory-mapped graph store (D1), serves sub-5 ms synchronous CLI queries and prompt hooks with zero idle RAM by default (`daemon.mode = "off"`), exposes a 3-tool MCP server over `stdio` and `SSE`/Streamable HTTP, and includes a `ratatui` TUI plus pure-Rust visual graph renderer.

Legacy `.codegraph/codegraph.db` (`v18`) repositories are opened strictly read-only until explicit `pano migrate` / `pano index --migrate`. Never mutate `/Users/samhv/workspace/oss/codegraph`.

## Workspace Layout (11 Library Crates + Binary)

```text
Layer 0 — Pure domain types (zero I/O, zero async)
  crates/pano-core        NodeId(u32), FileId(u32), PkgId(u16), NodeKind, EdgeKind,
                          VersionEnvelope, Selector AST, Contract & Error types

Layer 1 — Grammars, D1 storage & monorepo discovery (100% sync, zero tokio)
  crates/pano-grammars    Tree-sitter grammars + patched scanners + require_signed_char()
  crates/pano-storage     D1 hybrid store: bundled SQLite (WAL+FTS5), mmap graph.cg,
                          delta.cg, worktree overlay.{db,cg}, 0444 RO fallback, v18 RO,
                          versioned migrations & portable commit-keyed snapshots
  crates/pano-workspace   Monorepo manifests, 5-layer BurntSushi ignore engine,
                          blake3 ignore_fingerprint, --why-ignored, gix plumbing

Layer 2 — Single-pass extraction & declarative contracts (sync + lazy rayon)
  crates/pano-extract     AST walkers + document extractors emitting FileFacts & literals
  crates/pano-contracts   7 declarative rule primitives (incl. ts_query), 34 packs + .panograph/frameworks/*.toml

Layer 3 — Typed resolution & incremental synthesis (sync + lazy rayon)
  crates/pano-resolve     5-pass typed resolver, Roaring package gating, Salsa cutoff,
                          DBSP incremental synthesis

Layer 4 — Query engine, selector algebra & formatters (strictly zero tokio)
  crates/pano-query       Selector parser, mmap CSR traversal, branch guards,
                          Body-First 4-tier knapsack, FTS5+FST hybrid, dead-code, simulate

Layer 5 — Human & agent surfaces
  crates/pano-viz         Pure-Rust Sugiyama port-graph renderer (SVG, HTML, inline, sync)
  crates/pano-tui         6-view ratatui TUI + Context-Packet Basket (sync)
  crates/pano-mcp         SOLE crate linking tokio + hyper/axum: dual stdio + SSE/HTTP
                          (/mcp, /sse, /message, /v1/*, /healthz) + opt-in pano daemon

Binary entrypoint
  bins/pano               Package `panograph`, [[bin]] name = "pano" (sync fn main)
```

## Hard Boundary: Zero `tokio`/`hyper`/`axum` on Sync CLI Paths

- `pano-core`, `pano-grammars`, `pano-storage`, `pano-workspace`, `pano-extract`, `pano-contracts`, `pano-resolve`, `pano-query`, `pano-viz`, and `pano-tui` **must never** depend on `tokio`, `hyper`, or `axum`.
- `bins/pano` keeps a synchronous `fn main() -> ExitCode` (never `#[tokio::main]`). Local CLI reads always `mmap` `graph.cg` + `delta.cg` directly — never via daemon IPC or HTTP.
- Only `pano mcp`, opt-in `pano daemon`, and `pano index --watch` enter the `tokio` `current_thread` runtime inside `pano-mcp`.
- Enforced by `deny.toml` and `mise run check-zero-tokio`.

## Tasks (`mise`)

```bash
mise run build             # cargo build --workspace
mise run release           # cargo build --release -p panograph
mise run test              # cargo test --workspace
mise run check             # cargo check --workspace --all-targets
mise run check-zero-tokio  # verify zero tokio/hyper/axum in pano-query
mise run formal            # spock check formal/storage_concurrency.spock
mise run okf               # okf validate .okf --strict
```

## D1 Storage & 5 Mandatory `rkyv`/`mmap` UB Guardrails

D1 pairs `panograph.db` (bundled SQLite WAL + FTS5 + canonical metadata, contracts, literals, observed edges) with immutable 64-byte-aligned `graph.cg` (`rkyv` flat Pod SoA + bidirectional CSR + Roaring bitmaps + 4 `fst` lexicons), `<6 ms` `delta.cg`, and stacked worktree `overlay.{db,cg}`. All stored paths are repo-relative POSIX paths only.

1. **Never `MmapMut`:** Import only read-only `memmap2::Mmap::map`. Build `.cg` files via `BufWriter<File>` -> `sync_all()` -> atomic `rename`.
2. **Strict 64-Byte Alignment & Bounds:** Verify `(mmap.as_ptr() as usize) % 64 == 0`, every section offset `% 64 == 0`, and `offset + byte_len <= mmap.len()` before forming any typed slice.
3. **Flat `ArchivedSoaRoot` + O(1) `bytecheck`:** Zero recursive pointers or nested `ArchivedVec`. Validate header magic, endian marker, format version, file length, and section counts in O(1); verify `xxh3_128` after writes, on bounds anomalies, and under `pano check --health`.
4. **Clamped CSR Slices:** Check `start <= end && end <= col_dst.len()` via `.get()`. Corrupt `.cg` files return `Err(StorageError::CorruptSnapshot)` and fall back to `panograph.db` — never panic.
5. **`yoke` Lifetime Binding:** Bind zero-copy slices and `fst::Map` lifetimes to `Arc<Mmap>` via `yoke` with zero hand-rolled self-referential `unsafe`.

Read-only (`0444`/`0555`) repos never receive writes: if `-wal` is absent or 0 bytes, open with `?immutable=1`; if `-wal` is non-empty, stage `(db, -wal, -shm)` to `$XDG_CACHE_HOME/panograph/ro-cache/<repo_hash>/`, checkpoint `TRUNCATE`, and open the staged copy read-only.

## Conventions

- **Ignore stack:** Use BurntSushi `ignore` (5 layers: safety defaults -> gitignore -> `~/.config/panograph/ignore` -> `.panographignore` / `.codegraphignore` RO fallback -> CLI flags) with `blake3` `ignore_fingerprint` reconciliation.
- **Version-Lock:** `.panograph/current.manifest` carries `VersionEnvelope`; config and framework TOMLs require top-level `schema_version = 1`; upgrades go through idempotent `pano migrate`.
- **Daemon policy:** Opt-in (`[daemon] mode = "off"` by default); `PANO_DAEMON=0`, `--no-daemon`, and user-global `mode = "off"` always win.
