---
type: Decision
title: D1 Hybrid Storage Engine and Opt-In Daemon Policy
description: Locks D1 storage (bundled SQLite plus immutable mmap graph.cg, delta.cg, and stacked worktree overlays), 0444/0555 read-only safety, and daemonless-by-default execution.
tags: [decision, storage, d1, mmap, sqlite, daemon, worktree]
keywords: [rusqlite, rkyv, memmap2, roaring, fst, yoke, flock, wal, immutable, overlay, ub-guardrails, mode-off]
covers: ["crates/pano-storage/**", "crates/pano-core/**", "formal/**"]
status: stable
generated: { by: process:panograph-v3.6, at: "2026-12-26T11:45:00+07:00" }
---

# Context

Legacy `codegraph` stores TEXT-keyed rows in SQLite (`343 MB` on `gortex`), clones the full database per git worktree, requires a standing background daemon (`60-220 MB` idle RAM), and needs `writer.pid` / `rebuildHandover` workarounds to coordinate rebuilds. Panograph requires `<4 ms` cold CLI reads, `<6 ms` 1-file incremental sync, `0 B` idle RAM by default, and strict read-only safety on `0444`/`0555` repositories.

# Decision

## 1. D1 Hybrid Storage Architecture

Use a dual-store layout under `.panograph/`:

- **`panograph.db` (Schema v2):** Bundled SQLite (`rusqlite` with `bundled` and `modern_sqlite`, WAL + FTS5) storing integer-keyed canonical metadata, docstrings, signatures, persisted contracts, migrations, unresolved references, passive observed edges, FTS5 indexes (including high-signal error and config literals), `file_surfaces(file_id, surface_blob)` (canonical zstd-compressed `b"PFS2"` `PersistedFileSurface` blobs unifying untouched-file hydration across `sync`, `--force-compact`, and linked worktree overlays with zero disk re-reads), and `file_deps(dep_hash, file_id)` (Pass 1–5 recorded Salsa read-dependency hashes powering generic transitive fixpoint wakeup). Older Schema v1 databases upgrade automatically via `V1ToV2FileSurfacesAndDepsStep` (`pano migrate` or auto `FullIndexFallback` on first sync).
- **`graph.cg`**: Immutable 64-byte-aligned compiled graph snapshot (`rkyv` flat Pod SoA + forward/reverse CSR with `callsite_line` + Roaring bitmaps + 4 BurntSushi `fst` lexicons + `POSTINGS_U32`) opened read-only via `mmap`.
- **`delta.cg`**: Small incremental overlay written under a shared OS `flock` for fast `1..32` dirty-file updates (`<6 ms`), compacted atomically into `graph.<epoch+1>.cg` once thresholds are exceeded.
- **Stacked Worktree Overlays (`overlay.{db,cg}`)**: Linked git worktrees allocate node IDs in the bit-31 namespace (`[0x8000_0000 ..= 0xFFFF_FFFE]`, base IDs in `[1 ..= 0x7FFF_FFFF]`) and compose associatively over the main base snapshot with `<50 ms` spawn time and `<5 MB` typical delta size. `overlay.db` atomically updates `files`, `nodes`, `contracts`, `file_surfaces`, `file_deps`, and FTS5 tables for overlay files while keeping main's `panograph.db` 100% read-only.

Alternative storage engines lacking FTS5 or safe multi-process WAL/RO semantics (such as Turso) are rejected.

## 2. Read-Only (`0444`/`0555`) Fallback Protocol

1. Probe directory writability with `openat(O_CREAT|O_EXCL)` and immediate `unlink`.
2. When non-writable (`EACCES`/`EROFS`):
   - If `<db>-wal` is absent or `0` bytes: open SQLite with `?immutable=1` and `SQLITE_OPEN_READ_ONLY`, and `mmap` `graph.cg`/`delta.cg` directly (zero writes, zero cache copies).
   - If `<db>-wal` is non-empty: never pass `immutable=1`; stage `(db, -wal, -shm)` into `$XDG_CACHE_HOME/panograph/ro-cache/<blake3(repo_root)>/`, run `PRAGMA wal_checkpoint(TRUNCATE)`, atomically rename, and open the checkpointed copy read-only.

## 3. Five Mandatory `rkyv`/`mmap` UB Guardrails

All `.cg` readers and writers in `pano-storage` enforce the five guardrails defined in [Architecture Overview](../architecture/overview.md): read-only `Mmap::map` only (never `MmapMut`), strict 64-byte alignment and bounds checks, flat `ArchivedSoaRoot` with O(1) `bytecheck` + `xxh3_128`, clamped CSR slices with `StorageError::CorruptSnapshot` fallback to `panograph.db`, and `yoke` lifetime binding over `Arc<Mmap>`.

## 4. Opt-In Standing Daemon (`daemon.mode = "off"` Default)

- Default user config sets `[daemon] mode = "off"` (`0` background processes, `0 B` idle RAM).
- Users may opt in via `mode = "auto"` (`idle_ttl_secs = 900`, `max_repos = 8`) or `mode = "on"` (`pano daemon start|stop|status|restart`; OS service registration only on explicit `pano daemon install`).
- Hard opt-outs (`--no-daemon`, `PANO_DAEMON=0`, or user-global `mode = "off"`) always win over project config.
- **Single-source-of-truth invariant:** Local sync CLI reads never route through daemon IPC and never start `tokio`; they always `mmap` `graph.cg` + `delta.cg` directly. An active daemon only pre-writes `delta.cg` through the same OS `flock` single-writer lock and optionally multiplexes `--mcp-sse` / `daemon.sock`.

# Consequences

- Eliminates forced idle RAM, stale `writer.pid` locks, and wedged CLI reads when a daemon crashes.
- Requires formal concurrency verification (`formal/storage_concurrency.spock`), Miri checks, and fuzzing of malformed `.cg` inputs in Phase 0.
