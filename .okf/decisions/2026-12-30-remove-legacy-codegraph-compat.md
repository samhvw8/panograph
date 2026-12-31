---
type: Decision
title: Remove Legacy CodeGraph Compatibility and Migration Paths
description: Removes legacy `.codegraph/` (`v18`) read-only fallback, `.codegraphignore` fallback, `--prune-legacy`, `--replace-codegraph`, and active code/doc references while keeping MIT attribution in `NOTICE` and Credits.
tags: [panograph, decision, cleanup, storage, cli, mcp]
keywords: [legacy, migrate, prune-legacy, replace-codegraph, ignore, notice, credits]
status: stable
supersedes: []
related:
  - 2026-12-23-cli-mcp-ignore-and-version-lock.md
  - 2026-12-23-d1-storage-and-daemon-policy.md
generated: { by: process:panograph-cleanup, at: "2026-12-30T15:50:00Z" }
---

# Context

Once workspace repositories moved onto native `.panograph/` indexes, maintaining a parallel legacy `v18` SQLite reader, `.codegraphignore` fallback, `--prune-legacy`, and `--replace-codegraph` added dead surface, test fixtures, and conditional branches across `pano-core`, `pano-storage`, `pano-workspace`, `pano-query`, `pano-mcp`, `pano-tui`, and `bins/pano`.

# Decision

1. Delete legacy `.codegraph/codegraph.db` (`v18`) read-only fallback and migration code (`crates/pano-storage/src/legacy_v18.rs`, `EngineBackend::Legacy`, `ResolvedIndex::LegacyCodegraph`, `IndexState::LegacyCodegraph`, `Freshness::legacy_compat`, `MigrationAction::MigrateLegacyCodegraph`).
2. Delete `.codegraphignore` read-only fallback and `IgnoreSource::legacy_fallback`; `IMMUTABLE_SAFETY_DIRS` contains `.git/` and `.panograph/` only.
3. Remove CLI flags `--prune-legacy` (`pano migrate`) and `--replace-codegraph` (`pano setup`). Keep `pano migrate` strictly for `.panograph/` schema and `config.toml` upgrades.
4. Remove active legacy `.codegraph/` wording from plugins, rules, skills, and `AGENTS.md`.
5. Keep MIT copyright attribution in `NOTICE` and add a **Credits & Acknowledgments** section to `README.md` crediting CodeGraph and peer projects Panograph learned from.

This decision supersedes the legacy `.codegraph/` compatibility clauses in [CLI, MCP, Ignore Stack, Version-Lock, and Portable Snapshots](2026-12-23-cli-mcp-ignore-and-version-lock.md) (D2 legacy RO portion, `.codegraphignore` fallback, `--prune-legacy`) and [D1 Hybrid Storage Engine and Opt-In Daemon Policy](2026-12-23-d1-storage-and-daemon-policy.md).

# Consequences

- `QueryEngine` uses a single `Box<D1Backend>` path without `EngineBackend` dispatch.
- `pano-storage` and `pano-query` drop legacy `v18` migration/reader code and fixtures; 4 core ranking tests in `pano-query/tests/query_tests.rs` now run directly against native D1 `.panograph/` fixtures.
- Existing `0444`/`0555` read-only support for `.panograph/` indexes remains unchanged.
- `README.md` highlights git worktrees, multi-repo umbrellas, monorepos, and cross-language/cross-tier analysis alongside Credits & Acknowledgments.
