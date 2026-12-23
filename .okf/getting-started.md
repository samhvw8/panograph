---
type: Guide
title: Getting Started with Panograph
description: Local build, check, formal verification, and OKF validation workflow for the Panograph Rust workspace.
tags: [panograph, rust, mise, getting-started]
keywords: [setup, build, cargo, mise, tasks, check-zero-tokio, formal, spock, okf]
status: stable
generated: { by: process:panograph-bootstrap, at: "2026-12-23T17:00:00Z" }
---

# Overview

Panograph (`pano`) is a local-first, single-binary Rust code intelligence CLI, TUI, and MCP server (`panograph` Cargo package, `pano` executable, `.panograph/` index directory). Its workspace lives at `/Users/samhv/workspace/tools/panograph`, while `/Users/samhv/workspace/oss/codegraph` remains a frozen read-only differential oracle.

See [Architecture Overview](architecture/overview.md) for the 11-crate workspace layout and [Decisions](decisions/index.md) for the locked design contracts.

# Prerequisites

- Rust toolchain (`rustc 1.85+`, edition `2024`; host runs `rustc 1.100.1` via rustup with no `mise.toml` version override).
- `mise` for workspace task execution.
- `spock` for formal concurrency checking (`formal/storage_concurrency.spock`).
- `okf` for validating this `.okf/` knowledge bundle.

# Common Tasks

| Task | Command | Purpose |
|---|---|---|
| Check all targets | `mise run check` | Runs `cargo check --workspace --all-targets`. |
| Build workspace | `mise run build` | Compiles all 11 library crates and `bins/pano`. |
| Release binary | `mise run release` | Builds stripped release binary (`cargo build --release -p panograph`). |
| Run tests | `mise run test` | Executes `cargo test --workspace`. |
| Async boundary gate | `mise run check-zero-tokio` | Verifies `cargo tree -p pano-query --edges normal` contains zero `tokio`, `hyper`, or `axum`. |
| Formal spec gate | `mise run formal` | Checks `formal/storage_concurrency.spock` with `spock check`. |
| Knowledge bundle gate | `mise run okf` | Runs `okf validate .okf --strict` (must pass with 0 errors and 0 warnings). |
