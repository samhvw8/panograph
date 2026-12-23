# Decisions

* [CLI, MCP, Ignore Stack, Version-Lock, and Portable Snapshots](2026-12-23-cli-mcp-ignore-and-version-lock.md) - 2026-12-23T17:04: Locked CLI paradigm (D1), legacy RO policy (D2), dual-transport MCP and `/v1/*` remote sync (D3), TUI/git defaults (D4-D5), repo location (D6), 5-layer ignore stack, Version-Lock and `pano migrate`, and portable commit-keyed snapshots.
* [D1 Hybrid Storage Engine and Opt-In Daemon Policy](2026-12-23-d1-storage-and-daemon-policy.md) - 2026-12-23T17:02: Locked D1 SQLite + `mmap` `graph.cg`/`delta.cg`/worktree overlay architecture, `0444`/`0555` RO protocol, 5 UB guardrails, and daemonless-by-default (`mode = "off"`) execution.
