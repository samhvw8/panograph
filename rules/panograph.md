---
description: "Route structural code, symbol, call-graph, blast-radius, and contract questions to Panograph before grep"
alwaysApply: true
---

# Panograph (Code Intelligence)

Use Panograph first for structural code questions in repositories with `.panograph/` or legacy `.codegraph/` (opened strictly read-only).

- **Code questions -> Panograph:** how a symbol works or reaches another symbol (`A ~> B`), callers/callees (`<-` / `->`), blast radius, pre-edit refactor simulation, cross-tier HTTP/topic/SQL/DI contracts, dead code, and module cycles.
  - **MCP tools:** `pano_query` (`mode: "auto" | "flow" | "read" | "map"`), `pano_impact` (`action: "blast" | "simulate" | "tests" | "contracts"`), and `pano_audit` (`check: "health" | "contracts" | "dead_code" | "unreachable_files" | "cycles"`).
  - **CLI (when no MCP tool is active):** `pano find`, `pano blast`, `pano simulate`, `pano check`, `pano status`.
- **Text questions -> grep/glob:** log strings, config keys, TODOs, and file paths.
- **Trust the returned bodies:** Panograph returns verbatim line-numbered source; open a file directly only to edit it or when a staleness banner names it.
- **Index lifecycle:** Legacy `.codegraph/codegraph.db` opens strictly read-only (edits do not auto-sync); tell the user and ask before running `pano init` (`pano index`) or `pano migrate` to upgrade. On uninitialized code repositories (no `.panograph/`), tell the user and ask before running `pano init`.
