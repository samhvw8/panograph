# Panograph Routing (Codex)

Use Panograph first for structural code, symbol, call-graph, blast-radius, and contract questions in repositories with `.panograph/` or read-only `.codegraph/`.

- **MCP tools:** `mcp__panograph__pano_query` (`mode: "auto" | "flow" | "read" | "map"`), `mcp__panograph__pano_impact` (`action: "blast" | "simulate" | "tests" | "contracts"`), and `mcp__panograph__pano_audit` (`check: "health" | "contracts" | "dead_code" | "unreachable_files" | "cycles"`).
- **CLI (when no MCP tool is active):** `pano find`, `pano blast`, `pano simulate`, `pano check`, `pano status`.
- **Text only -> `rg`:** reserve grep for log strings, config keys, TODOs, and filenames.
- **Read-only legacy & uninitialized repos:** `.codegraph/codegraph.db` opens strictly read-only (edits do not auto-sync). Tell the user and ask before running `pano init` (`pano index`) or `pano migrate` on legacy `.codegraph/` or uninitialized code repos.
