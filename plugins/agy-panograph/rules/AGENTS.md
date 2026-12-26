# Panograph Routing (Antigravity)

Use Panograph first for structural code, symbol, call-graph, blast-radius, and contract questions in repositories with `.panograph/` or read-only `.codegraph/`.

- **MCP (`call_mcp_tool`):** `ServerName: "panograph"`, `ToolName: "pano_query"` (`mode: "auto" | "flow" | "read" | "map"`), `"pano_impact"` (`action: "blast" | "simulate" | "tests" | "contracts"`), or `"pano_audit"` (`check: "health" | "contracts" | "dead_code" | "unreachable_files" | "cycles"`).
- **CLI (headless or subagent without MCP):** `pano find`, `pano blast`, `pano simulate`, `pano check`, `pano status`.
- **Text only -> `rg`:** reserve grep for log strings, config keys, TODOs, and filenames.
- **Read-only legacy & uninitialized repos:** `.codegraph/codegraph.db` opens strictly read-only (edits do not auto-sync). Tell the user and ask before running `pano init` (`pano index`) or `pano migrate` on legacy `.codegraph/` or uninitialized code repos.
