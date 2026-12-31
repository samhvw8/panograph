# Panograph Routing (Antigravity)

Use Panograph first for structural code, symbol, call-graph, blast-radius, and contract questions in repositories with `.panograph/` (including polyrepo umbrellas, monorepos, and linked worktrees).

- **MCP (`call_mcp_tool`):** `ServerName: "panograph"`, `ToolName: "pano_query"` (`mode: "auto" | "flow" | "read" | "map"`, `scope`), `"pano_impact"` (`action: "blast" | "simulate" | "tests"`, `scope`), or `"pano_audit"` (`action: "health" | "contracts" | "dead_code" | "unreachable_files" | "cycles" | "communities" | "chokepoints" | "bridges"`, `scope`).
- **CLI (headless or subagent without MCP):** `pano find`, `pano blast`, `pano simulate`, `pano check`, `pano status` (in umbrellas, default queries search all repos with a `1.30x` caller-location boost; narrow opt-in with `--in-repo <name|glob|.>` or `repo:`).
- **Text only -> `rg`:** reserve grep for log strings, config keys, TODOs, and filenames.
- **Uninitialized repos:** tell the user and ask before running `pano init` (`pano index`) on uninitialized code repos.
