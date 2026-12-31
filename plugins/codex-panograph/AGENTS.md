# Panograph Routing (Codex)

Use Panograph first for structural code, symbol, call-graph, blast-radius, and contract questions in repositories with `.panograph/` (including polyrepo umbrellas, monorepos, and linked worktrees).

- **MCP tools:** `mcp__panograph__pano_query` (`mode: "auto" | "flow" | "read" | "map"`, `scope`), `mcp__panograph__pano_impact` (`action: "blast" | "simulate" | "tests"`, `scope`), and `mcp__panograph__pano_audit` (`action: "health" | "contracts" | "dead_code" | "unreachable_files" | "cycles" | "communities" | "chokepoints" | "bridges"`, `scope`).
- **CLI (when no MCP tool is active):** `pano find`, `pano blast`, `pano simulate`, `pano check`, `pano status` (in umbrellas, default queries search all repos with a `1.30x` caller-location boost; narrow opt-in with `--in-repo <name|glob|.>` or `repo:`).
- **Text only -> `rg`:** reserve grep for log strings, config keys, TODOs, and filenames.
- **Uninitialized repos:** tell the user and ask before running `pano init` (`pano index`) on uninitialized code repos.
