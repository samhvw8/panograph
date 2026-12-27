---
name: panograph
description: "Query, trace cross-tier flows, compute blast radius, run pre-edit refactor simulations, audit contracts/dead-code/cycles, render Sugiyama graphs, and inspect local telemetry with Panograph (`pano` CLI and `pano_query`/`pano_impact`/`pano_audit` MCP tools). Works on `.panograph/` indexes and opens legacy `.codegraph/codegraph.db` repositories read-only."
---

# Panograph (`pano`)

Single-binary Rust code-intelligence kernel for multi-language repositories. Prefer Panograph over grepping whenever answering symbol, call-graph, impact, contract, or architecture questions in an indexed repository (`.panograph/` or legacy `.codegraph/` opened strictly read-only).

## MCP Tools (Primary When Available)

| Tool | Actions / Modes | Use When |
| --- | --- | --- |
| `pano_query` | `mode: "auto" \| "flow" \| "read" \| "map"`, `epoch` | Find symbols, trace `A ~> B` call/HTTP/topic/SQL flows, read exact line-numbered bodies, or map repo topology. Pass your previous `epoch=N` to compress unchanged bodies to 1-line `@seen` refs. |
| `pano_impact` | `action: "blast" \| "simulate" \| "tests" \| "contracts"` | Compute un-truncated blast radius (`limit=0`), run `<1 ms` pre-edit simulation (`remove`, `rename`, `change_sig`, `change_route`, `drop_column`), list affected tests, or inspect contracts. |
| `pano_audit` | `action: "health" \| "contracts" \| "dead_code" \| "unreachable_files" \| "cycles" \| "communities" \| "chokepoints" \| "bridges"`, `gamma` | Check index freshness, cross-tier contract drift/orphans, 18-bucket dead code, Tarjan SCC cycles, seeded Leiden module clusters, Lengauer-Tarjan dominators, or Tarjan articulation points & bridges. |

Notes:
- Pass `project_path` when querying another indexed repository.
- OpenCode prefixes tools as `panograph_pano_query`, `panograph_pano_impact`, `panograph_pano_audit`.
- Legacy `.codegraph/codegraph.db` (`v18`) repositories open strictly read-only (edits do not auto-sync and `.scm`/worktree overlays are inactive). Tell the user and ask before running `pano init` (`pano index`) or `pano migrate` to upgrade to `.panograph/`.
- Uninitialized code repositories (no `.panograph/` or `.codegraph/`): tell the user and ask before running `pano init` (`pano index`).

## CLI Cheat-Sheet (Direct `mmap`, `<7 ms` Cold Boot)

```bash
pano init                                           # Initialize .panograph/ (alias of `pano index`; `-i` compat flag accepted)
pano find 'markRead ~> mark_notification_read'      # Cross-tier flow (HTTP / Topic / SQL / RPC)
pano find 'file:src/auth/* kind:fn'                 # Scoped symbol search with full Tier-1 SRC
pano find 'handleOrder <-2'                         # Callers up to 2 hops (`->2` for callees)
pano blast handleOrder --tests                      # Full blast radius (--limit 0 default) + affected tests
pano simulate handleOrder --sim remove              # Pre-edit virtual refactor simulation
pano simulate /api/orders --sim change_route --to /api/v2/orders
pano simulate table::orders --sim drop_column --to legacy_col
pano check --contracts all                          # HTTP, Table, Topic, Env, GraphQL, DI contracts
pano check --dead                                   # 18-bucket dead-code audit
pano check --cycles                                 # Tarjan SCC module cycles
pano check --communities                            # Seeded 3-phase CSR Leiden module clusters (--gamma 0.25)
pano check --chokepoints                            # Lengauer-Tarjan architectural dominators
pano check --bridges                                # Iterative Tarjan articulation points & bridges
pano check --why-ignored path/to/file               # Explain 5-layer ignore decision
pano status                                         # Freshness, epoch, worktree overlay state
pano viz 'QueryEngine::blast' --out graph.svg       # Pure-Rust Sugiyama SVG/HTML/terminal preview
pano telemetry                                      # Local SSD-safe usage summary & zero-hit queries
```

## 14-Predicate Selector Algebra

- **Predicates:** `sym:<name>`, `file:<glob>`, `kind:<fn|class|method|route|...>`, `lang:<lang>`, `pkg:<pkg>`, `in:<container>`, `~test:<0|1>`, `exported:<bool>`, `contract:<kind|key>`, `dead:<bool>`, `changed:<bool>`, `lines:<start-end>`, `depth:<n>`, `budget:<tokens>`.
- **Operators:** `A & B` (intersect), `A | B` (union), `!A` (negate), `A -> B` (direct edge), `A <- B` (callers), `A ~> B` (multi-hop flow), `A ~>3 B` (bounded hops), `A ~> W ~> B` (strict waypoint flow).

## Custom Framework & `.scm` Overlays (Zero Rust Rebuilds)

Place repo-local TOML packs in `.panograph/frameworks/*.toml` (`schema_version = 1`) using `primitive = "ts_query"` with `emit = "route" | "mount" | "client" | "topic" | "di" | "table" | "flow" | "guard" | "orm" | "schema" | "env" | "inject"`.

- `emit = "env"` strips secret values via `EnvKeyOnly::strict_key` (key names + `file:line` only).
- `emit = "inject"` with `inject_language = "sql" | "graphql" | "html" | "yaml" | ...` parses embedded DSL strings via native `Parser::set_included_ranges` with exact host line offsets and zero comment false positives.
