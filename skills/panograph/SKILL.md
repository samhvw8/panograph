---
name: panograph
description: "Query, trace cross-tier flows, compute blast radius, run pre-edit refactor simulations, audit contracts/dead-code/cycles, render Sugiyama graphs, and inspect local telemetry with Panograph (`pano` CLI and `pano_query`/`pano_impact`/`pano_audit` MCP tools). Works on `.panograph/` indexes (including polyrepo umbrellas and linked worktrees) and opens legacy `.codegraph/codegraph.db` repositories read-only."
---

# Panograph (`pano`)

Single-binary Rust code-intelligence kernel for multi-language repositories. Prefer Panograph over grepping whenever answering symbol, call-graph, impact, contract, or architecture questions in an indexed repository (`.panograph/` or legacy `.codegraph/` opened strictly read-only).

## MCP Tools (Primary When Available)

| Tool | Actions / Modes | Use When |
| --- | --- | --- |
| `pano_query` | `mode: "auto" \| "flow" \| "read" \| "map"`, `scope`, `epoch` | Find symbols, trace `A ~> B` call/HTTP/topic/SQL flows, read exact line-numbered bodies, or map repo topology. Pass your previous `epoch=N` to compress unchanged bodies to 1-line `@seen` refs. |
| `pano_impact` | `action: "blast" \| "simulate" \| "tests"`, `scope` | Compute un-truncated blast radius (`limit=0`), run `<1 ms` pre-edit simulation (`remove`, `rename`, `change_sig`, `change_route`, `drop_column`), or list affected tests. |
| `pano_audit` | `action: "health" \| "contracts" \| "dead_code" \| "unreachable_files" \| "cycles" \| "communities" \| "chokepoints" \| "bridges"`, `scope`, `gamma` | Check index freshness, cross-tier contract drift/orphans, 18-bucket dead code, Tarjan SCC cycles, seeded Leiden module clusters, Lengauer-Tarjan dominators, or Tarjan articulation points & bridges. |

Notes:
- Pass `project_path` when querying another indexed repository (umbrella children share one pooled `QueryEngine`).
- OpenCode prefixes tools as `panograph_pano_query`, `panograph_pano_impact`, `panograph_pano_audit`.
- Legacy `.codegraph/codegraph.db` (`v18`) repositories open strictly read-only (edits do not auto-sync and `.scm`/worktree overlays are inactive). Tell the user and ask before running `pano init` (`pano index`) or `pano migrate` to upgrade to `.panograph/`.
- Uninitialized code repositories (no `.panograph/` or `.codegraph/`): tell the user and ask before running `pano init` (`pano index`).

## Umbrella Polyrepos & Worktrees

- **Zero-config umbrella indexing:** `pano init` in a polyrepo root indexes non-ignored nested `.git/` repos and verified submodules into one `.panograph/`, always prunes linked git worktrees, and prints `nested_repos=N pruned_worktrees=M` (+ a 1-line hint if `.gitignore` excluded nested repos).
- **Local-wins precedence:** `pano init` inside a child repo always creates a local `<child>/.panograph/` instead of re-indexing the enclosing umbrella.
- **Default query = ALL repos (opt-in narrowing):**
  - When `cwd` / `-C` / `project_path` resolves inside a nested child repo, default `find` still searches all repos with a `1.30x` ranking boost for the active repo, `read`/`--lines` falls back to child-relative paths, `blast`/`tests` disambiguates multi-repo seeds while traversing all repos, and headers show `[umbrella: N repos · cwd: repo:<name>]`.
  - Narrow opt-in with CLI `--in-repo <NAME_OR_GLOB>` (or `--all-repos`), Selector `repo:<name|prefix|glob|.|*|all|a,b>`, or MCP `scope: "repo:."`.
  - Cross-repo `contracts` scoped to one repo preserve `[Matched]` status when the counterpart lives in a sibling repo.
- **Prefix-mapped worktree overlays:** Linked worktrees of a nested repo (nested `.claude/worktrees/*` or external `git worktree add ../wt`) stack a Bit-31 overlay against the umbrella snapshot using `DualRootMapper` — zero sibling re-extraction, full sibling reads.

## CLI Cheat-Sheet (Direct `mmap`, `<7 ms` Cold Boot)

```bash
pano init                                           # Initialize .panograph/ (alias of `pano index`; `-i` compat flag accepted)
pano find 'markRead ~> mark_notification_read'      # Cross-tier flow (HTTP / Topic / SQL / RPC)
pano find 'file:src/auth/* kind:fn'                 # Scoped symbol search with full Tier-1 SRC
pano find --in-repo api handleOrder                 # Opt-in narrow umbrella query (`--in-repo .` for cwd repo, `--all-repos` for all)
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
pano status                                         # Freshness, epoch, umbrella & worktree overlay state
pano viz 'QueryEngine::blast' --out graph.svg       # Pure-Rust Sugiyama SVG/HTML/terminal preview
pano telemetry                                      # Local SSD-safe usage summary & zero-hit queries
```

## Selector Algebra (`VALID_PREDICATES`)

- **Predicates:** `sym:<name>`, `pkg:<pkg>`, `repo:<name|prefix|glob|.|*|all|a,b>`, `file:<glob>`, `kind:<fn|class|method|route|...>`, `diff:<range>`, `dead:<private|all>`, `orphans:<src|all>`, `contract:<kind|status|key>`, `test:<0|1>`, `observed:<source>`, `cycles:<...>`, `impl:<sym>`, `lit:<text>` / `literal:<text>`, `gen:<0|1>`, `in:<container>`, `out:<...>`.
- **Operators:** `A & B` (intersect), `A | B` (union), `~A` (negate), `A -> B` (direct edge), `A <- B` (callers), `A ~> B` (multi-hop flow), `A ~>3 B` (bounded hops), `A ~> W ~> B` (strict waypoint flow).

## Custom Framework & `.scm` Overlays (Zero Rust Rebuilds)

Place repo-local TOML packs in `.panograph/frameworks/*.toml` (`schema_version = 1`) using `primitive = "ts_query"` with `emit = "route" | "mount" | "client" | "topic" | "di" | "table" | "flow" | "guard" | "orm" | "schema" | "env" | "inject"`.

- `emit = "env"` strips secret values via `EnvKeyOnly::strict_key` (key names + `file:line` only).
- `emit = "inject"` with `inject_language = "sql" | "graphql" | "html" | "yaml" | ...` parses embedded DSL strings via native `Parser::set_included_ranges` with exact host line offsets and zero comment false positives.

## Formal Specs, Shell Scripts, TOML & Local Config

- **Pure-Rust extractors (zero new C grammars):** TLA+ (`.tla`), Spock (`.spock`), Lean 4 (`.lean`), shell scripts (`.sh`/`.bash`/`.zsh`, heredoc-safe with `EnvKeyOnly` secret stripping), and TOML (`.toml`, with `mise.toml`/`.mise.toml`/`mise.*.toml`/`mise/config.toml` task, `depends`, script-ref, and `[env]` key-only extraction).
- **Config layering (`CLI > env > local > project > global`):**
  - Global: `~/.config/panograph/config.toml`
  - Project (committed): `.panograph/config.toml`
  - Local (gitignored per-machine override): `.panograph/config.local.toml` (also supports `[ignore] excludes = [...]`)
- **TOML indexing mode:** `[index] toml = "all" | "mise_only" | "off"` (default `"all"`), env `PANO_TOML` / `PANO_INDEX_TOML`, CLI `--toml <MODE>`.
