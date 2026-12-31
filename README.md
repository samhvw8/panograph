![Panograph — Local-First Code Intelligence](assets/hero-banner.jpg)

# Panograph (`pano`)

Single-binary, local-first code-intelligence engine for single repos, monorepos, multi-repo umbrellas, and git worktrees.

Panograph indexes 34 code languages, 9 document formats, and 3 embedded guest grammars (`html`, `yaml`, `graphql`, plus SQL) into a hybrid SQLite + memory-mapped graph store (D1). Local CLI queries run in under 7 ms and native agent hooks finish in under 2 ms with zero idle RAM (`daemon.mode = "off"` by default).

## Key Features

![Panograph Architecture Overview](assets/architecture-overview.jpg)

### Git Worktree Overlays

- **Zero-clone worktrees:** linked git worktrees stack a Bit-31 `overlay.cg` on top of the main checkout's immutable `graph.cg` snapshot instead of duplicating the database.
- **Umbrella-aware worktrees:** linked worktrees of a nested repo (including `.claude/worktrees/*` or `git worktree add ../wt`) map paths cleanly via `DualRootMapper` with zero sibling re-indexing and full cross-repo reads.

### Multi-Repo Umbrellas & Monorepos

- **Zero-config multi-repo indexing:** run `pano init` at a polyrepo root to index non-ignored nested `.git/` repositories and verified submodules into one `.panograph/` index, with linked worktrees pruned automatically.
- **Cross-repo flows, contracts, and blast radius:** default queries search all nested repos with a `1.30x` ranking boost for the repo containing `cwd`. Narrow opt-in with `--in-repo <NAME_OR_GLOB>`, the `repo:` selector predicate, or MCP `scope: "repo:."`.
- **Local-wins precedence:** running `pano init` inside a child repo creates its own local `<child>/.panograph/` index rather than rewriting the enclosing umbrella.
- **Monorepo package gating:** workspace manifest discovery (`Cargo.toml`, `package.json`, `pnpm-workspace.yaml`, `go.work`, `pyproject.toml`, and more) pairs with Roaring-bitmap package masks for fast package-scoped queries.

### Cross-Language & Cross-Tier Analysis

- **34 code languages:** TypeScript, TSX, JavaScript, JSX, Python, Go, Rust, Java, C, C++, C#, Ruby, PHP, Swift, Kotlin, R, Lua, Luau, Scala, Dart, Nix, VB.NET, Terraform, ArkTS, Solidity, Erlang, Objective-C, Pascal, COBOL, CFScript, CFQuery, TLA+ (with PlusCal), Spock, and Lean 4.
- **Documents, scripts, and configs:** 9 document formats, shell scripts (`sh`/`bash`/`zsh`, heredoc-safe with secret key-only extraction), and TOML/`mise.toml` task, dependency, and `[env]` key extractors.
- **Embedded language injection:** Tree-sitter `Parser::set_included_ranges` (depth `<= 2`) parses SQL, GraphQL, HTML, YAML, and code literals inside host strings with exact host line numbers and zero comment false positives.
- **37 built-in framework packs + custom `.scm` overlays:** connects frontend callers to backend HTTP routes, gRPC/RPC handlers, message topics, SQL/ORM tables, DI bindings, and secret-safe env keys across languages.

### Zero-Daemon Speed & Portable Storage

- **D1 hybrid store:** pairs bundled SQLite (`panograph.db`, WAL + FTS5) with 64-byte-aligned read-only `mmap` snapshots (`graph.cg`), `<6 ms` incremental `delta.cg`, and Bit-31 `overlay.{db,cg}`.
- **Direct local reads, zero background daemon:** local CLI queries mmap directly with zero daemon IPC, HTTP hop, or idle RAM.
- **Read-only (`0444`/`0555`) repo support:** opens clean read-only indexes via `?immutable=1` and stages non-empty `-wal` snapshots to `$XDG_CACHE_HOME/panograph/ro-cache/` with zero source writes.
- **Portable CI snapshots:** export and fetch commit-keyed `.tar.zst` bundles with `pano index --portable` and `pano publish`.

### Non-Embedding Semantic Search & Graph Audits

- **Deterministic ranking with no vector DB:** two-stage pre-saturation BM25F, Ronin identifier splitting, anchor-only Personalized PageRank, MaxIDF RRF fusion, an abstention gate for absent concepts, and Sainte-Lague token-budget packing.
- **14-predicate Selector Algebra:** combine `sym:`, `pkg:`, `repo:`, `file:`, `kind:`, `diff:`, `dead:`, `orphans:`, `contract:`, `test:`, `observed:`, `cycles:`, `impl:`, `lit:`/`literal:`, `gen:`, `in:`, and `out:` with `&`, `|`, `~`, `->`, `<-`, and `~>`.
- **Impact & virtual refactoring:** un-truncated `pano blast --tests` (with static and `[OBS]` coverage evidence) and `<1 ms` pre-edit `pano simulate` (`remove`, `rename`, `change_sig`, `change_route`, `drop_column`).
- **Architecture audits:** cross-tier contract checks, 18-bucket dead code, Tarjan SCC import cycles, seeded 3-phase CSR Leiden communities, Lengauer-Tarjan chokepoints, and iterative Tarjan bridges.

### Built-in Visual Graphs & Terminal UI

- **Visual graphs:** `pano viz` renders Sugiyama compound port graphs to SVG, HTML, or inline terminal output.
- **Terminal UI:** `pano tui` opens a 6-view synchronous `ratatui` explorer with a Context-Packet Basket.

### All-Harness Native Integration

- **Dual-transport 3-tool MCP server:** `pano_query`, `pano_impact`, and `pano_audit` over `stdio` (default) or loopback Streamable HTTP+SSE (`/mcp`, `/sse`, `/message`, `/v1/*`).
- **8 harnesses + `hordo`:** committed plugin bundles, `<2 ms` native hooks (`session-start`, `prompt`, `pre-tool`), and drift checking via `pano setup`.

## Install

### With `mise` (Recommended)

```bash
mise use -g github:samhvw8/panograph
pano --version
```

### With `curl` (`SHA256SUMS`-Verified)

```bash
curl -fsSL https://raw.githubusercontent.com/samhvw8/panograph/main/install.sh | sh
```

### From Source

```bash
cargo install --git https://github.com/samhvw8/panograph --locked panograph
```

## Configure Agent Harnesses (All 8 Harnesses + `hordo`)

```bash
# Preview MCP + hook + plugin setup across claude, agy, codex, omp, opencode, pi, cursor, and gemini:
pano setup --dry-run

# Apply configuration (also available as `pano install`):
pano setup --yes

# Check for drift without writing (exits 1 if out of date):
pano setup --check
```

Committed first-class plugin bundles embedded directly into `pano setup` (`pano install`):

| Harness | Committed Bundle | Install / Usage |
| --- | --- | --- |
| **Claude Code** | `.claude-plugin/`, `.mcp.json`, `hooks/hooks.json`, `skills/panograph/` | `pano install --harness claude --yes` or Claude plugin marketplace |
| **Antigravity (`agy`)** | `plugins/agy-panograph/` (`plugin.json`, root `hooks.json`, `mcp_config.json`, `rules/AGENTS.md`, `skills/`) | `pano install --harness agy --yes` or `agy plugin install` |
| **Codex** | `plugins/codex-panograph/` (`hooks.json`, `config.toml`, `AGENTS.md`, `skills/`) | `pano install --harness codex --yes` |
| **omp** | `plugins/omp-panograph/` (`panograph.ts`, `mcp.json`) | `pano install --harness omp --yes` |
| **OpenCode 2** | `plugins/opencode-panograph/` (`panograph.ts`, `opencode.json`) | `pano install --harness opencode --yes` |
| **pi** | `plugins/pi-panograph/` (`panograph.ts`, `mcp.json`) | `pano install --harness pi --yes` |
| **Cursor** | `.cursor-plugin/`, `.mcp.json`, `rules/panograph.mdc`, `hooks/hooks.json`, `skills/` | `pano install --harness cursor --yes` (`~/.cursor/plugins/local/panograph/`) |
| **Gemini CLI** | `gemini-extension.json`, `rules/panograph.md`, `hooks/hooks.json`, `skills/` | `gemini extensions install https://github.com/samhvw8/panograph` or `pano install --harness gemini --yes` |
| **hordo** | `hooks/panograph/`, `skills/panograph/`, `rules/panograph.md` | `hordo install samhvw8/panograph skills/panograph --link default && hordo install samhvw8/panograph hooks/panograph --link default` |

## Quick Reference

```bash
# Initialize / index (supports single repos, monorepos, umbrellas, and linked worktrees)
pano init      # alias of `pano index`
pano index --portable
pano sync

# Search symbols, references, and cross-tier flows (14-predicate Selector Algebra)
pano map
pano find 'markRead ~> mark_notification_read'
pano find 'file:src/auth/* kind:fn'
pano find 'handleOrder <-2'
pano find --in-repo api handleOrder       # opt-in narrowing inside an umbrella index
pano find --in-repo . handleOrder         # restrict to the child repo at cwd

# Blast radius (--limit 0 default) and <1 ms virtual pre-edit simulation
pano blast handleOrder --tests
pano simulate handleOrder --sim remove
pano simulate /api/orders --sim change_route --to /api/v2/orders
pano simulate table::orders --sim drop_column --to legacy_col

# Contracts, dead code, cycles, topology audits, ignore diagnostics, and status
pano check --contracts all
pano check --dead
pano check --cycles
pano check --communities
pano check --chokepoints
pano check --bridges
pano check --why-ignored path/to/file
pano status

# Built-in Sugiyama visual graph & 6-view TUI
pano viz 'QueryEngine::blast' --out graph.svg
pano tui

# Dual-transport 3-tool MCP server (stdio default, or loopback SSE/Streamable HTTP)
pano mcp
pano mcp --sse --listen 127.0.0.1:7521 --token "$PANO_TOKEN"

# SSD-safe local usage telemetry (~/.local/state/panograph/usage.jsonl)
pano telemetry
pano telemetry zero-hits
pano telemetry off    # or PANO_TELEMETRY=0
```

## Custom `.scm` Overlay Packs (No Rebuilds Required)

Add repo-local packs under `.panograph/frameworks/*.toml` (`schema_version = 1`) using `primitive = "ts_query"` with `emit = "route" | "mount" | "client" | "topic" | "di" | "table" | "flow" | "guard" | "orm" | "schema" | "env" | "inject"`.

- `emit = "env"` enforces `EnvKeyOnly` key-only sanitization (secret values are structurally stripped).
- `emit = "inject"` runs Tree-sitter `Parser::set_included_ranges` (depth `<= 2`) to parse embedded SQL, GraphQL, HTML, YAML, and code literals with exact host line numbers and zero comment false positives.

## SSD-Safe Local Telemetry

Panograph records compact local usage metrics (`~/.local/state/panograph/usage.jsonl`) to surface zero-hit queries and latency regressions without SSD write amplification:

- Single POSIX `O_APPEND` `write(2)` per CLI or firing hook event; zero SQLite writes and zero `fsync`.
- Zero disk writes on no-op hooks.
- 60-second in-memory RAM batching with shutdown flush in `pano mcp` and `pano daemon`.
- `O(1)` 2-file ring rotation (`2 MiB` active + `2 MiB` previous = `<= 4 MiB` hard cap).
- Secret scrubbing on query snippets (`Bearer`, `sk-`, `ghp_`, `github_pat_`, `KEY=VALUE`, URL credentials/queries, high-entropy tokens).
- Disable anytime with `pano telemetry off` or `PANO_TELEMETRY=0`.

## Credits & Acknowledgments

Panograph builds on ideas and open-source work from these projects:

- **[CodeGraph](https://github.com/colbymchenry/codegraph)** (MIT, Colby Mchenry): Tree-sitter grammar patches, language extractor foundation, and original inspiration (see [NOTICE](NOTICE)).
- **[gortex](https://github.com/zzet/gortex)**: compact path-legend wire formatting, cross-language HTTP client and wrapper linking, key-only env and contract canonicalization, and binding/generated demotion ideas.
- **[code-review-graph](https://github.com/tirth8205/code-review-graph)**: FTS5 `AND`-first / `OR`-fallback search heuristics, built-in call filtering, and low-confidence retrieval notes.
- **[jcodemunch-mcp](https://github.com/jgravelle/jcodemunch-mcp)**: compact path-legend wire output ideas.
- **[codebase-memory-mcp](https://github.com/DeusData/codebase-memory-mcp)**: scoped multi-repo architecture views and declarative/infra graph indexing ideas.
- **[Tree-sitter](https://tree-sitter.github.io/tree-sitter/)** and upstream grammar maintainers for the parsers that power extraction and embedded language injection.

## License

MIT. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
