# Panograph (`pano`)

Single-binary, local-first Rust code-intelligence kernel for multi-language repositories.

Panograph indexes 31 code languages, 9 document formats, and 3 embedded guest grammars (`html`, `yaml`, `graphql`) into a D1 hybrid store (bundled SQLite v2 + 64-byte-aligned read-only `mmap` `graph.cg` + `<6 ms` `delta.cg` + bit-31 linked git worktree overlays). Local CLI queries and `<2 ms` hooks run synchronously with zero idle RAM (`daemon.mode = "off"` by default), and legacy `.codegraph/codegraph.db` (`v18`) indexes open strictly read-only.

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

# Replace legacy codegraph MCP/hook entries cleanly:
pano setup --replace-codegraph --yes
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
# Initialize / index and incrementally sync
pano init      # alias of `pano index` (`-i` compat flag accepted)
pano index
pano sync

# Search symbols, references, and cross-tier flows (14-predicate Selector Algebra)
pano find 'markRead ~> mark_notification_read'
pano find 'file:src/auth/* kind:fn'
pano find 'handleOrder <-2'

# Blast radius (--limit 0 default) and <1 ms virtual pre-edit simulation
pano blast handleOrder --tests
pano simulate handleOrder --sim remove
pano simulate /api/orders --sim change_route --to /api/v2/orders
pano simulate table::orders --sim drop_column --to legacy_col

# Contracts, dead code, cycles, ignore diagnostics, and status
pano check --contracts all
pano check --dead
pano check --cycles
pano check --why-ignored path/to/file
pano status

# Pure-Rust Sugiyama visual graph & 6-view synchronous TUI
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

## Custom `.scm` Overlay Packs (Zero Rust Rebuilds)

Add repo-local packs under `.panograph/frameworks/*.toml` (`schema_version = 1`) using `primitive = "ts_query"` with `emit = "route" | "mount" | "client" | "topic" | "di" | "table" | "flow" | "guard" | "orm" | "schema" | "env" | "inject"`.

- `emit = "env"` enforces `EnvKeyOnly` key-only sanitization (secret values are structurally stripped).
- `emit = "inject"` runs Tree-sitter `Parser::set_included_ranges` (depth `<= 2`) to parse embedded SQL, GraphQL, HTML, YAML, and code literals with exact host line numbers and zero comment false positives.

## SSD-Safe Local Telemetry

Panograph records compact local usage metrics (`~/.local/state/panograph/usage.jsonl`) to surface zero-hit queries and latency regressions without SSD write amplification:

- Single POSIX `O_APPEND` `write(2)` per CLI/firing hook event; zero SQLite writes and zero `fsync`.
- Zero disk writes on no-op hooks.
- 60-second in-memory RAM batching with shutdown flush in `pano mcp` and `pano daemon`.
- `O(1)` 2-file ring rotation (`2 MiB` active + `2 MiB` previous = `<= 4 MiB` hard cap).
- Secret scrubbing on query snippets (`Bearer`, `sk-`, `ghp_`, `github_pat_`, `KEY=VALUE`, URL credentials/queries, high-entropy tokens).
- Disable anytime with `pano telemetry off` or `PANO_TELEMETRY=0`.

## License

MIT — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
