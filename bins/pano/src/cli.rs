use std::env;
use std::io::IsTerminal;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use pano_core::{CliOverrides, RemoteMode};
use pano_query::WireFormat;

/// Panograph (`pano`) — local-first, single-binary Rust code intelligence CLI.
#[derive(Debug, Parser)]
#[command(
    name = "pano",
    disable_version_flag = true,
    about = "Local-first single-binary Rust code intelligence CLI",
    long_about = "Panograph (pano) — local-first single-binary Rust code intelligence CLI, TUI, visual graph engine, and MCP server.\n\nBare `pano` opens the 6-view interactive TUI on a TTY and prints compact help when piped."
)]
pub struct Cli {
    /// Print binary semver and structured VersionEnvelope.
    #[arg(short = 'V', long = "version", global = true)]
    pub version: bool,

    /// Repository path (or repository name for `pano publish`). Defaults to current working directory.
    #[arg(short = 'C', long = "repo", value_name = "PATH", global = true)]
    pub repo: Option<PathBuf>,

    /// Opt-in filter narrowing queries/audits to specific nested git repo(s) (name, prefix, glob, `.`, or comma-separated).
    #[arg(
        long = "in-repo",
        value_name = "NAME_OR_GLOB",
        value_delimiter = ',',
        global = true
    )]
    pub in_repo: Vec<String>,

    /// Explicitly query all nested git repositories in an umbrella index (default behavior).
    #[arg(long = "all-repos", global = true, conflicts_with = "in_repo")]
    pub all_repos: bool,

    /// Emit strict `pano.v1` JSON output envelope.
    #[arg(long = "json", global = true)]
    pub json: bool,

    /// Output format (`auto`, `tree`, `raw`, `tty`, `json`).
    #[arg(long = "format", value_enum, default_value_t = OutputFormat::Auto, global = true)]
    pub format: OutputFormat,

    /// Hard opt-out forcing daemon.mode = "off" (overrides project config and PANO_DAEMON).
    #[arg(long = "no-daemon", global = true)]
    pub no_daemon: bool,

    /// Additional Layer-5 ignore file(s) applied for this invocation.
    #[arg(long = "ignore-file", value_name = "PATH", global = true)]
    pub ignore_file: Vec<String>,

    /// Additional Layer-5 exclude glob pattern(s) applied for this invocation.
    #[arg(long = "exclude", value_name = "GLOB", global = true)]
    pub exclude: Vec<String>,

    /// Bypass Layers 1b-4 ignore files (immutable metadata dirs .git/.panograph/.codegraph stay excluded).
    #[arg(long = "no-ignore", global = true)]
    pub no_ignore: bool,

    /// Control `.toml` indexing mode (`all`, `mise_only`, `off`).
    #[arg(long = "toml", value_enum, value_name = "MODE", global = true)]
    pub toml: Option<CliTomlMode>,

    /// Remote Panograph HTTP server URL (e.g. `http://127.0.0.1:7521`).
    #[arg(long = "remote", value_name = "URL", global = true)]
    pub remote: Option<String>,

    /// Remote query mode (`hybrid` or `remote-only`).
    #[arg(long = "remote-mode", value_enum, global = true)]
    pub remote_mode: Option<CliRemoteMode>,

    /// Bearer token for remote HTTP/SSE endpoints or `pano mcp --sse` / `pano daemon`.
    #[arg(long = "token", value_name = "TOKEN", global = true)]
    pub token: Option<String>,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Auto,
    Tree,
    Raw,
    Tty,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliRemoteMode {
    Hybrid,
    #[value(name = "remote-only")]
    RemoteOnly,
}

impl From<CliRemoteMode> for RemoteMode {
    fn from(value: CliRemoteMode) -> Self {
        match value {
            CliRemoteMode::Hybrid => RemoteMode::Hybrid,
            CliRemoteMode::RemoteOnly => RemoteMode::RemoteOnly,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Print binary semver and VersionEnvelope metadata.
    Version,

    /// Search symbols, references, and call flows via Selector Algebra.
    Find(FindArgs),

    /// Compute transitive blast radius, virtual pre-edit simulation, and affected tests.
    Blast(BlastArgs),

    /// Simulate an edit without touching any file (same as `pano blast <TARGET> --sim <EDIT>`).
    Simulate(SimulateArgs),

    /// Run hygiene, contracts, cycles, topology (communities, chokepoints, bridges), implementations, worktree, ignore, and index diagnostics.
    Check(CheckArgs),

    /// Show index status (same as `pano check --status`).
    Status,

    /// Inspect repository architecture, file/package topology, and Tarjan SCC cycles.
    Map(MapArgs),

    /// Render pure-Rust Sugiyama compound port-graph visualizations (SVG, HTML, inline, live sync).
    Viz(VizArgs),

    /// Launch the 6-view synchronous interactive terminal UI.
    Tui(TuiArgs),

    /// Configure agent harnesses (MCP + prompt hooks) and starter Panograph config/ignore files.
    #[command(visible_alias = "install")]
    Setup(SetupArgs),

    /// Inspect or toggle SSD-safe local usage telemetry (`~/.local/state/panograph/usage.jsonl`).
    Telemetry(TelemetryArgs),

    /// Parse source files and build `.panograph/` (or linked worktree overlay / portable bundle).
    #[command(visible_alias = "init")]
    Index(IndexArgs),

    /// Incrementally sync `.panograph/` with the live working tree (or worktree overlay).
    Sync(SyncArgs),

    /// Upgrade `.codegraph/` (`v18`) or older `.panograph/` schemas idempotently.
    Migrate(MigrateArgs),

    /// Inspect resolved Panograph configuration (`schema_version = 1`).
    Config(ConfigArgs),

    /// Publish a portable commit-keyed `.tar.zst` snapshot bundle to a remote Panograph server.
    Publish(PublishArgs),

    /// Start the dual-transport stdio / Streamable HTTP+SSE MCP server and `/v1/*` API.
    Mcp(McpArgs),

    /// Manage the opt-in standing background pre-warmer daemon.
    Daemon(DaemonArgs),

    /// Hidden `<5 ms` daemonless prompt hook for agent harnesses.
    #[command(hide = true)]
    Hook(HookArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FindMode {
    Auto,
    Flow,
    Read,
    Map,
}

impl FindMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Flow => "flow",
            Self::Read => "read",
            Self::Map => "map",
        }
    }
}

/// Inclusive 1-based line range parsed from `10..80`, `10-80` or `42`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineRange {
    pub start: u32,
    pub end: u32,
}

impl std::str::FromStr for LineRange {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let text = raw.trim();
        let (lo, hi) = text
            .split_once("..")
            .or_else(|| text.split_once('-'))
            .unwrap_or((text, text));
        let number = |part: &str| part.trim().parse::<u32>().ok().filter(|n| *n > 0);
        let (Some(start), Some(end)) = (number(lo), number(hi)) else {
            return Err("expected `START..END` with line numbers from 1, for example `10..80`".into());
        };
        if start > end {
            return Err(format!("start line {start} is after end line {end}"));
        }
        Ok(Self { start, end })
    }
}

const SELECTOR_CHEAT_SHEET: &str = "\
Selector Algebra (quote the expression in your shell):
  pano find 'login ~> issueJwt'            call path between two symbols (`~>4` allows up to 4 hops)
  pano find 'issueJwt <-2'                 callers, up to 2 hops
  pano find 'login ->2'                    callees, up to 2 hops
  pano find '(login | logout) & file:src/*'  `|` is union, `&` is intersection, `file:` is a path glob
  pano find 'issueJwt & ~test:'            `~` excludes; here it drops tests
  pano find 'literal:\"RATE_LIMIT\"'        string literal in source or config";

#[derive(Debug, Args)]
#[command(after_help = SELECTOR_CHEAT_SHEET)]
pub struct FindArgs {
    /// Selector Algebra expression or bare symbol bag.
    #[arg(required = true, num_args = 1..)]
    pub expr: Vec<String>,

    /// Retrieval mode (`auto`, `flow`, `read`, `map`).
    #[arg(long = "mode", value_enum, default_value_t = FindMode::Auto)]
    pub mode: FindMode,

    /// Maximum character budget for Body-First 4-tier knapsack output.
    #[arg(long = "max-chars", default_value_t = pano_query::DEFAULT_MAX_CHARS)]
    pub max_chars: usize,

    /// Maximum ranked matches (default 25; 0 = all matches).
    #[arg(long = "limit", default_value_t = 25)]
    pub limit: usize,

    /// Optional client session snapshot epoch for `@seen` continuity.
    #[arg(long = "epoch")]
    pub epoch: Option<u64>,

    /// Print these source lines of an indexed file (`pano find <FILE> --lines 10..80` or `10-80`).
    #[arg(long = "lines", value_name = "START..END")]
    pub lines: Option<LineRange>,

    /// Query the index as it is. By default a sync of changed files runs first: it takes
    /// milliseconds for a few files, and longer after large changes or when it compacts the index.
    #[arg(long = "no-sync")]
    pub no_sync: bool,

    /// Enforce strict Selector Algebra parsing (disable natural-language punctuation fallback).
    #[arg(long = "strict-selector")]
    pub strict_selector: bool,
}

#[derive(Debug, Args)]
pub struct BlastArgs {
    /// Target symbol, qualified name, route, or table expression.
    #[arg(required = true, num_args = 1..)]
    pub expr: Vec<String>,

    /// Maximum reverse traversal depth (`1..=16`).
    #[arg(long = "depth", value_parser = clap::value_parser!(u8).range(1..=16), default_value_t = 3)]
    pub depth: u8,

    /// Pre-edit virtual simulation (`remove`, `rename`, `change_sig`, `drop_column`, `change_route`, or `op:value`).
    #[arg(long = "sim", visible_alias = "kind", value_name = "EDIT")]
    pub sim: Option<String>,

    /// Target value for `--sim` (`rename` new name, `change_sig` signature, `drop_column` column, `change_route` new route).
    #[arg(
        long = "to",
        visible_aliases = ["new-name", "new-sig", "column", "new-route"],
        value_name = "VALUE"
    )]
    pub sim_arg: Option<String>,

    /// Compute Test-Impact Analysis (minimal affected test set combining `[OBS]` and static edges).
    #[arg(long = "tests")]
    pub tests: bool,

    /// Passively import a coverage artifact (V8 JSON, Go coverprofile, coverage.py JSON, LCOV) before TIA.
    #[arg(long = "coverage", value_name = "PATH")]
    pub coverage: Option<PathBuf>,

    /// Maximum rows printed per list (`0` = all, default). `--json` ignores this limit.
    #[arg(long = "limit", value_name = "N", default_value_t = 0)]
    pub limit: usize,

    /// Query the index as it is. By default a sync of changed files runs first.
    #[arg(long = "no-sync")]
    pub no_sync: bool,
}

#[derive(Debug, Args)]
pub struct SimulateArgs {
    /// Target symbol, route, or table expression.
    #[arg(required = true, num_args = 1..)]
    pub expr: Vec<String>,

    /// Edit to simulate (`remove`, `rename`, `change_sig`, `drop_column`, `change_route`, or `op:value`).
    #[arg(long = "sim", visible_aliases = ["edit", "kind"], value_name = "EDIT", required = true)]
    pub sim: String,

    /// Target value for the edit (new name, signature, column, or route).
    #[arg(
        long = "to",
        visible_aliases = ["new-name", "new-sig", "column", "new-route"],
        value_name = "VALUE"
    )]
    pub sim_arg: Option<String>,

    /// Maximum reverse traversal depth (`1..=16`).
    #[arg(long = "depth", value_parser = clap::value_parser!(u8).range(1..=16), default_value_t = 3)]
    pub depth: u8,

    /// Maximum rows printed per list (`0` = all, default). JSON output always holds every row.
    #[arg(long = "limit", value_name = "N", default_value_t = 0)]
    pub limit: usize,

    /// Query the index as it is. By default a sync of changed files runs first.
    #[arg(long = "no-sync")]
    pub no_sync: bool,
}

impl SimulateArgs {
    /// The equivalent `pano blast --sim` arguments.
    #[must_use]
    pub fn to_blast_args(&self) -> BlastArgs {
        BlastArgs {
            expr: self.expr.clone(),
            depth: self.depth,
            sim: Some(self.sim.clone()),
            sim_arg: self.sim_arg.clone(),
            tests: false,
            coverage: None,
            limit: self.limit,
            no_sync: self.no_sync,
        }
    }
}

/// Validate `--gamma` resolution parameter (`0.05..=2.0`, finite).
fn parse_leiden_gamma(raw: &str) -> Result<f64, String> {
    let parsed: f64 = raw
        .parse()
        .map_err(|_| format!("invalid gamma '{raw}': expected a finite float in 0.05..=2.0"))?;
    pano_query::validate_leiden_gamma(parsed)
}

#[derive(Debug, Default, Args)]
pub struct CheckArgs {
    /// Detect git checkout/worktree/submodule/bare layout, repo fingerprint, and packages.
    #[arg(
        long,
        conflicts_with_all = ["why_ignored", "status", "self_test", "dead", "orphans", "contracts", "cycles", "impl_symbol", "communities", "chokepoints", "bridges", "gamma"]
    )]
    pub worktree: bool,

    /// Explain exact 5-layer ignore provenance for a target path.
    #[arg(
        long = "why-ignored",
        value_name = "PATH",
        conflicts_with_all = ["worktree", "status", "self_test", "dead", "orphans", "contracts", "cycles", "impl_symbol", "communities", "chokepoints", "bridges", "gamma"]
    )]
    pub why_ignored: Option<PathBuf>,

    /// Inspect `.panograph/` D1 status or legacy `.codegraph/` (`v18` RO) detection (default).
    #[arg(
        long,
        conflicts_with_all = ["worktree", "why_ignored", "self_test", "dead", "orphans", "contracts", "cycles", "impl_symbol", "communities", "chokepoints", "bridges", "gamma"]
    )]
    pub status: bool,

    /// Verify all 31 tree-sitter grammars (plus CFML tags) and `graph.cg` round-trip.
    #[arg(
        long = "self-test",
        conflicts_with_all = ["worktree", "why_ignored", "status", "dead", "orphans", "contracts", "cycles", "impl_symbol", "communities", "chokepoints", "bridges", "gamma"]
    )]
    pub self_test: bool,

    /// Run 18-bucket dead-code analysis.
    #[arg(long = "dead")]
    pub dead: bool,

    /// Find unreachable / orphan source files.
    #[arg(long = "orphans")]
    pub orphans: bool,

    /// Audit cross-tier contracts (optional filter: `http`, `sql`, `topic`, `matched`, `orphan`, `drift`, `undef`, or key substring).
    #[arg(
        long = "contracts",
        value_name = "FILTER",
        num_args = 0..=1,
        default_missing_value = ""
    )]
    pub contracts: Option<String>,

    /// Report file-level import cycles via Tarjan SCC.
    #[arg(long = "cycles")]
    pub cycles: bool,

    /// Detect architectural communities lazily via seeded 3-phase CSR Leiden.
    #[arg(long = "communities")]
    pub communities: bool,

    /// Detect architectural chokepoints lazily via Lengauer-Tarjan dominators.
    #[arg(long = "chokepoints")]
    pub chokepoints: bool,

    /// Detect articulation points and bridge edges lazily via iterative Tarjan DFS.
    #[arg(long = "bridges")]
    pub bridges: bool,

    /// Leiden resolution parameter for `--communities` (`0.05..=2.0`, default `0.25`).
    #[arg(
        long = "gamma",
        value_name = "FLOAT",
        value_parser = parse_leiden_gamma,
        allow_hyphen_values = true
    )]
    pub gamma: Option<f64>,

    /// List ancestors and subtypes implementing/extending `<SYMBOL>`.
    #[arg(long = "impl", value_name = "SYMBOL")]
    pub impl_symbol: Option<String>,

    /// Maximum rows per `--dead`, `--orphans`, `--contracts`, `--cycles`, `--communities`, `--chokepoints` or `--bridges` list (`0` = all).
    #[arg(long = "limit", value_name = "N", default_value_t = 20)]
    pub limit: usize,

    /// Query the index as it is without syncing changed files first.
    #[arg(long = "no-sync")]
    pub no_sync: bool,
}

impl CheckArgs {
    /// The equivalent of `pano check --status`.
    #[must_use]
    pub fn status_only() -> Self {
        Self {
            status: true,
            ..Self::default()
        }
    }

    #[must_use]
    pub fn has_query_checks(&self) -> bool {
        self.dead
            || self.orphans
            || self.contracts.is_some()
            || self.cycles
            || self.communities
            || self.chokepoints
            || self.bridges
            || self.impl_symbol.is_some()
    }
}

#[derive(Debug, Args)]
pub struct MapArgs {
    /// Optional Selector Algebra filter expression.
    #[arg(num_args = 0..)]
    pub expr: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliVizMode {
    Explore,
    Flow,
    Diff,
    Contracts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliVizTheme {
    Dark,
    Light,
}

/// Accept only the two formats that `viz --out` writes, so `x.png` never holds SVG text.
fn parse_viz_out(raw: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(raw);
    let known = path.extension().and_then(|e| e.to_str()).is_some_and(|e| {
        ["svg", "html", "htm"].iter().any(|valid| e.eq_ignore_ascii_case(valid))
    });
    if known { Ok(path) } else { Err("the file name must end in `.svg` or `.html`".into()) }
}

#[derive(Debug, Args)]
pub struct VizArgs {
    /// Optional focus query or Selector Algebra expression.
    #[arg(num_args = 0..)]
    pub expr: Vec<String>,

    /// Visual graph mode (`explore`, `flow`, `diff`, `contracts`).
    #[arg(long = "mode", value_enum, default_value_t = CliVizMode::Explore)]
    pub mode: CliVizMode,

    /// Write rendered `.svg` or standalone `.html` artifact to `<FILE>`.
    #[arg(long = "out", value_name = "FILE", value_parser = parse_viz_out)]
    pub out: Option<PathBuf>,

    /// Render inline terminal preview (Kitty/iTerm2 PNG, Sixel, or ANSI half-blocks).
    #[arg(long = "inline")]
    pub inline: bool,

    /// Serve interactive loopback browser viewer on ephemeral `127.0.0.1:0` with live SSE sync.
    #[arg(long = "serve")]
    pub serve: bool,

    /// Visual theme (`dark` or `light`).
    #[arg(long = "theme", value_enum, default_value_t = CliVizTheme::Dark)]
    pub theme: CliVizTheme,

    /// Enable diff subtraction (hide unchanged files/cards).
    #[arg(long = "diff-only")]
    pub diff_only: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliTuiTheme {
    Dark,
    Light,
    Auto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliKeymap {
    Vim,
    Cua,
}

#[derive(Debug, Args)]
pub struct TuiArgs {
    /// Optional initial search query or selector.
    #[arg(num_args = 0..)]
    pub query: Vec<String>,

    /// Initial view (`1`..`6`: Explore, Flow, Diff, Contracts, Hygiene, Agent & Basket).
    #[arg(long = "view", value_parser = clap::value_parser!(u8).range(1..=6), default_value_t = 1)]
    pub view: u8,

    /// Color theme (`dark`, `light`, `auto`).
    #[arg(long = "theme", value_enum, default_value_t = CliTuiTheme::Auto)]
    pub theme: CliTuiTheme,

    /// Keyboard preset (`vim` or `cua`).
    #[arg(long = "keymap", value_enum, default_value_t = CliKeymap::Vim)]
    pub keymap: CliKeymap,

    /// Open directly in Diff Subtraction mode.
    #[arg(long = "diff")]
    pub diff: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HarnessTarget {
    Claude,
    Agy,
    Codex,
    Omp,
    Opencode,
    Pi,
    Cursor,
    Gemini,
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliMcpTransport {
    Stdio,
    Sse,
}

#[derive(Debug, Args)]
pub struct SetupArgs {
    /// Target agent harness(es), comma-separated (`claude`, `agy`, `codex`, `omp`, `opencode`, `pi`, `cursor`, `gemini`, `all`).
    #[arg(long = "harness", value_enum, value_delimiter = ',', default_values_t = vec![HarnessTarget::All])]
    pub harness: Vec<HarnessTarget>,

    /// MCP transport to configure (`stdio` default or `sse`).
    #[arg(long = "mcp-transport", value_enum, default_value_t = CliMcpTransport::Stdio)]
    pub mcp_transport: CliMcpTransport,

    /// SSE/Streamable HTTP MCP endpoint URL when `--mcp-transport sse` is selected.
    #[arg(long = "sse-url", value_name = "URL")]
    pub sse_url: Option<String>,

    /// Opt out of installing hooks and harness adapters.
    #[arg(long = "no-hooks")]
    pub no_hooks: bool,

    /// Opt out of configuring MCP server entries (install hooks/adapters only).
    #[arg(long = "no-mcp")]
    pub no_mcp: bool,

    /// Check whether any target file is missing or drifted (exits 1 on drift without writing).
    #[arg(long = "check")]
    pub check: bool,

    /// Remove legacy `codegraph` MCP entries and non-hordo `codegraph-remind` hook adapters.
    #[arg(long = "replace-codegraph")]
    pub replace_codegraph: bool,

    /// Apply changes non-interactively (accepted for parity with `okf install --yes`).
    #[arg(long = "yes", short = 'y')]
    pub yes: bool,

    /// Overwrite existing adapter files or replace dangling symlinks cleanly.
    #[arg(long = "force")]
    pub force: bool,

    /// Override home directory (used for isolated testing; never touches real `$HOME`).
    #[arg(long = "home", value_name = "DIR")]
    pub home: Option<PathBuf>,

    /// Print the exact setup plan without modifying any files on disk.
    #[arg(long = "dry-run")]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TelemetryAction {
    Summary,
    Status,
    #[value(name = "zero-hits")]
    ZeroHits,
    Clear,
    On,
    Off,
}

#[derive(Debug, Args)]
pub struct TelemetryArgs {
    /// Telemetry action (`summary` default, `status`, `zero-hits`, `clear`, `on`, `off`).
    #[arg(value_enum)]
    pub action: Option<TelemetryAction>,

    /// Maximum zero-hit queries to display (`summary` / `zero-hits`).
    #[arg(long = "limit", default_value_t = 15)]
    pub limit: usize,
}

#[derive(Debug, Args)]
pub struct IndexArgs {
    /// Export a portable commit-keyed `.tar.zst` snapshot bundle after indexing.
    #[arg(long)]
    pub portable: bool,

    /// Output path for `--portable` `.tar.zst` bundle (defaults to `.panograph/portable.tar.zst`).
    #[arg(long, value_name = "PATH", requires = "portable")]
    pub out: Option<PathBuf>,

    /// Force a full re-index from scratch (rebuilding `panograph.db` and `graph.cg`).
    #[arg(long)]
    pub force: bool,

    /// Explicit commit SHA recorded in `current.manifest` and `graph.cg` header (for CI portable builds).
    #[arg(long = "commit", value_name = "SHA")]
    pub commit: Option<String>,

    /// Legacy compatibility flag (`pano init -i` no-op).
    #[arg(short = 'i', long = "interactive", hide = true)]
    pub interactive: bool,
}

#[derive(Debug, Args)]
pub struct SyncArgs {
    /// Force atomic compaction into a new `graph.<epoch+1>.cg` snapshot.
    #[arg(long = "force-compact")]
    pub force_compact: bool,
}

#[derive(Debug, Args)]
pub struct MigrateArgs {
    /// Inspect only: report whether migrations are pending without writing to disk.
    #[arg(long)]
    pub check: bool,

    /// Print the exact ordered migration plan with zero disk writes.
    #[arg(long)]
    pub dry_run: bool,

    /// Remove legacy `.codegraph/` only after verifying migrated `.panograph/` integrity.
    #[arg(long)]
    pub prune_legacy: bool,
}

#[derive(Debug, Args)]
pub struct ConfigArgs {
    #[command(subcommand)]
    pub command: ConfigCommand,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Show resolved EffectiveConfig across user, project, env, and CLI layers.
    Show,
}

#[derive(Debug, Args)]
pub struct PublishArgs {
    /// Path to portable `.tar.zst` snapshot bundle created by `pano index --portable`.
    pub bundle: PathBuf,

    /// Commit SHA key for `PUT /v1/snapshots/{repo}/{commit}`.
    #[arg(long = "commit", value_name = "SHA")]
    pub commit: Option<String>,

    /// Optional explicit repository identifier (also accepted via global `--repo <NAME>`).
    #[arg(long = "repo-name", value_name = "NAME")]
    pub repo_name: Option<String>,
}

#[derive(Debug, Args)]
pub struct McpArgs {
    /// MCP transport (`stdio` default or `sse`).
    #[arg(long = "transport", value_enum)]
    pub transport: Option<CliMcpTransport>,

    /// Shorthand for `--transport sse`.
    #[arg(long = "sse")]
    pub sse: bool,

    /// HTTP/SSE bind address (defaults to `127.0.0.1:7521`).
    #[arg(long = "listen", value_name = "ADDR")]
    pub listen: Option<String>,

    /// Permit binding a non-loopback address (REQUIRES `--token <TOKEN>`).
    #[arg(long = "allow-remote")]
    pub allow_remote: bool,

    /// Atomically write the bound TCP port here and remove on graceful shutdown.
    #[arg(long = "port-file", value_name = "FILE")]
    pub port_file: Option<PathBuf>,

    /// Directory storing uploaded portable `.tar.zst` snapshots for `/v1/snapshots/*`.
    #[arg(long = "snapshot-dir", value_name = "DIR")]
    pub snapshot_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct DaemonArgs {
    #[command(subcommand)]
    pub action: DaemonAction,

    /// Idle auto-exit TTL in seconds (overrides config `daemon.idle_ttl_secs`).
    #[arg(long = "idle-ttl", value_name = "SECS", global = true)]
    pub idle_ttl: Option<u64>,

    /// Also bind shared `--mcp-sse <ADDR>` HTTP server inside the daemon.
    #[arg(long = "mcp-sse", value_name = "ADDR", global = true)]
    pub mcp_sse: Option<String>,

    /// Runtime directory for `daemon.pid`, `status.json`, and `daemon.sock`.
    #[arg(long = "runtime-dir", value_name = "DIR", global = true)]
    pub runtime_dir: Option<PathBuf>,

    /// Optional output path when running `pano daemon install` (prints to stdout when omitted).
    #[arg(long = "out", value_name = "FILE", global = true)]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum DaemonAction {
    /// Start the opt-in background pre-warmer (refused under `--no-daemon` or `PANO_DAEMON=0`).
    Start,
    /// Stop a running daemon via its control socket and clean up runtime metadata.
    Stop,
    /// Read daemon status synchronously (`status.json`; zero IPC).
    Status,
    /// Restart the daemon cleanly.
    Restart,
    /// Print or generate an explicit user-managed `launchd` / `systemd --user` unit file.
    Install,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HookHarness {
    Claude,
    Agy,
    Codex,
    Omp,
    Opencode,
    Pi,
    Cursor,
    Gemini,
}

impl HookHarness {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Agy => "agy",
            Self::Codex => "codex",
            Self::Omp => "omp",
            Self::Opencode => "opencode",
            Self::Pi => "pi",
            Self::Cursor => "cursor",
            Self::Gemini => "gemini",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Subcommand)]
pub enum HookSubcommand {
    /// Emit a terse 1-line index pointer when `.panograph/` or `.codegraph/` is found.
    #[command(name = "session-start")]
    SessionStart,
    /// `<5 ms` mmap FST symbol + 1-hop skeleton injector (default when omitted).
    Prompt,
    /// Native `<1.5 ms` PreToolUse reminder replacing `codegraph-remind.sh`.
    #[command(name = "pre-tool")]
    PreTool,
}

#[derive(Debug, Args)]
pub struct HookArgs {
    /// Hook event mode (`session-start`, `prompt`, or `pre-tool`; defaults to `prompt`).
    #[command(subcommand)]
    pub kind: Option<HookSubcommand>,

    /// Calling agent harness (`claude`, `agy`, `codex`, `omp`, `opencode`, `pi`, `cursor`, `gemini`).
    #[arg(long = "harness", value_enum, default_value_t = HookHarness::Claude, global = true)]
    pub harness: HookHarness,

    /// Hard latency budget in milliseconds (default `50 ms`).
    #[arg(long = "deadline-ms", default_value_t = 50, global = true)]
    pub deadline_ms: u64,
}

pub fn resolve_cwd(cli: &Cli) -> Result<PathBuf, String> {
    match &cli.repo {
        Some(path) if path.is_dir() => Ok(path.clone()),
        Some(path) => Err(format!("`-C {}` is not a directory", path.display())),
        None => env::current_dir().map_err(|e| format!("failed to read current directory: {e}")),
    }
}

/// CLI value enum for `--toml <MODE>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliTomlMode {
    All,
    #[value(name = "mise_only", alias = "mise-only", alias = "mise")]
    MiseOnly,
    Off,
}

impl From<CliTomlMode> for pano_core::TomlIndexMode {
    fn from(v: CliTomlMode) -> Self {
        match v {
            CliTomlMode::All => Self::All,
            CliTomlMode::MiseOnly => Self::MiseOnly,
            CliTomlMode::Off => Self::Off,
        }
    }
}

pub fn build_cli_overrides(cli: &Cli) -> CliOverrides {
    CliOverrides {
        no_daemon: cli.no_daemon,
        daemon_mode: None,
        mcp_transport: None,
        mcp_sse_listen: None,
        remote_url: cli.remote.clone(),
        remote_mode: cli.remote_mode.map(Into::into),
        ignore_files: cli.ignore_file.clone(),
        excludes: cli.exclude.clone(),
        no_ignore: cli.no_ignore,
        toml_mode: cli.toml.map(Into::into),
    }
}

#[must_use]
pub fn wants_json(cli: &Cli) -> bool {
    cli.json || cli.format == OutputFormat::Json
}

#[must_use]
pub fn resolve_wire_format(cli: &Cli) -> WireFormat {
    match cli.format {
        OutputFormat::Tree => WireFormat::Tree,
        OutputFormat::Raw => WireFormat::Raw,
        OutputFormat::Tty => WireFormat::Tty,
        OutputFormat::Json => WireFormat::Tree,
        OutputFormat::Auto => {
            if std::io::stdout().is_terminal() {
                WireFormat::Tty
            } else {
                WireFormat::Tree
            }
        }
    }
}
