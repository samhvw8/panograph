//! Deterministic 5-layer BurntSushi `ignore` engine (`pano-workspace::ignore_stack`).
//!
//! Layers (lowest -> highest precedence; `!` negation re-includes across layers):
//! 1. Hardcoded safety defaults (`.git/`, `.panograph/`, `.codegraph/`, `node_modules/`,
//!    `target/`, `dist/`, `build/`, `.venv/`, `__pycache__/`). Metadata safety dirs
//!    (`.git/`, `.panograph/`, `.codegraph/`) remain excluded even under `--no-ignore`.
//! 2. Git ignore stack: `core.excludesFile` -> `.git/info/exclude` -> root & nested `.gitignore`
//!    (when `respect_gitignore = true`).
//! 3. Global ignore file (`~/.config/panograph/ignore` or configured `global_file`).
//! 4. Project ignore file (`.panographignore` at repo root + nested package dirs; read-only
//!    fallback to `.codegraphignore` ONLY when `.panographignore` is absent in that directory).
//! 5. One-shot CLI overrides (`--ignore-file`, `--exclude`, `--no-ignore`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use ignore::Match;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use pano_core::{EffectiveConfig, validate_repo_rel_path};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::WorkspaceError;
use crate::git::read_git_config_value;

/// Immutable repository metadata directories that stay excluded even under `--no-ignore`.
pub const IMMUTABLE_SAFETY_DIRS: &[&str] = &[".git/", ".panograph/", ".codegraph/"];

/// Default Layer-1 build/dependency/virtualenv directories (overridable via `!` negation or `--no-ignore`).
pub const DEFAULT_IGNORED_DIRS: &[&str] = &[
    "node_modules/",
    "target/",
    "dist/",
    "build/",
    ".venv/",
    "__pycache__/",
];

/// Legacy read-only fallback ignore filename used ONLY when `.panographignore` is absent.
pub const LEGACY_CODEGRAPH_IGNORE: &str = ".codegraphignore";

/// Precedence layer (`1..=5`) in the deterministic ignore stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum IgnoreLayer {
    SafetyDefaults = 1,
    GitIgnore = 2,
    GlobalIgnore = 3,
    ProjectIgnore = 4,
    CliOverride = 5,
}

/// Active ignore source that participated in file discovery and fingerprinting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IgnoreSource {
    pub layer: IgnoreLayer,
    /// Repo-relative POSIX path for in-repo files, absolute path for external files,
    /// or `<builtin:...>` / `<cli:--exclude>` for synthetic sources.
    pub source_file: String,
    /// Repo-relative POSIX directory this source is rooted at (`""` for repo root).
    pub base_dir: String,
    /// True when this source is a read-only `.codegraphignore` fallback.
    pub legacy_fallback: bool,
}

/// Metadata describing a nested git repository or submodule discovered during walk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NestedRepoEntry {
    /// Canonical repo-relative POSIX path prefix (e.g. `"talotrace-agent-core"` or `"services/api"`).
    pub prefix: String,
    /// Directory basename of the nested repository (e.g. `"talotrace-agent-core"` or `"api"`).
    pub name: String,
    /// True when the nested boundary is a verified git submodule (`.git` file pointing to `.../modules/...`).
    pub is_submodule: bool,
}

/// Classification of a nested `.git` entry below the walk root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NestedGitKind {
    /// No `.git` entry exists in `abs_dir`.
    None,
    /// Standalone nested git repository (`<dir>/.git/` directory).
    StandaloneRepo { git_dir: PathBuf },
    /// Verified git submodule (`<dir>/.git` file pointing to `.../modules/...` without `worktrees` or `commondir`).
    Submodule { git_dir: PathBuf },
    /// Linked git worktree (or any non-submodule / unreadable `.git` pointer file) — always prune.
    LinkedWorktree,
}

/// Classify `<abs_dir>/.git` consistently across discovery, walk, and `why_ignored`.
pub(crate) fn classify_nested_dot_git(abs_dir: &Path) -> NestedGitKind {
    let dot_git = abs_dir.join(".git");
    let Ok(meta) = fs::symlink_metadata(&dot_git) else {
        return NestedGitKind::None;
    };
    if meta.file_type().is_symlink() {
        return NestedGitKind::None;
    }
    if meta.is_dir() {
        return NestedGitKind::StandaloneRepo { git_dir: dot_git };
    }
    if !meta.is_file() {
        return NestedGitKind::None;
    }
    let Ok(raw) = fs::read_to_string(&dot_git) else {
        return NestedGitKind::LinkedWorktree;
    };
    let line = raw
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or_default()
        .trim();
    let Some(target) = line.strip_prefix("gitdir:").map(str::trim) else {
        return NestedGitKind::LinkedWorktree;
    };
    if target.is_empty() {
        return NestedGitKind::LinkedWorktree;
    }
    let target_path = PathBuf::from(target);
    let resolved = if target_path.is_absolute() {
        target_path
    } else {
        abs_dir.join(target_path)
    };
    let has_modules = resolved.components().any(|c| c.as_os_str() == "modules");
    let has_worktrees = resolved.components().any(|c| c.as_os_str() == "worktrees");
    if has_modules && !has_worktrees && !resolved.join("commondir").is_file() {
        NestedGitKind::Submodule { git_dir: resolved }
    } else {
        NestedGitKind::LinkedWorktree
    }
}

fn nested_repo_entry(rel_dir: &str, is_submodule: bool) -> NestedRepoEntry {
    let name = rel_dir
        .rsplit('/')
        .next()
        .unwrap_or(rel_dir)
        .to_string();
    NestedRepoEntry {
        prefix: rel_dir.to_string(),
        name,
        is_submodule,
    }
}

/// Result of walking a repository through [`IgnoreStack::walk_files`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalkResult {
    /// Deterministically sorted canonical repo-relative POSIX paths of included files.
    pub files: Vec<String>,
    /// Number of excluded files and pruned entries encountered during traversal.
    pub excluded_count: u64,
    /// Active ignore sources in deterministic precedence order.
    pub active_sources: Vec<IgnoreSource>,
    /// Non-ignored nested git repositories and submodules discovered below the walk root.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nested_repos: Vec<NestedRepoEntry>,
    /// Number of nested linked git worktrees pruned during traversal.
    #[serde(default)]
    pub pruned_worktrees: u64,
    /// Nested git repositories (at `depth <= 2`) skipped by Layer 2/3/4 ignore rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignored_nested_repos: Vec<String>,
}

/// Exact provenance explaining why a path is ignored or included (`pano check --why-ignored`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IgnoreProvenance {
    pub ignored: bool,
    pub layer: Option<IgnoreLayer>,
    pub source_file: Option<String>,
    pub line_no: Option<u32>,
    pub pattern: Option<String>,
    pub negated: bool,
}

/// Configuration for building an [`IgnoreStack`].
#[derive(Debug, Clone)]
pub struct IgnoreStackOptions {
    pub respect_gitignore: bool,
    pub global_file: Option<PathBuf>,
    pub project_file: String,
    /// Explicit git `core.excludesFile` path override (useful for deterministic testing).
    pub git_excludes_file: Option<PathBuf>,
    /// When true and `git_excludes_file` is `None`, auto-discover git `core.excludesFile`
    /// from repo config / `~/.gitconfig` / `$XDG_CONFIG_HOME/git/ignore`.
    pub discover_system_git_excludes: bool,
    pub cli_ignore_files: Vec<PathBuf>,
    pub cli_excludes: Vec<String>,
    pub no_ignore: bool,
}

impl Default for IgnoreStackOptions {
    fn default() -> Self {
        Self {
            respect_gitignore: true,
            global_file: Some(expand_tilde("~/.config/panograph/ignore")),
            project_file: ".panographignore".to_string(),
            git_excludes_file: None,
            discover_system_git_excludes: true,
            cli_ignore_files: Vec::new(),
            cli_excludes: Vec::new(),
            no_ignore: false,
        }
    }
}

impl IgnoreStackOptions {
    /// Build options directly from a resolved [`EffectiveConfig`].
    #[must_use]
    pub fn from_effective_config(cfg: &EffectiveConfig) -> Self {
        Self {
            respect_gitignore: cfg.ignore.respect_gitignore,
            global_file: if cfg.ignore.global_file.trim().is_empty() {
                None
            } else {
                Some(expand_tilde(&cfg.ignore.global_file))
            },
            project_file: cfg.ignore.project_file.clone(),
            git_excludes_file: None,
            discover_system_git_excludes: true,
            cli_ignore_files: cfg.cli_ignore_files.iter().map(|s| expand_tilde(s)).collect(),
            cli_excludes: {
                let mut ex = cfg.ignore.excludes.clone();
                for pat in &cfg.cli_excludes {
                    if !ex.contains(pat) {
                        ex.push(pat.clone());
                    }
                }
                ex
            },
            no_ignore: cfg.no_ignore,
        }
    }
}

#[derive(Debug, Clone)]
struct RuleLine {
    line_no: u32,
    raw: String,
}

#[derive(Debug, Clone)]
struct CompiledSource {
    meta: IgnoreSource,
    /// Physical file path on disk (if file-backed, for live `ignore_fingerprint` hashing).
    disk_path: Option<PathBuf>,
    /// Raw bytes read when compiling a file-backed source (eliminates redundant disk re-reads in
    /// `fingerprint_loaded_sources()`).
    raw_bytes: Option<Vec<u8>>,
    /// Absolute base directory passed to `GitignoreBuilder::new`.
    abs_base_dir: PathBuf,
    matcher: Gitignore,
    /// Exact non-empty non-comment lines with 1-based line numbers for `why_ignored`.
    lines: Vec<RuleLine>,
    /// True if this source contains any `!` negation rules.
    has_whitelists: bool,
    /// Stripped `!` whitelist patterns (for targeted directory-descent gating).
    whitelist_patterns: Vec<String>,
    /// True for immutable metadata safety rules (`.git/`, `.panograph/`, `.codegraph/`).
    immutable_safety: bool,
}

#[derive(Debug, Clone)]
struct MatchHit {
    ignored: bool,
    layer: IgnoreLayer,
    source_file: String,
    line_no: Option<u32>,
    pattern: String,
    negated: bool,
}

/// Deterministic 5-layer BurntSushi `ignore` evaluation engine.
#[derive(Debug, Clone)]
pub struct IgnoreStack {
    repo_root: PathBuf,
    common_git_dir: Option<PathBuf>,
    options: IgnoreStackOptions,
    sources: Vec<CompiledSource>,
}

impl IgnoreStack {
    /// Build a 5-layer [`IgnoreStack`] rooted at `repo_root`.
    ///
    /// `common_git_dir` should be `RepoDiscovery::common_dir()` (so linked worktrees read
    /// `<common_dir>/info/exclude` and `<common_dir>/config`).
    pub fn build(
        repo_root: &Path,
        common_git_dir: Option<&Path>,
        options: IgnoreStackOptions,
    ) -> Result<Self, WorkspaceError> {
        let canonical_root = fs::canonicalize(repo_root)?;
        let common_dir = common_git_dir.map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()));

        let mut stack = Self {
            repo_root: canonical_root,
            common_git_dir: common_dir,
            options,
            sources: Vec::new(),
        };
        stack.reload_sources()?;
        Ok(stack)
    }

    /// Build the 5-layer [`IgnoreStack`] AND collect all included files in a single
    /// directory walk (eliminates the redundant second walk in `build()` + `walk_files()`).
    pub fn build_and_walk(
        repo_root: &Path,
        common_git_dir: Option<&Path>,
        options: IgnoreStackOptions,
    ) -> Result<(Self, WalkResult), WorkspaceError> {
        Self::build_and_walk_filtered(repo_root, common_git_dir, options, |_| true)
    }

    /// Single-pass build + walk that evaluates ignore rules and collects paths ONLY for files
    /// matching `file_filter(file_name)` (e.g. `pano_extract::is_supported_path`). Directories
    /// and nested ignore files are still discovered identically so `fingerprint_loaded_sources()`
    /// stays 100% exact.
    pub fn build_and_walk_filtered<F>(
        repo_root: &Path,
        common_git_dir: Option<&Path>,
        options: IgnoreStackOptions,
        file_filter: F,
    ) -> Result<(Self, WalkResult), WorkspaceError>
    where
        F: Fn(&str) -> bool + Sync,
    {
        let canonical_root = fs::canonicalize(repo_root)?;
        let common_dir =
            common_git_dir.map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()));

        let mut stack = Self {
            repo_root: canonical_root,
            common_git_dir: common_dir,
            options,
            sources: Vec::new(),
        };
        let mut files = Vec::new();
        let mut excluded_count = 0u64;
        let mut nested_repos = Vec::new();
        let mut pruned_worktrees = 0u64;
        let mut ignored_nested_repos = Vec::new();
        let mut walk_meta = WalkMeta {
            files: &mut files,
            excluded_count: &mut excluded_count,
            nested_repos: &mut nested_repos,
            pruned_worktrees: &mut pruned_worktrees,
            ignored_nested_repos: &mut ignored_nested_repos,
        };
        stack.reload_sources_inner(Some(&mut walk_meta), Some(&file_filter))?;
        files.sort();
        nested_repos.sort_by(|a, b| a.prefix.cmp(&b.prefix));
        nested_repos.dedup_by(|a, b| a.prefix == b.prefix);
        ignored_nested_repos.sort();
        ignored_nested_repos.dedup();
        let walk = WalkResult {
            files,
            excluded_count,
            active_sources: stack.active_sources(),
            nested_repos,
            pruned_worktrees,
            ignored_nested_repos,
        };
        Ok((stack, walk))
    }

    /// Convenience constructor taking [`EffectiveConfig`].
    pub fn from_effective_config(
        repo_root: &Path,
        common_git_dir: Option<&Path>,
        config: &EffectiveConfig,
    ) -> Result<Self, WorkspaceError> {
        Self::build(
            repo_root,
            common_git_dir,
            IgnoreStackOptions::from_effective_config(config),
        )
    }

    /// Reload all active ignore sources from disk in exact 5-layer precedence order.
    ///
    /// Nested `.gitignore`, `.panographignore`, and `.codegraphignore` discovery prunes
    /// ignored directories top-down before descending (per gitignore semantics, once a parent
    /// directory like `data/` is ignored, git never descends into it).
    pub fn reload_sources(&mut self) -> Result<(), WorkspaceError> {
        self.reload_sources_inner(None, None)
    }

    fn reload_sources_inner(
        &mut self,
        mut collect: Option<&mut WalkMeta<'_>>,
        file_filter: Option<&(dyn Fn(&str) -> bool + Sync)>,
    ) -> Result<(), WorkspaceError> {
        // Layer 1a: Immutable safety metadata dirs (ALWAYS active, even under --no-ignore).
        let layer1_immutable = compile_synthetic_source(
            IgnoreLayer::SafetyDefaults,
            "<builtin:safety-metadata>",
            "",
            &self.repo_root,
            IMMUTABLE_SAFETY_DIRS,
            true,
        )?;

        // Layer 5: One-shot CLI overrides (`--ignore-file` then `--exclude`).
        let mut layer5_cli = Vec::new();
        for cli_file in &self.options.cli_ignore_files {
            if cli_file.is_file() {
                layer5_cli.push(compile_file_source(
                    IgnoreLayer::CliOverride,
                    cli_file,
                    display_source_path(&self.repo_root, cli_file),
                    "",
                    &self.repo_root,
                    false,
                )?);
            }
        }
        if !self.options.cli_excludes.is_empty() {
            let refs: Vec<&str> = self.options.cli_excludes.iter().map(String::as_str).collect();
            layer5_cli.push(compile_synthetic_source(
                IgnoreLayer::CliOverride,
                "<cli:--exclude>",
                "",
                &self.repo_root,
                &refs,
                false,
            )?);
        }

        if self.options.no_ignore {
            let mut sources = Vec::with_capacity(1 + layer5_cli.len());
            sources.push(layer1_immutable);
            sources.extend(layer5_cli);
            self.sources = sources;
            if let Some(meta) = collect {
                self.walk_dir_recursive(
                    &self.repo_root,
                    "",
                    meta.files,
                    meta.excluded_count,
                    meta.nested_repos,
                    meta.pruned_worktrees,
                    meta.ignored_nested_repos,
                )?;
                if let Some(filter) = file_filter {
                    meta.files.retain(|f| filter(f));
                }
            }
            return Ok(());
        }

        // Layer 1b: Default build/dependency/venv dirs (bypassed under --no-ignore).
        let layer1_defaults = compile_synthetic_source(
            IgnoreLayer::SafetyDefaults,
            "<builtin:safety-defaults>",
            "",
            &self.repo_root,
            DEFAULT_IGNORED_DIRS,
            false,
        )?;

        // Layer 2 base: core.excludesFile -> .git/info/exclude -> root .gitignore.
        let mut layer2_base = Vec::new();
        if self.options.respect_gitignore {
            if let Some(excludes_path) = self.resolve_git_excludes_file()
                && excludes_path.is_file()
            {
                layer2_base.push(compile_file_source(
                    IgnoreLayer::GitIgnore,
                    &excludes_path,
                    display_source_path(&self.repo_root, &excludes_path),
                    "",
                    &self.repo_root,
                    false,
                )?);
            }

            if let Some(git_dir) = &self.common_git_dir {
                let info_exclude = git_dir.join("info/exclude");
                if info_exclude.is_file() {
                    layer2_base.push(compile_file_source(
                        IgnoreLayer::GitIgnore,
                        &info_exclude,
                        display_source_path(&self.repo_root, &info_exclude),
                        "",
                        &self.repo_root,
                        false,
                    )?);
                }
            }

            let root_gi = self.repo_root.join(".gitignore");
            if root_gi.is_file() {
                layer2_base.push(compile_file_source(
                    IgnoreLayer::GitIgnore,
                    &root_gi,
                    ".gitignore".to_string(),
                    "",
                    &self.repo_root,
                    false,
                )?);
            }
        }

        // Layer 3: Global ignore file (`~/.config/panograph/ignore` or configured override).
        let mut layer3_global = Vec::new();
        if let Some(global_path) = &self.options.global_file
            && global_path.is_file()
        {
            layer3_global.push(compile_file_source(
                IgnoreLayer::GlobalIgnore,
                global_path,
                display_source_path(&self.repo_root, global_path),
                "",
                &self.repo_root,
                false,
            )?);
        }

        // Layer 4 root: `.panographignore` at repo root (read-only fallback to `.codegraphignore`
        // ONLY when `.panographignore` is absent).
        let mut layer4_root = Vec::new();
        if let Some(src) = load_project_ignore_for_dir(
            &self.repo_root,
            "",
            &self.options.project_file,
        )? {
            layer4_root.push(src);
        }

        // Top-down discovery of nested `.gitignore`, `.panographignore`, and `.codegraphignore`
        // files: evaluates active Layers 1..=5 at each directory BEFORE recursing into it.
        let mut discovery = ActiveDiscoveryLayers {
            respect_gitignore: self.options.respect_gitignore,
            project_file: &self.options.project_file,
            layer1_immutable: &layer1_immutable,
            layer1_defaults: &layer1_defaults,
            layer2_base: &layer2_base,
            layer2_ancestors: Vec::new(),
            layer3_global: &layer3_global,
            layer4_root: &layer4_root,
            layer4_ancestors: Vec::new(),
            layer5_cli: &layer5_cli,
            discovered_l2: BTreeMap::new(),
            discovered_l4: BTreeMap::new(),
        };
        discovery.walk(0, "", &self.repo_root, false, &mut collect, file_filter)?;

        let discovered_l2 = discovery.discovered_l2;
        let discovered_l4 = discovery.discovered_l4;

        let mut sources = Vec::with_capacity(
            2 + layer2_base.len()
                + discovered_l2.len()
                + layer3_global.len()
                + layer4_root.len()
                + discovered_l4.len()
                + layer5_cli.len(),
        );
        sources.push(layer1_immutable);
        sources.push(layer1_defaults);
        sources.extend(layer2_base);
        sources.extend(discovered_l2.into_values());
        sources.extend(layer3_global);
        sources.extend(layer4_root);
        sources.extend(discovered_l4.into_values());
        sources.extend(layer5_cli);

        self.sources = sources;
        Ok(())
    }

    /// Return metadata for all currently active ignore sources in precedence order.
    #[must_use]
    pub fn active_sources(&self) -> Vec<IgnoreSource> {
        self.sources.iter().map(|s| s.meta.clone()).collect()
    }

    /// Walk the repository using the 5-layer stack, returning deterministically sorted
    /// repo-relative POSIX paths, excluded count, and active ignore sources.
    pub fn walk_files(&self) -> Result<WalkResult, WorkspaceError> {
        let mut files = Vec::new();
        let mut excluded_count = 0u64;
        let mut nested_repos = Vec::new();
        let mut pruned_worktrees = 0u64;
        let mut ignored_nested_repos = Vec::new();

        self.walk_dir_recursive(
            &self.repo_root,
            "",
            &mut files,
            &mut excluded_count,
            &mut nested_repos,
            &mut pruned_worktrees,
            &mut ignored_nested_repos,
        )?;
        files.sort();
        nested_repos.sort_by(|a, b| a.prefix.cmp(&b.prefix));
        nested_repos.dedup_by(|a, b| a.prefix == b.prefix);
        ignored_nested_repos.sort();
        ignored_nested_repos.dedup();

        Ok(WalkResult {
            files,
            excluded_count,
            active_sources: self.active_sources(),
            nested_repos,
            pruned_worktrees,
            ignored_nested_repos,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_dir_recursive(
        &self,
        abs_dir: &Path,
        rel_dir: &str,
        files: &mut Vec<String>,
        excluded_count: &mut u64,
        nested_repos: &mut Vec<NestedRepoEntry>,
        pruned_worktrees: &mut u64,
        ignored_nested_repos: &mut Vec<String>,
    ) -> Result<(), WorkspaceError> {
        if !rel_dir.is_empty() {
            match classify_nested_dot_git(abs_dir) {
                NestedGitKind::LinkedWorktree => {
                    *excluded_count += 1;
                    *pruned_worktrees += 1;
                    return Ok(());
                }
                NestedGitKind::StandaloneRepo { .. } => {
                    nested_repos.push(nested_repo_entry(rel_dir, false));
                }
                NestedGitKind::Submodule { .. } => {
                    nested_repos.push(nested_repo_entry(rel_dir, true));
                }
                NestedGitKind::None => {}
            }
        }

        let mut entries: Vec<fs::DirEntry> = Vec::new();
        for entry in fs::read_dir(abs_dir)? {
            let entry = entry?;
            if !rel_dir.is_empty() && entry.file_name() == ".git" {
                *excluded_count += 1;
                continue;
            }
            entries.push(entry);
        }
        entries.sort_by_key(|e| e.file_name());

        let depth = if rel_dir.is_empty() {
            0
        } else {
            rel_dir.split('/').count()
        };

        for entry in entries {
            let file_type = entry.file_type()?;
            // Do not follow symlinks blindly to avoid directory loops.
            if file_type.is_symlink() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(ToString::to_string) else {
                continue;
            };
            let rel_path = if rel_dir.is_empty() {
                name
            } else {
                format!("{rel_dir}/{name}")
            };

            if file_type.is_dir() {
                if self.is_immutable_safety_dir(&rel_path) {
                    *excluded_count += 1;
                    continue;
                }
                let verdict = self.evaluate_path(&rel_path, true, false)?;
                if verdict.ignored {
                    if depth < 2
                        && matches!(
                            verdict.layer,
                            Some(
                                IgnoreLayer::GitIgnore
                                    | IgnoreLayer::GlobalIgnore
                                    | IgnoreLayer::ProjectIgnore
                            )
                        )
                        && entry.path().join(".git").symlink_metadata().is_ok()
                    {
                        ignored_nested_repos.push(rel_path.clone());
                    }
                    // Only descend into an ignored directory if an applicable layer contains
                    // a `!` negation rule that can actually target a descendant of `rel_path`.
                    if self.higher_layer_has_whitelist_for_dir(&rel_path, verdict.layer) {
                        self.walk_dir_recursive(
                            &entry.path(),
                            &rel_path,
                            files,
                            excluded_count,
                            nested_repos,
                            pruned_worktrees,
                            ignored_nested_repos,
                        )?;
                    } else {
                        *excluded_count += 1;
                    }
                } else {
                    self.walk_dir_recursive(
                        &entry.path(),
                        &rel_path,
                        files,
                        excluded_count,
                        nested_repos,
                        pruned_worktrees,
                        ignored_nested_repos,
                    )?;
                }
            } else if file_type.is_file() {
                let verdict = self.evaluate_path(&rel_path, false, false)?;
                if verdict.ignored {
                    *excluded_count += 1;
                } else {
                    validate_repo_rel_path(&rel_path)?;
                    files.push(rel_path);
                }
            }
        }

        Ok(())
    }

    /// Compute the deterministic 32-byte `blake3` fingerprint over effective ignore config and
    /// live contents of all active ignore files on disk.
    pub fn ignore_fingerprint(&self) -> Result<[u8; 32], WorkspaceError> {
        // Re-discover active sources dynamically so newly added/removed/edited ignore files
        // always flip the fingerprint immediately even on an existing IgnoreStack handle.
        let mut fresh = self.clone();
        fresh.reload_sources()?;
        Ok(fresh.fingerprint_loaded_sources())
    }

    /// Compute the exact same 32-byte `blake3` fingerprint over the currently loaded active
    /// sources without re-walking the repository tree (single source of truth shared with
    /// [`Self::ignore_fingerprint`]).
    #[must_use]
    pub fn fingerprint_loaded_sources(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"pano:ignore-fingerprint:v1\0");
        hasher.update(&[u8::from(self.options.respect_gitignore)]);
        hasher.update(&[u8::from(self.options.no_ignore)]);
        update_len_prefixed(&mut hasher, self.options.project_file.as_bytes());
        if let Some(gf) = &self.options.global_file {
            hasher.update(&[1]);
            update_len_prefixed(&mut hasher, gf.to_string_lossy().as_bytes());
        } else {
            hasher.update(&[0]);
        }
        hasher.update(&(self.options.cli_excludes.len() as u64).to_le_bytes());
        for ex in &self.options.cli_excludes {
            update_len_prefixed(&mut hasher, ex.as_bytes());
        }

        hasher.update(&(self.sources.len() as u64).to_le_bytes());
        for src in &self.sources {
            hasher.update(&[src.meta.layer as u8]);
            hasher.update(&[u8::from(src.meta.legacy_fallback)]);
            update_len_prefixed(&mut hasher, src.meta.base_dir.as_bytes());
            update_len_prefixed(&mut hasher, src.meta.source_file.as_bytes());

            if let Some(raw_bytes) = &src.raw_bytes {
                update_len_prefixed(&mut hasher, raw_bytes);
            } else if let Some(disk_path) = &src.disk_path {
                let bytes = fs::read(disk_path).unwrap_or_default();
                update_len_prefixed(&mut hasher, &bytes);
            } else {
                hasher.update(&(src.lines.len() as u64).to_le_bytes());
                for line in &src.lines {
                    update_len_prefixed(&mut hasher, line.raw.as_bytes());
                }
            }
        }

        *hasher.finalize().as_bytes()
    }

    /// Explain the exact ignore/include verdict and winning rule provenance (`layer`,
    /// `source_file`, `1`-based `line_no`, `pattern`, `negated`) for a repo-relative POSIX path.
    pub fn why_ignored(&self, rel_path: &str) -> Result<IgnoreProvenance, WorkspaceError> {
        let clean = rel_path.trim_end_matches('/');
        validate_repo_rel_path(clean)?;
        let abs = self.repo_root.join(clean);
        let is_dir = rel_path.ends_with('/') || abs.is_dir();
        self.evaluate_path(clean, is_dir, true)
    }

    fn is_immutable_safety_dir(&self, rel_path: &str) -> bool {
        let abs = self.repo_root.join(rel_path);
        self.sources
            .iter()
            .filter(|s| s.immutable_safety)
            .any(|s| matches!(s.matcher.matched(&abs, true), Match::Ignore(_)))
    }

    fn higher_layer_has_whitelist_for_dir(
        &self,
        rel_dir: &str,
        matched_layer: Option<IgnoreLayer>,
    ) -> bool {
        let min_layer = matched_layer.map_or(0, |l| l as u8);
        self.sources.iter().any(|s| {
            !s.immutable_safety
                && (s.meta.layer as u8) >= min_layer
                && source_whitelist_may_match_dir(s, rel_dir)
        })
    }

    fn evaluate_path(
        &self,
        rel_path: &str,
        is_dir: bool,
        need_line_no: bool,
    ) -> Result<IgnoreProvenance, WorkspaceError> {
        // First check immutable metadata safety dirs (`.git/`, `.panograph/`, `.codegraph/`).
        // These NEVER get negated or bypassed by `--no-ignore`.
        for src in self.sources.iter().filter(|s| s.immutable_safety) {
            if let Some(hit) = match_source_on_path(&self.repo_root, src, rel_path, is_dir, need_line_no)? {
                return Ok(IgnoreProvenance {
                    ignored: hit.ignored,
                    layer: Some(hit.layer),
                    source_file: Some(hit.source_file),
                    line_no: hit.line_no,
                    pattern: Some(hit.pattern),
                    negated: hit.negated,
                });
            }
        }

        // Prune nested linked git worktrees (any ancestor directory below `repo_root`
        // whose `.git` is a non-submodule pointer file). Standalone nested repos and
        // verified submodules descend cleanly.
        if need_line_no && has_nested_git_boundary(&self.repo_root, rel_path, is_dir) {
            return Ok(IgnoreProvenance {
                ignored: true,
                layer: Some(IgnoreLayer::SafetyDefaults),
                source_file: Some("<builtin:nested-worktree-boundary>".to_string()),
                line_no: None,
                pattern: Some(".git".to_string()),
                negated: false,
            });
        }

        // Evaluate all non-immutable sources in ascending precedence order (Layers 1..=5);
        // last matching rule wins!
        let mut winning: Option<MatchHit> = None;
        for src in self.sources.iter().filter(|s| !s.immutable_safety) {
            if !path_under_base_dir(rel_path, &src.meta.base_dir) {
                continue;
            }
            if let Some(hit) = match_source_on_path(&self.repo_root, src, rel_path, is_dir, need_line_no)? {
                winning = Some(hit);
            }
        }

        Ok(match winning {
            Some(hit) => IgnoreProvenance {
                ignored: hit.ignored,
                layer: Some(hit.layer),
                source_file: Some(hit.source_file),
                line_no: hit.line_no,
                pattern: Some(hit.pattern),
                negated: hit.negated,
            },
            None => IgnoreProvenance {
                ignored: false,
                layer: None,
                source_file: None,
                line_no: None,
                pattern: None,
                negated: false,
            },
        })
    }

    fn resolve_git_excludes_file(&self) -> Option<PathBuf> {
        if let Some(explicit) = &self.options.git_excludes_file {
            return Some(explicit.clone());
        }
        if !self.options.discover_system_git_excludes {
            return None;
        }
        resolve_system_git_excludes_file(self.common_git_dir.as_deref())
    }
}

fn resolve_system_git_excludes_file(common_git_dir: Option<&Path>) -> Option<PathBuf> {
    // 1. Check repo `.git/config` for `core.excludesFile`.
    if let Some(git_dir) = common_git_dir
        && let Ok(raw) = fs::read_to_string(git_dir.join("config"))
        && let Some(path) = read_git_config_value(&raw, "core", None, "excludesfile")
    {
        return Some(expand_tilde(&path));
    }

    // 2. Check `~/.gitconfig` for `core.excludesFile`.
    if let Some(home) = home_dir() {
        let gitconfig = home.join(".gitconfig");
        if let Ok(raw) = fs::read_to_string(&gitconfig)
            && let Some(path) = read_git_config_value(&raw, "core", None, "excludesfile")
        {
            return Some(expand_tilde(&path));
        }
    }

    // 3. Check `$XDG_CONFIG_HOME/git/ignore` or `~/.config/git/ignore`.
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        let p = PathBuf::from(xdg).join("git/ignore");
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(home) = home_dir() {
        let p = home.join(".config/git/ignore");
        if p.is_file() {
            return Some(p);
        }
    }

    None
}

fn path_under_base_dir(rel_path: &str, base_dir: &str) -> bool {
    if base_dir.is_empty() {
        return true;
    }
    rel_path == base_dir
        || rel_path
            .strip_prefix(base_dir)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn match_source_on_path(
    repo_root: &Path,
    src: &CompiledSource,
    rel_path: &str,
    is_dir: bool,
    need_line_no: bool,
) -> Result<Option<MatchHit>, WorkspaceError> {
    if src.matcher.is_empty() {
        return Ok(None);
    }

    // Collect prefixes within `src.meta.base_dir` from shallowest ancestor dir down to target.
    let sub_rel = if src.meta.base_dir.is_empty() {
        rel_path
    } else if rel_path == src.meta.base_dir {
        return Ok(None);
    } else {
        rel_path
            .strip_prefix(&src.meta.base_dir)
            .and_then(|s| s.strip_prefix('/'))
            .unwrap_or(rel_path)
    };

    let mut prefixes: Vec<(PathBuf, bool)> = Vec::new();
    let parts: Vec<&str> = sub_rel.split('/').collect();
    let mut acc = src.abs_base_dir.clone();
    for (idx, part) in parts.iter().enumerate() {
        acc.push(part);
        let prefix_is_dir = if idx + 1 < parts.len() { true } else { is_dir };
        prefixes.push((acc.clone(), prefix_is_dir));
    }

    if !need_line_no && !src.has_whitelists {
        // Fast path for `walk_files` when a source has no `!` negation rules:
        // any match is guaranteed to be `Match::Ignore`, so GlobSet suffices in O(1).
        for (candidate_path, cand_is_dir) in &prefixes {
            if let Match::Ignore(glob) = src.matcher.matched(candidate_path, *cand_is_dir) {
                return Ok(Some(MatchHit {
                    ignored: true,
                    layer: src.meta.layer,
                    source_file: src.meta.source_file.clone(),
                    line_no: None,
                    pattern: glob.original().to_string(),
                    negated: false,
                }));
            }
        }
        return Ok(None);
    }

    // O(depth) compiled GlobSet evaluation: for each ancestor prefix, `src.matcher.matched`
    // returns the last matching rule in `src`. Look up its exact position in `src.lines`
    // (highest rule index wins across prefixes) with ZERO per-file regex recompilation!
    let mut best: Option<(usize, bool, String)> = None;
    for (candidate_path, cand_is_dir) in &prefixes {
        let (ignored, orig) = match src.matcher.matched(candidate_path, *cand_is_dir) {
            Match::Ignore(glob) => (true, glob.original()),
            Match::Whitelist(glob) => (false, glob.original()),
            Match::None => continue,
        };
        let rule_idx = src
            .lines
            .iter()
            .rposition(|r| r.raw == orig || r.raw.trim_start_matches('!') == orig)
            .unwrap_or(0);
        if best.as_ref().is_none_or(|(b_idx, _, _)| rule_idx >= *b_idx) {
            best = Some((rule_idx, ignored, orig.to_string()));
        }
    }

    let _ = repo_root;
    Ok(best.map(|(rule_idx, ignored, orig)| {
        let rule = src.lines.get(rule_idx);
        MatchHit {
            ignored,
            layer: src.meta.layer,
            source_file: src.meta.source_file.clone(),
            line_no: if need_line_no {
                rule.map(|r| r.line_no)
            } else {
                None
            },
            pattern: rule.map_or(orig, |r| r.raw.clone()),
            negated: !ignored,
        }
    }))
}

fn source_whitelist_may_match_dir(src: &CompiledSource, rel_dir: &str) -> bool {
    if !src.has_whitelists || !path_under_base_dir(rel_dir, &src.meta.base_dir) {
        return false;
    }
    let sub_dir = if src.meta.base_dir.is_empty() {
        rel_dir
    } else if rel_dir == src.meta.base_dir {
        ""
    } else {
        rel_dir
            .strip_prefix(&src.meta.base_dir)
            .and_then(|s| s.strip_prefix('/'))
            .unwrap_or(rel_dir)
    };
    let sub_first = sub_dir.split('/').next().unwrap_or(sub_dir);

    for pat in &src.whitelist_patterns {
        let p = pat.trim_start_matches('/').trim_end_matches('/');
        if p.is_empty() {
            continue;
        }
        // Global wildcard whitelist (e.g. `!*.rs` or `!**/*.ts` or `!*/foo`)
        if p.starts_with('*') || p.contains("**") {
            return true;
        }
        if let Some((first_seg, _rest)) = p.split_once('/') {
            // Path-anchored whitelist like `!sub/d.rs` or `!dist/public.rs`:
            // only relevant if the first path segment matches `sub_first` or has glob chars.
            if first_seg == sub_first
                || first_seg.contains('*')
                || first_seg.contains('?')
                || first_seg.contains('[')
            {
                return true;
            }
            if sub_dir.starts_with(p) || p.starts_with(sub_dir) {
                return true;
            }
        } else if p == sub_first || p == sub_dir {
            // Direct directory negation like `!dist/`
            return true;
        }
    }
    false
}

fn has_nested_git_boundary(repo_root: &Path, rel_path: &str, is_dir: bool) -> bool {
    let mut parts: Vec<&str> = rel_path.split('/').filter(|s| !s.is_empty()).collect();
    if !is_dir && !parts.is_empty() {
        parts.pop();
    }
    let mut cur = repo_root.to_path_buf();
    for part in parts {
        cur.push(part);
        if matches!(classify_nested_dot_git(&cur), NestedGitKind::LinkedWorktree) {
            return true;
        }
    }
    false
}

fn compile_synthetic_source(
    layer: IgnoreLayer,
    source_file: &str,
    base_dir: &str,
    abs_base_dir: &Path,
    patterns: &[&str],
    immutable_safety: bool,
) -> Result<CompiledSource, WorkspaceError> {
    let mut builder = GitignoreBuilder::new(abs_base_dir);
    let mut lines = Vec::new();
    let mut has_whitelists = false;
    let mut whitelist_patterns = Vec::new();

    for (idx, pat) in patterns.iter().enumerate() {
        let trimmed = pat.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        builder.add_line(None, trimmed)?;
        let is_whitelist = trimmed.starts_with('!') && !trimmed.starts_with("\\!");
        if is_whitelist {
            has_whitelists = true;
            whitelist_patterns.push(trimmed[1..].to_string());
        }
        lines.push(RuleLine {
            line_no: (idx + 1) as u32,
            raw: trimmed.to_string(),
        });
    }

    let matcher = builder.build()?;
    Ok(CompiledSource {
        meta: IgnoreSource {
            layer,
            source_file: source_file.to_string(),
            base_dir: base_dir.to_string(),
            legacy_fallback: false,
        },
        disk_path: None,
        raw_bytes: None,
        abs_base_dir: abs_base_dir.to_path_buf(),
        matcher,
        lines,
        has_whitelists,
        whitelist_patterns,
        immutable_safety,
    })
}

fn compile_file_source(
    layer: IgnoreLayer,
    disk_path: &Path,
    source_file: String,
    base_dir: &str,
    abs_base_dir: &Path,
    legacy_fallback: bool,
) -> Result<CompiledSource, WorkspaceError> {
    let raw_bytes = fs::read(disk_path)?;
    let content = String::from_utf8_lossy(&raw_bytes);
    let mut builder = GitignoreBuilder::new(abs_base_dir);
    let mut lines = Vec::new();
    let mut has_whitelists = false;
    let mut whitelist_patterns = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        const UTF8_BOM: &str = "\u{feff}";
        let line = if idx == 0 {
            raw_line.trim_start_matches(UTF8_BOM)
        } else {
            raw_line
        };
        let trimmed_end = line.trim_end_matches('\r');
        if trimmed_end.is_empty() || trimmed_end.starts_with('#') {
            continue;
        }
        // Ignore single malformed patterns gracefully rather than failing the whole walk,
        // matching ripgrep/BurntSushi partial-error tolerance.
        if builder
            .add_line(Some(disk_path.to_path_buf()), trimmed_end)
            .is_ok()
        {
            let is_whitelist = trimmed_end.starts_with('!') && !trimmed_end.starts_with("\\!");
            if is_whitelist {
                has_whitelists = true;
                whitelist_patterns.push(trimmed_end[1..].to_string());
            }
            lines.push(RuleLine {
                line_no: (idx + 1) as u32,
                raw: trimmed_end.to_string(),
            });
        }
    }

    let matcher = builder.build()?;
    Ok(CompiledSource {
        meta: IgnoreSource {
            layer,
            source_file,
            base_dir: base_dir.to_string(),
            legacy_fallback,
        },
        disk_path: Some(disk_path.to_path_buf()),
        raw_bytes: Some(raw_bytes),
        abs_base_dir: abs_base_dir.to_path_buf(),
        matcher,
        lines,
        has_whitelists,
        whitelist_patterns,
        immutable_safety: false,
    })
}

struct WalkMeta<'a> {
    files: &'a mut Vec<String>,
    excluded_count: &'a mut u64,
    nested_repos: &'a mut Vec<NestedRepoEntry>,
    pruned_worktrees: &'a mut u64,
    ignored_nested_repos: &'a mut Vec<String>,
}

struct ActiveDiscoveryLayers<'a> {
    respect_gitignore: bool,
    project_file: &'a str,
    layer1_immutable: &'a CompiledSource,
    layer1_defaults: &'a CompiledSource,
    layer2_base: &'a [CompiledSource],
    layer2_ancestors: Vec<CompiledSource>,
    layer3_global: &'a [CompiledSource],
    layer4_root: &'a [CompiledSource],
    layer4_ancestors: Vec<CompiledSource>,
    layer5_cli: &'a [CompiledSource],
    discovered_l2: BTreeMap<(usize, String, u8), CompiledSource>,
    discovered_l4: BTreeMap<(usize, String), CompiledSource>,
}

impl ActiveDiscoveryLayers<'_> {
    fn eval_entry(&self, abs_path: &Path, rel_path: &str, is_dir: bool) -> (bool, Option<IgnoreLayer>) {
        if matches!(
            self.layer1_immutable.matcher.matched(abs_path, is_dir),
            Match::Ignore(_)
        ) {
            return (true, Some(IgnoreLayer::SafetyDefaults));
        }

        let mut winning: Option<(bool, IgnoreLayer)> = None;
        let ordered = std::iter::once(self.layer1_defaults)
            .chain(self.layer2_base.iter())
            .chain(self.layer2_ancestors.iter())
            .chain(self.layer3_global.iter())
            .chain(self.layer4_root.iter())
            .chain(self.layer4_ancestors.iter())
            .chain(self.layer5_cli.iter());

        for src in ordered {
            if src.matcher.is_empty() {
                continue;
            }
            // Fast O(1) leaf check when walking non-ignored directories (zero `prefixes`
            // `PathBuf` allocations — ancestor directories were already checked top-down!).
            match src.matcher.matched(abs_path, is_dir) {
                Match::Ignore(_) => winning = Some((true, src.meta.layer)),
                Match::Whitelist(_) => winning = Some((false, src.meta.layer)),
                Match::None => {}
            }
        }
        let _ = rel_path;

        match winning {
            Some((ignored, layer)) => (ignored, Some(layer)),
            None => (false, None),
        }
    }

    fn has_whitelist_for_dir(&self, rel_dir: &str, matched_layer: Option<IgnoreLayer>) -> bool {
        let min_layer = matched_layer.map_or(0, |l| l as u8);
        let ordered = std::iter::once(self.layer1_defaults)
            .chain(self.layer2_base.iter())
            .chain(self.layer2_ancestors.iter())
            .chain(self.layer3_global.iter())
            .chain(self.layer4_root.iter())
            .chain(self.layer4_ancestors.iter())
            .chain(self.layer5_cli.iter());

        for src in ordered {
            if (src.meta.layer as u8) >= min_layer && source_whitelist_may_match_dir(src, rel_dir) {
                return true;
            }
        }
        false
    }

    fn walk(
        &mut self,
        depth: usize,
        rel_dir: &str,
        abs_dir: &Path,
        in_ignored_dir: bool,
        collect: &mut Option<&mut WalkMeta<'_>>,
        file_filter: Option<&(dyn Fn(&str) -> bool + Sync)>,
    ) -> Result<(), WorkspaceError> {
        let mut nested_git_dir: Option<PathBuf> = None;
        if depth > 0 {
            match classify_nested_dot_git(abs_dir) {
                NestedGitKind::LinkedWorktree => {
                    if let Some(meta) = collect.as_mut() {
                        *meta.excluded_count += 1;
                        *meta.pruned_worktrees += 1;
                    }
                    return Ok(());
                }
                NestedGitKind::StandaloneRepo { git_dir } => {
                    if !in_ignored_dir {
                        nested_git_dir = Some(git_dir);
                        if let Some(meta) = collect.as_mut() {
                            meta.nested_repos.push(nested_repo_entry(rel_dir, false));
                        }
                    }
                }
                NestedGitKind::Submodule { git_dir } => {
                    if !in_ignored_dir {
                        nested_git_dir = Some(git_dir);
                        if let Some(meta) = collect.as_mut() {
                            meta.nested_repos.push(nested_repo_entry(rel_dir, true));
                        }
                    }
                }
                NestedGitKind::None => {}
            }
        }

        let entries = match fs::read_dir(abs_dir) {
            Ok(rd) => rd,
            Err(_) => return Ok(()),
        };

        let mut has_gitignore = false;
        let mut has_project_ignore = false;
        let mut has_legacy_ignore = false;
        let mut child_dirs: Vec<(String, PathBuf)> = Vec::new();
        let mut child_files: Vec<(String, PathBuf)> = Vec::new();

        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(ToString::to_string) else {
                continue;
            };
            if depth > 0 && name == ".git" {
                if let Some(meta) = collect.as_mut() {
                    *meta.excluded_count += 1;
                }
                continue;
            }
            if ft.is_dir() {
                // Fast-path immutable metadata dirs (never negated).
                if matches!(name.as_str(), ".git" | ".panograph" | ".codegraph") {
                    if let Some(meta) = collect.as_mut() {
                        *meta.excluded_count += 1;
                    }
                    continue;
                }
                child_dirs.push((name, entry.path()));
            } else if ft.is_file() {
                if depth > 0 && !in_ignored_dir {
                    if name == ".gitignore" {
                        has_gitignore = true;
                    } else if name == self.project_file {
                        has_project_ignore = true;
                    } else if name == LEGACY_CODEGRAPH_IGNORE {
                        has_legacy_ignore = true;
                    }
                }
                if collect.is_some()
                    && file_filter.is_none_or(|flt| flt(&name))
                {
                    child_files.push((name, entry.path()));
                }
            }
        }

        // Load nested `<child>/.git/info/exclude` (sub_order=0) and `<child>/.gitignore`
        // (sub_order=1) without colliding in `discovered_l2`.
        let mut pushed_l2_count = 0usize;
        if depth > 0
            && !in_ignored_dir
            && self.respect_gitignore
            && let Some(ref child_git_dir) = nested_git_dir
        {
            let exclude_path = child_git_dir.join("info").join("exclude");
            if exclude_path.is_file() {
                let src = compile_file_source(
                    IgnoreLayer::GitIgnore,
                    &exclude_path,
                    format!("{rel_dir}/.git/info/exclude"),
                    rel_dir,
                    abs_dir,
                    false,
                )?;
                self.discovered_l2
                    .insert((depth, rel_dir.to_string(), 0), src.clone());
                self.layer2_ancestors.push(src);
                pushed_l2_count += 1;
            }
        }
        if depth > 0 && !in_ignored_dir && self.respect_gitignore && has_gitignore {
            let gi = abs_dir.join(".gitignore");
            let src = compile_file_source(
                IgnoreLayer::GitIgnore,
                &gi,
                format!("{rel_dir}/.gitignore"),
                rel_dir,
                abs_dir,
                false,
            )?;
            self.discovered_l2
                .insert((depth, rel_dir.to_string(), 1), src.clone());
            self.layer2_ancestors.push(src);
            pushed_l2_count += 1;
        }

        let mut pushed_l4 = false;
        if depth > 0 && !in_ignored_dir && (has_project_ignore || has_legacy_ignore) {
            let (file_path, display, legacy_fallback) = if has_project_ignore {
                (
                    abs_dir.join(self.project_file),
                    format!("{rel_dir}/{}", self.project_file),
                    false,
                )
            } else {
                (
                    abs_dir.join(LEGACY_CODEGRAPH_IGNORE),
                    format!("{rel_dir}/{LEGACY_CODEGRAPH_IGNORE}"),
                    true,
                )
            };
            let src = compile_file_source(
                IgnoreLayer::ProjectIgnore,
                &file_path,
                display,
                rel_dir,
                abs_dir,
                legacy_fallback,
            )?;
            self.discovered_l4
                .insert((depth, rel_dir.to_string()), src.clone());
            self.layer4_ancestors.push(src);
            pushed_l4 = true;
        }

        if let Some(meta) = collect.as_mut() {
            for (name, file_abs) in child_files {
                let rel_path = if rel_dir.is_empty() {
                    name
                } else {
                    format!("{rel_dir}/{name}")
                };
                let ignored = if in_ignored_dir {
                    self.eval_entry_with_ancestors(&rel_path, false)
                } else {
                    self.eval_entry(&file_abs, &rel_path, false).0
                };
                if ignored {
                    *meta.excluded_count += 1;
                } else {
                    validate_repo_rel_path(&rel_path)?;
                    meta.files.push(rel_path);
                }
            }
        }

        child_dirs.sort_by(|a, b| a.0.cmp(&b.0));

        if depth <= 1 && child_dirs.len() >= 2 {
            let want_files = collect.is_some();
            let mut work_items: Vec<(String, PathBuf, bool)> = Vec::with_capacity(child_dirs.len());
            for (name, child_abs) in child_dirs {
                let child_rel = if rel_dir.is_empty() {
                    name
                } else {
                    format!("{rel_dir}/{name}")
                };
                let (ignored, layer) = self.eval_entry(&child_abs, &child_rel, true);
                if ignored {
                    if depth < 2
                        && matches!(
                            layer,
                            Some(
                                IgnoreLayer::GitIgnore
                                    | IgnoreLayer::GlobalIgnore
                                    | IgnoreLayer::ProjectIgnore
                            )
                        )
                        && child_abs.join(".git").symlink_metadata().is_ok()
                        && let Some(meta) = collect.as_mut()
                    {
                        meta.ignored_nested_repos.push(child_rel.clone());
                    }
                    if want_files && self.has_whitelist_for_dir(&child_rel, layer) {
                        work_items.push((child_rel, child_abs, true));
                    } else if let Some(meta) = collect.as_mut() {
                        *meta.excluded_count += 1;
                    }
                } else {
                    work_items.push((child_rel, child_abs, in_ignored_dir));
                }
            }

            let layer1_immutable = self.layer1_immutable;
            let layer1_defaults = self.layer1_defaults;
            let layer2_base = self.layer2_base;
            let layer2_ancestors_snapshot = self.layer2_ancestors.clone();
            let layer3_global = self.layer3_global;
            let layer4_root = self.layer4_root;
            let layer4_ancestors_snapshot = self.layer4_ancestors.clone();
            let layer5_cli = self.layer5_cli;
            let respect_gitignore = self.respect_gitignore;
            let project_file = self.project_file;
            let next_depth = depth + 1;

            type DiscoveredL2Map = BTreeMap<(usize, String, u8), CompiledSource>;
            type DiscoveredL4Map = BTreeMap<(usize, String), CompiledSource>;
            type SubWalkOutput = (
                DiscoveredL2Map,
                DiscoveredL4Map,
                Vec<String>,
                u64,
                Vec<NestedRepoEntry>,
                u64,
                Vec<String>,
            );

            let sub_results: Vec<Result<SubWalkOutput, WorkspaceError>> = work_items
                .into_par_iter()
                .map(|(child_rel, child_abs, child_ignored)| {
                    let mut sub = ActiveDiscoveryLayers {
                        respect_gitignore,
                        project_file,
                        layer1_immutable,
                        layer1_defaults,
                        layer2_base,
                        layer2_ancestors: layer2_ancestors_snapshot.clone(),
                        layer3_global,
                        layer4_root,
                        layer4_ancestors: layer4_ancestors_snapshot.clone(),
                        layer5_cli,
                        discovered_l2: BTreeMap::new(),
                        discovered_l4: BTreeMap::new(),
                    };
                    let mut sub_files = Vec::new();
                    let mut sub_excluded = 0u64;
                    let mut sub_nested = Vec::new();
                    let mut sub_pruned_wt = 0u64;
                    let mut sub_ignored_nested = Vec::new();
                    let mut sub_meta = WalkMeta {
                        files: &mut sub_files,
                        excluded_count: &mut sub_excluded,
                        nested_repos: &mut sub_nested,
                        pruned_worktrees: &mut sub_pruned_wt,
                        ignored_nested_repos: &mut sub_ignored_nested,
                    };
                    let mut sub_collect = if want_files {
                        Some(&mut sub_meta)
                    } else {
                        None
                    };
                    sub.walk(
                        next_depth,
                        &child_rel,
                        &child_abs,
                        child_ignored,
                        &mut sub_collect,
                        file_filter,
                    )?;
                    Ok((
                        sub.discovered_l2,
                        sub.discovered_l4,
                        sub_files,
                        sub_excluded,
                        sub_nested,
                        sub_pruned_wt,
                        sub_ignored_nested,
                    ))
                })
                .collect();

            for res in sub_results {
                let (l2, l4, sub_files, sub_excluded, sub_nested, sub_pruned_wt, sub_ignored_nested) = res?;
                self.discovered_l2.extend(l2);
                self.discovered_l4.extend(l4);
                if let Some(meta) = collect.as_mut() {
                    meta.files.extend(sub_files);
                    *meta.excluded_count += sub_excluded;
                    meta.nested_repos.extend(sub_nested);
                    *meta.pruned_worktrees += sub_pruned_wt;
                    meta.ignored_nested_repos.extend(sub_ignored_nested);
                }
            }
        } else {
            for (name, child_abs) in child_dirs {
                let child_rel = if rel_dir.is_empty() {
                    name
                } else {
                    format!("{rel_dir}/{name}")
                };
                let (ignored, layer) = self.eval_entry(&child_abs, &child_rel, true);
                if ignored {
                    if depth < 2
                        && matches!(
                            layer,
                            Some(
                                IgnoreLayer::GitIgnore
                                    | IgnoreLayer::GlobalIgnore
                                    | IgnoreLayer::ProjectIgnore
                            )
                        )
                        && child_abs.join(".git").symlink_metadata().is_ok()
                        && let Some(meta) = collect.as_mut()
                    {
                        meta.ignored_nested_repos.push(child_rel.clone());
                    }
                    if collect.is_some() && self.has_whitelist_for_dir(&child_rel, layer) {
                        self.walk(
                            depth + 1,
                            &child_rel,
                            &child_abs,
                            true,
                            collect,
                            file_filter,
                        )?;
                    } else if let Some(meta) = collect.as_mut() {
                        *meta.excluded_count += 1;
                    }
                    continue;
                }
                self.walk(
                    depth + 1,
                    &child_rel,
                    &child_abs,
                    in_ignored_dir,
                    collect,
                    file_filter,
                )?;
            }
        }

        for _ in 0..pushed_l2_count {
            self.layer2_ancestors.pop();
        }
        if pushed_l4 {
            self.layer4_ancestors.pop();
        }

        Ok(())
    }

    fn eval_entry_with_ancestors(&self, rel_path: &str, is_dir: bool) -> bool {
        let mut ignored = false;
        let ordered = std::iter::once(self.layer1_defaults)
            .chain(self.layer2_base.iter())
            .chain(self.layer2_ancestors.iter())
            .chain(self.layer3_global.iter())
            .chain(self.layer4_root.iter())
            .chain(self.layer4_ancestors.iter())
            .chain(self.layer5_cli.iter());
        for src in ordered {
            if !path_under_base_dir(rel_path, &src.meta.base_dir) {
                continue;
            }
            if let Ok(Some(hit)) =
                match_source_on_path(&src.abs_base_dir, src, rel_path, is_dir, false)
            {
                ignored = hit.ignored;
            }
        }
        ignored
    }
}

fn load_project_ignore_for_dir(
    abs_dir: &Path,
    rel_dir: &str,
    project_file: &str,
) -> Result<Option<CompiledSource>, WorkspaceError> {
    let primary = abs_dir.join(project_file);
    if primary.is_file() {
        let display = if rel_dir.is_empty() {
            project_file.to_string()
        } else {
            format!("{rel_dir}/{project_file}")
        };
        return Ok(Some(compile_file_source(
            IgnoreLayer::ProjectIgnore,
            &primary,
            display,
            rel_dir,
            abs_dir,
            false,
        )?));
    }

    let legacy = abs_dir.join(LEGACY_CODEGRAPH_IGNORE);
    if legacy.is_file() {
        let display = if rel_dir.is_empty() {
            LEGACY_CODEGRAPH_IGNORE.to_string()
        } else {
            format!("{rel_dir}/{LEGACY_CODEGRAPH_IGNORE}")
        };
        return Ok(Some(compile_file_source(
            IgnoreLayer::ProjectIgnore,
            &legacy,
            display,
            rel_dir,
            abs_dir,
            true,
        )?));
    }

    Ok(None)
}

#[allow(clippy::too_many_arguments)]
fn evaluate_dir_ignored_across_layers(
    abs_dir: &Path,
    layer1_immutable: &CompiledSource,
    layer1_defaults: &CompiledSource,
    layer2_base: &[CompiledSource],
    layer2_ancestors: &[CompiledSource],
    layer3_global: &[CompiledSource],
    layer4_root: &[CompiledSource],
    layer4_ancestors: &[CompiledSource],
    layer5_cli: &[CompiledSource],
) -> bool {
    if matches!(layer1_immutable.matcher.matched(abs_dir, true), Match::Ignore(_)) {
        return true;
    }

    let mut ignored = false;
    let ordered = std::iter::once(layer1_defaults)
        .chain(layer2_base.iter())
        .chain(layer2_ancestors.iter())
        .chain(layer3_global.iter())
        .chain(layer4_root.iter())
        .chain(layer4_ancestors.iter())
        .chain(layer5_cli.iter());

    for src in ordered {
        if src.matcher.is_empty() {
            continue;
        }
        match src.matcher.matched(abs_dir, true) {
            Match::Ignore(_) => ignored = true,
            Match::Whitelist(_) => ignored = false,
            Match::None => {}
        }
    }

    ignored
}

/// Fast, zero-walk check used by [`crate::git::discover_repo_with_ceiling`] to decide whether
/// a candidate subdirectory `rel_dir` is ignored by an enclosing git repository's safety
/// defaults, git ignore rules, or project ignore files along the ancestor path.
pub(crate) fn is_dir_ignored_along_ancestors(
    repo_root: &Path,
    common_git_dir: Option<&Path>,
    rel_dir: &str,
) -> bool {
    let segs: Vec<&str> = rel_dir.split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return false;
    }

    let Ok(layer1_immutable) = compile_synthetic_source(
        IgnoreLayer::SafetyDefaults,
        "<builtin:safety-metadata>",
        "",
        repo_root,
        IMMUTABLE_SAFETY_DIRS,
        true,
    ) else {
        return false;
    };
    let Ok(layer1_defaults) = compile_synthetic_source(
        IgnoreLayer::SafetyDefaults,
        "<builtin:safety-defaults>",
        "",
        repo_root,
        DEFAULT_IGNORED_DIRS,
        false,
    ) else {
        return false;
    };

    let mut layer2_base = Vec::new();
    if let Some(excludes_path) = resolve_system_git_excludes_file(common_git_dir)
        && excludes_path.is_file()
        && let Ok(src) = compile_file_source(
            IgnoreLayer::GitIgnore,
            &excludes_path,
            display_source_path(repo_root, &excludes_path),
            "",
            repo_root,
            false,
        )
    {
        layer2_base.push(src);
    }
    if let Some(git_dir) = common_git_dir {
        let info_exclude = git_dir.join("info/exclude");
        if info_exclude.is_file()
            && let Ok(src) = compile_file_source(
                IgnoreLayer::GitIgnore,
                &info_exclude,
                display_source_path(repo_root, &info_exclude),
                "",
                repo_root,
                false,
            )
        {
            layer2_base.push(src);
        }
    }
    let root_gi = repo_root.join(".gitignore");
    if root_gi.is_file()
        && let Ok(src) = compile_file_source(
            IgnoreLayer::GitIgnore,
            &root_gi,
            ".gitignore".to_string(),
            "",
            repo_root,
            false,
        )
    {
        layer2_base.push(src);
    }

    let mut layer4_root = Vec::new();
    if let Ok(Some(src)) = load_project_ignore_for_dir(repo_root, "", ".panographignore") {
        layer4_root.push(src);
    }

    let mut layer2_ancestors = Vec::new();
    let mut layer4_ancestors = Vec::new();
    let mut prefix_rel = String::new();
    let mut prefix_abs = repo_root.to_path_buf();

    for (idx, seg) in segs.iter().enumerate() {
        if !prefix_rel.is_empty() {
            prefix_rel.push('/');
        }
        prefix_rel.push_str(seg);
        prefix_abs.push(seg);

        if evaluate_dir_ignored_across_layers(
            &prefix_abs,
            &layer1_immutable,
            &layer1_defaults,
            &layer2_base,
            &layer2_ancestors,
            &[],
            &layer4_root,
            &layer4_ancestors,
            &[],
        ) {
            return true;
        }

        if idx + 1 < segs.len() {
            let gi = prefix_abs.join(".gitignore");
            if gi.is_file()
                && let Ok(src) = compile_file_source(
                    IgnoreLayer::GitIgnore,
                    &gi,
                    format!("{prefix_rel}/.gitignore"),
                    &prefix_rel,
                    &prefix_abs,
                    false,
                )
            {
                layer2_ancestors.push(src);
            }
            if let Ok(Some(src)) =
                load_project_ignore_for_dir(&prefix_abs, &prefix_rel, ".panographignore")
            {
                layer4_ancestors.push(src);
            }
        }
    }

    false
}

fn display_source_path(repo_root: &Path, path: &Path) -> String {
    if let Ok(rel) = path.strip_prefix(repo_root) {
        let parts: Vec<String> = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        return parts.join("/");
    }
    path.to_string_lossy().replace('\\', "/")
}

fn expand_tilde(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/")
        && let Some(home) = home_dir()
    {
        return home.join(rest);
    }
    if path == "~"
        && let Some(home) = home_dir()
    {
        return home;
    }
    PathBuf::from(path)
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn write_file(path: &Path, content: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    #[test]
    fn full_five_layer_precedence_negation_fallback_fingerprint_and_why_ignored() {
        let sandbox = TempDir::new().unwrap();
        let repo = sandbox.path().join("repo");
        fs::create_dir_all(repo.join(".git/info")).unwrap();

        // Files in repo
        write_file(&repo.join(".git/config"), "[core]\n");
        write_file(&repo.join(".panograph/current.manifest"), "{}\n");
        write_file(&repo.join(".codegraph/codegraph.db"), "");
        write_file(&repo.join("node_modules/pkg/index.js"), "module.exports = 1;\n");
        write_file(&repo.join("dist/bundle.js"), "console.log(1);\n");
        write_file(&repo.join("dist/keep.rs"), "pub fn kept() {}\n");
        write_file(&repo.join("src/main.rs"), "fn main() {}\n");
        write_file(&repo.join("src/debug.log"), "trace\n");
        write_file(&repo.join("src/important.log"), "keep me\n");
        write_file(&repo.join("src/exclude_me.tmp"), "from info/exclude\n");
        write_file(&repo.join("src/core_excluded.bak"), "from core.excludesFile\n");
        write_file(&repo.join("packages/api/gen.rs"), "// generated\n");
        write_file(&repo.join("packages/api/handler.rs"), "pub fn handle() {}\n");
        write_file(&repo.join("packages/legacy/old.rs"), "// legacy ignored\n");
        write_file(&repo.join("packages/legacy/keep.rs"), "pub fn ok() {}\n");
        write_file(&repo.join("src/cli_cut.rs"), "pub fn cut() {}\n");

        // Layer 2: git core.excludesFile + .git/info/exclude + .gitignore
        let core_excludes = sandbox.path().join("git-core-excludes");
        write_file(&core_excludes, "# global git excludes\n*.bak\n");
        write_file(&repo.join(".git/info/exclude"), "# info exclude\n*.tmp\n");
        write_file(&repo.join(".gitignore"), "# line 1 comment\n*.log\n");

        // Layer 3: Global ignore file with `!` negation overriding Layer 1 (`dist/keep.rs`)
        // and Layer 2 (`!src/important.log`).
        let global_ignore = sandbox.path().join("panograph-global-ignore");
        write_file(
            &global_ignore,
            "# global rules\n!dist/keep.rs\n!src/important.log\n",
        );

        // Layer 4: Root `.panographignore`, nested `packages/api/.panographignore`, and
        // nested `packages/legacy/.codegraphignore` (RO fallback ONLY when `.panographignore` absent).
        write_file(&repo.join(".panographignore"), "# root pano ignore\n");
        write_file(
            &repo.join("packages/api/.panographignore"),
            "# line 1\n# line 2\ngen.rs\n",
        );
        write_file(
            &repo.join("packages/legacy/.codegraphignore"),
            "# legacy ro fallback\nold.rs\n",
        );

        // Layer 5: CLI --exclude
        let opts = IgnoreStackOptions {
            respect_gitignore: true,
            global_file: Some(global_ignore.clone()),
            project_file: ".panographignore".to_string(),
            git_excludes_file: Some(core_excludes.clone()),
            discover_system_git_excludes: false,
            cli_ignore_files: Vec::new(),
            cli_excludes: vec!["src/cli_cut.rs".to_string()],
            no_ignore: false,
        };

        let stack = IgnoreStack::build(&repo, Some(&repo.join(".git")), opts.clone()).unwrap();
        let walk = stack.walk_files().unwrap();

        // Included files check
        assert!(walk.files.contains(&"src/main.rs".to_string()));
        assert!(walk.files.contains(&"dist/keep.rs".to_string()));
        assert!(walk.files.contains(&"src/important.log".to_string()));
        assert!(walk.files.contains(&"packages/api/handler.rs".to_string()));
        assert!(walk.files.contains(&"packages/legacy/keep.rs".to_string()));

        // Excluded files check
        assert!(!walk.files.contains(&"node_modules/pkg/index.js".to_string()));
        assert!(!walk.files.contains(&"dist/bundle.js".to_string()));
        assert!(!walk.files.contains(&"src/debug.log".to_string()));
        assert!(!walk.files.contains(&"src/exclude_me.tmp".to_string()));
        assert!(!walk.files.contains(&"src/core_excluded.bak".to_string()));
        assert!(!walk.files.contains(&"packages/api/gen.rs".to_string()));
        assert!(!walk.files.contains(&"packages/legacy/old.rs".to_string()));
        assert!(!walk.files.contains(&"src/cli_cut.rs".to_string()));
        assert!(!walk.files.iter().any(|f| f.starts_with(".git/")));
        assert!(!walk.files.iter().any(|f| f.starts_with(".panograph/")));
        assert!(!walk.files.iter().any(|f| f.starts_with(".codegraph/")));
        assert!(walk.excluded_count > 0);

        // Verify legacy `.codegraphignore` was recorded as RO fallback and never mutated
        assert!(walk
            .active_sources
            .iter()
            .any(|s| s.source_file == "packages/legacy/.codegraphignore" && s.legacy_fallback));
        assert_eq!(
            fs::read_to_string(repo.join("packages/legacy/.codegraphignore")).unwrap(),
            "# legacy ro fallback\nold.rs\n"
        );

        // Exact why_ignored provenance checks (layer, source_file, 1-based line_no, pattern, negated)
        let p_debug = stack.why_ignored("src/debug.log").unwrap();
        assert_eq!(
            p_debug,
            IgnoreProvenance {
                ignored: true,
                layer: Some(IgnoreLayer::GitIgnore),
                source_file: Some(".gitignore".to_string()),
                line_no: Some(2),
                pattern: Some("*.log".to_string()),
                negated: false,
            }
        );

        let p_imp = stack.why_ignored("src/important.log").unwrap();
        assert_eq!(
            p_imp,
            IgnoreProvenance {
                ignored: false,
                layer: Some(IgnoreLayer::GlobalIgnore),
                source_file: Some(global_ignore.to_string_lossy().replace('\\', "/")),
                line_no: Some(3),
                pattern: Some("!src/important.log".to_string()),
                negated: true,
            }
        );

        let p_api_gen = stack.why_ignored("packages/api/gen.rs").unwrap();
        assert_eq!(
            p_api_gen,
            IgnoreProvenance {
                ignored: true,
                layer: Some(IgnoreLayer::ProjectIgnore),
                source_file: Some("packages/api/.panographignore".to_string()),
                line_no: Some(3),
                pattern: Some("gen.rs".to_string()),
                negated: false,
            }
        );

        let p_legacy = stack.why_ignored("packages/legacy/old.rs").unwrap();
        assert_eq!(
            p_legacy,
            IgnoreProvenance {
                ignored: true,
                layer: Some(IgnoreLayer::ProjectIgnore),
                source_file: Some("packages/legacy/.codegraphignore".to_string()),
                line_no: Some(2),
                pattern: Some("old.rs".to_string()),
                negated: false,
            }
        );

        let p_cli = stack.why_ignored("src/cli_cut.rs").unwrap();
        assert_eq!(
            p_cli,
            IgnoreProvenance {
                ignored: true,
                layer: Some(IgnoreLayer::CliOverride),
                source_file: Some("<cli:--exclude>".to_string()),
                line_no: Some(1),
                pattern: Some("src/cli_cut.rs".to_string()),
                negated: false,
            }
        );

        let p_git = stack.why_ignored(".git/config").unwrap();
        assert!(p_git.ignored);
        assert_eq!(p_git.layer, Some(IgnoreLayer::SafetyDefaults));

        // Adding `.panographignore` in `packages/legacy` MUST disable `.codegraphignore` fallback!
        let fp_before = stack.ignore_fingerprint().unwrap();
        write_file(
            &repo.join("packages/legacy/.panographignore"),
            "# overrides legacy fallback\n",
        );
        let fp_after = stack.ignore_fingerprint().unwrap();
        assert_ne!(fp_before, fp_after, "ignore_fingerprint must change on ignore file edit");

        let stack2 = IgnoreStack::build(&repo, Some(&repo.join(".git")), opts.clone()).unwrap();
        let p_legacy_now = stack2.why_ignored("packages/legacy/old.rs").unwrap();
        assert!(!p_legacy_now.ignored);

        // `--no-ignore` bypasses layers 2-4 and default build dirs while preserving immutable
        // `.git/`, `.panograph/`, `.codegraph/` safety dirs.
        let mut no_ignore_opts = opts;
        no_ignore_opts.no_ignore = true;
        no_ignore_opts.cli_excludes.clear();
        let stack_no_ignore =
            IgnoreStack::build(&repo, Some(&repo.join(".git")), no_ignore_opts).unwrap();
        let walk_no_ignore = stack_no_ignore.walk_files().unwrap();
        assert!(walk_no_ignore.files.contains(&"src/debug.log".to_string()));
        assert!(walk_no_ignore.files.contains(&"dist/bundle.js".to_string()));
        assert!(walk_no_ignore.files.contains(&"packages/api/gen.rs".to_string()));
        assert!(!walk_no_ignore.files.iter().any(|f| f.starts_with(".git/")));
        assert!(!walk_no_ignore.files.iter().any(|f| f.starts_with(".panograph/")));
        assert!(!walk_no_ignore.files.iter().any(|f| f.starts_with(".codegraph/")));
    }

    #[test]
    fn why_ignored_rejects_e302_non_posix_paths() {
        let sandbox = TempDir::new().unwrap();
        let stack = IgnoreStack::build(
            sandbox.path(),
            None,
            IgnoreStackOptions {
                discover_system_git_excludes: false,
                global_file: None,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(stack.why_ignored("/etc/passwd").is_err());
        assert!(stack.why_ignored("../escape.rs").is_err());
        assert!(stack.why_ignored("src\\win.rs").is_err());
    }

    #[test]
    fn cli_ignore_file_overrides_project_ignore_with_exact_line_provenance() {
        let sandbox = TempDir::new().unwrap();
        let repo = sandbox.path().join("repo");
        write_file(&repo.join("src/a.rs"), "pub fn a() {}\n");
        write_file(&repo.join("src/b.rs"), "pub fn b() {}\n");
        write_file(&repo.join(".panographignore"), "src/a.rs\n");

        let cli_file = sandbox.path().join("oneshot.ignore");
        write_file(&cli_file, "# cli override\n!src/a.rs\nsrc/b.rs\n");

        let stack = IgnoreStack::build(
            &repo,
            None,
            IgnoreStackOptions {
                respect_gitignore: false,
                global_file: None,
                project_file: ".panographignore".to_string(),
                git_excludes_file: None,
                discover_system_git_excludes: false,
                cli_ignore_files: vec![cli_file.clone()],
                cli_excludes: Vec::new(),
                no_ignore: false,
            },
        )
        .unwrap();

        let walk = stack.walk_files().unwrap();
        assert!(walk.files.contains(&"src/a.rs".to_string()));
        assert!(!walk.files.contains(&"src/b.rs".to_string()));

        let pa = stack.why_ignored("src/a.rs").unwrap();
        assert!(!pa.ignored);
        assert!(pa.negated);
        assert_eq!(pa.layer, Some(IgnoreLayer::CliOverride));
        assert_eq!(pa.line_no, Some(2));
        assert_eq!(pa.pattern.as_deref(), Some("!src/a.rs"));

        let pb = stack.why_ignored("src/b.rs").unwrap();
        assert!(pb.ignored);
        assert!(!pb.negated);
        assert_eq!(pb.layer, Some(IgnoreLayer::CliOverride));
        assert_eq!(pb.line_no, Some(3));
        assert_eq!(pb.pattern.as_deref(), Some("src/b.rs"));
    }

    #[test]
    fn top_down_pruning_excludes_gitignored_trees_from_active_sources_and_fingerprint() {
        let sandbox = TempDir::new().unwrap();
        let repo = sandbox.path().join("repo");
        fs::create_dir_all(repo.join(".git/info")).unwrap();

        // Root `.gitignore` ignores `data/` AND includes an unrelated `!` negation (`!.env.example`),
        // matching real-world repos like `codegraph-benchmark`.
        write_file(
            &repo.join(".gitignore"),
            ".env\n.env.*\n!.env.example\ndata/\n",
        );

        // Deep nested ignore files inside gitignored `data/` — MUST be pruned at depth 1!
        write_file(&repo.join("data/a/b/c/.gitignore"), "*.tmp\n");
        write_file(&repo.join("data/a/.panographignore"), "*.gen\n");
        write_file(&repo.join("data/a/b/c/file.rs"), "fn ignored() {}\n");

        // Non-ignored nested package with its own `.gitignore` ignoring `vendor/`.
        write_file(&repo.join("packages/app/.gitignore"), "vendor/\n");
        write_file(&repo.join("packages/app/vendor/deep/.gitignore"), "*.bak\n");
        write_file(&repo.join("packages/app/src/lib.rs"), "pub fn app() {}\n");

        // Nested separate git worktree/submodule (`.git` pointer file) must not leak its `.gitignore`.
        write_file(
            &repo.join(".claude/worktrees/wt1/.git"),
            "gitdir: /tmp/fake-wt\n",
        );
        write_file(&repo.join(".claude/worktrees/wt1/.gitignore"), "*.wt\n");

        let stack = IgnoreStack::build(
            &repo,
            Some(&repo.join(".git")),
            IgnoreStackOptions {
                respect_gitignore: true,
                global_file: None,
                project_file: ".panographignore".to_string(),
                git_excludes_file: None,
                discover_system_git_excludes: false,
                cli_ignore_files: Vec::new(),
                cli_excludes: Vec::new(),
                no_ignore: false,
            },
        )
        .unwrap();

        let sources = stack.active_sources();
        assert!(
            !sources
                .iter()
                .any(|s| s.source_file.starts_with("data/") || s.base_dir.starts_with("data")),
            "gitignored data/ must yield 0 active_sources entries, got: {sources:?}"
        );
        assert!(
            !sources
                .iter()
                .any(|s| s.source_file.contains("packages/app/vendor")),
            "nested-ignored vendor/ must yield 0 active_sources entries, got: {sources:?}"
        );
        assert!(
            !sources
                .iter()
                .any(|s| s.source_file.contains(".claude/worktrees/wt1")),
            "nested git worktree boundary must not leak into outer active_sources, got: {sources:?}"
        );
        assert!(
            sources
                .iter()
                .any(|s| s.source_file == "packages/app/.gitignore"),
            "non-ignored nested packages/app/.gitignore must still be discovered"
        );

        let fp_before = stack.ignore_fingerprint().unwrap();
        assert_eq!(fp_before, stack.fingerprint_loaded_sources());

        // Editing nested ignore files inside gitignored `data/` MUST NOT change `ignore_fingerprint`!
        write_file(
            &repo.join("data/a/b/c/.gitignore"),
            "*.tmp\n*.new-ignored-pattern\n",
        );
        write_file(
            &repo.join("data/a/.panographignore"),
            "*.gen\n*.another\n",
        );
        let fp_after_ignored_edit = stack.ignore_fingerprint().unwrap();
        assert_eq!(
            fp_before, fp_after_ignored_edit,
            "editing ignore files inside gitignored data/ must not change ignore_fingerprint"
        );

        // Editing a non-ignored active ignore file STILL flips `ignore_fingerprint`.
        write_file(&repo.join("packages/app/.gitignore"), "vendor/\n*.log\n");
        let fp_after_active_edit = stack.ignore_fingerprint().unwrap();
        assert_ne!(
            fp_before, fp_after_active_edit,
            "editing active packages/app/.gitignore must flip ignore_fingerprint"
        );
    }

    #[test]
    fn non_git_dir_honors_gitignore_and_prunes_nested_git_worktrees() {
        let sandbox = TempDir::new().unwrap();
        let dir = sandbox.path().join("non-git-project");
        // Deliberately NO `.git/` at project root (`NotGitRepo`), only `.gitignore`.
        write_file(&dir.join(".gitignore"), ".claude/\n*.generated.ts\n");
        write_file(&dir.join("src/app.ts"), "export const x = 1;\n");
        write_file(&dir.join("src/schema.generated.ts"), "export const y = 2;\n");
        write_file(&dir.join(".claude/notes.ts"), "export const z = 3;\n");

        // Also test a separate non-git project without `.claude/` in `.gitignore`,
        // containing a nested linked git worktree with its own `.git` pointer file.
        let dir2 = sandbox.path().join("non-git-with-nested-worktree");
        write_file(&dir2.join(".gitignore"), "backups/\n");
        write_file(&dir2.join("src/main.ts"), "export const a = 1;\n");
        write_file(&dir2.join("backups/old.ts"), "export const old = 1;\n");
        write_file(
            &dir2.join(".claude/worktrees/agent-1/.git"),
            "gitdir: /tmp/repo/.git/worktrees/agent-1\n",
        );
        write_file(
            &dir2.join(".claude/worktrees/agent-1/src/main.ts"),
            "export const dup = 1;\n",
        );

        let opts = IgnoreStackOptions {
            respect_gitignore: true,
            global_file: None,
            project_file: ".panographignore".to_string(),
            git_excludes_file: None,
            discover_system_git_excludes: false,
            cli_ignore_files: Vec::new(),
            cli_excludes: Vec::new(),
            no_ignore: false,
        };

        let (stack1, walk1) = IgnoreStack::build_and_walk(&dir, None, opts.clone()).unwrap();
        let walk1_two_pass = stack1.walk_files().unwrap();
        assert_eq!(walk1.files, walk1_two_pass.files);
        assert!(walk1.files.contains(&"src/app.ts".to_string()));
        assert!(!walk1.files.iter().any(|f| f.starts_with(".claude/")));
        assert!(!walk1.files.iter().any(|f| f.ends_with(".generated.ts")));
        assert!(stack1.why_ignored(".claude/notes.ts").unwrap().ignored);
        assert!(stack1.why_ignored("src/schema.generated.ts").unwrap().ignored);

        let (stack2, walk2) = IgnoreStack::build_and_walk(&dir2, None, opts).unwrap();
        let walk2_two_pass = stack2.walk_files().unwrap();
        assert_eq!(walk2.files, walk2_two_pass.files);
        assert!(walk2.files.contains(&"src/main.ts".to_string()));
        assert!(!walk2.files.iter().any(|f| f.starts_with("backups/")));
        assert!(
            !walk2.files.iter().any(|f| f.contains(".claude/worktrees/")),
            "nested git worktree must be pruned: {:?}",
            walk2.files
        );
        assert!(
            stack2
                .why_ignored(".claude/worktrees/agent-1/src/main.ts")
                .unwrap()
                .ignored
        );
    }

    mod prop_tests {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(32))]

            #[test]
            fn prop_walk_files_and_why_ignored_always_agree(
                ignore_ext in prop_oneof![Just("*.log"), Just("*.tmp"), Just("sub/")],
                negate_first in any::<bool>(),
                include_cli_exclude in any::<bool>(),
                include_nested_git in any::<bool>(),
                include_child_exclude in any::<bool>(),
            ) {
                let sandbox = TempDir::new().unwrap();
                let repo = sandbox.path().join("repo");
                let sample_files = [
                    "src/a.rs",
                    "src/b.log",
                    "sub/c.tmp",
                    "sub/d.rs",
                ];
                for f in sample_files {
                    write_file(&repo.join(f), "x\n");
                }

                let mut extra_files: Vec<&str> = Vec::new();
                if include_nested_git {
                    // Nested standalone repo (`.git/` dir) -> included.
                    fs::create_dir_all(repo.join("child-repo/.git/info")).unwrap();
                    write_file(&repo.join("child-repo/src/lib.rs"), "pub fn c() {}\n");
                    extra_files.push("child-repo/src/lib.rs");
                    if include_child_exclude {
                        write_file(&repo.join("child-repo/.git/info/exclude"), "secret.rs\n");
                        write_file(&repo.join("child-repo/secret.rs"), "pub fn s() {}\n");
                        write_file(&repo.join("child-repo/.gitignore"), "*.ign\n");
                        write_file(&repo.join("child-repo/skip.ign"), "x\n");
                        extra_files.push("child-repo/secret.rs");
                        extra_files.push("child-repo/skip.ign");
                    }

                    // Verified submodule `.git` file -> included.
                    write_file(
                        &repo.join("submod/.git"),
                        "gitdir: ../.git/modules/submod\n",
                    );
                    write_file(&repo.join("submod/mod.rs"), "pub fn m() {}\n");
                    extra_files.push("submod/mod.rs");

                    // Linked worktree `.git` file -> always pruned.
                    write_file(
                        &repo.join("wt-good/.git"),
                        "gitdir: /tmp/main/.git/worktrees/wt-good\n",
                    );
                    write_file(&repo.join("wt-good/dup.rs"), "pub fn d() {}\n");
                    extra_files.push("wt-good/dup.rs");

                    // Broken/unparseable `.git` file -> always pruned (fail closed as worktree).
                    write_file(&repo.join("wt-bad/.git"), "not-a-gitdir-line\n");
                    write_file(&repo.join("wt-bad/bad.rs"), "pub fn b() {}\n");
                    extra_files.push("wt-bad/bad.rs");
                }

                let mut gi = format!("{ignore_ext}\n");
                if negate_first {
                    gi.push_str("!src/b.log\n!sub/d.rs\n");
                }
                write_file(&repo.join(".gitignore"), &gi);

                let cli_excludes = if include_cli_exclude {
                    vec!["src/a.rs".to_string()]
                } else {
                    Vec::new()
                };

                let stack = IgnoreStack::build(
                    &repo,
                    None,
                    IgnoreStackOptions {
                        respect_gitignore: true,
                        global_file: None,
                        project_file: ".panographignore".to_string(),
                        git_excludes_file: None,
                        discover_system_git_excludes: false,
                        cli_ignore_files: Vec::new(),
                        cli_excludes,
                        no_ignore: false,
                    },
                )
                .unwrap();

                let walk = stack.walk_files().unwrap();
                for f in sample_files.into_iter().chain(extra_files.into_iter()) {
                    let prov = stack.why_ignored(f).unwrap();
                    let in_walk = walk.files.iter().any(|p| p == f);
                    prop_assert_eq!(
                        in_walk,
                        !prov.ignored,
                        "mismatch for {}: walk={} why_ignored={:?}",
                        f,
                        in_walk,
                        prov
                    );
                }
                if include_nested_git {
                    prop_assert!(walk.nested_repos.iter().any(|r| r.prefix == "child-repo" && !r.is_submodule));
                    prop_assert!(walk.nested_repos.iter().any(|r| r.prefix == "submod" && r.is_submodule));
                    prop_assert!(walk.pruned_worktrees >= 2, "expected wt-good and wt-bad pruned, got {}", walk.pruned_worktrees);
                }
            }
        }
    }
}
