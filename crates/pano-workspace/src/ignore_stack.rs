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

/// Result of walking a repository through [`IgnoreStack::walk_files`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalkResult {
    /// Deterministically sorted canonical repo-relative POSIX paths of included files.
    pub files: Vec<String>,
    /// Number of excluded files and pruned entries encountered during traversal.
    pub excluded_count: u64,
    /// Active ignore sources in deterministic precedence order.
    pub active_sources: Vec<IgnoreSource>,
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
            cli_excludes: cfg.cli_excludes.clone(),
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
    /// Absolute base directory passed to `GitignoreBuilder::new`.
    abs_base_dir: PathBuf,
    matcher: Gitignore,
    /// Exact non-empty non-comment lines with 1-based line numbers for `why_ignored`.
    lines: Vec<RuleLine>,
    /// True if this source contains any `!` negation rules.
    has_whitelists: bool,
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
        discovery.walk(0, "", &self.repo_root)?;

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

        self.walk_dir_recursive(&self.repo_root, "", &mut files, &mut excluded_count)?;
        files.sort();

        Ok(WalkResult {
            files,
            excluded_count,
            active_sources: self.active_sources(),
        })
    }

    fn walk_dir_recursive(
        &self,
        abs_dir: &Path,
        rel_dir: &str,
        files: &mut Vec<String>,
        excluded_count: &mut u64,
    ) -> Result<(), WorkspaceError> {
        let mut entries: Vec<fs::DirEntry> = Vec::new();
        for entry in fs::read_dir(abs_dir)? {
            entries.push(entry?);
        }
        entries.sort_by_key(|e| e.file_name());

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
                    // Only descend into an ignored directory if a higher layer contains a `!`
                    // negation rule that could potentially re-include a descendant file.
                    if self.higher_layer_has_whitelist(verdict.layer) {
                        self.walk_dir_recursive(
                            &entry.path(),
                            &rel_path,
                            files,
                            excluded_count,
                        )?;
                    } else {
                        *excluded_count += 1;
                    }
                } else {
                    self.walk_dir_recursive(&entry.path(), &rel_path, files, excluded_count)?;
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

            if let Some(disk_path) = &src.disk_path {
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

    fn higher_layer_has_whitelist(&self, matched_layer: Option<IgnoreLayer>) -> bool {
        let min_layer = matched_layer.map_or(0, |l| l as u8);
        self.sources
            .iter()
            .any(|s| !s.immutable_safety && (s.meta.layer as u8) >= min_layer && s.has_whitelists)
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

    // Exact-provenance path (also used when `src.has_whitelists` so `walk_files()` and
    // `why_ignored()` share 100% identical line-order semantics): quick GlobSet pre-filter first.
    let any_match = prefixes
        .iter()
        .any(|(p, d)| !matches!(src.matcher.matched(p, *d), Match::None));
    if !any_match {
        return Ok(None);
    }

    // Walk rule lines in reverse order (last matching line in file wins — identical to gitignore(5)).
    for rule in src.lines.iter().rev() {
        let mut builder = GitignoreBuilder::new(&src.abs_base_dir);
        if builder.add_line(src.disk_path.clone(), &rule.raw).is_err() {
            continue;
        }
        let Ok(single) = builder.build() else {
            continue;
        };
        for (candidate_path, cand_is_dir) in prefixes.iter().rev() {
            match single.matched(candidate_path, *cand_is_dir) {
                Match::Ignore(_) => {
                    return Ok(Some(MatchHit {
                        ignored: true,
                        layer: src.meta.layer,
                        source_file: src.meta.source_file.clone(),
                        line_no: Some(rule.line_no),
                        pattern: rule.raw.clone(),
                        negated: false,
                    }));
                }
                Match::Whitelist(_) => {
                    return Ok(Some(MatchHit {
                        ignored: false,
                        layer: src.meta.layer,
                        source_file: src.meta.source_file.clone(),
                        line_no: Some(rule.line_no),
                        pattern: rule.raw.clone(),
                        negated: true,
                    }));
                }
                Match::None => {}
            }
        }
    }

    let _ = repo_root;
    Ok(None)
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

    for (idx, pat) in patterns.iter().enumerate() {
        let trimmed = pat.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        builder.add_line(None, trimmed)?;
        let is_whitelist = trimmed.starts_with('!') && !trimmed.starts_with("\\!");
        if is_whitelist {
            has_whitelists = true;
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
        abs_base_dir: abs_base_dir.to_path_buf(),
        matcher,
        lines,
        has_whitelists,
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
    let content = fs::read_to_string(disk_path)?;
    let mut builder = GitignoreBuilder::new(abs_base_dir);
    let mut lines = Vec::new();
    let mut has_whitelists = false;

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
        abs_base_dir: abs_base_dir.to_path_buf(),
        matcher,
        lines,
        has_whitelists,
        immutable_safety: false,
    })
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
    discovered_l2: BTreeMap<(usize, String), CompiledSource>,
    discovered_l4: BTreeMap<(usize, String), CompiledSource>,
}

impl ActiveDiscoveryLayers<'_> {
    fn is_dir_ignored(&self, abs_dir: &Path) -> bool {
        evaluate_dir_ignored_across_layers(
            abs_dir,
            self.layer1_immutable,
            self.layer1_defaults,
            self.layer2_base,
            &self.layer2_ancestors,
            self.layer3_global,
            self.layer4_root,
            &self.layer4_ancestors,
            self.layer5_cli,
        )
    }

    fn walk(&mut self, depth: usize, rel_dir: &str, abs_dir: &Path) -> Result<(), WorkspaceError> {
        let entries = match fs::read_dir(abs_dir) {
            Ok(rd) => rd,
            Err(_) => return Ok(()),
        };

        let mut has_gitignore = false;
        let mut has_project_ignore = false;
        let mut has_legacy_ignore = false;
        let mut child_dirs: Vec<(String, PathBuf)> = Vec::new();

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
            // A nested directory at `depth > 0` that owns its own `.git` (directory or
            // worktree/submodule pointer file) is a separate repository boundary — do not
            // pull its nested ignore files into the enclosing repository's stack.
            if depth > 0 && name == ".git" {
                return Ok(());
            }
            if ft.is_dir() {
                // Fast-path immutable metadata dirs (never negated).
                if matches!(name.as_str(), ".git" | ".panograph" | ".codegraph") {
                    continue;
                }
                child_dirs.push((name, entry.path()));
            } else if depth > 0 && ft.is_file() {
                if name == ".gitignore" {
                    has_gitignore = true;
                } else if name == self.project_file {
                    has_project_ignore = true;
                } else if name == LEGACY_CODEGRAPH_IGNORE {
                    has_legacy_ignore = true;
                }
            }
        }

        // Load nested ignore files discovered in `abs_dir` from this single `read_dir` pass
        // (zero extra `stat()` syscalls for directories without ignore files).
        let mut pushed_l2 = false;
        if depth > 0 && self.respect_gitignore && has_gitignore {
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
                .insert((depth, rel_dir.to_string()), src.clone());
            self.layer2_ancestors.push(src);
            pushed_l2 = true;
        }

        let mut pushed_l4 = false;
        if depth > 0 && (has_project_ignore || has_legacy_ignore) {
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

        child_dirs.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, child_abs) in child_dirs {
            // Prune ignored directories top-down BEFORE descending into them.
            if self.is_dir_ignored(&child_abs) {
                continue;
            }
            let child_rel = if rel_dir.is_empty() {
                name
            } else {
                format!("{rel_dir}/{name}")
            };
            self.walk(depth + 1, &child_rel, &child_abs)?;
        }

        if pushed_l2 {
            self.layer2_ancestors.pop();
        }
        if pushed_l4 {
            self.layer4_ancestors.pop();
        }

        Ok(())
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
                for f in sample_files {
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
            }
        }
    }
}
