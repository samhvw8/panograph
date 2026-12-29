//! Pure-Rust `<0.3 ms` git repository, worktree, and submodule detector (`pano-workspace::git`).
//!
//! Uses `gix-discover` plus direct `.git` file, `commondir`, `HEAD`, loose ref, `packed-refs`,
//! and `config` parsing — zero `git` subprocess spawning.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::WorkspaceError;

/// Exact classification of a checkout / working directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GitCheckout {
    /// Standard non-bare repository main working tree (`<root>/.git` directory).
    MainCheckout {
        root: PathBuf,
        git_dir: PathBuf,
    },

    /// Linked git worktree attached to a non-bare main checkout.
    LinkedWorktree {
        root: PathBuf,
        main_root: PathBuf,
        git_dir: PathBuf,
        common_dir: PathBuf,
        worktree_name: String,
    },

    /// Linked git worktree attached to a bare repository (no main working tree).
    BareWorktree {
        root: PathBuf,
        git_dir: PathBuf,
        common_dir: PathBuf,
        worktree_name: String,
    },

    /// Git submodule checkout whose `.git` file points into `.../modules/<name>`.
    Submodule {
        root: PathBuf,
        git_dir: PathBuf,
    },

    /// Directory is not inside any git repository.
    NotGitRepo {
        root: PathBuf,
    },
}

/// Complete discovery result for a workspace root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoDiscovery {
    pub checkout: GitCheckout,
    /// Portable 32-byte `blake3` repository fingerprint (identical across main checkout
    /// and all linked worktrees of the same repository).
    pub repo_fingerprint: [u8; 32],
    /// Resolved `HEAD` commit OID (40-char SHA-1 or 64-char SHA-256 hex), or `None` if unborn
    /// or not a git repository.
    pub head_oid: Option<String>,
}

impl RepoDiscovery {
    /// Working tree root directory for indexing and relative path computation.
    #[must_use]
    pub fn root(&self) -> &Path {
        self.checkout.root()
    }

    /// Per-worktree git directory, if inside a git repository.
    #[must_use]
    pub fn git_dir(&self) -> Option<&Path> {
        self.checkout.git_dir()
    }

    /// Shared common git directory (`common_dir` for worktrees, `git_dir` for main/submodule).
    #[must_use]
    pub fn common_dir(&self) -> Option<&Path> {
        self.checkout.common_dir()
    }

    /// Lowercase 64-character hex encoding of `repo_fingerprint`.
    #[must_use]
    pub fn repo_fingerprint_hex(&self) -> String {
        hex_encode(&self.repo_fingerprint)
    }
}

impl GitCheckout {
    /// Working tree root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        match self {
            Self::MainCheckout { root, .. }
            | Self::LinkedWorktree { root, .. }
            | Self::BareWorktree { root, .. }
            | Self::Submodule { root, .. }
            | Self::NotGitRepo { root } => root,
        }
    }

    /// Per-worktree git directory, if inside a git repository.
    #[must_use]
    pub fn git_dir(&self) -> Option<&Path> {
        match self {
            Self::MainCheckout { git_dir, .. }
            | Self::LinkedWorktree { git_dir, .. }
            | Self::BareWorktree { git_dir, .. }
            | Self::Submodule { git_dir, .. } => Some(git_dir),
            Self::NotGitRepo { .. } => None,
        }
    }

    /// Shared common git directory (`common_dir` for linked/bare worktrees, `git_dir` otherwise).
    #[must_use]
    pub fn common_dir(&self) -> Option<&Path> {
        match self {
            Self::MainCheckout { git_dir, .. } | Self::Submodule { git_dir, .. } => Some(git_dir),
            Self::LinkedWorktree { common_dir, .. } | Self::BareWorktree { common_dir, .. } => {
                Some(common_dir)
            }
            Self::NotGitRepo { .. } => None,
        }
    }

    /// True when this checkout is a linked or bare worktree.
    #[must_use]
    pub const fn is_worktree(&self) -> bool {
        matches!(self, Self::LinkedWorktree { .. } | Self::BareWorktree { .. })
    }
}

/// Detect the git repository / worktree layout, `repo_fingerprint`, and `HEAD` commit OID
/// starting from `start_path` (file or directory) without spawning `git`.
pub fn discover_repo(start_path: &Path) -> Result<RepoDiscovery, WorkspaceError> {
    discover_repo_with_ceiling(start_path, &[])
}

/// Unified index resolution result for `local-wins, umbrella-fallback` lookup across
/// CLI, hooks, TUI, and MCP (`pano_workspace::git::resolve_index_root`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedIndex {
    /// Local index at `repo_root/.panograph/current.manifest`.
    Local {
        repo_root: PathBuf,
        discovery: RepoDiscovery,
    },
    /// Linked git worktree overlaying `base_root/.panograph/` (with optional `base_prefix`
    /// when `main_root` is a nested repo inside an umbrella index).
    WorktreeOverlay {
        wt_root: PathBuf,
        base_root: PathBuf,
        base_prefix: Option<String>,
        discovery: RepoDiscovery,
    },
    /// Nested repository inside an enclosing umbrella index at `umbrella_root/.panograph/`.
    UmbrellaChild {
        umbrella_root: PathBuf,
        child_prefix: String,
        child_root: PathBuf,
        discovery: RepoDiscovery,
    },
    /// Legacy read-only `.codegraph/codegraph.db` (`v18`) index.
    LegacyCodegraph {
        repo_root: PathBuf,
        umbrella_prefix: Option<String>,
        discovery: RepoDiscovery,
    },
    /// No `.panograph/` or `.codegraph/codegraph.db` found locally or in any enclosing non-ignored umbrella.
    Uninitialized {
        repo_root: PathBuf,
        discovery: RepoDiscovery,
    },
}

impl ResolvedIndex {
    /// The canonical directory owning the `.panograph/` (or `.codegraph/`) index to open.
    /// For `WorktreeOverlay`, this is `wt_root` (which holds or will hold `worktree.manifest` + `overlay.cg`).
    #[must_use]
    pub fn index_root(&self) -> &Path {
        match self {
            Self::Local { repo_root, .. }
            | Self::LegacyCodegraph { repo_root, .. }
            | Self::Uninitialized { repo_root, .. } => repo_root,
            Self::WorktreeOverlay { wt_root, .. } => wt_root,
            Self::UmbrellaChild { umbrella_root, .. } => umbrella_root,
        }
    }

    /// Active nested repository prefix relative to the index root, if the caller is inside
    /// a nested child repo or a prefix-mapped linked worktree of one.
    #[must_use]
    pub fn active_repo_prefix(&self) -> Option<&str> {
        match self {
            Self::UmbrellaChild { child_prefix, .. } => Some(child_prefix.as_str()),
            Self::WorktreeOverlay { base_prefix, .. } => base_prefix.as_deref(),
            Self::LegacyCodegraph {
                umbrella_prefix, ..
            } => umbrella_prefix.as_deref(),
            Self::Local { .. } | Self::Uninitialized { .. } => None,
        }
    }

    /// Underlying pure git checkout discovery for `start_path`.
    #[must_use]
    pub fn discovery(&self) -> &RepoDiscovery {
        match self {
            Self::Local { discovery, .. }
            | Self::WorktreeOverlay { discovery, .. }
            | Self::UmbrellaChild { discovery, .. }
            | Self::LegacyCodegraph { discovery, .. }
            | Self::Uninitialized { discovery, .. } => discovery,
        }
    }
}

/// Find the nearest enclosing non-ignored umbrella directory that owns a `.panograph/current.manifest`
/// strictly above `target_root`, returning `(umbrella_root, rel_posix_prefix)`.
#[must_use]
pub fn find_enclosing_umbrella(target_root: &Path) -> Option<(PathBuf, String)> {
    let canonical = canonicalize_or_keep(target_root);
    let mut cursor = canonical.parent();
    while let Some(dir) = cursor {
        let manifest = dir.join(".panograph").join("current.manifest");
        if manifest.is_file()
            && let Some(rel) = rel_posix_prefix(dir, &canonical)
        {
            let common_dir = enclosing_git_common_dir(dir);
            if !crate::ignore_stack::is_dir_ignored_along_ancestors(
                dir,
                common_dir.as_deref(),
                &rel,
            ) {
                return Some((dir.to_path_buf(), rel));
            }
        }
        cursor = dir.parent();
    }
    None
}

/// Find the nearest enclosing non-ignored directory holding `.codegraph/codegraph.db`.
fn find_enclosing_legacy_umbrella(target_root: &Path) -> Option<(PathBuf, String)> {
    let canonical = canonicalize_or_keep(target_root);
    let mut cursor = canonical.parent();
    while let Some(dir) = cursor {
        let db = dir.join(".codegraph").join("codegraph.db");
        if db.is_file()
            && let Some(rel) = rel_posix_prefix(dir, &canonical)
        {
            let common_dir = enclosing_git_common_dir(dir);
            if !crate::ignore_stack::is_dir_ignored_along_ancestors(
                dir,
                common_dir.as_deref(),
                &rel,
            ) {
                return Some((dir.to_path_buf(), rel));
            }
        }
        cursor = dir.parent();
    }
    None
}

fn enclosing_git_common_dir(dir: &Path) -> Option<PathBuf> {
    let dot_git = dir.join(".git");
    if dot_git.is_dir() {
        Some(dot_git)
    } else if dot_git.is_file() {
        resolve_gitdir_file(&dot_git).ok().map(|gd| {
            let cd = gd.join("commondir");
            if cd.is_file() {
                resolve_commondir(&gd, &cd).unwrap_or(gd)
            } else {
                gd
            }
        })
    } else {
        None
    }
}

fn rel_posix_prefix(base: &Path, child: &Path) -> Option<String> {
    let rel = child.strip_prefix(base).ok()?;
    let parts: Vec<String> = rel
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn read_worktree_manifest_base(manifest_path: &Path) -> (Option<PathBuf>, Option<String>) {
    let Ok(raw) = fs::read_to_string(manifest_path) else {
        return (None, None);
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return (None, None);
    };
    let base_root = val
        .get("base_root")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let base_prefix = val
        .get("base_prefix")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(ToString::to_string);
    (base_root, base_prefix)
}

/// Resolve the effective Panograph index root using `local-wins, umbrella-fallback` precedence.
///
/// Leaves [`discover_repo`] strictly unchanged as the pure git boundary detector.
pub fn resolve_index_root(start_path: &Path) -> Result<ResolvedIndex, WorkspaceError> {
    let discovery = discover_repo(start_path)?;
    let root = discovery.root().to_path_buf();
    let pano_dir = root.join(".panograph");
    let wt_manifest = pano_dir.join("worktree.manifest");
    let cur_manifest = pano_dir.join("current.manifest");

    // 1. Local `.panograph/worktree.manifest` or `.panograph/current.manifest` always wins.
    if wt_manifest.is_file() {
        let (manifest_base_root, manifest_base_prefix) = read_worktree_manifest_base(&wt_manifest);
        let fallback_main = match &discovery.checkout {
            GitCheckout::LinkedWorktree { main_root, .. } => Some(main_root.clone()),
            _ => None,
        };
        let (base_root, base_prefix) = if let Some(br) = manifest_base_root {
            (br, manifest_base_prefix)
        } else if let Some(ref main_root) = fallback_main {
            if main_root.join(".panograph").join("current.manifest").is_file() {
                (main_root.clone(), None)
            } else if let Some((umb, pfx)) = find_enclosing_umbrella(main_root) {
                (umb, Some(pfx))
            } else {
                (main_root.clone(), manifest_base_prefix)
            }
        } else {
            return Ok(ResolvedIndex::Local {
                repo_root: root,
                discovery,
            });
        };
        return Ok(ResolvedIndex::WorktreeOverlay {
            wt_root: root,
            base_root,
            base_prefix,
            discovery,
        });
    }

    if cur_manifest.is_file() {
        return Ok(ResolvedIndex::Local {
            repo_root: root,
            discovery,
        });
    }

    // 2. Linked git worktree without a local overlay: attach to `main_root/.panograph/` or an
    //    enclosing non-ignored umbrella above `main_root` (handles external `git worktree add`).
    if let GitCheckout::LinkedWorktree { ref main_root, .. } = discovery.checkout {
        if main_root.join(".panograph").join("current.manifest").is_file() {
            return Ok(ResolvedIndex::WorktreeOverlay {
                wt_root: root,
                base_root: main_root.clone(),
                base_prefix: None,
                discovery,
            });
        }
        if let Some((umb, pfx)) = find_enclosing_umbrella(main_root) {
            return Ok(ResolvedIndex::WorktreeOverlay {
                wt_root: root,
                base_root: umb,
                base_prefix: Some(pfx),
                discovery,
            });
        }
    }

    // 3. Nested repo (or subdir inside a non-git umbrella): attach to nearest non-ignored umbrella.
    if let Some((umb, pfx)) = find_enclosing_umbrella(&root) {
        return Ok(ResolvedIndex::UmbrellaChild {
            umbrella_root: umb,
            child_prefix: pfx,
            child_root: root,
            discovery,
        });
    }

    // 4. Legacy `.codegraph/codegraph.db` fallback (local first, then enclosing non-ignored umbrella).
    if root.join(".codegraph").join("codegraph.db").is_file() {
        return Ok(ResolvedIndex::LegacyCodegraph {
            repo_root: root,
            umbrella_prefix: None,
            discovery,
        });
    }
    if let Some((umb, pfx)) = find_enclosing_legacy_umbrella(&root) {
        return Ok(ResolvedIndex::LegacyCodegraph {
            repo_root: umb,
            umbrella_prefix: Some(pfx),
            discovery,
        });
    }

    Ok(ResolvedIndex::Uninitialized {
        repo_root: root,
        discovery,
    })
}

/// Variant of [`discover_repo`] with optional ceiling directories (discovery will not traverse
/// above any ceiling directory).
///
/// Upward boundary precedence from `start_dir`:
/// 1. `.git` (directory or file) or bare/git directory -> Git checkout (`MainCheckout`,
///    `LinkedWorktree`, `BareWorktree`, `Submodule`). When climbing up into an enclosing git
///    repository from a nested subdirectory, if `start_dir` is ignored by that enclosing repo's
///    ignore rules / safety defaults, stay rooted at `canonical(start_dir)` as `NotGitRepo`.
/// 2. `.panograph/` or `.codegraph/` without `.git` -> stop climbing and return
///    `GitCheckout::NotGitRepo { root: dir }` so a closer indexed non-git project (or a
///    subdirectory inside it) never climbs out into an unrelated enclosing git repository.
pub fn discover_repo_with_ceiling(
    start_path: &Path,
    ceiling_dirs: &[PathBuf],
) -> Result<RepoDiscovery, WorkspaceError> {
    let start_dir = if start_path.is_file() {
        start_path.parent().unwrap_or(start_path)
    } else {
        start_path
    };
    let canonical_start = fs::canonicalize(start_dir)?;
    let canonical_ceilings: Vec<PathBuf> = ceiling_dirs
        .iter()
        .map(|p| canonicalize_or_keep(p))
        .collect();

    let mut cursor = Some(canonical_start.as_path());
    while let Some(dir) = cursor {
        if dir != canonical_start.as_path()
            && canonical_ceilings.iter().any(|c| c == dir)
        {
            return Ok(not_git_discovery(canonical_start));
        }

        // 1. Check for a Git repository boundary (`.git` dir or `.git` file) FIRST so a git
        //    repo that also contains `.panograph/` or `.codegraph/` resolves as a git checkout.
        let dot_git = dir.join(".git");
        if (dot_git.is_dir() || dot_git.is_file())
            && let Some(checkout) = discover_git_at_dir(&canonical_start, dir)?
        {
            if dir != canonical_start.as_path()
                && is_start_ignored_by_enclosing_repo(&checkout, &canonical_start)
            {
                return Ok(not_git_discovery(canonical_start));
            }
            return finish_git_discovery(checkout);
        }

        // 2. Check if `dir` itself is a bare git repository or `.git` / worktree git dir.
        if is_bare_or_git_dir(dir)
            && let Some(checkout) = discover_git_at_dir(&canonical_start, dir)?
        {
            return finish_git_discovery(checkout);
        }

        // 3. Local `.panograph/` or legacy `.codegraph/codegraph.db` without `.git` -> STOP climbing!
        //    Note: require `codegraph.db` inside `.codegraph/` so global user state directories like
        //    `~/.codegraph/` (`daemon.key`, `daemons/`, `telemetry.json`) never hijack non-git dirs.
        let has_panograph_root = dir.join(".panograph").is_dir();
        let has_legacy_index = dir.join(".codegraph").join("codegraph.db").is_file();
        if has_panograph_root || has_legacy_index {
            return Ok(not_git_discovery(dir.to_path_buf()));
        }

        if canonical_ceilings.iter().any(|c| c == dir) {
            return Ok(not_git_discovery(canonical_start));
        }

        cursor = dir.parent();
    }

    Ok(not_git_discovery(canonical_start))
}

fn not_git_discovery(root: PathBuf) -> RepoDiscovery {
    let checkout = GitCheckout::NotGitRepo { root };
    let repo_fingerprint = compute_repo_fingerprint(&checkout);
    RepoDiscovery {
        checkout,
        repo_fingerprint,
        head_oid: None,
    }
}

fn finish_git_discovery(checkout: GitCheckout) -> Result<RepoDiscovery, WorkspaceError> {
    let head_oid = match (&checkout.git_dir(), &checkout.common_dir()) {
        (Some(git_dir), Some(common_dir)) => read_head_oid(git_dir, common_dir)?,
        _ => None,
    };
    let repo_fingerprint = compute_repo_fingerprint(&checkout);

    Ok(RepoDiscovery {
        checkout,
        repo_fingerprint,
        head_oid,
    })
}

fn discover_git_at_dir(
    canonical_start: &Path,
    candidate_dir: &Path,
) -> Result<Option<GitCheckout>, WorkspaceError> {
    let mut opts = gix_discover::upwards::Options::default();
    if let Some(parent) = candidate_dir.parent() {
        opts.ceiling_dirs = vec![parent.to_path_buf()];
        opts.match_ceiling_dir_or_error = false;
    }
    match gix_discover::upwards_opts(candidate_dir, opts) {
        Ok((repo_path, _trust)) => {
            let checkout = classify_discovered_path(canonical_start, repo_path)?;
            if checkout.root() == candidate_dir || checkout.git_dir() == Some(candidate_dir) {
                Ok(Some(checkout))
            } else {
                Ok(None)
            }
        }
        Err(_) => Ok(None),
    }
}

fn is_bare_or_git_dir(dir: &Path) -> bool {
    dir.join("HEAD").is_file()
        && (dir.join("objects").is_dir() || dir.join("commondir").is_file())
}

fn is_start_ignored_by_enclosing_repo(checkout: &GitCheckout, canonical_start: &Path) -> bool {
    let enclosing_root = checkout.root();
    let Ok(rel) = canonical_start.strip_prefix(enclosing_root) else {
        return false;
    };
    let parts: Vec<String> = rel
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        return false;
    }
    let rel_posix = parts.join("/");
    crate::ignore_stack::is_dir_ignored_along_ancestors(
        enclosing_root,
        checkout.common_dir(),
        &rel_posix,
    )
}

fn classify_discovered_path(
    canonical_start: &Path,
    discovered: gix_discover::repository::Path,
) -> Result<GitCheckout, WorkspaceError> {
    match discovered {
        gix_discover::repository::Path::WorkTree(work_dir) => {
            let root = canonicalize_or_keep(&work_dir);
            let dot_git = root.join(".git");
            if dot_git.is_file() {
                // Direct `.git` file parsing (handles worktrees and submodules even if gix
                // returned WorkTree in an edge layout).
                let git_dir = resolve_gitdir_file(&dot_git)?;
                classify_dot_git_file(root, git_dir)
            } else {
                let git_dir = canonicalize_or_keep(&dot_git);
                Ok(GitCheckout::MainCheckout { root, git_dir })
            }
        }
        gix_discover::repository::Path::LinkedWorkTree { work_dir, git_dir } => {
            let root = canonicalize_or_keep(&work_dir);
            let dot_git = root.join(".git");
            let resolved_git_dir = if dot_git.is_file() {
                resolve_gitdir_file(&dot_git)?
            } else {
                canonicalize_or_keep(&git_dir)
            };
            classify_dot_git_file(root, resolved_git_dir)
        }
        gix_discover::repository::Path::Repository(repo_dir) => {
            let git_dir = canonicalize_or_keep(&repo_dir);
            // If someone runs inside a bare repo itself (or inside `.git/worktrees/<name>`).
            let commondir_file = git_dir.join("commondir");
            if commondir_file.is_file() {
                let common_dir = resolve_commondir(&git_dir, &commondir_file)?;
                let worktree_name = git_dir
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let wt_root = read_backlink_worktree_root(&git_dir).unwrap_or_else(|| canonical_start.to_path_buf());
                if is_bare_common_dir(&common_dir) {
                    Ok(GitCheckout::BareWorktree {
                        root: wt_root,
                        git_dir,
                        common_dir,
                        worktree_name,
                    })
                } else {
                    let main_root = common_dir
                        .parent()
                        .map(canonicalize_or_keep)
                        .unwrap_or_else(|| common_dir.clone());
                    Ok(GitCheckout::LinkedWorktree {
                        root: wt_root,
                        main_root,
                        git_dir,
                        common_dir,
                        worktree_name,
                    })
                }
            } else if is_bare_common_dir(&git_dir) {
                Ok(GitCheckout::BareWorktree {
                    root: git_dir.clone(),
                    common_dir: git_dir.clone(),
                    git_dir,
                    worktree_name: String::new(),
                })
            } else {
                let root = git_dir
                    .parent()
                    .map(canonicalize_or_keep)
                    .unwrap_or_else(|| canonical_start.to_path_buf());
                Ok(GitCheckout::MainCheckout { root, git_dir })
            }
        }
    }
}

fn classify_dot_git_file(root: PathBuf, git_dir: PathBuf) -> Result<GitCheckout, WorkspaceError> {
    let commondir_file = git_dir.join("commondir");
    if commondir_file.is_file() {
        let common_dir = resolve_commondir(&git_dir, &commondir_file)?;
        let worktree_name = git_dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();

        if is_bare_common_dir(&common_dir) {
            return Ok(GitCheckout::BareWorktree {
                root,
                git_dir,
                common_dir,
                worktree_name,
            });
        }

        if common_dir.file_name().and_then(|n| n.to_str()) == Some(".git")
            && let Some(parent) = common_dir.parent()
        {
            return Ok(GitCheckout::LinkedWorktree {
                root,
                main_root: canonicalize_or_keep(parent),
                git_dir,
                common_dir,
                worktree_name,
            });
        }

        return Ok(GitCheckout::BareWorktree {
            root,
            git_dir,
            common_dir,
            worktree_name,
        });
    }

    // `.git` is a regular file pointing to a git_dir without `commondir` -> submodule
    // (typically `gitdir: .../modules/<name>`).
    if is_submodule_git_dir_path(&git_dir) || root.join(".git").is_file() {
        return Ok(GitCheckout::Submodule { root, git_dir });
    }

    Ok(GitCheckout::MainCheckout { root, git_dir })
}

/// Parse a `.git` file containing `gitdir: <path>` directly without shelling out.
fn resolve_gitdir_file(dot_git_file: &Path) -> Result<PathBuf, WorkspaceError> {
    let raw = fs::read_to_string(dot_git_file)?;
    let line = raw
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or_default()
        .trim();
    let target = line
        .strip_prefix("gitdir:")
        .map(str::trim)
        .ok_or_else(|| WorkspaceError::InvalidGitFile {
            path: dot_git_file.to_path_buf(),
            detail: format!("expected 'gitdir: <path>', found '{line}'"),
        })?;
    let target_path = PathBuf::from(target);
    let resolved = if target_path.is_absolute() {
        target_path
    } else {
        dot_git_file
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(target_path)
    };
    Ok(canonicalize_or_keep(&resolved))
}

fn resolve_commondir(git_dir: &Path, commondir_file: &Path) -> Result<PathBuf, WorkspaceError> {
    let raw = fs::read_to_string(commondir_file)?;
    let trimmed = raw.trim();
    let target = PathBuf::from(trimmed);
    let resolved = if target.is_absolute() {
        target
    } else {
        git_dir.join(target)
    };
    Ok(canonicalize_or_keep(&resolved))
}

fn read_backlink_worktree_root(git_dir: &Path) -> Option<PathBuf> {
    let raw = fs::read_to_string(git_dir.join("gitdir")).ok()?;
    let dot_git = PathBuf::from(raw.trim());
    let resolved = if dot_git.is_absolute() {
        dot_git
    } else {
        git_dir.join(dot_git)
    };
    resolved.parent().map(canonicalize_or_keep)
}

fn is_submodule_git_dir_path(git_dir: &Path) -> bool {
    git_dir
        .components()
        .any(|c| c.as_os_str() == "modules")
}

/// Inspect `<common_dir>/config` for `[core] bare = true`.
fn is_bare_common_dir(common_dir: &Path) -> bool {
    let config_path = common_dir.join("config");
    if let Ok(content) = fs::read_to_string(&config_path)
        && let Some(val) = read_git_config_value(&content, "core", None, "bare")
    {
        return matches!(val.to_ascii_lowercase().as_str(), "true" | "yes" | "1");
    }
    // Fallback heuristic if config is unreadable or omits `bare`: a non-`.git` directory
    // containing HEAD + objects without a parent `.git` is bare.
    common_dir.file_name().and_then(|n| n.to_str()) != Some(".git")
}

/// Read `HEAD` commit OID purely from `git_dir/HEAD`, loose refs, and `common_dir/packed-refs`.
pub fn read_head_oid(git_dir: &Path, common_dir: &Path) -> Result<Option<String>, WorkspaceError> {
    let head_path = git_dir.join("HEAD");
    if !head_path.is_file() {
        return Ok(None);
    }
    let content = fs::read_to_string(&head_path)?;
    resolve_ref_or_oid(content.trim(), git_dir, common_dir, 0)
}

fn resolve_ref_or_oid(
    value: &str,
    git_dir: &Path,
    common_dir: &Path,
    depth: u8,
) -> Result<Option<String>, WorkspaceError> {
    if depth > 8 || value.is_empty() {
        return Ok(None);
    }

    if let Some(ref_name) = value.strip_prefix("ref:") {
        let ref_name = ref_name.trim();
        if ref_name.is_empty() {
            return Ok(None);
        }

        // 1. Try per-worktree loose ref first (e.g. HEAD, refs/bisect/*), then common_dir loose ref.
        for base in [git_dir, common_dir] {
            let loose = base.join(ref_name);
            if loose.is_file() {
                let target = fs::read_to_string(&loose)?;
                return resolve_ref_or_oid(target.trim(), git_dir, common_dir, depth + 1);
            }
        }

        // 2. Fallback to `<common_dir>/packed-refs`.
        let packed = common_dir.join("packed-refs");
        if packed.is_file() {
            let raw = fs::read_to_string(&packed)?;
            for line in raw.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
                    continue;
                }
                if let Some((oid, name)) = line.split_once(' ')
                    && name.trim() == ref_name
                    && is_valid_git_oid(oid)
                {
                    return Ok(Some(oid.to_ascii_lowercase()));
                }
            }
        }

        // Unborn branch (fresh repo with 0 commits).
        return Ok(None);
    }

    if is_valid_git_oid(value) {
        return Ok(Some(value.to_ascii_lowercase()));
    }

    Ok(None)
}

fn is_valid_git_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Compute a portable 32-byte `blake3` fingerprint for the repository.
///
/// Precedence:
/// 1. Normalized `[remote "origin"] url` in `<common_dir>/config` (portable across machines
///    AND identical between main checkout and all linked/bare worktrees).
/// 2. Canonical `<common_dir>` path for local-only git repos without an `origin` remote
///    (still identical between main checkout and all linked/bare worktrees).
/// 3. Canonical root directory path for `NotGitRepo`.
#[must_use]
pub fn compute_repo_fingerprint(checkout: &GitCheckout) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();

    if let Some(common_dir) = checkout.common_dir() {
        let config_path = common_dir.join("config");
        if let Ok(content) = fs::read_to_string(&config_path)
            && let Some(origin_url) = read_git_config_value(&content, "remote", Some("origin"), "url")
        {
            let normalized = normalize_remote_url(&origin_url);
            if !normalized.is_empty() {
                hasher.update(b"pano:repo:remote:v1\0");
                hasher.update(normalized.as_bytes());
                return *hasher.finalize().as_bytes();
            }
        }
        hasher.update(b"pano:repo:git:v1\0");
        hasher.update(common_dir.to_string_lossy().as_bytes());
        return *hasher.finalize().as_bytes();
    }

    hasher.update(b"pano:repo:dir:v1\0");
    hasher.update(checkout.root().to_string_lossy().as_bytes());
    *hasher.finalize().as_bytes()
}

fn normalize_remote_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    trimmed
        .strip_suffix(".git")
        .unwrap_or(trimmed)
        .to_string()
}

/// Minimal pure-Rust git config INI reader for `[section]` and `[section "subsection"]`.
pub(crate) fn read_git_config_value(
    content: &str,
    section: &str,
    subsection: Option<&str>,
    key: &str,
) -> Option<String> {
    let mut in_target = false;
    let mut found = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let inner = &line[1..line.len() - 1].trim();
            if let Some((sec, rest)) = inner.split_once(char::is_whitespace) {
                let sub = rest.trim().trim_matches('"');
                in_target = sec.eq_ignore_ascii_case(section)
                    && subsection.is_some_and(|want| sub == want);
            } else {
                in_target = inner.eq_ignore_ascii_case(section) && subsection.is_none();
            }
            continue;
        }
        if !in_target {
            continue;
        }
        if let Some((k, v)) = line.split_once('=')
            && k.trim().eq_ignore_ascii_case(key)
        {
            // Strip inline unquoted comments (`#` or `;`).
            let cleaned = strip_inline_git_comment(v.trim());
            found = Some(cleaned.trim_matches('"').to_string());
        }
    }

    found
}

fn strip_inline_git_comment(val: &str) -> &str {
    let mut in_quotes = false;
    let bytes = val.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'"' => in_quotes = !in_quotes,
            b'#' | b';' if !in_quotes => return val[..idx].trim_end(),
            _ => {}
        }
    }
    val
}

fn canonicalize_or_keep(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use tempfile::TempDir;

    fn run_git(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .args(args)
            .output()
            .expect("git command should run");
        assert!(
            out.status.success(),
            "git {:?} failed in {:?}: stdout={} stderr={}",
            args,
            dir,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[test]
    fn detects_main_linked_worktree_nested_subdir_submodule_bare_and_nongit() {
        let sandbox = TempDir::new().unwrap();
        let base = fs::canonicalize(sandbox.path()).unwrap();

        // 1. NotGitRepo
        let nongit = base.join("plain-dir");
        fs::create_dir_all(&nongit).unwrap();
        let res_nongit =
            discover_repo_with_ceiling(&nongit, std::slice::from_ref(&base)).unwrap();
        assert_eq!(res_nongit.checkout, GitCheckout::NotGitRepo { root: nongit });
        assert_eq!(res_nongit.head_oid, None);

        // 2. MainCheckout with a real commit
        let main_dir = base.join("main-repo");
        fs::create_dir_all(main_dir.join("src/nested")).unwrap();
        run_git(&main_dir, &["init", "-b", "main"]);
        fs::write(main_dir.join("src/nested/lib.rs"), "pub fn hi() {}\n").unwrap();
        run_git(&main_dir, &["add", "."]);
        run_git(&main_dir, &["commit", "-m", "initial"]);
        let expected_head = run_git(&main_dir, &["rev-parse", "HEAD"]);

        let res_main = discover_repo(&main_dir.join("src/nested")).unwrap();
        assert_eq!(
            res_main.checkout,
            GitCheckout::MainCheckout {
                root: main_dir.clone(),
                git_dir: main_dir.join(".git"),
            }
        );
        assert_eq!(res_main.head_oid.as_deref(), Some(expected_head.as_str()));
        assert_eq!(res_main.repo_fingerprint_hex().len(), 64);

        // 3. LinkedWorktree + nested subdirectory inside worktree
        let wt_dir = base.join("wt-feature");
        run_git(
            &main_dir,
            &["worktree", "add", "-b", "feat/x", wt_dir.to_str().unwrap()],
        );
        let wt_nested = wt_dir.join("src/nested");
        let res_wt = discover_repo(&wt_nested).unwrap();
        match &res_wt.checkout {
            GitCheckout::LinkedWorktree {
                root,
                main_root,
                git_dir,
                common_dir,
                worktree_name,
            } => {
                assert_eq!(root, &wt_dir);
                assert_eq!(main_root, &main_dir);
                assert_eq!(common_dir, &main_dir.join(".git"));
                assert_eq!(worktree_name, "wt-feature");
                assert!(git_dir.ends_with("worktrees/wt-feature"));
            }
            other => panic!("expected LinkedWorktree, got {other:?}"),
        }
        assert_eq!(res_wt.head_oid.as_deref(), Some(expected_head.as_str()));
        // Shared fingerprint invariant across main and linked worktree!
        assert_eq!(res_wt.repo_fingerprint, res_main.repo_fingerprint);

        // 4. Submodule (real `gitdir: .../modules/<name>` layout)
        let sub_dir = main_dir.join("deps/my-sub");
        let sub_git_dir = main_dir.join(".git/modules/deps/my-sub");
        fs::create_dir_all(sub_dir.join("pkg")).unwrap();
        fs::create_dir_all(&sub_git_dir).unwrap();
        run_git(&sub_git_dir, &["init", "--bare"]);
        // Convert to non-bare module gitdir like `git submodule add` does.
        run_git(&sub_git_dir, &["config", "core.bare", "false"]);
        fs::write(
            sub_dir.join(".git"),
            "gitdir: ../../.git/modules/deps/my-sub\n",
        )
        .unwrap();
        fs::write(sub_dir.join("pkg/mod.rs"), "pub const X: u32 = 1;\n").unwrap();
        run_git(&sub_dir, &["add", "."]);
        run_git(&sub_dir, &["commit", "-m", "sub commit"]);
        let expected_sub_head = run_git(&sub_dir, &["rev-parse", "HEAD"]);

        let res_sub = discover_repo(&sub_dir.join("pkg")).unwrap();
        assert_eq!(
            res_sub.checkout,
            GitCheckout::Submodule {
                root: sub_dir.clone(),
                git_dir: sub_git_dir.clone(),
            }
        );
        assert_eq!(res_sub.head_oid.as_deref(), Some(expected_sub_head.as_str()));
        assert_ne!(res_sub.repo_fingerprint, res_main.repo_fingerprint);

        // 5. BareWorktree (`git init --bare` + `git worktree add`)
        let bare_dir = base.join("origin.git");
        run_git(&base, &["clone", "--bare", main_dir.to_str().unwrap(), bare_dir.to_str().unwrap()]);
        let bare_wt = base.join("bare-wt");
        run_git(
            &bare_dir,
            &["worktree", "add", bare_wt.to_str().unwrap(), "main"],
        );
        let res_bare_wt = discover_repo(&bare_wt.join("src")).unwrap();
        match &res_bare_wt.checkout {
            GitCheckout::BareWorktree {
                root,
                git_dir,
                common_dir,
                worktree_name,
            } => {
                assert_eq!(root, &bare_wt);
                assert_eq!(common_dir, &bare_dir);
                assert_eq!(worktree_name, "bare-wt");
                assert!(git_dir.ends_with("worktrees/bare-wt"));
            }
            other => panic!("expected BareWorktree, got {other:?}"),
        }
        assert_eq!(res_bare_wt.head_oid.as_deref(), Some(expected_head.as_str()));
    }

    #[test]
    fn reads_packed_refs_and_detached_head_without_git_subprocess() {
        let sandbox = TempDir::new().unwrap();
        let repo = fs::canonicalize(sandbox.path()).unwrap();
        run_git(&repo, &["init", "-b", "main"]);
        fs::write(repo.join("a.txt"), "hello\n").unwrap();
        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-m", "c1"]);
        let head = run_git(&repo, &["rev-parse", "HEAD"]);

        // Pack all refs and delete loose ref file to verify packed-refs reader.
        run_git(&repo, &["pack-refs", "--all"]);
        let loose_main = repo.join(".git/refs/heads/main");
        assert!(!loose_main.exists());

        let packed_res = discover_repo(&repo).unwrap();
        assert_eq!(packed_res.head_oid.as_deref(), Some(head.as_str()));

        // Detached HEAD
        run_git(&repo, &["checkout", "--detach", &head]);
        let detached_res = discover_repo(&repo).unwrap();
        assert_eq!(detached_res.head_oid.as_deref(), Some(head.as_str()));
    }

    #[test]
    fn remote_origin_fingerprint_is_portable_across_clones_and_unborn_repo_has_no_head() {
        let sandbox = TempDir::new().unwrap();
        let base = fs::canonicalize(sandbox.path()).unwrap();

        let repo_a = base.join("clone-a");
        let repo_b = base.join("clone-b");
        fs::create_dir_all(&repo_a).unwrap();
        fs::create_dir_all(&repo_b).unwrap();

        run_git(&repo_a, &["init", "-b", "main"]);
        run_git(&repo_b, &["init", "-b", "main"]);
        run_git(
            &repo_a,
            &["remote", "add", "origin", "https://github.com/acme/demo.git"],
        );
        run_git(
            &repo_b,
            &["remote", "add", "origin", "https://github.com/acme/demo"],
        );

        let da = discover_repo(&repo_a).unwrap();
        let db = discover_repo(&repo_b).unwrap();
        assert_eq!(da.head_oid, None);
        assert_eq!(db.head_oid, None);
        assert_eq!(da.repo_fingerprint, db.repo_fingerprint);
    }

    #[test]
    fn non_git_codegraph_and_panograph_roots_never_climb_into_enclosing_git_repo() {
        let sandbox = TempDir::new().unwrap();
        let base = fs::canonicalize(sandbox.path()).unwrap();

        let parent_git = base.join("enclosing-repo");
        fs::create_dir_all(parent_git.join("src/nested")).unwrap();
        run_git(&parent_git, &["init", "-b", "main"]);
        fs::write(parent_git.join(".gitignore"), "data/\n").unwrap();
        fs::write(parent_git.join("src/nested/lib.rs"), "pub fn ok() {}\n").unwrap();
        // Even if the enclosing git repo also has `.codegraph/`, `.git` wins at the git root.
        fs::create_dir_all(parent_git.join(".codegraph")).unwrap();
        run_git(&parent_git, &["add", ".gitignore", "src/nested/lib.rs"]);
        run_git(&parent_git, &["commit", "-m", "init"]);

        // Normal non-ignored subdir inside the enclosing git repo still climbs to `parent_git`.
        let normal = discover_repo(&parent_git.join("src/nested")).unwrap();
        assert_eq!(
            normal.checkout,
            GitCheckout::MainCheckout {
                root: parent_git.clone(),
                git_dir: parent_git.join(".git"),
            }
        );

        // Bug 1a: non-git directory with `.codegraph/` (and nested subdir) under gitignored `data/`.
        let voxtract = parent_git.join("data/stage2-bench/voxtract");
        let voxtract_sub = voxtract.join("bot/src");
        fs::create_dir_all(voxtract.join(".codegraph")).unwrap();
        fs::write(voxtract.join(".codegraph/codegraph.db"), b"").unwrap();
        fs::create_dir_all(&voxtract_sub).unwrap();

        let res_root = discover_repo(&voxtract).unwrap();
        assert_eq!(
            res_root.checkout,
            GitCheckout::NotGitRepo {
                root: voxtract.clone()
            }
        );
        assert_eq!(res_root.head_oid, None);

        let res_sub = discover_repo(&voxtract_sub).unwrap();
        assert_eq!(
            res_sub.checkout,
            GitCheckout::NotGitRepo {
                root: voxtract.clone()
            }
        );
        assert_eq!(res_sub.repo_fingerprint, res_root.repo_fingerprint);

        // Bug 1b: non-git directory with `.panograph/` nested inside enclosing git repo (even non-ignored!).
        let pano_nested = parent_git.join("embedded-pano");
        let pano_nested_sub = pano_nested.join("pkg/deep");
        fs::create_dir_all(pano_nested.join(".panograph")).unwrap();
        fs::create_dir_all(&pano_nested_sub).unwrap();

        let res_pano = discover_repo(&pano_nested).unwrap();
        assert_eq!(
            res_pano.checkout,
            GitCheckout::NotGitRepo {
                root: pano_nested.clone()
            }
        );
        let res_pano_sub = discover_repo(&pano_nested_sub).unwrap();
        assert_eq!(
            res_pano_sub.checkout,
            GitCheckout::NotGitRepo {
                root: pano_nested.clone()
            }
        );

        // Regression: global `~/.codegraph/` state dir (daemon.key, daemons/, NO `codegraph.db`)
        // must NEVER hijack a nested non-git project directory.
        let fake_home = base.join("fake-home");
        let nested_proj = fake_home.join(".cache/bench/voxtract");
        fs::create_dir_all(fake_home.join(".codegraph/daemons")).unwrap();
        fs::write(fake_home.join(".codegraph/daemon.key"), b"key").unwrap();
        fs::create_dir_all(&nested_proj).unwrap();

        let res_home = discover_repo(&nested_proj).unwrap();
        assert_eq!(
            res_home.checkout,
            GitCheckout::NotGitRepo {
                root: nested_proj
            }
        );
    }

    #[test]
    fn unindexed_dir_under_gitignored_or_safety_default_path_stays_non_git_root() {
        let sandbox = TempDir::new().unwrap();
        let base = fs::canonicalize(sandbox.path()).unwrap();

        let parent_git = base.join("enclosing-repo");
        fs::create_dir_all(parent_git.join("crates/pano-core")).unwrap();
        run_git(&parent_git, &["init", "-b", "main"]);
        // Include a `!` whitelist rule (`!.env.example`) like real repos to ensure `data/` still prunes!
        fs::write(
            parent_git.join(".gitignore"),
            ".env.*\n!.env.example\ndata/\n",
        )
        .unwrap();
        fs::write(parent_git.join("crates/pano-core/lib.rs"), "pub fn core() {}\n").unwrap();
        run_git(&parent_git, &["add", "."]);
        run_git(&parent_git, &["commit", "-m", "init"]);

        // Bug 1c: unindexed directory inside gitignored `data/scratch/` must NOT hijack enclosing git repo.
        let scratch = parent_git.join("data/scratch");
        fs::create_dir_all(&scratch).unwrap();
        let res_scratch = discover_repo(&scratch).unwrap();
        assert_eq!(
            res_scratch.checkout,
            GitCheckout::NotGitRepo {
                root: scratch.clone()
            }
        );
        assert_eq!(res_scratch.head_oid, None);

        // Unindexed directory inside Layer-1 safety-default `target/tmp/` also stays non-git.
        let target_tmp = parent_git.join("target/tmp");
        fs::create_dir_all(&target_tmp).unwrap();
        let res_target = discover_repo(&target_tmp).unwrap();
        assert_eq!(
            res_target.checkout,
            GitCheckout::NotGitRepo {
                root: target_tmp.clone()
            }
        );

        // Non-ignored normal subdir still climbs cleanly to the enclosing git root.
        let res_core = discover_repo(&parent_git.join("crates/pano-core")).unwrap();
        assert_eq!(
            res_core.checkout,
            GitCheckout::MainCheckout {
                root: parent_git.clone(),
                git_dir: parent_git.join(".git"),
            }
        );
    }

    #[test]
    fn resolve_index_root_handles_local_umbrella_ignored_and_worktrees() {
        let sandbox = TempDir::new().unwrap();
        let base = fs::canonicalize(sandbox.path()).unwrap();

        let umbrella = base.join("umbrella");
        fs::create_dir_all(umbrella.join(".panograph")).unwrap();
        fs::write(umbrella.join(".panograph/current.manifest"), "{}\n").unwrap();
        fs::write(umbrella.join(".gitignore"), "ignored-repo/\n").unwrap();

        // 1. Nested standalone child repo inside umbrella -> UmbrellaChild.
        let child_a = umbrella.join("repo-a");
        fs::create_dir_all(child_a.join("src")).unwrap();
        run_git(&child_a, &["init", "-b", "main"]);
        fs::write(child_a.join("src/lib.rs"), "pub fn a() {}\n").unwrap();
        run_git(&child_a, &["add", "."]);
        run_git(&child_a, &["commit", "-m", "init a"]);

        let resolved_a = resolve_index_root(&child_a.join("src")).unwrap();
        assert_eq!(resolved_a.index_root(), umbrella.as_path());
        assert_eq!(resolved_a.active_repo_prefix(), Some("repo-a"));
        assert!(matches!(resolved_a, ResolvedIndex::UmbrellaChild { .. }));

        // 2. Child with its own local `.panograph/` -> Local wins over enclosing umbrella!
        let child_local = umbrella.join("repo-local");
        fs::create_dir_all(child_local.join(".panograph")).unwrap();
        fs::write(child_local.join(".panograph/current.manifest"), "{}\n").unwrap();
        fs::create_dir_all(child_local.join("src")).unwrap();
        run_git(&child_local, &["init", "-b", "main"]);
        let resolved_local = resolve_index_root(&child_local.join("src")).unwrap();
        assert_eq!(resolved_local.index_root(), child_local.as_path());
        assert_eq!(resolved_local.active_repo_prefix(), None);
        assert!(matches!(resolved_local, ResolvedIndex::Local { .. }));

        // 3. Gitignored nested repo inside umbrella -> must NOT fall back to umbrella.
        let child_ign = umbrella.join("ignored-repo");
        fs::create_dir_all(child_ign.join("src")).unwrap();
        run_git(&child_ign, &["init", "-b", "main"]);
        let resolved_ign = resolve_index_root(&child_ign.join("src")).unwrap();
        assert!(matches!(resolved_ign, ResolvedIndex::Uninitialized { .. }));
        assert_eq!(resolved_ign.index_root(), child_ign.as_path());

        // 4. External linked git worktree of `repo-a` -> WorktreeOverlay with umbrella base_root!
        let ext_wt = base.join("wt-repo-a");
        run_git(&child_a, &["worktree", "add", "-b", "feat", ext_wt.to_str().unwrap()]);
        let resolved_wt = resolve_index_root(&ext_wt).unwrap();
        match resolved_wt {
            ResolvedIndex::WorktreeOverlay {
                wt_root,
                base_root,
                base_prefix,
                ..
            } => {
                assert_eq!(wt_root, ext_wt);
                assert_eq!(base_root, umbrella);
                assert_eq!(base_prefix.as_deref(), Some("repo-a"));
            }
            other => panic!("expected WorktreeOverlay for external worktree, got {other:?}"),
        }

        // 5. Nested linked git worktree inside `repo-a/.claude/worktrees/wt1` -> WorktreeOverlay.
        let nested_wt = child_a.join(".claude/worktrees/wt1");
        fs::create_dir_all(nested_wt.parent().unwrap()).unwrap();
        run_git(&child_a, &["worktree", "add", "-b", "wt1", nested_wt.to_str().unwrap()]);
        let resolved_nested_wt = resolve_index_root(&nested_wt).unwrap();
        assert!(matches!(
            resolved_nested_wt,
            ResolvedIndex::WorktreeOverlay {
                base_prefix: Some(ref p),
                ..
            } if p == "repo-a"
        ));
    }
}
