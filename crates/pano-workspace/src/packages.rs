//! Monorepo package discovery (`pano-workspace::packages`).
//!
//! Discovers packages across `Cargo.toml` workspaces, `pnpm-workspace.yaml`, `package.json`
//! workspaces, `go.work` / `go.mod`, and `pyproject.toml`, returning canonical repo-relative
//! POSIX package roots and names.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use pano_core::{PackageId, validate_package_root_path, validate_repo_rel_path};
use serde::{Deserialize, Serialize};

use crate::WorkspaceError;
use crate::ignore_stack::{IgnoreStack, NestedGitKind, NestedRepoEntry, classify_nested_dot_git};

/// Supported package ecosystem identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageEcosystem {
    Cargo,
    Pnpm,
    Npm,
    Go,
    Python,
    Generic,
}

impl PackageEcosystem {
    /// Canonical lowercase string identifier matching SQLite `packages.ecosystem`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cargo => "cargo",
            Self::Pnpm => "pnpm",
            Self::Npm => "npm",
            Self::Go => "go",
            Self::Python => "python",
            Self::Generic => "generic",
        }
    }
}

/// Discovered monorepo package metadata with canonical repo-relative POSIX paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredPackage {
    pub id: PackageId,
    pub name: String,
    /// Canonical repo-relative POSIX root path (`""` for repository root).
    pub root_path: String,
    pub ecosystem: PackageEcosystem,
    /// Canonical repo-relative POSIX path to the package manifest.
    pub manifest_rel: String,
}

#[derive(Debug, Clone)]
struct RawPackage {
    name: String,
    root_path: String,
    ecosystem: PackageEcosystem,
    manifest_rel: String,
}

/// Discover all workspace/monorepo packages under `repo_root`.
///
/// Always returns packages in deterministic order with canonical repo-relative POSIX paths
/// validated against `E302`, assigning `PackageId(0)` to the root package (if any) and dense
/// sequential IDs to sorted member packages.
pub fn discover_packages(repo_root: &Path) -> Result<Vec<DiscoveredPackage>, WorkspaceError> {
    discover_packages_for_umbrella(repo_root, &[], None)
}

/// Discover all workspace/monorepo packages under `repo_root`, including full per-ecosystem
/// discovery inside each non-ignored nested git repository in `nested_repos`.
///
/// Always guarantees a package entry rooted at each `NestedRepoEntry.prefix` (using
/// [`PackageEcosystem::Generic`] when the nested repo has no root manifest) so manifest-less
/// sibling repositories never collapse into `PackageId::ROOT`.
pub fn discover_packages_for_umbrella(
    repo_root: &Path,
    nested_repos: &[NestedRepoEntry],
    ignore_stack: Option<&IgnoreStack>,
) -> Result<Vec<DiscoveredPackage>, WorkspaceError> {
    let root = fs::canonicalize(repo_root)?;
    // Keyed by canonical root_path so duplicate discovery across pnpm + package.json deduplicates
    // deterministically (first-discovered ecosystem wins: Cargo > Pnpm > Npm > Go > Python).
    let mut by_root: BTreeMap<String, RawPackage> = BTreeMap::new();

    discover_packages_at_dir(&root, "", &mut by_root, ignore_stack, Some(nested_repos))?;

    for nested in nested_repos {
        let nested_abs = root.join(&nested.prefix);
        if !nested_abs.is_dir() {
            continue;
        }
        let mut sub_by_root: BTreeMap<String, RawPackage> = BTreeMap::new();
        discover_packages_at_dir(&nested_abs, &nested.prefix, &mut sub_by_root, ignore_stack, None)?;

        for (k, mut pkg) in sub_by_root {
            let full_root = join_prefix(&nested.prefix, &pkg.root_path);
            let full_manifest = if pkg.manifest_rel.is_empty() {
                String::new()
            } else {
                join_prefix(&nested.prefix, &pkg.manifest_rel)
            };
            pkg.root_path = full_root.clone();
            pkg.manifest_rel = full_manifest;
            let _ = k;
            by_root.entry(full_root).or_insert(pkg);
        }

        // Guarantee a dedicated package rooted at `<nested.prefix>` so manifest-less
        // sibling repos never collide in `PackageId::ROOT`.
        by_root.entry(nested.prefix.clone()).or_insert_with(|| RawPackage {
            name: nested.name.clone(),
            root_path: nested.prefix.clone(),
            ecosystem: PackageEcosystem::Generic,
            manifest_rel: String::new(),
        });
    }

    // Validate POSIX invariants and assign deterministic PackageIds (`""` sorts first -> ID 0).
    let mut out = Vec::with_capacity(by_root.len());
    for (idx, (_key, pkg)) in by_root.into_iter().enumerate() {
        validate_package_root_path(&pkg.root_path)?;
        if !pkg.manifest_rel.is_empty() {
            validate_repo_rel_path(&pkg.manifest_rel)?;
        }
        out.push(DiscoveredPackage {
            id: PackageId(idx as u32),
            name: pkg.name,
            root_path: pkg.root_path,
            ecosystem: pkg.ecosystem,
            manifest_rel: pkg.manifest_rel,
        });
    }

    Ok(out)
}

fn join_prefix(prefix: &str, rel: &str) -> String {
    if prefix.is_empty() {
        rel.to_string()
    } else if rel.is_empty() {
        prefix.to_string()
    } else {
        format!("{prefix}/{rel}")
    }
}

fn discover_packages_at_dir(
    root: &Path,
    rel_prefix: &str,
    by_root: &mut BTreeMap<String, RawPackage>,
    ignore_stack: Option<&IgnoreStack>,
    skip_nested_repos: Option<&[NestedRepoEntry]>,
) -> Result<(), WorkspaceError> {
    let has_cargo_ws = discover_cargo(root, by_root)?;
    let has_pnpm_ws = discover_pnpm(root, by_root)?;
    let has_npm_ws = discover_npm(root, by_root)? || has_pnpm_ws;
    let has_go_ws = discover_go(root, by_root)?;
    let has_py_ws = discover_python(root, by_root)?;

    discover_nested_manifests_filtered(
        root,
        rel_prefix,
        by_root,
        has_cargo_ws,
        has_npm_ws,
        has_go_ws,
        has_py_ws,
        ignore_stack,
        skip_nested_repos,
    )?;
    Ok(())
}

fn insert_if_absent(map: &mut BTreeMap<String, RawPackage>, pkg: RawPackage) {
    map.entry(pkg.root_path.clone()).or_insert(pkg);
}

fn discover_cargo(
    repo_root: &Path,
    out: &mut BTreeMap<String, RawPackage>,
) -> Result<bool, WorkspaceError> {
    let manifest = repo_root.join("Cargo.toml");
    if !manifest.is_file() {
        return Ok(false);
    }
    let raw = fs::read_to_string(&manifest)?;
    let Ok(val) = toml::from_str::<toml::Value>(&raw) else {
        return Ok(false);
    };

    if let Some(pkg_name) = val
        .get("package")
        .and_then(|p| p.get("name"))
        .and_then(|n| n.as_str())
    {
        insert_if_absent(
            out,
            RawPackage {
                name: pkg_name.to_string(),
                root_path: String::new(),
                ecosystem: PackageEcosystem::Cargo,
                manifest_rel: "Cargo.toml".to_string(),
            },
        );
    }

    let mut has_workspace = false;
    if let Some(ws) = val.get("workspace") {
        has_workspace = true;
        let members = extract_toml_string_array(ws.get("members"));
        let excludes = extract_toml_string_array(ws.get("exclude"));
        let dirs = expand_workspace_globs(repo_root, &members, &excludes, "Cargo.toml")?;
        for rel_dir in dirs {
            let member_manifest = if rel_dir.is_empty() {
                "Cargo.toml".to_string()
            } else {
                format!("{rel_dir}/Cargo.toml")
            };
            let full = repo_root.join(&member_manifest);
            let name = read_cargo_package_name(&full)
                .unwrap_or_else(|| basename_or_root(&rel_dir, repo_root));
            insert_if_absent(
                out,
                RawPackage {
                    name,
                    root_path: rel_dir,
                    ecosystem: PackageEcosystem::Cargo,
                    manifest_rel: member_manifest,
                },
            );
        }
    }

    Ok(has_workspace)
}

fn read_cargo_package_name(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let val = toml::from_str::<toml::Value>(&raw).ok()?;
    val.get("package")?
        .get("name")?
        .as_str()
        .map(ToString::to_string)
}

fn discover_pnpm(
    repo_root: &Path,
    out: &mut BTreeMap<String, RawPackage>,
) -> Result<bool, WorkspaceError> {
    let ws_yaml = repo_root.join("pnpm-workspace.yaml");
    if !ws_yaml.is_file() {
        return Ok(false);
    }
    let raw = fs::read_to_string(&ws_yaml)?;
    let (includes, excludes) = parse_pnpm_workspace_yaml(&raw);
    let dirs = expand_workspace_globs(repo_root, &includes, &excludes, "package.json")?;
    for rel_dir in dirs {
        let manifest_rel = if rel_dir.is_empty() {
            "package.json".to_string()
        } else {
            format!("{rel_dir}/package.json")
        };
        let name = read_package_json_name(&repo_root.join(&manifest_rel))
            .unwrap_or_else(|| basename_or_root(&rel_dir, repo_root));
        insert_if_absent(
            out,
            RawPackage {
                name,
                root_path: rel_dir,
                ecosystem: PackageEcosystem::Pnpm,
                manifest_rel,
            },
        );
    }
    Ok(true)
}

fn discover_npm(
    repo_root: &Path,
    out: &mut BTreeMap<String, RawPackage>,
) -> Result<bool, WorkspaceError> {
    let pkg_json = repo_root.join("package.json");
    if !pkg_json.is_file() {
        return Ok(false);
    }
    let raw = fs::read_to_string(&pkg_json)?;
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return Ok(false);
    };

    let eco = if repo_root.join("pnpm-workspace.yaml").is_file() {
        PackageEcosystem::Pnpm
    } else {
        PackageEcosystem::Npm
    };

    if let Some(name) = val.get("name").and_then(|n| n.as_str()) {
        insert_if_absent(
            out,
            RawPackage {
                name: name.to_string(),
                root_path: String::new(),
                ecosystem: eco,
                manifest_rel: "package.json".to_string(),
            },
        );
    }

    let patterns = extract_npm_workspaces(&val);
    if !patterns.is_empty() {
        let (includes, excludes) = split_negated_patterns(&patterns);
        let dirs = expand_workspace_globs(repo_root, &includes, &excludes, "package.json")?;
        for rel_dir in dirs {
            let manifest_rel = if rel_dir.is_empty() {
                "package.json".to_string()
            } else {
                format!("{rel_dir}/package.json")
            };
            let name = read_package_json_name(&repo_root.join(&manifest_rel))
                .unwrap_or_else(|| basename_or_root(&rel_dir, repo_root));
            insert_if_absent(
                out,
                RawPackage {
                    name,
                    root_path: rel_dir,
                    ecosystem: eco,
                    manifest_rel,
                },
            );
        }
        return Ok(true);
    }

    Ok(false)
}

fn extract_npm_workspaces(val: &serde_json::Value) -> Vec<String> {
    let Some(ws) = val.get("workspaces") else {
        return Vec::new();
    };
    if let Some(arr) = ws.as_array() {
        return arr
            .iter()
            .filter_map(|v| v.as_str().map(ToString::to_string))
            .collect();
    }
    if let Some(arr) = ws.get("packages").and_then(|p| p.as_array()) {
        return arr
            .iter()
            .filter_map(|v| v.as_str().map(ToString::to_string))
            .collect();
    }
    Vec::new()
}

fn read_package_json_name(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let val = serde_json::from_str::<serde_json::Value>(&raw).ok()?;
    val.get("name")?.as_str().map(ToString::to_string)
}

fn discover_go(
    repo_root: &Path,
    out: &mut BTreeMap<String, RawPackage>,
) -> Result<bool, WorkspaceError> {
    let go_work = repo_root.join("go.work");
    let has_go_work = go_work.is_file();
    if has_go_work {
        let raw = fs::read_to_string(&go_work)?;
        for rel in parse_go_work_uses(&raw) {
            let clean = normalize_manifest_rel_dir(&rel);
            let dir_path = if clean.is_empty() {
                repo_root.to_path_buf()
            } else {
                repo_root.join(&clean)
            };
            let go_mod = dir_path.join("go.mod");
            if !go_mod.is_file() {
                continue;
            }
            let manifest_rel = if clean.is_empty() {
                "go.mod".to_string()
            } else {
                format!("{clean}/go.mod")
            };
            let name = read_go_module_name(&go_mod)
                .unwrap_or_else(|| basename_or_root(&clean, repo_root));
            insert_if_absent(
                out,
                RawPackage {
                    name,
                    root_path: clean,
                    ecosystem: PackageEcosystem::Go,
                    manifest_rel,
                },
            );
        }
    }

    let root_go_mod = repo_root.join("go.mod");
    if root_go_mod.is_file() {
        let name = read_go_module_name(&root_go_mod)
            .unwrap_or_else(|| basename_or_root("", repo_root));
        insert_if_absent(
            out,
            RawPackage {
                name,
                root_path: String::new(),
                ecosystem: PackageEcosystem::Go,
                manifest_rel: "go.mod".to_string(),
            },
        );
    }

    Ok(has_go_work)
}

fn read_go_module_name(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    for line in raw.lines() {
        let stripped = line.split("//").next().unwrap_or(line).trim();
        if let Some(rest) = stripped.strip_prefix("module ") {
            let name = rest.trim().trim_matches('"');
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }
    None
}

fn parse_go_work_uses(raw: &str) -> Vec<String> {
    let mut uses = Vec::new();
    let mut in_use_block = false;

    for line in raw.lines() {
        let stripped = line.split("//").next().unwrap_or(line).trim();
        if stripped.is_empty() {
            continue;
        }
        if in_use_block {
            if stripped.starts_with(')') {
                in_use_block = false;
                continue;
            }
            let entry = stripped.trim_end_matches(')').trim().trim_matches('"');
            if !entry.is_empty() {
                uses.push(entry.to_string());
            }
            if stripped.ends_with(')') {
                in_use_block = false;
            }
            continue;
        }

        if let Some(rest) = stripped.strip_prefix("use") {
            let rest = rest.trim();
            if rest == "(" || rest.starts_with('(') {
                in_use_block = true;
                let after = rest.trim_start_matches('(').trim();
                if !after.is_empty() && after != ")" {
                    let entry = after.trim_end_matches(')').trim().trim_matches('"');
                    if !entry.is_empty() {
                        uses.push(entry.to_string());
                    }
                    if after.ends_with(')') {
                        in_use_block = false;
                    }
                }
            } else if !rest.is_empty() {
                uses.push(rest.trim_matches('"').to_string());
            }
        }
    }

    uses
}

fn discover_python(
    repo_root: &Path,
    out: &mut BTreeMap<String, RawPackage>,
) -> Result<bool, WorkspaceError> {
    let pyproject = repo_root.join("pyproject.toml");
    if !pyproject.is_file() {
        return Ok(false);
    }
    let raw = fs::read_to_string(&pyproject)?;
    let Ok(val) = toml::from_str::<toml::Value>(&raw) else {
        return Ok(false);
    };

    if let Some(name) = extract_pyproject_name(&val) {
        insert_if_absent(
            out,
            RawPackage {
                name,
                root_path: String::new(),
                ecosystem: PackageEcosystem::Python,
                manifest_rel: "pyproject.toml".to_string(),
            },
        );
    }

    // Support `[tool.uv.workspace] members = [...]` (and optional `exclude = [...]`).
    let mut has_uv_ws = false;
    if let Some(uv_ws) = val
        .get("tool")
        .and_then(|t| t.get("uv"))
        .and_then(|u| u.get("workspace"))
    {
        has_uv_ws = true;
        let members = extract_toml_string_array(uv_ws.get("members"));
        let excludes = extract_toml_string_array(uv_ws.get("exclude"));
        let dirs = expand_workspace_globs(repo_root, &members, &excludes, "pyproject.toml")?;
        for rel_dir in dirs {
            let manifest_rel = if rel_dir.is_empty() {
                "pyproject.toml".to_string()
            } else {
                format!("{rel_dir}/pyproject.toml")
            };
            let name = read_pyproject_name(&repo_root.join(&manifest_rel))
                .unwrap_or_else(|| basename_or_root(&rel_dir, repo_root));
            insert_if_absent(
                out,
                RawPackage {
                    name,
                    root_path: rel_dir,
                    ecosystem: PackageEcosystem::Python,
                    manifest_rel,
                },
            );
        }
    }

    Ok(has_uv_ws)
}

/// Discover standalone manifests in subdirectories (depth 1..=3) for ecosystems without an
/// explicit root workspace manifest (e.g. split polyglot repos like `frontend/package.json` +
/// `backend/pyproject.toml` with no root `package.json`).
#[allow(clippy::too_many_arguments)]
fn discover_nested_manifests_filtered(
    repo_root: &Path,
    rel_prefix: &str,
    out: &mut BTreeMap<String, RawPackage>,
    has_cargo_ws: bool,
    has_npm_ws: bool,
    has_go_ws: bool,
    has_py_ws: bool,
    ignore_stack: Option<&IgnoreStack>,
    skip_nested_repos: Option<&[NestedRepoEntry]>,
) -> Result<(), WorkspaceError> {
    if has_cargo_ws && has_npm_ws && has_go_ws && has_py_ws {
        return Ok(());
    }
    const MAX_NESTED_DEPTH: usize = 3;
    let should_skip_dir = |dir: &Path| -> bool {
        if matches!(classify_nested_dot_git(dir), NestedGitKind::LinkedWorktree) {
            return true;
        }
        if let Some(rel) = to_repo_rel_posix(repo_root, dir) {
            let full_rel = join_prefix(rel_prefix, &rel);
            if let Some(nested) = skip_nested_repos
                && nested.iter().any(|n| n.prefix == full_rel)
            {
                return true;
            }
            if let Some(stack) = ignore_stack
                && stack.why_ignored(&full_rel).is_ok_and(|p| p.ignored)
            {
                return true;
            }
        }
        false
    };
    let mut stack: Vec<(PathBuf, usize)> = Vec::new();
    for child in read_subdirs_sorted(repo_root)? {
        if child
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| !n.starts_with('.'))
            && !should_skip_dir(&child)
        {
            stack.push((child, 1));
        }
    }

    while let Some((dir, depth)) = stack.pop() {
        let Some(rel_dir) = to_repo_rel_posix(repo_root, &dir) else {
            continue;
        };
        if !rel_dir.is_empty() {
            if !has_cargo_ws {
                let cargo_toml = dir.join("Cargo.toml");
                if cargo_toml.is_file()
                    && let Some(name) = read_cargo_package_name(&cargo_toml)
                {
                    insert_if_absent(
                        out,
                        RawPackage {
                            name,
                            root_path: rel_dir.clone(),
                            ecosystem: PackageEcosystem::Cargo,
                            manifest_rel: format!("{rel_dir}/Cargo.toml"),
                        },
                    );
                }
            }
            if !has_npm_ws {
                let pkg_json = dir.join("package.json");
                if pkg_json.is_file()
                    && let Ok(raw) = fs::read_to_string(&pkg_json)
                    && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
                    && val.is_object()
                {
                    let name = val
                        .get("name")
                        .and_then(|n| n.as_str())
                        .map(ToString::to_string)
                        .unwrap_or_else(|| basename_or_root(&rel_dir, repo_root));
                    insert_if_absent(
                        out,
                        RawPackage {
                            name,
                            root_path: rel_dir.clone(),
                            ecosystem: PackageEcosystem::Npm,
                            manifest_rel: format!("{rel_dir}/package.json"),
                        },
                    );
                }
            }
            if !has_go_ws {
                let go_mod = dir.join("go.mod");
                if go_mod.is_file() {
                    let name = read_go_module_name(&go_mod)
                        .unwrap_or_else(|| basename_or_root(&rel_dir, repo_root));
                    insert_if_absent(
                        out,
                        RawPackage {
                            name,
                            root_path: rel_dir.clone(),
                            ecosystem: PackageEcosystem::Go,
                            manifest_rel: format!("{rel_dir}/go.mod"),
                        },
                    );
                }
            }
            if !has_py_ws {
                let pyproject = dir.join("pyproject.toml");
                if pyproject.is_file()
                    && let Some(name) = read_pyproject_name(&pyproject)
                {
                    insert_if_absent(
                        out,
                        RawPackage {
                            name,
                            root_path: rel_dir.clone(),
                            ecosystem: PackageEcosystem::Python,
                            manifest_rel: format!("{rel_dir}/pyproject.toml"),
                        },
                    );
                }
            }
        }
        if depth < MAX_NESTED_DEPTH {
            for child in read_subdirs_sorted(&dir)? {
                if child
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| !n.starts_with('.'))
                    && !should_skip_dir(&child)
                {
                    stack.push((child, depth + 1));
                }
            }
        }
    }

    Ok(())
}

fn extract_pyproject_name(val: &toml::Value) -> Option<String> {
    val.get("project")
        .and_then(|p| p.get("name"))
        .and_then(|n| n.as_str())
        .or_else(|| {
            val.get("tool")
                .and_then(|t| t.get("poetry"))
                .and_then(|p| p.get("name"))
                .and_then(|n| n.as_str())
        })
        .map(ToString::to_string)
}

fn read_pyproject_name(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let val = toml::from_str::<toml::Value>(&raw).ok()?;
    extract_pyproject_name(&val)
}

fn extract_toml_string_array(val: Option<&toml::Value>) -> Vec<String> {
    val.and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Minimal pure-Rust parser for `pnpm-workspace.yaml` `packages:` list.
fn parse_pnpm_workspace_yaml(raw: &str) -> (Vec<String>, Vec<String>) {
    let mut patterns = Vec::new();
    let mut in_packages = false;

    for raw_line in raw.lines() {
        let stripped = strip_yaml_comment(raw_line);
        let trimmed = stripped.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start().len();

        if let Some(rest) = trimmed.strip_prefix("packages:") {
            in_packages = true;
            let rest = rest.trim();
            if rest.starts_with('[') && rest.ends_with(']') {
                for part in rest[1..rest.len() - 1].split(',') {
                    let item = unquote_yaml_scalar(part.trim());
                    if !item.is_empty() {
                        patterns.push(item);
                    }
                }
                in_packages = false;
            }
            continue;
        }

        if in_packages {
            if indent == 0 && !trimmed.starts_with('-') {
                in_packages = false;
                continue;
            }
            if let Some(item) = trimmed.strip_prefix('-') {
                let cleaned = unquote_yaml_scalar(item.trim());
                if !cleaned.is_empty() {
                    patterns.push(cleaned);
                }
            }
        }
    }

    split_negated_patterns(&patterns)
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double => return &line[..i],
            _ => {}
        }
    }
    line
}

fn unquote_yaml_scalar(s: &str) -> String {
    if s.len() >= 2
        && ((s.starts_with('\'') && s.ends_with('\'')) || (s.starts_with('"') && s.ends_with('"')))
    {
        return s[1..s.len() - 1].to_string();
    }
    s.to_string()
}

fn split_negated_patterns(patterns: &[String]) -> (Vec<String>, Vec<String>) {
    let mut includes = Vec::new();
    let mut excludes = Vec::new();
    for p in patterns {
        if let Some(neg) = p.strip_prefix('!') {
            excludes.push(neg.to_string());
        } else {
            includes.push(p.clone());
        }
    }
    (includes, excludes)
}

fn normalize_manifest_rel_dir(raw: &str) -> String {
    let mut s = raw.trim().replace('\\', "/");
    while let Some(stripped) = s.strip_prefix("./") {
        s = stripped.to_string();
    }
    let s = s.trim_matches('/');
    if s == "." {
        String::new()
    } else {
        s.to_string()
    }
}

fn basename_or_root(rel_dir: &str, repo_root: &Path) -> String {
    if rel_dir.is_empty() {
        repo_root
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "root".to_string())
    } else {
        rel_dir
            .rsplit('/')
            .next()
            .unwrap_or(rel_dir)
            .to_string()
    }
}

/// Expand workspace member glob patterns (`crates/*`, `packages/**`, exact paths) into sorted
/// canonical repo-relative POSIX directories containing `manifest_file`.
fn expand_workspace_globs(
    repo_root: &Path,
    includes: &[String],
    excludes: &[String],
    manifest_file: &str,
) -> Result<Vec<String>, WorkspaceError> {
    let mut matched = BTreeSet::new();

    for raw_pat in includes {
        let pat = normalize_manifest_rel_dir(raw_pat);
        if !pat.contains('*') && !pat.contains('?') {
            let candidate = if pat.is_empty() {
                repo_root.to_path_buf()
            } else {
                repo_root.join(&pat)
            };
            if candidate.join(manifest_file).is_file() {
                matched.insert(pat);
            }
            continue;
        }

        let segs: Vec<&str> = pat.split('/').filter(|s| !s.is_empty()).collect();
        walk_glob_segments(repo_root, repo_root, &segs, manifest_file, &mut matched)?;
    }

    let exclude_clean: Vec<String> = excludes
        .iter()
        .map(|e| normalize_manifest_rel_dir(e))
        .collect();

    Ok(matched
        .into_iter()
        .filter(|rel| {
            !exclude_clean
                .iter()
                .any(|ex| glob_path_matches(ex, rel))
        })
        .collect())
}

const SKIP_DIRS: &[&str] = &[
    ".git",
    ".panograph",
    ".codegraph",
    "node_modules",
    "target",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".turbo",
    "vendor",
];

fn walk_glob_segments(
    repo_root: &Path,
    current: &Path,
    segs: &[&str],
    manifest_file: &str,
    out: &mut BTreeSet<String>,
) -> Result<(), WorkspaceError> {
    if segs.is_empty() {
        if current.join(manifest_file).is_file()
            && let Some(rel) = to_repo_rel_posix(repo_root, current)
        {
            out.insert(rel);
        }
        return Ok(());
    }

    let head = segs[0];
    let tail = &segs[1..];

    if head == "**" {
        // Match zero directories
        walk_glob_segments(repo_root, current, tail, manifest_file, out)?;
        // Match one or more directories
        for child in read_subdirs_sorted(current)? {
            walk_glob_segments(repo_root, &child, segs, manifest_file, out)?;
        }
        return Ok(());
    }

    if !head.contains('*') && !head.contains('?') {
        let next = current.join(head);
        if next.is_dir() {
            walk_glob_segments(repo_root, &next, tail, manifest_file, out)?;
        }
        return Ok(());
    }

    for child in read_subdirs_sorted(current)? {
        if let Some(name) = child.file_name().and_then(|n| n.to_str())
            && simple_glob_match(head, name)
        {
            walk_glob_segments(repo_root, &child, tail, manifest_file, out)?;
        }
    }

    Ok(())
}

fn read_subdirs_sorted(dir: &Path) -> Result<Vec<PathBuf>, WorkspaceError> {
    let mut dirs = Vec::new();
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => return Ok(dirs),
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && SKIP_DIRS.contains(&name)
        {
            continue;
        }
        dirs.push(path);
    }
    dirs.sort();
    Ok(dirs)
}

fn to_repo_rel_posix(repo_root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(repo_root).ok()?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        let s = comp.as_os_str().to_str()?;
        parts.push(s);
    }
    Some(parts.join("/"))
}

fn glob_path_matches(pattern: &str, path: &str) -> bool {
    let p_segs: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
    let t_segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    glob_segs_match(&p_segs, &t_segs)
}

fn glob_segs_match(p: &[&str], t: &[&str]) -> bool {
    match (p.first(), t.first()) {
        (None, None) => true,
        (Some(&"**"), _) => {
            glob_segs_match(&p[1..], t) || (!t.is_empty() && glob_segs_match(p, &t[1..]))
        }
        (Some(pat), Some(seg)) => simple_glob_match(pat, seg) && glob_segs_match(&p[1..], &t[1..]),
        _ => false,
    }
}

fn simple_glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut dp = vec![vec![false; t.len() + 1]; p.len() + 1];
    dp[0][0] = true;
    for i in 1..=p.len() {
        if p[i - 1] == '*' {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for i in 1..=p.len() {
        for j in 1..=t.len() {
            dp[i][j] = match p[i - 1] {
                '*' => dp[i - 1][j] || dp[i][j - 1],
                '?' => dp[i - 1][j - 1],
                c => dp[i - 1][j - 1] && c == t[j - 1],
            };
        }
    }
    dp[p.len()][t.len()]
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn discovers_polyglot_monorepo_packages_with_canonical_posix_paths() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();

        // Cargo workspace
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/*\"]\nexclude = [\"crates/ignored\"]\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("crates/core")).unwrap();
        fs::write(
            root.join("crates/core/Cargo.toml"),
            "[package]\nname = \"my-core\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("crates/ignored")).unwrap();
        fs::write(
            root.join("crates/ignored/Cargo.toml"),
            "[package]\nname = \"skip-me\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();

        // pnpm workspace
        fs::write(
            root.join("pnpm-workspace.yaml"),
            "packages:\n  - 'apps/*'\n  - '!apps/legacy'\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("apps/web")).unwrap();
        fs::write(
            root.join("apps/web/package.json"),
            "{\"name\": \"@acme/web\"}\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("apps/legacy")).unwrap();
        fs::write(
            root.join("apps/legacy/package.json"),
            "{\"name\": \"@acme/legacy\"}\n",
        )
        .unwrap();

        // go.work
        fs::write(root.join("go.work"), "go 1.23\nuse (\n  ./services/auth\n)\n").unwrap();
        fs::create_dir_all(root.join("services/auth")).unwrap();
        fs::write(
            root.join("services/auth/go.mod"),
            "module github.com/acme/auth\n",
        )
        .unwrap();

        // pyproject.toml (uv workspace)
        fs::write(
            root.join("pyproject.toml"),
            "[tool.uv.workspace]\nmembers = [\"py/*\"]\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("py/ml")).unwrap();
        fs::write(
            root.join("py/ml/pyproject.toml"),
            "[project]\nname = \"acme-ml\"\n",
        )
        .unwrap();

        let pkgs = discover_packages(root).unwrap();
        let summary: Vec<(&str, &str, PackageEcosystem)> = pkgs
            .iter()
            .map(|p| (p.root_path.as_str(), p.name.as_str(), p.ecosystem))
            .collect();

        assert_eq!(
            summary,
            vec![
                ("apps/web", "@acme/web", PackageEcosystem::Pnpm),
                ("crates/core", "my-core", PackageEcosystem::Cargo),
                ("py/ml", "acme-ml", PackageEcosystem::Python),
                ("services/auth", "github.com/acme/auth", PackageEcosystem::Go),
            ]
        );
    }

    #[test]
    fn discovers_npm_object_workspaces_single_line_go_work_and_poetry() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();

        fs::write(
            root.join("package.json"),
            r#"{"name":"root-js","workspaces":{"packages":["libs/*"]}}"#,
        )
        .unwrap();
        fs::create_dir_all(root.join("libs/util")).unwrap();
        fs::write(
            root.join("libs/util/package.json"),
            r#"{"name":"@acme/util"}"#,
        )
        .unwrap();

        fs::write(root.join("go.work"), "go 1.23\nuse ./cmd/worker\n").unwrap();
        fs::create_dir_all(root.join("cmd/worker")).unwrap();
        fs::write(
            root.join("cmd/worker/go.mod"),
            "module example.com/worker\n",
        )
        .unwrap();

        fs::create_dir_all(root.join("py-root")).unwrap();
        fs::write(
            root.join("py-root/pyproject.toml"),
            "[tool.poetry]\nname = \"poetry-pkg\"\n",
        )
        .unwrap();

        let pkgs = discover_packages(root).unwrap();
        assert_eq!(pkgs[0].id, PackageId::ROOT);
        assert_eq!(pkgs[0].root_path, "");
        assert_eq!(pkgs[0].name, "root-js");
        assert!(pkgs.iter().any(|p| p.root_path == "libs/util" && p.name == "@acme/util"));
        assert!(pkgs.iter().any(|p| p.root_path == "cmd/worker" && p.name == "example.com/worker"));

        let py_pkgs = discover_packages(&root.join("py-root")).unwrap();
        assert_eq!(py_pkgs.len(), 1);
        assert_eq!(py_pkgs[0].name, "poetry-pkg");
        assert_eq!(py_pkgs[0].ecosystem, PackageEcosystem::Python);
    }

    #[test]
    fn discovers_split_repo_nested_manifests_without_root_manifest() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();

        fs::create_dir_all(root.join("frontend")).unwrap();
        fs::write(
            root.join("frontend/package.json"),
            r#"{"name":"web-app","dependencies":{"next":"15.0.0"}}"#,
        )
        .unwrap();
        fs::create_dir_all(root.join("backend")).unwrap();
        fs::write(
            root.join("backend/pyproject.toml"),
            "[project]\nname = \"api-svc\"\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("services/api")).unwrap();
        fs::write(
            root.join("services/api/go.mod"),
            "module example.com/split/api\n",
        )
        .unwrap();
        // Ignored build output directory must never be scanned.
        fs::create_dir_all(root.join("frontend/node_modules/fake")).unwrap();
        fs::write(
            root.join("frontend/node_modules/fake/package.json"),
            r#"{"name":"fake-dep"}"#,
        )
        .unwrap();

        let pkgs = discover_packages(root).unwrap();
        let summary: Vec<(&str, &str, PackageEcosystem)> = pkgs
            .iter()
            .map(|p| (p.root_path.as_str(), p.name.as_str(), p.ecosystem))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("backend", "api-svc", PackageEcosystem::Python),
                ("frontend", "web-app", PackageEcosystem::Npm),
                ("services/api", "example.com/split/api", PackageEcosystem::Go),
            ]
        );
    }

    #[test]
    fn discover_packages_for_umbrella_handles_manifestless_and_multipackage_repos() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();

        // Manifest-less nested repo should still get a synthetic Generic package at its prefix.
        fs::create_dir_all(root.join("scripts-repo")).unwrap();
        fs::write(root.join("scripts-repo/run.sh"), "#!/bin/sh\n").unwrap();

        // Multi-package nested repo with Cargo workspace inside `services/core`.
        fs::create_dir_all(root.join("services/core/crates/alpha")).unwrap();
        fs::write(
            root.join("services/core/Cargo.toml"),
            "[workspace]\nmembers = [\"crates/*\"]\n",
        )
        .unwrap();
        fs::write(
            root.join("services/core/crates/alpha/Cargo.toml"),
            "[package]\nname = \"core-alpha\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();

        let nested = vec![
            NestedRepoEntry {
                prefix: "scripts-repo".to_string(),
                name: "scripts-repo".to_string(),
                is_submodule: false,
            },
            NestedRepoEntry {
                prefix: "services/core".to_string(),
                name: "core".to_string(),
                is_submodule: false,
            },
        ];

        let pkgs = discover_packages_for_umbrella(root, &nested, None).unwrap();
        assert!(
            pkgs.iter()
                .any(|p| p.root_path == "scripts-repo" && p.ecosystem == PackageEcosystem::Generic),
            "expected Generic package for manifest-less nested repo: {pkgs:?}"
        );
        assert!(
            pkgs.iter().any(|p| p.root_path == "services/core/crates/alpha"
                && p.name == "core-alpha"
                && p.ecosystem == PackageEcosystem::Cargo),
            "expected nested workspace member package: {pkgs:?}"
        );
    }
}
