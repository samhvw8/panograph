---
type: Decision
title: Umbrella Polyrepo Indexing and Prefix-Mapped Bit-31 Worktree Overlays
description: Supports zero-config polyrepo umbrella indexing with local-wins precedence, opt-in query narrowing (default all repos with 1.30x caller-location boost), zero schema bumps, and prefix-mapped Bit-31 linked worktree overlays via DualRootMapper.
tags: [decision, umbrella, polyrepo, worktree, overlay, dx, zero-schema-bump]
keywords: [umbrella, polyrepo, nested git, submodule, linked worktree, DualRootMapper, base_prefix, base_root, --in-repo, --all-repos, repo selector, caller-location boost, META_NESTED_REPOS, META_REPO_CONFIG_FPS, local-wins]
covers: ["crates/pano-workspace/**", "crates/pano-storage/src/manifest.rs", "crates/pano-contracts/src/**", "crates/pano-resolve/src/**", "crates/pano-query/src/**", "crates/pano-mcp/src/**", "bins/pano/src/**"]
status: stable
generated: { by: process:panograph-umbrella-polyrepo, at: "2026-12-29T15:00:00+07:00" }
---

# Context

Real workspaces often place multiple standalone `.git/` repositories (and verified submodules) under one non-git parent directory, alongside nested (`.claude/worktrees/*`) or external (`git worktree add ../wt`) linked git worktrees. Previously, `pano init` pruned every nested `.git/` directory, leaving umbrella indexes empty and forcing separate `.panograph/` indexes per repo with no cross-repo flow, contract, or blast-radius resolution.

# Decision

Add zero-config umbrella polyrepo indexing and prefix-mapped Bit-31 worktree overlays with **zero** `CG_FORMAT_VERSION` or `DB_SCHEMA_VERSION` bumps, keeping the strict 3-tool MCP surface (`pano_query`, `pano_impact`, `pano_audit`), `SERVER_INSTRUCTIONS.len() < 1100`, and zero `tokio` on all 10 sync crates.

## 1. Nested Git Classification and Precedence (`pano-workspace`)

- **Unified classification (`classify_nested_dot_git`):** wired identically across `ActiveDiscoveryLayers::walk`, `IgnoreStack::walk_dir_recursive`, and `has_nested_git_boundary`.
  - `.git` directory -> `StandaloneRepo` (indexed).
  - `.git` regular file -> `Submodule` **only** when `gitdir:` parses cleanly, has a `modules` component, has no `worktrees` component, and `!resolved.join("commondir").is_file()`.
  - Anything else (including broken/orphaned `.git` files) -> `LinkedWorktree` (always pruned).
- **`discovered_l2` key:** keyed by `(depth, rel_dir, sub_order)` (`0` = `info/exclude`, `1` = `.gitignore`) so nested child ignore rules never collide.
- **Ignored-repo hint:** cheap `lstat` detection at `depth < 2` on Layer 2/3/4 prunes records `ignored_nested_repos` for a 1-line hint from `pano init`.
- **Local-wins precedence (`resolve_index_root`):** climbs from `start_path` (and `main_root` ancestors for external worktrees), skipping ignored ancestors. A child `<child>/.panograph/` always wins over an enclosing umbrella; `pano init` inside a child stays strictly local.
- **Per-repo package discovery (`discover_packages_for_umbrella`):** runs full ecosystem discovery inside each nested repo and guarantees a `PackageEcosystem::Generic` entry at every `<prefix>` so manifest-less repos remain cleanly addressable via `BitmapTag::PackageId`.

## 2. Zero-Schema-Bump Persistence and Contract Isolation (`pano-storage`, `pano-contracts`, `pano-resolve`)

- **Metadata keys:** persist `nested_repos` JSON in `project_metadata["nested_repos"]` (`META_NESTED_REPOS`) and per-repo config fingerprints in `META_REPO_CONFIG_FPS`.
- **Prefix-mapped Bit-31 overlays:** `WorktreeManifest` gains optional `base_prefix` and `base_root`. `DualRootMapper` routes `<base_prefix>/...` disk reads to the linked worktree and sibling repo reads to the umbrella root (with traversal and symlink-escape containment checks).
- **`sync_worktree_overlay_prefix_with_options`:** splices packages for only the worktree's prefix and compares per-repo config fingerprints so sibling repos are **never** re-extracted when one nested repo's worktree changes.
- **Contract isolation:** `CustomFrameworkPack::evaluate_scoped` and `ContractEngine::set_repo_prefixes` isolate NestJS `GLOBAL_MOUNT_TARGET` (`setGlobalPrefix`) and `SqlMigrationTimelinePack` timelines per nested repo prefix. `WorkspaceTsAliases::load` probes 1–2 segment prefixes relative to each non-empty `pkg.root_path`.

## 3. Opt-In Narrowing and Caller-Location Auto-Detection (`pano-query`, `pano-mcp`, `bins/pano`)

- **Default query = ALL repos:** narrowing is strictly opt-in via CLI `--in-repo <NAME_OR_GLOB>` (`--all-repos` to override), Selector `repo:<name|prefix|glob|.|*|all|a,b>` (`Predicate::Repo` evaluated via `BitmapTag::PackageId`), or MCP `scope`.
- **Caller-location context:** when `cwd` / `-C` / `project_path` resolves inside a nested child repo:
  - Default `find` keeps all repos and applies a `1.30x` ranking boost to matches in the active repo.
  - `read` / `--lines` falls back to child-relative paths via `read_source_lines_with_prefix`.
  - `blast_scoped` (single source of truth shared by CLI `run_blast` and MCP `pano_impact`) disambiguates multi-repo seeds to the active repo while still traversing callers across all repos.
  - Cross-repo `contracts` scoped to one repo preserve `[Matched]` status because `QueryEngine::contracts` groups across the full repository before applying `pkg_ids` filtering.
  - `RepoPool::acquire` keys cached engines by canonical `index_root` so alternating child `project_path` calls share one pooled `QueryEngine`.
  - `SessionStart` surfaces umbrella + `active_repo_prefix`; `UserPromptSubmit` prioritizes matches inside `active_repo_prefix`.
