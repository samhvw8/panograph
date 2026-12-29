//! Project-level TypeScript/JavaScript path alias resolution (`tsconfig.json` / `jsconfig.json`)
//! plus built-in SvelteKit (`$lib/*`, `$app/*`) and Vite/Nuxt (`@/*`, `~/*`) conventions.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use pano_workspace::DiscoveredPackage;

const MAX_EXTENDS_DEPTH: usize = 16;

#[derive(Debug, Clone)]
struct AliasPattern {
    prefix: String,
    suffix: String,
    has_wildcard: bool,
    replacements: Vec<String>,
}

#[derive(Debug, Clone)]
struct RootAliasMap {
    /// Repo-relative POSIX prefix where this tsconfig/jsconfig applies (`""` for repo root).
    root_rel: String,
    /// Repo-relative POSIX `baseUrl` (or `paths_dir` when `baseUrl` is omitted).
    base_url_rel: String,
    declares_base_url: bool,
    patterns: Vec<AliasPattern>,
}

#[derive(Debug, Default)]
struct EffectiveTsOptions {
    base_url: Option<PathBuf>,
    paths: Option<Vec<(String, Vec<String>)>>,
    paths_dir: Option<PathBuf>,
}

/// Workspace-wide collection of loaded `tsconfig.json` / `jsconfig.json` alias maps.
#[derive(Debug, Clone, Default)]
pub(crate) struct WorkspaceTsAliases {
    /// Sorted by `root_rel.len()` descending so the most specific nested tsconfig wins.
    maps: Vec<RootAliasMap>,
}

impl WorkspaceTsAliases {
    /// Load `tsconfig.json` / `jsconfig.json` / `tsconfig.base.json` from the repo root,
    /// every discovered package root, and any shallow file parent directories (depth <= 2).
    pub(crate) fn load<'a>(
        repo_root: &Path,
        packages: &[DiscoveredPackage],
        file_paths: impl Iterator<Item = &'a str>,
    ) -> Self {
        let mut candidate_roots: BTreeSet<String> = BTreeSet::new();
        candidate_roots.insert(String::new());
        for pkg in packages {
            candidate_roots.insert(pkg.root_path.trim_matches('/').to_owned());
        }
        // Also inspect 1- and 2-segment prefixes relative to root AND relative to every
        // discovered package root (e.g. `<nested-repo>/apps/web/tsconfig.json`).
        let pkg_roots: Vec<String> = packages
            .iter()
            .map(|p| p.root_path.trim_matches('/').to_owned())
            .filter(|r| !r.is_empty())
            .collect();
        for rel in file_paths {
            let is_js = rel.ends_with(".ts")
                || rel.ends_with(".tsx")
                || rel.ends_with(".js")
                || rel.ends_with(".jsx")
                || rel.ends_with(".mts")
                || rel.ends_with(".mjs")
                || rel.ends_with(".svelte")
                || rel.ends_with(".vue");
            if !is_js {
                continue;
            }
            let mut segs = rel.split('/');
            if let Some(s1) = segs.next()
                && segs.clone().next().is_some()
            {
                candidate_roots.insert(s1.to_owned());
                if let Some(s2) = segs.next()
                    && segs.next().is_some()
                {
                    candidate_roots.insert(format!("{s1}/{s2}"));
                }
            }
            for base in &pkg_roots {
                let Some(sub) = rel.strip_prefix(base.as_str()).and_then(|s| s.strip_prefix('/'))
                else {
                    continue;
                };
                let mut sub_segs = sub.split('/');
                if let Some(s1) = sub_segs.next()
                    && sub_segs.clone().next().is_some()
                {
                    candidate_roots.insert(format!("{base}/{s1}"));
                    if let Some(s2) = sub_segs.next()
                        && sub_segs.next().is_some()
                    {
                        candidate_roots.insert(format!("{base}/{s1}/{s2}"));
                    }
                }
            }
        }

        let canonical_root = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
        let mut maps = Vec::new();
        for root_rel in candidate_roots {
            let abs_dir = if root_rel.is_empty() {
                canonical_root.clone()
            } else {
                canonical_root.join(&root_rel)
            };
            if let Some(map) = load_alias_map_for_dir(&canonical_root, &abs_dir, &root_rel) {
                maps.push(map);
            }
        }

        // Longest `root_rel` first so nested `web/tsconfig.json` beats root `tsconfig.json`.
        maps.sort_by(|a, b| {
            b.root_rel
                .len()
                .cmp(&a.root_rel.len())
                .then_with(|| a.root_rel.cmp(&b.root_rel))
        });

        Self { maps }
    }

    /// Deterministic blake3 hex digest of the resolved alias rules (including transitive `extends`).
    pub(crate) fn fingerprint(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ts-aliases-v1");
        for m in &self.maps {
            hasher.update(b"\x1e");
            hasher.update(m.root_rel.as_bytes());
            hasher.update(b"\x1f");
            hasher.update(m.base_url_rel.as_bytes());
            hasher.update(&[u8::from(m.declares_base_url)]);
            for p in &m.patterns {
                hasher.update(b"\x1d");
                hasher.update(p.prefix.as_bytes());
                hasher.update(b"\x1f");
                hasher.update(p.suffix.as_bytes());
                hasher.update(&[u8::from(p.has_wildcard)]);
                for rep in &p.replacements {
                    hasher.update(b"\x1c");
                    hasher.update(rep.as_bytes());
                }
            }
        }
        hasher.finalize().to_hex().to_string()
    }

    /// Expand an import specifier into repo-relative POSIX candidate paths using:
    /// 1. Matching `tsconfig.json` / `jsconfig.json` `compilerOptions.paths` & `baseUrl`.
    /// 2. Built-in SvelteKit (`$lib/*`, `$app/*`) and Vite/TS (`@/*`, `~/*`) conventions.
    pub(crate) fn expand_candidates(
        &self,
        spec: &str,
        caller_rel_path: &str,
        caller_pkg_root: &str,
    ) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut push_unique = |cand: String| {
            let clean = cand.trim_start_matches("./").trim_matches('/').to_owned();
            if !clean.is_empty() && seen.insert(clean.clone()) {
                out.push(clean);
            }
        };

        // 1. Apply matching tsconfig/jsconfig alias maps (most specific directory prefix first).
        for map in &self.maps {
            if !path_within_root(caller_rel_path, &map.root_rel) {
                continue;
            }
            let mut matched_pattern = false;
            for pat in &map.patterns {
                if !spec.starts_with(&pat.prefix) {
                    continue;
                }
                if !pat.suffix.is_empty() && !spec.ends_with(&pat.suffix) {
                    continue;
                }
                let captured = if pat.has_wildcard {
                    if spec.len() < pat.prefix.len() + pat.suffix.len() {
                        continue;
                    }
                    &spec[pat.prefix.len()..spec.len() - pat.suffix.len()]
                } else if spec == pat.prefix {
                    ""
                } else {
                    continue;
                };
                matched_pattern = true;
                for target in &pat.replacements {
                    let filled = if pat.has_wildcard {
                        target.replacen('*', captured, 1)
                    } else {
                        target.clone()
                    };
                    if let Some(joined) = join_repo_rel(&map.base_url_rel, &filled) {
                        push_unique(joined);
                    }
                }
                break;
            }

            if !matched_pattern
                && map.declares_base_url
                && !spec.starts_with('.')
                && !spec.starts_with('/')
                && let Some(joined) = join_repo_rel(&map.base_url_rel, spec)
            {
                push_unique(joined);
            }
        }

        // 2. Built-in SvelteKit & common TS/Vite alias conventions.
        let pkg_root = caller_pkg_root.trim_matches('/');
        let caller_src_dir = nearest_src_dir(caller_rel_path);

        if spec == "$lib" {
            if !pkg_root.is_empty() {
                push_unique(format!("{pkg_root}/src/lib"));
            }
            if let Some(src_dir) = caller_src_dir {
                push_unique(format!("{src_dir}/lib"));
            }
            push_unique("src/lib".to_owned());
        } else if let Some(rest) = spec.strip_prefix("$lib/") {
            if !pkg_root.is_empty() {
                if let Some(j) = join_repo_rel(&format!("{pkg_root}/src/lib"), rest) {
                    push_unique(j);
                }
            }
            if let Some(src_dir) = caller_src_dir
                && let Some(j) = join_repo_rel(&format!("{src_dir}/lib"), rest)
            {
                push_unique(j);
            }
            if let Some(j) = join_repo_rel("src/lib", rest) {
                push_unique(j);
            }
        } else if let Some(rest) = spec.strip_prefix("$app/") {
            if !pkg_root.is_empty()
                && let Some(j) = join_repo_rel(&format!("{pkg_root}/src/app"), rest)
            {
                push_unique(j);
            }
            if let Some(src_dir) = caller_src_dir
                && let Some(j) = join_repo_rel(&format!("{src_dir}/app"), rest)
            {
                push_unique(j);
            }
        } else if let Some(rest) = spec.strip_prefix("@/").or_else(|| spec.strip_prefix("~/")) {
            if !pkg_root.is_empty() {
                if let Some(j) = join_repo_rel(&format!("{pkg_root}/src"), rest) {
                    push_unique(j);
                }
                if let Some(j) = join_repo_rel(pkg_root, rest) {
                    push_unique(j);
                }
            }
            if let Some(src_dir) = caller_src_dir
                && let Some(j) = join_repo_rel(src_dir, rest)
            {
                push_unique(j);
            }
            if let Some(j) = join_repo_rel("src", rest) {
                push_unique(j);
            }
            if let Some(j) = join_repo_rel("", rest) {
                push_unique(j);
            }
        }

        out
    }
}

fn load_alias_map_for_dir(
    canonical_repo_root: &Path,
    abs_dir: &Path,
    root_rel: &str,
) -> Option<RootAliasMap> {
    let mut effective: Option<EffectiveTsOptions> = None;
    for name in ["tsconfig.json", "jsconfig.json", "tsconfig.base.json"] {
        let cfg_path = abs_dir.join(name);
        if !cfg_path.is_file() {
            continue;
        }
        let mut stack = HashSet::new();
        let Some(opts) = load_effective_options(&cfg_path, &mut stack, 0) else {
            continue;
        };
        let has_paths = opts.paths.as_ref().is_some_and(|p| !p.is_empty());
        if effective.is_none() || has_paths {
            effective = Some(opts);
            if has_paths {
                break;
            }
        }
    }

    let eff = effective?;
    let declares_base_url = eff.base_url.is_some();
    let base_abs = eff
        .base_url
        .or(eff.paths_dir)
        .unwrap_or_else(|| abs_dir.to_path_buf());
    let base_url_rel = abs_to_repo_rel(canonical_repo_root, &base_abs)?;

    let mut patterns = Vec::new();
    if let Some(raw_paths) = eff.paths {
        for (pattern, replacements) in raw_paths {
            if replacements.is_empty() {
                continue;
            }
            if let Some(star) = pattern.find('*') {
                patterns.push(AliasPattern {
                    prefix: pattern[..star].to_owned(),
                    suffix: pattern[star + 1..].to_owned(),
                    has_wildcard: true,
                    replacements,
                });
            } else {
                patterns.push(AliasPattern {
                    prefix: pattern,
                    suffix: String::new(),
                    has_wildcard: false,
                    replacements,
                });
            }
        }
    }

    if patterns.is_empty() && !declares_base_url {
        return None;
    }

    // Match longest prefix first; exact match before wildcard on tie.
    patterns.sort_by(|a, b| {
        b.prefix
            .len()
            .cmp(&a.prefix.len())
            .then_with(|| a.has_wildcard.cmp(&b.has_wildcard))
            .then_with(|| a.prefix.cmp(&b.prefix))
    });

    Some(RootAliasMap {
        root_rel: root_rel.to_owned(),
        base_url_rel,
        declares_base_url,
        patterns,
    })
}

fn load_effective_options(
    file_path: &Path,
    stack: &mut HashSet<PathBuf>,
    depth: usize,
) -> Option<EffectiveTsOptions> {
    if depth > MAX_EXTENDS_DEPTH {
        return None;
    }
    let abs = fs::canonicalize(file_path).unwrap_or_else(|_| file_path.to_path_buf());
    if !stack.insert(abs.clone()) {
        return None;
    }

    let raw_bytes = fs::read(&abs).ok()?;
    let raw_str = std::str::from_utf8(&raw_bytes).ok()?;
    let stripped = strip_jsonc(raw_str);
    let val: serde_json::Value = serde_json::from_str(&stripped).ok()?;
    let obj = val.as_object()?;

    let dir = abs.parent().unwrap_or_else(|| Path::new(""));
    let mut eff = EffectiveTsOptions::default();

    // Process `extends` (string or array of strings).
    if let Some(ext_val) = obj.get("extends") {
        let specs: Vec<&str> = match ext_val {
            serde_json::Value::String(s) => vec![s.as_str()],
            serde_json::Value::Array(arr) => {
                arr.iter().filter_map(|v| v.as_str()).collect()
            }
            _ => Vec::new(),
        };
        for spec in specs {
            if let Some(target) = resolve_extends_target(spec, dir)
                && let Some(parent) = load_effective_options(&target, stack, depth + 1)
            {
                if parent.base_url.is_some() {
                    eff.base_url = parent.base_url;
                }
                if parent.paths.is_some() {
                    eff.paths = parent.paths;
                    eff.paths_dir = parent.paths_dir;
                }
            }
        }
    }

    stack.remove(&abs);

    if let Some(co) = obj.get("compilerOptions").and_then(|v| v.as_object()) {
        if let Some(base_str) = co.get("baseUrl").and_then(|v| v.as_str()) {
            eff.base_url = Some(normalize_abs_path(&dir.join(base_str)));
        }
        if let Some(paths_obj) = co.get("paths").and_then(|v| v.as_object()) {
            let mut entries = Vec::with_capacity(paths_obj.len());
            for (k, v) in paths_obj {
                if let Some(arr) = v.as_array() {
                    let targets: Vec<String> = arr
                        .iter()
                        .filter_map(|item| item.as_str().map(str::to_owned))
                        .collect();
                    if !targets.is_empty() {
                        entries.push((k.clone(), targets));
                    }
                }
            }
            eff.paths = Some(entries);
            eff.paths_dir = Some(dir.to_path_buf());
        }
    }

    Some(eff)
}

fn find_config_at(base: &Path) -> Option<PathBuf> {
    if base.is_file() {
        return Some(base.to_path_buf());
    }
    let with_json = PathBuf::from(format!("{}.json", base.display()));
    if with_json.is_file() {
        return Some(with_json);
    }
    let nested = base.join("tsconfig.json");
    if nested.is_file() {
        return Some(nested);
    }
    None
}

fn resolve_extends_target(spec: &str, from_dir: &Path) -> Option<PathBuf> {
    if spec.starts_with("./") || spec.starts_with("../") || Path::new(spec).is_absolute() {
        return find_config_at(&from_dir.join(spec));
    }
    let mut cur = Some(from_dir);
    while let Some(dir) = cur {
        if let Some(hit) = find_config_at(&dir.join("node_modules").join(spec)) {
            return Some(hit);
        }
        cur = dir.parent();
    }
    None
}

fn normalize_abs_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

fn abs_to_repo_rel(canonical_repo_root: &Path, abs: &Path) -> Option<String> {
    let norm = normalize_abs_path(abs);
    let rel = norm.strip_prefix(canonical_repo_root).ok()?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(os) => parts.push(os.to_string_lossy().into_owned()),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(parts.join("/"))
}

fn path_within_root(rel_path: &str, root_rel: &str) -> bool {
    if root_rel.is_empty() {
        return true;
    }
    rel_path == root_rel
        || (rel_path.len() > root_rel.len()
            && rel_path.starts_with(root_rel)
            && rel_path.as_bytes()[root_rel.len()] == b'/')
}

fn nearest_src_dir(caller_rel_path: &str) -> Option<&str> {
    if let Some(idx) = caller_rel_path.find("/src/") {
        return Some(&caller_rel_path[..idx + "/src".len()]);
    }
    if caller_rel_path.starts_with("src/") {
        return Some("src");
    }
    None
}

fn join_repo_rel(base_dir: &str, rel: &str) -> Option<String> {
    let mut stack: Vec<&str> = Vec::new();
    for seg in base_dir.split('/').chain(rel.split('/')) {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop()?;
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        None
    } else {
        Some(stack.join("/"))
    }
}

/// Strip `//` line comments, `/* */` block comments, and trailing commas before `}` or `]`
/// while preserving string literals (including escaped quotes and URLs like `"https://..."`).
pub(crate) fn strip_jsonc(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut no_comments = String::with_capacity(input.len());
    let mut i = 0;
    let mut in_string = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if b == b'\\' && i + 1 < bytes.len() {
                no_comments.push(b as char);
                i += 1;
                if bytes[i].is_ascii() {
                    no_comments.push(bytes[i] as char);
                    i += 1;
                } else if let Some(ch) = input[i..].chars().next() {
                    no_comments.push(ch);
                    i += ch.len_utf8();
                }
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
            if b.is_ascii() {
                no_comments.push(b as char);
                i += 1;
            } else if let Some(ch) = input[i..].chars().next() {
                no_comments.push(ch);
                i += ch.len_utf8();
            } else {
                i += 1;
            }
            continue;
        }

        if b == b'"' {
            in_string = true;
            no_comments.push('"');
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    i += 2;
                    break;
                }
                i += 1;
            }
            continue;
        }

        if b.is_ascii() {
            no_comments.push(b as char);
            i += 1;
        } else if let Some(ch) = input[i..].chars().next() {
            no_comments.push(ch);
            i += ch.len_utf8();
        } else {
            i += 1;
        }
    }

    // Second pass: remove trailing commas before `}` or `]` outside strings.
    let nb = no_comments.as_bytes();
    let mut out = String::with_capacity(no_comments.len());
    let mut j = 0;
    let mut in_str = false;
    while j < nb.len() {
        let b = nb[j];
        if in_str {
            if b == b'\\' && j + 1 < nb.len() {
                out.push(b as char);
                j += 1;
                if nb[j].is_ascii() {
                    out.push(nb[j] as char);
                    j += 1;
                } else if let Some(ch) = no_comments[j..].chars().next() {
                    out.push(ch);
                    j += ch.len_utf8();
                }
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            if b.is_ascii() {
                out.push(b as char);
                j += 1;
            } else if let Some(ch) = no_comments[j..].chars().next() {
                out.push(ch);
                j += ch.len_utf8();
            } else {
                j += 1;
            }
            continue;
        }

        if b == b'"' {
            in_str = true;
            out.push('"');
            j += 1;
            continue;
        }
        if b == b',' {
            let mut look = j + 1;
            while look < nb.len() && nb[look].is_ascii_whitespace() {
                look += 1;
            }
            if look < nb.len() && matches!(nb[look], b'}' | b']') {
                j += 1;
                continue;
            }
        }

        if b.is_ascii() {
            out.push(b as char);
            j += 1;
        } else if let Some(ch) = no_comments[j..].chars().next() {
            out.push(ch);
            j += ch.len_utf8();
        } else {
            j += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_jsonc_preserves_urls_and_removes_comments_and_trailing_commas() {
        let raw = r#"{
            // line comment
            "compilerOptions": {
                "baseUrl": ".", /* block comment */
                "paths": {
                    "@/*": ["./src/*"], // trailing comma below
                    "url": ["https://example.com//not-a-comment"],
                },
            },
        }"#;
        let stripped = strip_jsonc(raw);
        let parsed: serde_json::Value = serde_json::from_str(&stripped).expect("valid JSON");
        assert_eq!(
            parsed["compilerOptions"]["paths"]["@/*"][0],
            serde_json::json!("./src/*")
        );
        assert_eq!(
            parsed["compilerOptions"]["paths"]["url"][0],
            serde_json::json!("https://example.com//not-a-comment")
        );
    }
}
