//! Recorded Salsa-style cross-file resolution read dependencies (`file_deps`).
//!
//! While Pass 1–5 resolve file `F`, [`ReadDepRecorder`] records every cross-file lookup key `F`
//! probes (hits **and** misses!) as compact domain-separated `xxh3_64` hashes stored in SQLite
//! `file_deps(dep_hash, file_id)`. On `sync` and linked worktree overlay sync, dirty files emit
//! invalidated keys and a single generic fixpoint over `file_deps` wakes all direct and transitive
//! dependents (barrels, multi-hop `extends`/`implements` chains, stem-twin shadows, Go package
//! anchor transitions, `conftest.py` ancestors, and language-scoped contract handlers).

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};

use pano_core::FileId;
use xxhash_rust::xxh3::xxh3_64;

/// Coarse language family used to isolate cross-language module, type, symbol, and route-handler
/// dependencies (e.g. a JS Express route never links or wakes a Python function).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum LangFamily {
    JsTs = 1,
    Python = 2,
    Go = 3,
    Rust = 4,
    Jvm = 5,
    DotNet = 6,
    CCpp = 7,
    Ruby = 8,
    Php = 9,
    SwiftObjC = 10,
    Other(u8),
}

impl LangFamily {
    #[must_use]
    pub fn from_language(lang: &str) -> Self {
        match lang {
            "typescript" | "tsx" | "javascript" | "jsx" | "arkts" | "vue" | "svelte" | "astro" => {
                Self::JsTs
            }
            "python" => Self::Python,
            "go" => Self::Go,
            "rust" => Self::Rust,
            "java" | "kotlin" | "scala" => Self::Jvm,
            "csharp" | "vbnet" => Self::DotNet,
            "c" | "cpp" | "objc" | "objcpp" => Self::CCpp,
            "ruby" => Self::Ruby,
            "php" => Self::Php,
            "swift" => Self::SwiftObjC,
            _ => Self::Other(crate::language_to_u8(lang)),
        }
    }

    #[must_use]
    pub fn from_lang_code(code: u8) -> Self {
        Self::from_language(crate::language_name(code))
    }

    #[must_use]
    pub const fn tag_byte(self) -> u8 {
        match self {
            Self::JsTs => 1,
            Self::Python => 2,
            Self::Go => 3,
            Self::Rust => 4,
            Self::Jvm => 5,
            Self::DotNet => 6,
            Self::CCpp => 7,
            Self::Ruby => 8,
            Self::Php => 9,
            Self::SwiftObjC => 10,
            Self::Other(c) => 128u8.wrapping_add(c),
        }
    }
}

/// One typed resolution read dependency hashed into `file_deps.dep_hash`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ReadDep<'a> {
    /// Module/import specifier stem probe (hit or miss).
    ModuleSpec { family: LangFamily, stem_key: &'a str },
    /// Directory-level package probe (Go package dir, Python `__init__.py` dir, Rust mod dir).
    PackageDir { family: LangFamily, dir_path: &'a str },
    /// Target file's export surface (`*` wildcards, `__all__`, re-exports, default export).
    ExportSurface { target_file_id: FileId },
    /// Type/interface/trait/type-alias hierarchy probe (recorded for every visited ancestor too).
    TypeHierarchy { family: LangFamily, type_name: &'a str },
    /// Ancestor configuration file probe (e.g. `a/b/conftest.py`, `conftest.py`).
    AncestorConfig { rel_path: &'a str },
    /// Cross-tier contract endpoint key (method-agnostic HTTP path, topic, table, env, DI, mount).
    ContractEndpoint { canonical_key: &'a str },
    /// Language-family-scoped route/contract handler symbol probe.
    ContractHandlerSymbol { family: LangFamily, symbol_name: &'a str },
    /// Cross-file symbol name lookup in `WorkspaceIndex`.
    SymbolLookup { family: LangFamily, symbol_name: &'a str },
}

impl ReadDep<'_> {
    /// Deterministic domain-separated 64-bit hash stored as SQLite `INTEGER`.
    #[must_use]
    pub fn hash_i64(&self) -> i64 {
        let mut buf = Vec::with_capacity(64);
        match *self {
            Self::ModuleSpec { family, stem_key } => {
                buf.push(1);
                buf.push(family.tag_byte());
                buf.extend_from_slice(stem_key.as_bytes());
            }
            Self::PackageDir { family, dir_path } => {
                buf.push(2);
                buf.push(family.tag_byte());
                buf.extend_from_slice(dir_path.as_bytes());
            }
            Self::ExportSurface { target_file_id } => {
                buf.push(3);
                buf.extend_from_slice(&target_file_id.raw().to_le_bytes());
            }
            Self::TypeHierarchy { family, type_name } => {
                buf.push(4);
                buf.push(family.tag_byte());
                buf.extend_from_slice(type_name.as_bytes());
            }
            Self::AncestorConfig { rel_path } => {
                buf.push(5);
                buf.extend_from_slice(rel_path.as_bytes());
            }
            Self::ContractEndpoint { canonical_key } => {
                buf.push(6);
                buf.extend_from_slice(canonical_key.as_bytes());
            }
            Self::ContractHandlerSymbol { family, symbol_name } => {
                buf.push(7);
                buf.push(family.tag_byte());
                buf.extend_from_slice(symbol_name.as_bytes());
            }
            Self::SymbolLookup { family, symbol_name } => {
                buf.push(8);
                buf.push(family.tag_byte());
                buf.extend_from_slice(symbol_name.as_bytes());
            }
        }
        xxh3_64(&buf) as i64
    }
}

/// Normalize a contract key for `ContractEndpoint` read-dep recording: HTTP keys drop the verb
/// (`http::POST::/api/orders` -> `http::/api/orders`) so `ANY`, method drift, and route moves
/// always share one canonical dependency key.
#[must_use]
pub fn canonical_contract_dep_key(raw_key: &str) -> String {
    if let Some(rest) = raw_key.strip_prefix("http::")
        && let Some((_verb, path)) = rest.split_once("::")
    {
        return format!("http::{}", path.trim_end_matches('/').if_empty_slash());
    }
    raw_key.to_owned()
}

trait StrExt {
    fn if_empty_slash(&self) -> &str;
}
impl StrExt for str {
    fn if_empty_slash(&self) -> &str {
        if self.is_empty() { "/" } else { self }
    }
}

/// Canonical stem keys probed when `importer_rel_path` imports `raw_specifier`.
///
/// Paired with [`satisfied_module_keys_for_path`]: for every import that resolves to `target_path`,
/// these two sets are guaranteed to intersect non-emptily so adding, deleting, or twin-shadowing
/// `target_path` always wakes `importer_rel_path`.
#[must_use]
pub fn probed_module_keys(
    family: LangFamily,
    importer_rel_path: &str,
    raw_specifier: &str,
    pkg_root: &str,
) -> Vec<String> {
    let mut keys = BTreeSet::new();
    let spec = raw_specifier
        .trim()
        .trim_matches(['"', '\'', '`'])
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    if spec.is_empty() {
        return Vec::new();
    }
    let importer_dir = importer_rel_path
        .rsplit_once('/')
        .map_or("", |(d, _)| d);

    match family {
        LangFamily::JsTs => {
            if spec.starts_with('.') {
                if let Some(joined) = normalize_posix_join_local(importer_dir, spec) {
                    insert_stem_variants(&mut keys, &joined);
                }
            } else {
                let clean = spec.trim_start_matches(['@', '~', '/']);
                insert_stem_variants(&mut keys, clean);
                if !pkg_root.is_empty() {
                    insert_stem_variants(&mut keys, &format!("{pkg_root}/{clean}"));
                }
                if let Some(tail) = clean.rsplit('/').next()
                    && !tail.is_empty()
                {
                    keys.insert(format!("tail:{}", strip_ext(tail)));
                }
            }
        }
        LangFamily::Python => {
            let dots = spec.bytes().take_while(|&b| b == b'.').count();
            let rest = &spec[dots..];
            let slash_rest = rest.replace('.', "/");
            if dots > 0 {
                let mut base = importer_dir;
                for _ in 1..dots {
                    base = base.rsplit_once('/').map_or("", |(d, _)| d);
                }
                let joined = if slash_rest.is_empty() {
                    base.to_owned()
                } else if base.is_empty() {
                    slash_rest
                } else {
                    format!("{base}/{slash_rest}")
                };
                if !joined.is_empty() {
                    insert_stem_variants(&mut keys, &joined);
                }
            } else {
                insert_stem_variants(&mut keys, &slash_rest);
                // Record every ancestor package segment (`a/b/c` -> `a/b`, `a`, `tail:a`, `tail:b`)
                // so adding/removing `<root>/a/__init__.py` or `<root>/a/b/__init__.py` always wakes!
                let mut cur = slash_rest.as_str();
                while let Some((parent, _)) = cur.rsplit_once('/') {
                    insert_stem_variants(&mut keys, parent);
                    if let Some(ptail) = parent.rsplit('/').next()
                        && !ptail.is_empty()
                    {
                        keys.insert(format!("tail:{ptail}"));
                    }
                    cur = parent;
                }
                if !pkg_root.is_empty() {
                    insert_stem_variants(&mut keys, &format!("{pkg_root}/{slash_rest}"));
                    if let Some((parent, _)) = slash_rest.rsplit_once('/') {
                        insert_stem_variants(&mut keys, &format!("{pkg_root}/{parent}"));
                    }
                }
                if let Some(tail) = slash_rest.rsplit('/').next()
                    && !tail.is_empty()
                {
                    keys.insert(format!("tail:{tail}"));
                }
            }
        }
        LangFamily::Rust => {
            let normalized = spec.replace("::", "/");
            let mut insert_rust = |p: &str| {
                insert_stem_variants(&mut keys, p);
                if let Some((parent, _)) = p.rsplit_once('/') {
                    insert_stem_variants(&mut keys, parent);
                    if let Some(ptail) = parent.rsplit('/').next()
                        && !ptail.is_empty()
                    {
                        keys.insert(format!("tail:{ptail}"));
                    }
                }
            };
            if let Some(rest) = normalized.strip_prefix("crate/") {
                let root = if pkg_root.is_empty() {
                    "src".to_owned()
                } else {
                    format!("{pkg_root}/src")
                };
                insert_rust(&format!("{root}/{rest}"));
                insert_rust(rest);
            } else if let Some(rest) = normalized.strip_prefix("super/") {
                let parent = importer_dir.rsplit_once('/').map_or("", |(d, _)| d);
                let joined = if parent.is_empty() {
                    rest.to_owned()
                } else {
                    format!("{parent}/{rest}")
                };
                insert_rust(&joined);
            } else if let Some(rest) = normalized.strip_prefix("self/") {
                let joined = if importer_dir.is_empty() {
                    rest.to_owned()
                } else {
                    format!("{importer_dir}/{rest}")
                };
                insert_rust(&joined);
            } else {
                insert_rust(&normalized);
            }
            if let Some(tail) = normalized.rsplit('/').next()
                && !tail.is_empty()
                && tail != "*"
            {
                keys.insert(format!("tail:{tail}"));
            }
        }
        LangFamily::Go => {
            let clean = spec.trim_matches('/');
            if !clean.is_empty() {
                keys.insert(clean.to_owned());
                // Also record every suffix path segment (`github.com/org/repo/pkg/sub` -> `pkg/sub`, `sub`)
                let parts: Vec<&str> = clean.split('/').collect();
                for i in 1..parts.len() {
                    keys.insert(parts[i..].join("/"));
                }
            }
        }
        LangFamily::Jvm => {
            let slash = spec.trim_end_matches(".*").replace('.', "/");
            insert_stem_variants(&mut keys, &slash);
            if let Some((parent, _)) = slash.rsplit_once('/') {
                insert_stem_variants(&mut keys, parent);
            }
            if let Some(tail) = slash.rsplit('/').next()
                && !tail.is_empty()
            {
                keys.insert(format!("tail:{tail}"));
            }
        }
        _ => {
            let clean = spec.replace("::", "/").replace('.', "/");
            if !clean.is_empty() {
                insert_stem_variants(&mut keys, &clean);
                if let Some(tail) = clean.rsplit('/').next()
                    && !tail.is_empty()
                {
                    keys.insert(format!("tail:{}", strip_ext(tail)));
                }
            }
        }
    }

    keys.into_iter().collect()
}

/// Canonical stem keys that adding, modifying, or deleting `rel_path` can satisfy or shadow.
#[must_use]
pub fn satisfied_module_keys_for_path(
    family: LangFamily,
    rel_path: &str,
    pkg_root: &str,
) -> Vec<String> {
    let mut keys = BTreeSet::new();
    let rel = rel_path.trim_start_matches('/');
    if rel.is_empty() {
        return Vec::new();
    }
    insert_stem_variants(&mut keys, rel);

    // Strip package root and common source roots (`src/`, `lib/`, `app/`, `packages/<p>/src/`)
    let stripped_pkg = if !pkg_root.is_empty() {
        rel.strip_prefix(&format!("{pkg_root}/")).unwrap_or(rel)
    } else {
        rel
    };
    insert_stem_variants(&mut keys, stripped_pkg);
    for src_prefix in ["src/", "lib/", "app/"] {
        if let Some(rest) = stripped_pkg.strip_prefix(src_prefix) {
            insert_stem_variants(&mut keys, rest);
        }
        if let Some(rest) = rel.strip_prefix(src_prefix) {
            insert_stem_variants(&mut keys, rest);
        }
    }

    // For Go, files satisfy their parent directory package key (and all suffixes of that dir).
    if family == LangFamily::Go {
        let dir = rel.rsplit_once('/').map_or("", |(d, _)| d);
        if !dir.is_empty() {
            keys.insert(dir.to_owned());
            let parts: Vec<&str> = dir.split('/').collect();
            for i in 1..parts.len() {
                keys.insert(parts[i..].join("/"));
            }
        }
    }

    // For Java/Kotlin/C#, files satisfy both their package dir and class stem tail.
    let stem = strip_ext(rel);
    if let Some(tail) = stem.rsplit('/').next()
        && !tail.is_empty()
    {
        if matches!(tail, "index" | "__init__" | "mod" | "lib") {
            if let Some((parent, _)) = stem.rsplit_once('/') {
                insert_stem_variants(&mut keys, parent);
                let parts: Vec<&str> = parent.split('/').collect();
                for i in 1..parts.len() {
                    insert_stem_variants(&mut keys, &parts[i..].join("/"));
                }
                if let Some(ptail) = parent.rsplit('/').next()
                    && !ptail.is_empty()
                {
                    keys.insert(format!("tail:{ptail}"));
                }
            }
        } else {
            keys.insert(format!("tail:{tail}"));
        }
    }

    keys.into_iter().collect()
}

fn insert_stem_variants(out: &mut BTreeSet<String>, path: &str) {
    let p = path.trim_matches('/');
    if p.is_empty() {
        return;
    }
    let stem = strip_ext(p);
    if stem.is_empty() {
        return;
    }
    out.insert(stem.to_owned());
    for suffix in ["/index", "/__init__", "/mod", "/lib"] {
        if let Some(dir) = stem.strip_suffix(suffix)
            && !dir.is_empty()
        {
            out.insert(dir.to_owned());
        }
    }
}

fn strip_ext(path: &str) -> &str {
    for ext in [
        ".d.ts", ".d.mts", ".d.cts", ".tsx", ".ts", ".mts", ".cts", ".jsx", ".js", ".mjs", ".cjs",
        ".py", ".pyi", ".rs", ".go", ".java", ".kt", ".kts", ".cs", ".rb", ".php", ".swift", ".c",
        ".cc", ".cpp", ".h", ".hpp", ".vue", ".svelte", ".astro", ".tla", ".spock", ".lean", ".sh",
        ".bash", ".zsh",
    ] {
        if let Some(stripped) = path.strip_suffix(ext) {
            return stripped;
        }
    }
    path
}

fn normalize_posix_join_local(base_dir: &str, rel: &str) -> Option<String> {
    let mut parts: Vec<&str> = if base_dir.is_empty() {
        Vec::new()
    } else {
        base_dir.split('/').filter(|s| !s.is_empty()).collect()
    };
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

/// Interior-mutable per-file read-dependency recorder threaded through Pass 1–5.
pub(crate) struct ReadDepRecorder<'a> {
    target_files: Option<&'a HashSet<FileId>>,
    deps: RefCell<HashMap<FileId, HashSet<i64>>>,
}

impl<'a> ReadDepRecorder<'a> {
    #[must_use]
    pub(crate) fn new(target_files: Option<&'a HashSet<FileId>>) -> Self {
        Self {
            target_files,
            deps: RefCell::new(HashMap::new()),
        }
    }

    #[inline]
    pub(crate) fn tracks(&self, fid: FileId) -> bool {
        self.target_files.is_none_or(|t| t.contains(&fid))
    }

    #[inline]
    pub(crate) fn record(&self, fid: FileId, dep: ReadDep<'_>) {
        if !self.tracks(fid) {
            return;
        }
        let h = dep.hash_i64();
        self.deps.borrow_mut().entry(fid).or_default().insert(h);
    }

    pub(crate) fn record_module_spec(
        &self,
        fid: FileId,
        family: LangFamily,
        importer_rel_path: &str,
        raw_specifier: &str,
        pkg_root: &str,
    ) {
        if !self.tracks(fid) {
            return;
        }
        let keys = probed_module_keys(family, importer_rel_path, raw_specifier, pkg_root);
        let mut map = self.deps.borrow_mut();
        let entry = map.entry(fid).or_default();
        for k in keys {
            entry.insert(
                ReadDep::ModuleSpec {
                    family,
                    stem_key: &k,
                }
                .hash_i64(),
            );
        }
    }

    pub(crate) fn record_ancestor_conftest(&self, fid: FileId, rel_path: &str) {
        if !self.tracks(fid) {
            return;
        }
        let mut map = self.deps.borrow_mut();
        let entry = map.entry(fid).or_default();
        let mut dir = rel_path.rsplit_once('/').map_or("", |(d, _)| d);
        loop {
            let cand = if dir.is_empty() {
                "conftest.py".to_owned()
            } else {
                format!("{dir}/conftest.py")
            };
            entry.insert(ReadDep::AncestorConfig { rel_path: &cand }.hash_i64());
            if dir.is_empty() {
                break;
            }
            dir = dir.rsplit_once('/').map_or("", |(d, _)| d);
        }
    }

    /// Consume recorder into deterministically sorted `FileId -> Vec<i64>` lists.
    #[must_use]
    pub(crate) fn into_sorted_map(self) -> HashMap<FileId, Vec<i64>> {
        self.deps
            .into_inner()
            .into_iter()
            .map(|(fid, set)| {
                let mut v: Vec<i64> = set.into_iter().collect();
                v.sort_unstable();
                (fid, v)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn intersects(a: &[String], b: &[String]) -> bool {
        let sb: HashSet<&str> = b.iter().map(String::as_str).collect();
        a.iter().any(|x| sb.contains(x.as_str()))
    }

    proptest! {
        #[test]
        fn prop_relative_js_and_barrel_probes_always_intersect_target_path(
            dir in "[a-z]{1,6}",
            stem in "[a-z]{1,8}",
            ext in prop_oneof![Just(".ts"), Just(".tsx"), Just(".js"), Just(".mjs")],
            is_barrel in any::<bool>(),
        ) {
            let importer = format!("{dir}/caller.ts");
            let target = if is_barrel {
                format!("{dir}/{stem}/index{ext}")
            } else {
                format!("{dir}/{stem}{ext}")
            };
            let probed = probed_module_keys(LangFamily::JsTs, &importer, &format!("./{stem}"), "");
            let satisfied = satisfied_module_keys_for_path(LangFamily::JsTs, &target, "");
            prop_assert!(intersects(&probed, &satisfied), "probed={probed:?} satisfied={satisfied:?}");
        }

        #[test]
        fn prop_python_relative_and_dotted_probes_always_intersect_target_path(
            pkg in "[a-z]{1,6}",
            mod_name in "[a-z]{1,8}",
            is_init in any::<bool>(),
        ) {
            let importer = format!("{pkg}/app.py");
            let target = if is_init {
                format!("{pkg}/{mod_name}/__init__.py")
            } else {
                format!("{pkg}/{mod_name}.py")
            };
            let rel_probed = probed_module_keys(LangFamily::Python, &importer, &format!(".{mod_name}"), "");
            let abs_probed = probed_module_keys(LangFamily::Python, &importer, &format!("{pkg}.{mod_name}"), "");
            let satisfied = satisfied_module_keys_for_path(LangFamily::Python, &target, "");
            prop_assert!(intersects(&rel_probed, &satisfied), "rel={rel_probed:?} sat={satisfied:?}");
            prop_assert!(intersects(&abs_probed, &satisfied), "abs={abs_probed:?} sat={satisfied:?}");
        }
    }

    #[test]
    fn language_families_isolate_cross_language_contract_handlers() {
        let js = ReadDep::ContractHandlerSymbol {
            family: LangFamily::JsTs,
            symbol_name: "gamma",
        }
        .hash_i64();
        let py = ReadDep::ContractHandlerSymbol {
            family: LangFamily::Python,
            symbol_name: "gamma",
        }
        .hash_i64();
        assert_ne!(js, py);
    }
}
