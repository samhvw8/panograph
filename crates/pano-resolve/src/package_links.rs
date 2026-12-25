//! Which workspace packages can a package link?
//!
//! Rust code can only name items of the crates in its `Cargo.toml`, and a JavaScript package only
//! those of its `package.json`. A name match in any other package is a coincidence, so the
//! resolver drops it.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::Path;

use pano_core::PackageId;
use pano_workspace::DiscoveredPackage;

use crate::passes::{is_js_ts_family, normalize_posix_join, parent_posix_dir};
use crate::language_to_u8;

/// Packages that one package reaches, directly or through its dependencies.
#[derive(Debug, Default)]
struct Reach {
    prod: BTreeSet<PackageId>,
    /// Also through the development dependencies of the package itself.
    test: BTreeSet<PackageId>,
}

#[derive(Debug, Default)]
struct Direct {
    prod: BTreeSet<PackageId>,
    dev: BTreeSet<PackageId>,
}

/// The dependency graph of the workspace. A package without an entry has no manifest that says
/// what it can link.
#[derive(Debug, Default)]
pub(crate) struct PackageLinks {
    cargo: BTreeMap<PackageId, Reach>,
    npm: BTreeMap<PackageId, Reach>,
    /// Rust crate names that a package takes from outside the workspace.
    external_crates: HashMap<PackageId, HashSet<String>>,
    /// npm packages from outside the workspace. Installs are hoisted, so one set serves all.
    external_npm: BTreeSet<String>,
}

impl PackageLinks {
    pub(crate) fn load(repo_root: &Path, packages: &[DiscoveredPackage]) -> Self {
        let mut out = Self::default();
        out.load_cargo(repo_root, packages);
        out.load_npm(repo_root, packages);
        out
    }

    /// Can code of `from`, written in `lang_code`, use an item of `to`?
    pub(crate) fn can_link(&self, from: PackageId, to: PackageId, lang_code: u8, is_test: bool) -> bool {
        if from == to {
            return true;
        }
        let graph = if lang_code == language_to_u8("rust") {
            &self.cargo
        } else if is_js_ts_family(lang_code) {
            &self.npm
        } else {
            return true;
        };
        graph.get(&from).is_none_or(|r| if is_test { &r.test } else { &r.prod }.contains(&to))
    }

    /// `true` when `crate_name` is a dependency of `pkg` that lives outside the workspace.
    pub(crate) fn is_external_crate(&self, pkg: PackageId, crate_name: &str) -> bool {
        matches!(crate_name, "std" | "core" | "alloc" | "proc_macro")
            || self.external_crates.get(&pkg).is_some_and(|names| names.contains(crate_name))
    }

    /// `true` when the npm package or Node module `name` lives outside the workspace.
    pub(crate) fn is_external_npm(&self, name: &str) -> bool {
        name.starts_with("node:")
            || self.external_npm.contains(name)
            || matches!(
                name,
                "assert" | "async_hooks" | "buffer" | "child_process" | "cluster" | "console"
                    | "crypto" | "dgram" | "dns" | "events" | "fs" | "http" | "http2" | "https"
                    | "module" | "net" | "os" | "path" | "perf_hooks" | "process" | "querystring"
                    | "readline" | "stream" | "string_decoder" | "timers" | "tls" | "tty" | "url"
                    | "util" | "v8" | "vm" | "worker_threads" | "zlib"
            )
    }

    /// Changes when a manifest edit changes what some package can link.
    pub(crate) fn fingerprint(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        for (tag, graph) in [("cargo", &self.cargo), ("npm", &self.npm)] {
            hasher.update(tag.as_bytes());
            for (pkg, reach) in graph {
                hasher.update(format!("{pkg:?}{:?}{:?}\n", reach.prod, reach.test).as_bytes());
            }
        }
        let externals: BTreeMap<_, BTreeSet<_>> = self
            .external_crates
            .iter()
            .map(|(pkg, names)| (*pkg, names.iter().collect()))
            .collect();
        hasher.update(format!("{externals:?}{:?}", self.external_npm).as_bytes());
        hasher.finalize().to_hex().to_string()
    }

    fn load_cargo(&mut self, repo_root: &Path, packages: &[DiscoveredPackage]) {
        let mut manifests: HashMap<String, Option<toml::Value>> = HashMap::new();
        let mut read = |dir: &str| -> Option<toml::Value> {
            manifests
                .entry(dir.to_owned())
                .or_insert_with(|| {
                    let raw = fs::read_to_string(repo_root.join(dir).join("Cargo.toml")).ok()?;
                    toml::from_str(&raw).ok()
                })
                .clone()
        };
        let mut crates: Vec<(&DiscoveredPackage, toml::Value)> = Vec::new();
        let mut by_name: HashMap<String, PackageId> = HashMap::new();
        for pkg in packages {
            if let Some(manifest) = read(&pkg.root_path)
                && let Some(name) = manifest.get("package").and_then(|p| p.get("name")?.as_str())
            {
                by_name.insert(name.to_owned(), pkg.id);
                crates.push((pkg, manifest));
            }
        }
        let by_root: HashMap<&str, PackageId> =
            crates.iter().map(|(p, _)| (p.root_path.as_str(), p.id)).collect();
        let mut direct: BTreeMap<PackageId, Direct> = BTreeMap::new();
        for (pkg, manifest) in &crates {
            let mut shared = None;
            let mut dir = pkg.root_path.as_str();
            loop {
                if let Some(table) = read(dir)
                    .and_then(|m| m.get("workspace")?.get("dependencies")?.as_table().cloned())
                {
                    shared = Some((dir.to_owned(), table));
                    break;
                }
                if dir.is_empty() {
                    break;
                }
                dir = parent_posix_dir(dir);
            }
            let entry = direct.entry(pkg.id).or_default();
            let externals = self.external_crates.entry(pkg.id).or_default();
            for (section, is_dev) in cargo_dependency_sections(manifest) {
                for (key, spec) in section {
                    let inherited = spec.get("workspace").and_then(toml::Value::as_bool) == Some(true);
                    let (base, spec) = match (&shared, inherited) {
                        (Some((dir, table)), true) => (dir.as_str(), table.get(key).unwrap_or(spec)),
                        _ => (pkg.root_path.as_str(), spec),
                    };
                    let name = spec.get("package").and_then(toml::Value::as_str).unwrap_or(key);
                    let target = spec
                        .get("path")
                        .and_then(toml::Value::as_str)
                        .and_then(|p| normalize_posix_join(base, p))
                        .and_then(|root| by_root.get(root.trim_end_matches('/')).copied())
                        .or_else(|| by_name.get(name).copied());
                    match target {
                        Some(id) if is_dev => entry.dev.insert(id),
                        Some(id) => entry.prod.insert(id),
                        None => externals.insert(key.replace('-', "_")),
                    };
                }
            }
        }
        self.cargo = close(&direct);
    }

    fn load_npm(&mut self, repo_root: &Path, packages: &[DiscoveredPackage]) {
        let mut found: Vec<(PackageId, serde_json::Value)> = Vec::new();
        let mut manifests: Vec<serde_json::Value> = Vec::new();
        let mut by_name: HashMap<String, PackageId> = HashMap::new();
        for pkg in packages {
            let dir = repo_root.join(&pkg.root_path);
            let Some(manifest) = fs::read_to_string(dir.join("package.json"))
                .ok()
                .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
            else {
                continue;
            };
            if let Some(name) = manifest.get("name").and_then(|n| n.as_str()) {
                by_name.insert(name.to_owned(), pkg.id);
            }
            manifests.push(manifest.clone());
            // Installing a workspace links every member into the root's `node_modules`.
            let is_workspace_root =
                manifest.get("workspaces").is_some() || dir.join("pnpm-workspace.yaml").exists();
            if !is_workspace_root {
                found.push((pkg.id, manifest));
            }
        }
        let sections = ["dependencies", "peerDependencies", "optionalDependencies", "devDependencies"];
        for manifest in &manifests {
            for deps in sections.iter().filter_map(|k| manifest.get(k)?.as_object()) {
                self.external_npm.extend(deps.keys().filter(|n| !by_name.contains_key(*n)).cloned());
            }
        }
        let mut direct: BTreeMap<PackageId, Direct> = BTreeMap::new();
        for (id, manifest) in &found {
            let named = |keys: &[&str]| -> BTreeSet<PackageId> {
                keys.iter()
                    .filter_map(|k| manifest.get(k)?.as_object())
                    .flat_map(|deps| deps.keys())
                    .filter_map(|name| by_name.get(name).copied())
                    .collect()
            };
            direct.insert(
                *id,
                Direct {
                    prod: named(&sections[..3]),
                    dev: named(&sections[3..]),
                },
            );
        }
        self.npm = close(&direct);
    }
}

/// Every dependency table of a manifest, with `true` for development dependencies.
fn cargo_dependency_sections(manifest: &toml::Value) -> Vec<(&toml::map::Map<String, toml::Value>, bool)> {
    let mut holders = vec![manifest];
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        holders.extend(targets.values());
    }
    let mut out = Vec::new();
    for holder in holders {
        for (key, is_dev) in
            [("dependencies", false), ("build-dependencies", false), ("dev-dependencies", true)]
        {
            if let Some(table) = holder.get(key).and_then(toml::Value::as_table) {
                out.push((table, is_dev));
            }
        }
    }
    out
}

/// Close the direct dependencies: a value can come from any crate below a dependency. The
/// development dependencies of a dependency are not built.
fn close(direct: &BTreeMap<PackageId, Direct>) -> BTreeMap<PackageId, Reach> {
    let follow = |start: Vec<PackageId>| -> BTreeSet<PackageId> {
        let mut seen: BTreeSet<PackageId> = start.iter().copied().collect();
        let mut queue: VecDeque<PackageId> = start.into();
        while let Some(pkg) = queue.pop_front() {
            for &next in direct.get(&pkg).into_iter().flat_map(|d| &d.prod) {
                if seen.insert(next) {
                    queue.push_back(next);
                }
            }
        }
        seen
    };
    direct
        .iter()
        .map(|(&pkg, d)| {
            let prod = follow(d.prod.iter().copied().collect());
            let test = follow(d.prod.iter().chain(&d.dev).copied().collect());
            (pkg, Reach { prod, test })
        })
        .collect()
}
