//! 18-bucket honest `dead_code` analyzer and standalone `unreachable_files` (`orphans:`)
//! reachability check (`pano-query::hygiene`).
//!
//! Never silently over-claims: every unreferenced symbol that is NOT claimed dead is
//! explicitly accounted for in one of the 18 [`ExclusionBucket`] categories.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Read as _;
use std::path::Path;

use pano_contracts::ContractRole;
use pano_core::{EdgeFlags, EdgeKind, FileId, NodeId, NodeKind, PackageId};
use pano_resolve::rust_source::{RustFileFacts, is_in_module_of, scan_rust_files};
use pano_storage::cg_format::NODE_FLAG_SYNTHETIC;
use serde::{Deserialize, Serialize};

use crate::engine::{NodeDetail, QueryEngine, file_looks_like_entrypoint, path_looks_like_generated};
use crate::parallel;
use crate::selector::{DeadMode, OrphanMode};

/// The 18 explicit non-claim exclusion buckets for honest dead-code accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExclusionBucket {
    /// 1. Test files and test symbols (`NODE_FLAG_TEST`, `#[test]`, `*.spec.*`, `*_test.*`).
    Tests,
    /// 2. Exported / public API symbols (excluded in `dead:private` mode).
    ExportedPublicApi,
    /// 3. Entrypoints (`main`, `NODE_FLAG_ENTRYPOINT`, CLI/server entry binaries).
    EntrypointsAndMain,
    /// 4. Routes and contract producers (HTTP/gRPC/WS/queue handlers).
    RoutesAndHandlers,
    /// 5. Framework lifecycle hooks and decorated/attributed components.
    FrameworkHooksAndDecorators,
    /// 6. Interface/trait implementations and method overrides.
    OverridesAndTraitImpls,
    /// 7. Constructors, destructors, and RAII drop/dispose hooks.
    ConstructorsAndDestructors,
    /// 8. SQL migrations and persistent schema definitions.
    MigrationsAndSchemas,
    /// 9. Generated, vendored, and minified artifacts.
    GeneratedAndVendored,
    /// 10. Targets of dynamic, reflection, DI, or synthesized cross-tier edges.
    DynamicAndReflection,
    /// 11. Symbols evidenced as executed by passive runtime/test traces (`observed_edges`).
    RuntimeObserved,
    /// 12. Pure type declarations (interfaces, traits, protocols, enums, structs, type aliases).
    TypeDefinitionsAndInterfaces,
    /// 13. Structural containers (files, modules, namespaces, imports, exports, parameters).
    ContainersAndModules,
    /// 14. Fields, properties, and constants (commonly serialized/hydrated dynamically).
    FieldsAndProperties,
    /// 15. Synthetic compiler/extractor-generated nodes (`NODE_FLAG_SYNTHETIC`).
    SyntheticNodes,
    /// 16. FFI, `extern "C"`, `#[no_mangle]`, JNI, N-API, and WASM-bindgen exports.
    FfiAndExternBindings,
    /// 17. Build scripts and project configuration files (`build.rs`, `*.config.*`, `setup.py`).
    ConfigAndBuildScripts,
    /// 18. Macros and metaprogramming definitions (`macro_rules!`, proc macros).
    MacroAndMetaprogramming,
}

impl ExclusionBucket {
    /// All 18 non-claim exclusion buckets in canonical order.
    pub const ALL: [Self; 18] = [
        Self::Tests,
        Self::ExportedPublicApi,
        Self::EntrypointsAndMain,
        Self::RoutesAndHandlers,
        Self::FrameworkHooksAndDecorators,
        Self::OverridesAndTraitImpls,
        Self::ConstructorsAndDestructors,
        Self::MigrationsAndSchemas,
        Self::GeneratedAndVendored,
        Self::DynamicAndReflection,
        Self::RuntimeObserved,
        Self::TypeDefinitionsAndInterfaces,
        Self::ContainersAndModules,
        Self::FieldsAndProperties,
        Self::SyntheticNodes,
        Self::FfiAndExternBindings,
        Self::ConfigAndBuildScripts,
        Self::MacroAndMetaprogramming,
    ];

    /// Total count of distinct non-claim exclusion buckets (`18`).
    pub const COUNT: usize = Self::ALL.len();

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tests => "tests",
            Self::ExportedPublicApi => "exported_public_api",
            Self::EntrypointsAndMain => "entrypoints_and_main",
            Self::RoutesAndHandlers => "routes_and_handlers",
            Self::FrameworkHooksAndDecorators => "framework_hooks_and_decorators",
            Self::OverridesAndTraitImpls => "overrides_and_trait_impls",
            Self::ConstructorsAndDestructors => "constructors_and_destructors",
            Self::MigrationsAndSchemas => "migrations_and_schemas",
            Self::GeneratedAndVendored => "generated_and_vendored",
            Self::DynamicAndReflection => "dynamic_and_reflection",
            Self::RuntimeObserved => "runtime_observed",
            Self::TypeDefinitionsAndInterfaces => "type_definitions_and_interfaces",
            Self::ContainersAndModules => "containers_and_modules",
            Self::FieldsAndProperties => "fields_and_properties",
            Self::SyntheticNodes => "synthetic_nodes",
            Self::FfiAndExternBindings => "ffi_and_extern_bindings",
            Self::ConfigAndBuildScripts => "config_and_build_scripts",
            Self::MacroAndMetaprogramming => "macro_and_metaprogramming",
        }
    }
}

/// Candidate unreferenced symbol reported by [`analyze_dead_code`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadSymbol {
    pub nid: NodeId,
    pub name: String,
    pub qualified_name: String,
    pub kind: NodeKind,
    pub file_path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub is_exported: bool,
}

/// Honest dead-code report with full 18-bucket exclusion accounting.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeadCodeReport {
    pub mode: DeadMode,
    pub dead_symbols: Vec<DeadSymbol>,
    pub total_symbols_inspected: usize,
    pub referenced_count: usize,
    /// Count for every one of the 18 non-claim exclusion buckets (all 18 keys present).
    pub exclusions: BTreeMap<ExclusionBucket, usize>,
    pub exclusion_total: usize,
}

/// Standalone unreachable source file reported by [`find_unreachable_files`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanFile {
    pub file_id: FileId,
    pub path: String,
    pub pkg_name: String,
    pub language: String,
    pub node_count: u32,
}

/// Standalone unreachable-file (`orphans:`) reachability report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnreachableFilesReport {
    pub mode: OrphanMode,
    pub orphans: Vec<OrphanFile>,
    pub total_files_inspected: usize,
    pub root_files_count: usize,
    pub reachable_files_count: usize,
    pub excluded_test_files: usize,
    pub excluded_generated_files: usize,
}

/// Run the 18-bucket honest dead-code analysis across all live symbols.
#[must_use]
pub fn analyze_dead_code(engine: &QueryEngine, mode: DeadMode) -> DeadCodeReport {
    let mut exclusions: BTreeMap<ExclusionBucket, usize> = BTreeMap::new();
    for bucket in ExclusionBucket::ALL {
        exclusions.insert(bucket, 0);
    }

    // Precompute contract-bound node & file sets for Buckets 4 & 8.
    let mut contract_producer_nids: HashSet<NodeId> = HashSet::new();
    let mut migration_schema_fids: HashSet<FileId> = HashSet::new();
    for c in engine.persisted_contracts() {
        match c.role {
            ContractRole::Producer => {
                if let Some(n) = c.nid {
                    contract_producer_nids.insert(n);
                }
            }
            ContractRole::Migration | ContractRole::Schema => {
                migration_schema_fids.insert(c.file_id);
            }
            ContractRole::Consumer => {}
        }
    }

    // Precompute runtime-observed nodes for Bucket 11.
    let mut observed_nids: HashSet<NodeId> = HashSet::new();
    for obs in engine.observed_edges_all() {
        observed_nids.insert(obs.src_nid);
        observed_nids.insert(obs.dst_nid);
    }

    let rust = RustSources::of(engine);
    let origins = FileOrigins::of(engine);
    let all_nids = engine.all_live_node_ids();
    let mut decorators = engine.decorators_by_node();
    let mut dead_symbols = Vec::new();
    // Rust symbols without an edge. Their names are looked up in the sources at the end.
    let mut rust_candidates: Vec<NodeDetail> = Vec::new();
    let mut referenced_count = 0usize;
    let mut exclusion_total = 0usize;

    for nid in &all_nids {
        let Some(mut detail) = engine.node_facts(*nid) else {
            continue;
        };

        // 1. Containers & structural nodes (Bucket 13)
        if matches!(
            detail.kind,
            NodeKind::File
                | NodeKind::Module
                | NodeKind::Namespace
                | NodeKind::Import
                | NodeKind::Export
                | NodeKind::Parameter
        ) {
            *exclusions.get_mut(&ExclusionBucket::ContainersAndModules).unwrap() += 1;
            exclusion_total += 1;
            continue;
        }

        // 2. Synthetic nodes (Bucket 15)
        if (detail.flags & NODE_FLAG_SYNTHETIC) != 0 {
            *exclusions.get_mut(&ExclusionBucket::SyntheticNodes).unwrap() += 1;
            exclusion_total += 1;
            continue;
        }

        // 3. Generated/vendored (Bucket 9)
        if detail.is_generated || origins.generated.contains(&detail.file_id) {
            *exclusions.get_mut(&ExclusionBucket::GeneratedAndVendored).unwrap() += 1;
            exclusion_total += 1;
            continue;
        }

        // C and C++ that a build script compiles into a Rust crate (Bucket 16)
        if origins.native.contains(&detail.file_id) {
            *exclusions.get_mut(&ExclusionBucket::FfiAndExternBindings).unwrap() += 1;
            exclusion_total += 1;
            continue;
        }

        detail.decorators = decorators.remove(nid);

        // 4. Tests (Bucket 1)
        if detail.is_test || name_looks_like_test_symbol(&detail.name, detail.decorators.as_deref()) {
            *exclusions.get_mut(&ExclusionBucket::Tests).unwrap() += 1;
            exclusion_total += 1;
            continue;
        }

        // 5. Config & build scripts (Bucket 17)
        if file_is_config_or_build(&detail.file_path) {
            *exclusions.get_mut(&ExclusionBucket::ConfigAndBuildScripts).unwrap() += 1;
            exclusion_total += 1;
            continue;
        }

        // 6. Migrations & schemas (Bucket 8)
        if migration_schema_fids.contains(&detail.file_id) || file_is_migration(&detail.file_path) {
            *exclusions.get_mut(&ExclusionBucket::MigrationsAndSchemas).unwrap() += 1;
            exclusion_total += 1;
            continue;
        }

        // Check incoming references (excluding structural `Contains` and self-recursion).
        let rev = engine.reverse_neighbors(*nid);
        let mut has_static_ref = false;
        let mut has_dynamic_ref = false;
        let mut has_observed_ref = observed_nids.contains(nid);

        for e in &rev {
            if e.kind == EdgeKind::Contains || e.peer == *nid {
                continue;
            }
            if e.flags.contains(EdgeFlags::OBSERVED) {
                has_observed_ref = true;
            } else if e.flags.contains(EdgeFlags::DYNAMIC)
                || e.flags.contains(EdgeFlags::SYNTHESIZED)
                || e.flags.contains(EdgeFlags::CROSS_TIER)
            {
                has_dynamic_ref = true;
            } else {
                has_static_ref = true;
            }
        }

        if has_static_ref || rust.uses(&detail) {
            referenced_count += 1;
            continue;
        }
        // Most symbols are referenced. Only the others need their texts from the database.
        engine.load_texts(&mut detail);

        // 7. Runtime observed (Bucket 11)
        if has_observed_ref {
            *exclusions.get_mut(&ExclusionBucket::RuntimeObserved).unwrap() += 1;
            exclusion_total += 1;
            continue;
        }

        // 8. Dynamic/reflection/synthesized (Bucket 10)
        if has_dynamic_ref {
            *exclusions.get_mut(&ExclusionBucket::DynamicAndReflection).unwrap() += 1;
            exclusion_total += 1;
            continue;
        }

        // 9. Routes & contract handlers (Bucket 4)
        if detail.kind == NodeKind::Route || contract_producer_nids.contains(nid) {
            *exclusions.get_mut(&ExclusionBucket::RoutesAndHandlers).unwrap() += 1;
            exclusion_total += 1;
            continue;
        }

        // 10. Entrypoints & main (Bucket 3)
        if detail.is_entrypoint
            || matches!(detail.name.as_str(), "main" | "init" | "bootstrap" | "run_cli")
        {
            *exclusions.get_mut(&ExclusionBucket::EntrypointsAndMain).unwrap() += 1;
            exclusion_total += 1;
            continue;
        }

        // Server objects that a framework runner loads by name (Buckets 3 & 4)
        if let Some(bucket) = framework_object_bucket(engine, &detail) {
            *exclusions.get_mut(&bucket).unwrap() += 1;
            exclusion_total += 1;
            continue;
        }

        // 11. FFI & extern bindings (Bucket 16)
        if is_ffi_or_extern(
            &detail.name,
            detail.signature.as_deref(),
            detail.decorators.as_deref(),
        ) {
            *exclusions.get_mut(&ExclusionBucket::FfiAndExternBindings).unwrap() += 1;
            exclusion_total += 1;
            continue;
        }

        // 12. Macros & metaprogramming (Bucket 18)
        if is_macro_or_meta(
            &detail.name,
            detail.signature.as_deref(),
            detail.decorators.as_deref(),
        ) {
            *exclusions.get_mut(&ExclusionBucket::MacroAndMetaprogramming).unwrap() += 1;
            exclusion_total += 1;
            continue;
        }

        // 13. Framework hooks & decorators (Bucket 5)
        if is_framework_hook_or_decorated(
            &detail.name,
            detail.kind,
            detail.decorators.as_deref(),
        ) {
            *exclusions.get_mut(&ExclusionBucket::FrameworkHooksAndDecorators).unwrap() += 1;
            exclusion_total += 1;
            continue;
        }

        // 14. Constructors & destructors (Bucket 7)
        if is_constructor_or_destructor(&detail.name, &detail.qualified_name) {
            *exclusions.get_mut(&ExclusionBucket::ConstructorsAndDestructors).unwrap() += 1;
            exclusion_total += 1;
            continue;
        }

        // 15. Overrides & trait/interface impls (Bucket 6)
        let fwd = engine.forward_neighbors(*nid);
        let has_override_or_impl = fwd.iter().any(|e| {
            matches!(
                e.kind,
                EdgeKind::Overrides | EdgeKind::Implements | EdgeKind::Extends
            )
        });
        if has_override_or_impl
            || rust.is_trait_fn(&detail)
            || is_standard_trait_or_protocol_method(&detail.name)
        {
            *exclusions.get_mut(&ExclusionBucket::OverridesAndTraitImpls).unwrap() += 1;
            exclusion_total += 1;
            continue;
        }

        // 16. Pure type definitions & interfaces (Bucket 12)
        if matches!(
            detail.kind,
            NodeKind::Interface
                | NodeKind::Trait
                | NodeKind::Protocol
                | NodeKind::TypeAlias
                | NodeKind::Enum
                | NodeKind::EnumMember
                | NodeKind::Struct
                | NodeKind::Union
        ) {
            *exclusions
                .get_mut(&ExclusionBucket::TypeDefinitionsAndInterfaces)
                .unwrap() += 1;
            exclusion_total += 1;
            continue;
        }

        // 17. Fields, properties & constants (Bucket 14). `const _` has no name to refer to.
        if matches!(
            detail.kind,
            NodeKind::Field | NodeKind::Property | NodeKind::Constant
        ) || detail.name == "_"
        {
            *exclusions.get_mut(&ExclusionBucket::FieldsAndProperties).unwrap() += 1;
            exclusion_total += 1;
            continue;
        }

        if rust.files.contains_key(&detail.file_path) {
            rust_candidates.push(detail);
            continue;
        }

        // 18. Exported / public API (Bucket 2) — excluded in `dead:private` mode.
        if detail.is_exported && mode == DeadMode::Private {
            *exclusions.get_mut(&ExclusionBucket::ExportedPublicApi).unwrap() += 1;
            exclusion_total += 1;
            continue;
        }
        // In `dead:exported` mode, skip non-exported symbols.
        if !detail.is_exported && mode == DeadMode::Exported {
            continue;
        }

        dead_symbols.push(dead_symbol(detail));
    }

    // Rust: `pub(crate)` is not public API, and the resolver drops many calls to short names.
    let wanted: HashSet<&str> = rust_candidates.iter().map(|d| d.name.as_str()).collect();
    let code = RustCode::scan(engine, &wanted);
    for mut detail in rust_candidates.iter().cloned() {
        let visibility = code.visibility(&detail);
        detail.is_exported = visibility == Visibility::Public;
        if code.declares_extern_fn(&detail) {
            *exclusions.get_mut(&ExclusionBucket::FfiAndExternBindings).unwrap() += 1;
            exclusion_total += 1;
        } else if detail.is_exported && mode == DeadMode::Private {
            *exclusions.get_mut(&ExclusionBucket::ExportedPublicApi).unwrap() += 1;
            exclusion_total += 1;
        } else if code.uses(&detail, visibility) {
            referenced_count += 1;
        } else if detail.is_exported || mode != DeadMode::Exported {
            dead_symbols.push(dead_symbol(detail));
        }
    }

    dead_symbols.sort_by(|a, b| {
        a.file_path
            .cmp(&b.file_path)
            .then_with(|| a.start_line.cmp(&b.start_line))
    });

    DeadCodeReport {
        mode,
        dead_symbols,
        total_symbols_inspected: all_nids.len(),
        referenced_count,
        exclusions,
        exclusion_total,
    }
}

fn dead_symbol(detail: NodeDetail) -> DeadSymbol {
    DeadSymbol {
        nid: detail.nid,
        name: detail.name,
        qualified_name: detail.qualified_name,
        kind: detail.kind,
        file_path: detail.file_path,
        start_line: detail.start_line,
        end_line: detail.end_line,
        is_exported: detail.is_exported,
    }
}

/// Find standalone unreachable source files (`orphans:`) not reachable from any
/// entrypoint, route, package root export, contract producer/schema, test, or config manifest.
#[must_use]
pub fn find_unreachable_files(engine: &QueryEngine, mode: OrphanMode) -> UnreachableFilesReport {
    let files = engine.all_files();
    let origins = FileOrigins::of(engine);
    let mut adj: HashMap<FileId, HashSet<FileId>> = HashMap::new();
    let mut roots: HashSet<FileId> = HashSet::new();

    // Seed roots from file paths (entrypoints, config/build scripts, migrations, tests).
    let mut excluded_test_files = 0usize;
    let mut excluded_generated_files = 0usize;

    for fe in &files {
        adj.entry(fe.file_id).or_default();
        if origins.generated.contains(&fe.file_id) {
            excluded_generated_files += 1;
            continue;
        }
        if fe.is_test {
            if mode == OrphanMode::Src {
                excluded_test_files += 1;
                roots.insert(fe.file_id);
            }
            continue;
        }
        if file_looks_like_entrypoint(&fe.path)
            || file_is_config_or_build(&fe.path)
            || file_is_migration(&fe.path)
            || origins.native.contains(&fe.file_id)
        {
            roots.insert(fe.file_id);
        }
    }

    // Seed roots from package manifests & contract producers/schemas/migrations.
    let mut contract_group_files: HashMap<(u8, String), Vec<FileId>> = HashMap::new();
    for c in engine.persisted_contracts() {
        if matches!(
            c.role,
            ContractRole::Producer | ContractRole::Schema | ContractRole::Migration
        ) {
            roots.insert(c.file_id);
        }
        contract_group_files
            .entry((c.contract_type as u8, c.key.clone()))
            .or_default()
            .push(c.file_id);
    }
    // Connect files participating in the same contract bidirectionally for reachability.
    for fids in contract_group_files.values() {
        for &a in fids {
            for &b in fids {
                if a != b {
                    adj.entry(a).or_default().insert(b);
                }
            }
        }
    }

    // Seed roots from entrypoint/route/main nodes and build cross-file dependency edges.
    for nid in engine.all_live_node_ids() {
        let Some(rec) = engine.get_node(nid) else {
            continue;
        };
        if rec.kind == NodeKind::Route
            || (rec.kind == NodeKind::Function && rec.name == "main")
            || (rec.flags & pano_storage::cg_format::NODE_FLAG_ENTRYPOINT) != 0
        {
            roots.insert(rec.file_id);
        }
        for e in engine.forward_neighbors(nid) {
            if e.kind == EdgeKind::Contains {
                continue;
            }
            if let Some(dst) = engine.get_node(e.peer) {
                if dst.file_id != rec.file_id {
                    adj.entry(rec.file_id).or_default().insert(dst.file_id);
                }
            }
        }
    }

    // Rust `mod name;` declarations make a file part of the crate, used by name or not.
    let by_path: HashMap<&str, FileId> =
        files.iter().map(|f| (f.path.as_str(), f.file_id)).collect();
    for (path, facts) in &RustSources::of(engine).files {
        let Some(&from) = by_path.get(path.as_str()) else {
            continue;
        };
        for candidates in &facts.modules {
            if let Some(&to) = candidates.iter().find_map(|c| by_path.get(c.as_str())) {
                adj.entry(from).or_default().insert(to);
            }
        }
    }

    // Seed roots from `package.json` (`main`, `module`, `source`, `bin`, `exports`) and
    // `index.html` `<script src="...">` entrypoints.
    seed_manifest_and_html_entrypoints(engine, &by_path, &mut roots);

    // BFS from all root files.
    let mut reachable: HashSet<FileId> = roots.clone();
    let mut queue: VecDeque<FileId> = roots.iter().copied().collect();
    while let Some(curr) = queue.pop_front() {
        if let Some(neighbors) = adj.get(&curr) {
            for &next in neighbors {
                if reachable.insert(next) {
                    queue.push_back(next);
                }
            }
        }
    }

    let mut orphans = Vec::new();
    for fe in &files {
        if origins.generated.contains(&fe.file_id) {
            continue;
        }
        if fe.is_test && mode == OrphanMode::Src {
            continue;
        }
        if !reachable.contains(&fe.file_id) {
            let pkg_name = engine
                .get_package(fe.pkg_id)
                .map(|p| p.name.clone())
                .unwrap_or_default();
            orphans.push(OrphanFile {
                file_id: fe.file_id,
                path: fe.path.clone(),
                pkg_name,
                language: fe.language_name.clone(),
                node_count: fe.node_count,
            });
        }
    }
    orphans.sort_by(|a, b| a.path.cmp(&b.path));

    UnreachableFilesReport {
        mode,
        orphans,
        total_files_inspected: files.len(),
        root_files_count: roots.len(),
        reachable_files_count: reachable.len(),
        excluded_test_files,
        excluded_generated_files,
    }
}

/// Seed orphan-reachability roots from `package.json` (`main`, `module`, `source`, `bin`,
/// `exports`) and `index.html` `<script ... src="...">` tags.
fn seed_manifest_and_html_entrypoints(
    engine: &QueryEngine,
    by_path: &HashMap<&str, FileId>,
    roots: &mut HashSet<FileId>,
) {
    let resolve_rel = |base_dir: &str, raw: &str| -> Option<FileId> {
        let cleaned = raw
            .trim()
            .split(['?', '#'])
            .next()
            .unwrap_or("")
            .trim_start_matches("./")
            .trim_start_matches('/');
        if cleaned.is_empty()
            || cleaned.starts_with("http://")
            || cleaned.starts_with("https://")
            || cleaned.contains("..")
        {
            return None;
        }
        let joined = if base_dir.is_empty() {
            cleaned.to_owned()
        } else {
            format!("{base_dir}/{cleaned}")
        };
        if let Some(&fid) = by_path.get(joined.as_str()) {
            return Some(fid);
        }
        for ext in [".ts", ".tsx", ".js", ".jsx", ".mts", ".mjs", "/index.ts", "/index.tsx", "/index.js"] {
            let cand = format!("{joined}{ext}");
            if let Some(&fid) = by_path.get(cand.as_str()) {
                return Some(fid);
            }
        }
        // Dist-to-src heuristic for compiled JS entrypoints (`dist/main.js` -> `src/main.ts`).
        if let Some(stem) = joined
            .strip_prefix("dist/")
            .or_else(|| joined.strip_prefix("build/"))
            .and_then(|s| s.strip_suffix(".js").or_else(|| s.strip_suffix(".mjs")).or_else(|| s.strip_suffix(".cjs")))
        {
            for ext in [".ts", ".tsx", ".js", ".jsx"] {
                let cand = format!("src/{stem}{ext}");
                if let Some(&fid) = by_path.get(cand.as_str()) {
                    return Some(fid);
                }
            }
        }
        None
    };

    fn collect_json_strings(val: &serde_json::Value, out: &mut Vec<String>) {
        match val {
            serde_json::Value::String(s) => out.push(s.clone()),
            serde_json::Value::Array(arr) => {
                for item in arr {
                    collect_json_strings(item, out);
                }
            }
            serde_json::Value::Object(map) => {
                for v in map.values() {
                    collect_json_strings(v, out);
                }
            }
            _ => {}
        }
    }

    // 1. Collect candidate directories (repo root + discovered package roots).
    let mut dirs: Vec<String> = vec![String::new()];
    for pkg in engine.all_packages() {
        let root = pkg.root_path.trim_matches('/').to_owned();
        if !dirs.contains(&root) {
            dirs.push(root);
        }
    }
    for dir in &dirs {
        let pkg_path = if dir.is_empty() {
            engine.repo_root().join("package.json")
        } else {
            engine.repo_root().join(dir).join("package.json")
        };
        if let Ok(raw) = std::fs::read_to_string(&pkg_path)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        {
            let mut entries = Vec::new();
            for key in ["main", "module", "source", "browser", "bin", "exports"] {
                if let Some(v) = val.get(key) {
                    collect_json_strings(v, &mut entries);
                }
            }
            for entry in entries {
                if let Some(fid) = resolve_rel(dir, &entry) {
                    roots.insert(fid);
                }
            }
            // Also seed local scripts invoked from `package.json` `scripts` (e.g.
            // `"build": "node scripts/go.js"`, `"gen": "tsx tools/t.ts"`).
            if let Some(scripts) = val.get("scripts").and_then(serde_json::Value::as_object) {
                for cmd_val in scripts.values() {
                    if let Some(cmd) = cmd_val.as_str() {
                        for raw_tok in cmd.split(|c: char| {
                            c.is_whitespace() || matches!(c, ';' | '&' | '|' | '"' | '\'' | '(' | ')')
                        }) {
                            let tok = raw_tok.trim();
                            if tok.is_empty() || tok.starts_with('-') {
                                continue;
                            }
                            let looks_like_script = tok.contains('/')
                                || tok.ends_with(".js")
                                || tok.ends_with(".mjs")
                                || tok.ends_with(".cjs")
                                || tok.ends_with(".ts")
                                || tok.ends_with(".tsx")
                                || tok.ends_with(".mts")
                                || tok.ends_with(".cts")
                                || tok.ends_with(".py")
                                || tok.ends_with(".sh");
                            if looks_like_script
                                && let Some(fid) = resolve_rel(dir, tok)
                            {
                                roots.insert(fid);
                            }
                        }
                    }
                }
            }
        }
        for html_name in ["index.html", "public/index.html"] {
            let html_path = if dir.is_empty() {
                engine.repo_root().join(html_name)
            } else {
                engine.repo_root().join(dir).join(html_name)
            };
            if let Ok(raw) = std::fs::read_to_string(&html_path) {
                let mut rest = raw.as_str();
                while let Some(pos) = rest.find("<script") {
                    rest = &rest[pos + 7..];
                    let end = rest.find('>').unwrap_or(rest.len());
                    let tag = &rest[..end];
                    for attr in ["src=\"", "src='"] {
                        if let Some(spos) = tag.find(attr) {
                            let after = &tag[spos + attr.len()..];
                            let q = attr.as_bytes()[attr.len() - 1] as char;
                            if let Some(qend) = after.find(q) {
                                let src_val = &after[..qend];
                                if let Some(fid) = resolve_rel(dir, src_val) {
                                    roots.insert(fid);
                                }
                            }
                        }
                    }
                    rest = &rest[end..];
                }
            }
        }
    }

    // Also seed runnable Python CLI scripts with `if __name__ == "__main__":`.
    for fe in engine.all_files() {
        if fe.language_name != "python" || roots.contains(&fe.file_id) {
            continue;
        }
        let abs = engine.repo_root().join(&fe.path);
        if let Ok(raw) = std::fs::read_to_string(&abs)
            && raw.contains("__name__")
            && (raw.contains("\"__main__\"") || raw.contains("'__main__'"))
        {
            roots.insert(fe.file_id);
        }
    }
}

/// Uses of Rust code that leave no edge in the graph, read from the indexed Rust files.
struct RustSources {
    files: BTreeMap<String, RustFileFacts>,
}

impl RustSources {
    fn of(engine: &QueryEngine) -> Self {
        let paths: Vec<&str> = engine
            .all_files()
            .into_iter()
            .map(|f| f.path.as_str())
            .filter(|p| p.ends_with(".rs"))
            .collect();
        Self { files: scan_rust_files(engine.repo_root(), &paths) }
    }

    /// `true` when a `self` call or a serde attribute names the function `detail`.
    fn uses(&self, detail: &NodeDetail) -> bool {
        matches!(detail.kind, NodeKind::Function | NodeKind::Method)
            && self.files.contains_key(&detail.file_path)
            && (self.is_called_on_self(detail) || self.is_serde_hook(detail))
    }

    /// `self.name(..)` or `Self::name` in an `impl` of the same type, in the module of the type.
    fn is_called_on_self(&self, detail: &NodeDetail) -> bool {
        let Some((owner, _)) = detail.qualified_name.rsplit_once("::") else {
            return false;
        };
        let owner = owner.rsplit("::").next().unwrap_or(owner);
        let call = (owner.to_owned(), detail.name.clone());
        self.files.iter().any(|(path, facts)| {
            facts.self_calls.contains(&call) && is_in_module_of(path, &detail.file_path)
        })
    }

    fn is_serde_hook(&self, detail: &NodeDetail) -> bool {
        self.files.iter().any(|(path, facts)| {
            facts
                .serde_fns
                .iter()
                .any(|hook| hook_names(hook, path, facts, detail))
        })
    }

    /// A function that a trait asks for: the trait decides who calls it.
    fn is_trait_fn(&self, detail: &NodeDetail) -> bool {
        self.files.get(&detail.file_path).is_some_and(|facts| {
            facts
                .trait_fns
                .range((detail.name.clone(), detail.start_line)..=(detail.name.clone(), detail.end_line))
                .next()
                .is_some()
        })
    }
}

/// `true` when the serde path `hook` in the file `path` can mean the function `detail`.
fn hook_names(hook: &str, path: &str, facts: &RustFileFacts, detail: &NodeDetail) -> bool {
    let (scope, name) = hook.rsplit_once("::").unwrap_or(("", hook));
    if name != detail.name {
        return false;
    }
    if path == detail.file_path {
        return true;
    }
    match scope.rsplit("::").next().unwrap_or(scope) {
        // Imported with `use`, unless the file has its own function of that name.
        "" | "self" | "Self" => !facts.fns.contains(name),
        "crate" | "super" => true,
        owner => {
            detail.qualified_name.rsplit("::").nth(1) == Some(owner)
                || detail.file_path.ends_with(&format!("/{owner}.rs"))
                || detail.file_path.ends_with(&format!("/{owner}/mod.rs"))
        }
    }
}

// ============================================================================
// Generated, vendored and natively compiled files
// ============================================================================

/// Files that no hand-written source has to refer to.
struct FileOrigins {
    /// Written by a tool, or a vendored tree-sitter grammar.
    generated: HashSet<FileId>,
    /// C and C++ that a build script compiles, or that defines a function of an `extern` block.
    native: HashSet<FileId>,
}

/// Bytes at the start of a file that can hold a "generated" marker.
const HEADER_BYTES: usize = 2048;
/// Lines at the start of a file that can hold a "generated" marker.
const HEADER_LINES: usize = 12;

impl FileOrigins {
    fn of(engine: &QueryEngine) -> Self {
        let files = engine.all_files();
        let root = engine.repo_root();
        let generated: HashSet<FileId> = parallel::filter_map(&files, |f| {
            (f.is_generated
                || path_looks_like_generated(&f.path)
                || path_is_generated_or_grammar(&f.path)
                || header_says_generated(&root.join(&f.path)))
            .then_some(f.file_id)
        })
        .into_iter()
        .collect();

        let c_files: Vec<(&str, FileId)> = files
            .iter()
            .filter(|f| is_c_family(&f.path) && !generated.contains(&f.file_id))
            .map(|f| (f.path.as_str(), f.file_id))
            .collect();
        let mut native = HashSet::new();
        if c_files.is_empty() {
            return Self { generated, native };
        }
        for script in files.iter().filter(|f| f.path.rsplit('/').next() == Some("build.rs")) {
            let Ok(source) = fs::read_to_string(root.join(&script.path)) else {
                continue;
            };
            let sources = compiled_paths(&script.path, &source);
            native.extend(
                c_files
                    .iter()
                    .filter(|(path, _)| sources.iter().any(|s| names_file_or_dir(s, path)))
                    .map(|&(_, fid)| fid),
            );
        }
        let code = RustCode::scan(engine, &HashSet::new());
        for name in code.files.values().flat_map(|f| &f.extern_fns) {
            native.extend(
                engine
                    .lookup_symbol_nodes(name)
                    .into_iter()
                    .filter_map(|nid| engine.get_node(nid))
                    .filter(|n| n.name == *name && c_files.iter().any(|&(_, f)| f == n.file_id))
                    .map(|n| n.file_id),
            );
        }
        Self { generated, native }
    }
}

fn is_c_family(path: &str) -> bool {
    path.rsplit_once('.').is_some_and(|(_, ext)| {
        matches!(ext, "c" | "cc" | "cpp" | "cxx" | "h" | "hh" | "hpp" | "hxx" | "inc")
    })
}

/// Output of a code generator by name, or a vendored tree-sitter grammar.
fn path_is_generated_or_grammar(path: &str) -> bool {
    let (dir, base) = path.rsplit_once('/').unwrap_or(("", path));
    let stem = base.split_once('.').map_or(base, |(stem, _)| stem);
    if stem.ends_with("_generated") || base.contains(".generated.") {
        return true;
    }
    if base.ends_with(".h") && dir.rsplit('/').next() == Some("tree_sitter") {
        return true;
    }
    matches!(stem, "parser" | "scanner")
        && is_c_family(base)
        && dir.split('/').any(|part| part == "grammars" || part.starts_with("tree-sitter-"))
}

/// A comment at the top of the file says that a tool wrote it.
fn header_says_generated(path: &Path) -> bool {
    let mut head = Vec::with_capacity(HEADER_BYTES);
    let Ok(file) = fs::File::open(path) else {
        return false;
    };
    if file.take(HEADER_BYTES as u64).read_to_end(&mut head).is_err() {
        return false;
    }
    text_header_says_generated(&String::from_utf8_lossy(&head))
}

fn text_header_says_generated(text: &str) -> bool {
    text.lines().take(HEADER_LINES).any(|line| {
        let line = line.trim_start();
        ["//", "/*", "*", "#", "--", ";", "<!--", "%"].iter().any(|c| line.starts_with(c))
            && (line.contains("@generated")
                || line.contains("DO NOT EDIT")
                || line.to_ascii_lowercase().contains("generated by tree-sitter"))
    })
}

/// Repo paths that the string literals of a `build.rs` with a C compiler name. A `{..}` in a
/// `format!` literal stays in the path.
fn compiled_paths(script: &str, source: &str) -> Vec<String> {
    let toks = lex_rust(source);
    if !toks.iter().any(|t| t.kind == RKind::Ident && matches!(t.text, "cc" | "cmake" | "bindgen")) {
        return Vec::new();
    }
    let dir = script.rsplit_once('/').map_or("", |(dir, _)| dir);
    toks.iter()
        .filter(|t| t.kind == RKind::Str)
        .filter_map(|t| {
            let text = t.text.trim_end_matches('/');
            let text = text.rsplit_once("rerun-if-changed=").map_or(text, |(_, path)| path);
            if text.is_empty() || text.starts_with('/') || text.contains(char::is_whitespace) {
                return None;
            }
            let mut parts: Vec<&str> = dir.split('/').filter(|p| !p.is_empty()).collect();
            let depth = parts.len();
            for part in text.split('/') {
                match part {
                    "" | "." => {}
                    ".." => {
                        parts.pop()?;
                    }
                    _ => parts.push(part),
                }
            }
            // The directory of the script itself names no C source.
            (parts.len() > depth || text.starts_with("..")).then(|| parts.join("/"))
        })
        .collect()
}

/// `named` is `path` or a directory above it. A segment with `{..}` stands for any segment.
fn names_file_or_dir(named: &str, path: &str) -> bool {
    let mut have = path.split('/');
    !named.is_empty()
        && named
            .split('/')
            .all(|want| have.next().is_some_and(|part| part == want || want.contains('{')))
}

/// `app = FastAPI()` and the like: the server or task runner loads the object by its name, so
/// no code has to refer to it.
fn framework_object_bucket(engine: &QueryEngine, detail: &NodeDetail) -> Option<ExclusionBucket> {
    if !matches!(detail.kind, NodeKind::Variable | NodeKind::Constant) {
        return None;
    }
    let ext = detail.file_path.rsplit_once('.').map_or("", |(_, ext)| ext);
    let python = matches!(ext, "py" | "pyi");
    if !python && !matches!(ext, "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts") {
        return None;
    }
    if python && detail.name == "urlpatterns" {
        return Some(ExclusionBucket::RoutesAndHandlers);
    }
    let lines = engine.read_source_lines(&detail.file_path, detail.start_line, detail.start_line)?;
    let line = &lines.first()?.1;
    // An indented Python name is a local variable.
    if python && line.starts_with(char::is_whitespace) {
        return None;
    }
    match assigned_call(line, &detail.name)? {
        "APIRouter" | "Blueprint" | "Router" => Some(ExclusionBucket::RoutesAndHandlers),
        "FastAPI" | "Flask" | "Starlette" | "Quart" | "Sanic" | "Litestar" | "Celery" | "Typer"
        | "get_wsgi_application" | "get_asgi_application" | "express" | "Hono" | "OpenAPIHono"
        | "Fastify" | "fastify" | "Koa" | "Elysia" => Some(ExclusionBucket::EntrypointsAndMain),
        _ => None,
    }
}

/// The last name of the callee in `name = a.b.Callee(..)`.
fn assigned_call<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let at = line.find(name)?;
    let (target, value) = line[at + name.len()..].split_once('=')?;
    if value.starts_with('=') || !(target.trim().is_empty() || target.trim_start().starts_with(':')) {
        return None;
    }
    let value = value.trim_start();
    let value = value.strip_prefix("await ").unwrap_or(value);
    let value = value.strip_prefix("new ").unwrap_or(value).trim_start();
    let end = value.find(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '.')))?;
    let rest = &value[end..];
    // `new Hono<Env>()`
    (rest.starts_with('(') || rest.starts_with('<')).then(|| {
        let callee = &value[..end];
        callee.rsplit('.').next().unwrap_or(callee)
    })
}

// ============================================================================
// Names in Rust sources
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RKind {
    Ident,
    /// A string literal; the text is its content.
    Str,
    /// Punctuation, with `::`, `..` and `=>` as one token.
    Punct,
    /// Numbers, characters, byte strings and lifetimes.
    Other,
}

#[derive(Debug, Clone, Copy)]
struct RTok<'a> {
    kind: RKind,
    text: &'a str,
    line: u32,
}

/// Split Rust source into tokens, without comments.
fn lex_rust(src: &str) -> Vec<RTok<'_>> {
    let b = src.as_bytes();
    let at = |i: usize| b.get(i).copied().unwrap_or(0);
    let is_ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c >= 0x80;
    let mut out = Vec::with_capacity(b.len() / 5);
    let mut line = 1u32;
    let mut i = 0usize;
    while i < b.len() {
        let start = i;
        let start_line = line;
        let c = b[i];
        let kind;
        let mut text = (0, 0);
        if c.is_ascii_whitespace() {
            line += u32::from(c == b'\n');
            i += 1;
            continue;
        } else if c == b'/' && at(i + 1) == b'/' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        } else if c == b'/' && at(i + 1) == b'*' {
            let mut depth = 0usize;
            while i < b.len() {
                match (b[i], at(i + 1)) {
                    (b'/', b'*') => {
                        depth += 1;
                        i += 1;
                    }
                    (b'*', b'/') => {
                        depth -= 1;
                        i += 1;
                    }
                    (b'\n', _) => line += 1,
                    _ => {}
                }
                i += 1;
                if depth == 0 {
                    break;
                }
            }
            continue;
        } else if c == b'"' {
            i = quoted_end(b, i + 1);
            kind = RKind::Str;
            text = (start + 1, i.saturating_sub(1).max(start + 1));
        } else if c == b'\'' {
            let after = src[i + 1..].chars().next().map_or(0, char::len_utf8);
            kind = RKind::Other;
            if at(i + 1) == b'\\' {
                i += 3;
                while i < b.len() && b[i] != b'\'' && b[i] != b'\n' {
                    i += 1;
                }
                i += 1;
            } else if at(i + 1 + after) == b'\'' {
                i += after + 2;
            } else {
                i += 1;
                while is_ident(at(i)) {
                    i += 1;
                }
            }
        } else if c.is_ascii_digit() {
            while is_ident(at(i)) || (at(i) == b'.' && at(i + 1).is_ascii_digit()) {
                i += 1;
            }
            kind = RKind::Other;
        } else if is_ident(c) {
            while is_ident(at(i)) {
                i += 1;
            }
            let prefix = &src[start..i];
            let hashes = b[i..].iter().take_while(|&&h| h == b'#').count();
            if matches!(prefix, "r" | "br" | "cr") && at(i + hashes) == b'"' {
                let open = i + hashes + 1;
                let close = format!("\"{}", "#".repeat(hashes));
                let end = src[open..].find(&close).map_or(b.len(), |n| open + n);
                i = (end + close.len()).min(b.len());
                kind = if prefix == "r" { RKind::Str } else { RKind::Other };
                text = (open, end);
            } else if matches!(prefix, "b" | "c") && at(i) == b'"' {
                i = quoted_end(b, i + 1);
                kind = RKind::Other;
            } else if prefix == "b" && at(i) == b'\'' {
                i += if at(i + 1) == b'\\' { 3 } else { 2 };
                while i < b.len() && b[i] != b'\'' && b[i] != b'\n' {
                    i += 1;
                }
                i += 1;
                kind = RKind::Other;
            } else if prefix == "r" && hashes == 1 && is_ident(at(i + 1)) {
                i += 1;
                text.0 = i;
                while is_ident(at(i)) {
                    i += 1;
                }
                text.1 = i;
                kind = RKind::Ident;
            } else {
                kind = RKind::Ident;
            }
        } else {
            i += match (c, at(i + 1)) {
                (b':', b':') | (b'.', b'.') | (b'=', b'>') => 2,
                _ => 1,
            };
            kind = RKind::Punct;
        }
        i = i.min(b.len());
        while !src.is_char_boundary(i) {
            i += 1;
        }
        line += b[start..i].iter().filter(|&&n| n == b'\n').count() as u32;
        let (from, to) = if text == (0, 0) { (start, i) } else { text };
        out.push(RTok { kind, text: src.get(from..to).unwrap_or(""), line: start_line });
    }
    out
}

/// Offset after the closing quote of a string whose content starts at `i`.
fn quoted_end(b: &[u8], mut i: usize) -> usize {
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'"' => return i + 1,
            _ => i += 1,
        }
    }
    b.len()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Visibility {
    /// `pub`
    Public,
    /// `pub(crate)`, `pub(super)`, `pub(in ..)`
    Crate,
    Private,
}

/// How a name stands in the code.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Place {
    /// `name(..)`
    Call,
    /// `name` as a value, also in a format string. The number is the function around it.
    Value(usize),
    /// `owner::name`, also in a `use`. No owner for `Type::<T>::name`.
    Path(Option<String>),
    /// `x.name(..)` where `x` is not `self`
    Method,
}

#[derive(Debug, Default)]
struct RustFileCode {
    uses: HashMap<String, Vec<(u32, Place)>>,
    /// Line, visibility and "inside a function body" of each definition.
    defs: HashMap<String, Vec<(u32, Visibility, bool)>>,
    /// Local variables, with the function around them.
    locals: HashSet<(String, usize)>,
    /// First and last module name of each `use path::*`.
    globs: Vec<(String, String)>,
    /// Names from `use path as name`.
    aliases: HashSet<String>,
    /// Functions declared in `extern` blocks.
    extern_fns: BTreeSet<String>,
    pkg: Option<PackageId>,
}

/// Every place where Rust code names one of the wanted symbols.
struct RustCode {
    files: BTreeMap<String, RustFileCode>,
}

impl RustCode {
    fn scan(engine: &QueryEngine, wanted: &HashSet<&str>) -> Self {
        let root = engine.repo_root();
        let mut rust_files = engine.all_files();
        rust_files.retain(|f| f.path.ends_with(".rs"));
        let files = parallel::filter_map(&rust_files, |entry| {
            let source = fs::read_to_string(root.join(&entry.path)).ok()?;
            // Without a name to look for, only `extern` blocks matter.
            if wanted.is_empty() && !source.contains("extern") {
                return None;
            }
            let mut code = scan_rust_code(&source, wanted);
            code.pkg = Some(entry.pkg_id);
            Some((entry.path.clone(), code))
        });
        Self { files: files.into_iter().collect() }
    }

    fn definition(&self, detail: &NodeDetail) -> Option<(Visibility, bool)> {
        self.files
            .get(&detail.file_path)?
            .defs
            .get(&detail.name)?
            .iter()
            .find(|(line, ..)| (detail.start_line..=detail.end_line).contains(line))
            .map(|&(_, visibility, nested)| (visibility, nested))
    }

    /// `detail` only declares a function that native code defines.
    fn declares_extern_fn(&self, detail: &NodeDetail) -> bool {
        self.files.get(&detail.file_path).is_some_and(|f| f.extern_fns.contains(&detail.name))
    }

    fn visibility(&self, detail: &NodeDetail) -> Visibility {
        self.definition(detail).map_or(
            if detail.is_exported { Visibility::Public } else { Visibility::Private },
            |(visibility, _)| visibility,
        )
    }

    /// `true` when code outside `detail` names it, in a file that can see it.
    fn uses(&self, detail: &NodeDetail, visibility: Visibility) -> bool {
        let home = self.files.get(&detail.file_path);
        let nested = self.definition(detail).is_some_and(|(_, nested)| nested);
        self.files.iter().any(|(path, code)| {
            let is_home = *path == detail.file_path;
            let visible = is_home
                || match visibility {
                    Visibility::Public => true,
                    Visibility::Crate => home.is_some_and(|h| h.pkg == code.pkg),
                    Visibility::Private => is_in_module_of(path, &detail.file_path),
                };
            visible
                && code.uses.get(&detail.name).is_some_and(|uses| {
                    uses.iter().any(|(line, place)| {
                        !(is_home && (detail.start_line..=detail.end_line).contains(line))
                            && code.can_mean(place, path, detail, visibility, nested)
                    })
                })
        })
    }
}

impl RustFileCode {
    /// `true` when `place` in this file (at `path`) can mean `detail`.
    fn can_mean(
        &self,
        place: &Place,
        path: &str,
        detail: &NodeDetail,
        visibility: Visibility,
        nested: bool,
    ) -> bool {
        let is_home = path == detail.file_path;
        // The index calls a function inside a method a method too; its calls have no receiver.
        let method = detail.kind == NodeKind::Method && !nested;
        match place {
            Place::Method => method,
            Place::Path(owner) => {
                !nested && owner.as_deref().is_none_or(|o| self.owner_fits(o, path, detail, method))
            }
            Place::Call | Place::Value(_) if method => false,
            Place::Value(scope)
                if detail.kind != NodeKind::Variable
                    && self.locals.contains(&(detail.name.clone(), *scope)) =>
            {
                false
            }
            Place::Call | Place::Value(_) => {
                is_home
                    || (!nested
                        && !self.defs.contains_key(&detail.name)
                        && self.globs.iter().any(|(root, last)| {
                            visibility == Visibility::Public
                                || matches!(root.as_str(), "crate" | "super" | "self")
                                || self.owner_fits(last, path, detail, false)
                        }))
            }
        }
    }

    /// `true` when `owner::name` in the file `path` can mean `detail`.
    fn owner_fits(&self, owner: &str, path: &str, detail: &NodeDetail, method: bool) -> bool {
        let home = detail.file_path.as_str();
        if self.aliases.contains(owner) || detail.qualified_name.rsplit("::").nth(1) == Some(owner) {
            return true;
        }
        if method {
            return false;
        }
        let (dir, base) = home.rsplit_once('/').unwrap_or(("", home));
        match owner {
            "self" | "Self" => path == home,
            "super" => is_in_module_of(path, home),
            "crate" => path == home || matches!(base, "lib.rs" | "main.rs"),
            _ => {
                base.strip_suffix(".rs") == Some(owner)
                    || (base == "mod.rs" && dir.rsplit('/').next() == Some(owner))
                    // `some_crate::name`: the crate is named after its directory.
                    || (base == "lib.rs"
                        && dir
                            .strip_suffix("/src")
                            .and_then(|d| d.rsplit('/').next())
                            .is_some_and(|d| d.replace('-', "_") == owner))
            }
        }
    }
}

/// What a `{` opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Block {
    Fn,
    Item,
    Extern,
    Other,
}

struct Frame {
    block: Block,
    /// Arguments of a macro.
    in_macro: bool,
    /// In an attribute: `Some(true)` where an expression can stand.
    attribute: Option<bool>,
    /// The bracket starts with a string: `error("{}", f(x))`.
    after_literal: bool,
}

fn scan_rust_code(source: &str, wanted: &HashSet<&str>) -> RustFileCode {
    let toks = lex_rust(source);
    let punct = |i: usize, text: &str| {
        toks.get(i).is_some_and(|t| t.kind == RKind::Punct && t.text == text)
    };
    let ident = |i: usize| toks.get(i).filter(|t| t.kind == RKind::Ident).map(|t| t.text);
    let before = |i: usize, n: usize| i.checked_sub(n);
    let mut out = RustFileCode::default();
    let mut stack: Vec<Frame> = Vec::new();
    // The block that the next `{` opens.
    let mut pending: Option<Block> = None;
    // Token of the outermost function that the scan is in, or last left.
    let mut scope = 0usize;
    let mut i = 0usize;
    while i < toks.len() {
        let tok = toks[i];
        match (tok.kind, tok.text) {
            (RKind::Punct, open @ ("(" | "[" | "{")) => {
                let block = if open == "{" { pending.take().unwrap_or(Block::Other) } else { Block::Other };
                let bang = before(i, 1).is_some_and(|p| {
                    punct(p, "!") || (ident(p).is_some() && before(p, 1).is_some_and(|q| punct(q, "!")))
                });
                let starts_attribute = open == "["
                    && before(i, 1).is_some_and(|p| {
                        punct(p, "#")
                            || (punct(p, "!") && before(p, 1).is_some_and(|q| punct(q, "#")))
                    });
                let attribute = if starts_attribute {
                    Some(false)
                } else {
                    stack.last().and_then(|f| f.attribute)
                };
                stack.push(Frame {
                    block,
                    in_macro: bang && !starts_attribute,
                    attribute,
                    after_literal: false,
                });
            }
            (RKind::Punct, ")" | "]" | "}") => {
                stack.pop();
            }
            (RKind::Punct, ";") => pending = None,
            (RKind::Punct, "=") => {
                if let Some(Frame { attribute: Some(value), .. }) = stack.last_mut() {
                    *value = true;
                }
            }
            (RKind::Punct, ",") => {
                if let Some(Frame { attribute: Some(value), after_literal, .. }) = stack.last_mut() {
                    *value = *after_literal;
                }
            }
            (RKind::Str, text) => {
                let opens = before(i, 1).is_some_and(|p| punct(p, "("));
                if let Some(frame) = stack.last_mut() {
                    frame.after_literal |= opens;
                    if frame.in_macro || frame.attribute.is_some() {
                        for name in format_captures(text).filter(|n| wanted.contains(n)) {
                            out.uses
                                .entry(name.to_owned())
                                .or_default()
                                .push((tok.line, Place::Value(scope)));
                        }
                    }
                }
            }
            (RKind::Ident, "use")
                if before(i, 1).is_none_or(|p| {
                    ident(p) == Some("pub") || matches!(toks[p].text, ";" | "{" | "}" | "]" | ")")
                }) =>
            {
                i = use_tree(&toks, i + 1, None, None, wanted, &mut out);
                continue;
            }
            (RKind::Ident, "impl" | "trait" | "mod") if pending.is_none() => {
                pending = Some(Block::Item);
            }
            (RKind::Ident, "extern") => {
                let body = i + 1 + usize::from(toks.get(i + 1).is_some_and(|t| t.kind == RKind::Str));
                if punct(body, "{") {
                    pending = Some(Block::Extern);
                }
            }
            (RKind::Ident, "fn") if ident(i + 1).is_some() => {
                pending = Some(Block::Fn);
                if !stack.iter().any(|f| f.block == Block::Fn) {
                    scope = i;
                }
                if stack.last().is_some_and(|f| f.block == Block::Extern) {
                    out.extern_fns.extend(ident(i + 1).map(str::to_owned));
                }
            }
            (RKind::Ident, name) if wanted.contains(name) => {
                let prev = before(i, 1);
                let turbofish = punct(i + 1, "::") && punct(i + 2, "<");
                let called = punct(i + 1, "(") || turbofish;
                let defines = prev.and_then(ident).is_some_and(|p| {
                    matches!(p, "fn" | "const" | "static" | "struct" | "enum" | "mod" | "type" | "trait" | "union")
                        || (p == "mut"
                            && before(i, 2).and_then(ident) == Some("static"))
                }) && !(prev.and_then(ident) == Some("const")
                    && before(i, 2).is_some_and(|p| punct(p, "*")));
                let place = if defines {
                    let nested = stack
                        .iter()
                        .rev()
                        .find(|f| f.block != Block::Other)
                        .is_some_and(|f| f.block == Block::Fn);
                    let visibility = visibility_before(&toks, i);
                    out.defs.entry(name.to_owned()).or_default().push((tok.line, visibility, nested));
                    None
                } else if prev.is_some_and(|p| punct(p, "::")) {
                    // `owner::name::more` names a module or a type.
                    (turbofish || !punct(i + 1, "::"))
                        .then(|| Place::Path(before(i, 2).and_then(ident).map(str::to_owned)))
                } else if prev.is_some_and(|p| punct(p, ".")) {
                    let on_self = before(i, 2).and_then(ident) == Some("self")
                        && !before(i, 3).is_some_and(|p| punct(p, "."));
                    (called && !on_self).then_some(Place::Method)
                } else if (punct(i + 1, "::") && !turbofish)
                    || (punct(i + 1, "!") && !punct(i + 2, "="))
                    || stack.last().is_some_and(|f| f.attribute == Some(false))
                {
                    // A module, a macro, or the key of an attribute.
                    None
                } else if called {
                    Some(Place::Call)
                } else {
                    // A constant in a pattern is compared, so that is a use as well.
                    if punct(i + 1, ":") || is_pattern_name(&toks, i) {
                        out.locals.insert((name.to_owned(), scope));
                    }
                    Some(Place::Value(scope))
                };
                if let Some(place) = place {
                    out.uses.entry(name.to_owned()).or_default().push((tok.line, place));
                }
            }
            _ => {}
        }
        i += 1;
    }
    out
}

/// Read one tree of a `use` from token `i` and return the token after it.
fn use_tree(
    toks: &[RTok<'_>],
    mut i: usize,
    root: Option<&str>,
    mut owner: Option<String>,
    wanted: &HashSet<&str>,
    out: &mut RustFileCode,
) -> usize {
    let mut root = root.map(str::to_owned);
    while let Some(tok) = toks.get(i) {
        match (tok.kind, tok.text) {
            (RKind::Punct, "::") => i += 1,
            (RKind::Punct, "*") => {
                if let (Some(root), Some(owner)) = (root, owner) {
                    out.globs.push((root, owner));
                }
                return i + 1;
            }
            (RKind::Punct, "{") => {
                i += 1;
                while toks.get(i).is_some_and(|t| !matches!(t.text, "}" | ";")) {
                    let next = use_tree(toks, i, root.as_deref(), owner.clone(), wanted, out);
                    // Step over the `,` and over anything that is not a `use` tree.
                    i = if toks.get(next).is_some_and(|t| t.text == ",") { next + 1 } else { next.max(i + 1) };
                }
                return if toks.get(i).is_some_and(|t| t.text == "}") { i + 1 } else { i };
            }
            (RKind::Ident, name) if toks.get(i + 1).is_some_and(|t| t.text == "::") => {
                root.get_or_insert_with(|| name.to_owned());
                owner = Some(name.to_owned());
                i += 2;
            }
            (RKind::Ident, name) => {
                if wanted.contains(name) {
                    out.uses.entry(name.to_owned()).or_default().push((tok.line, Place::Path(owner)));
                }
                if toks.get(i + 1).is_some_and(|t| t.text == "as") {
                    out.aliases.extend(toks.get(i + 2).map(|t| t.text.to_owned()));
                    return i + 3;
                }
                return i + 1;
            }
            _ => return i,
        }
    }
    i
}

/// Visibility in front of the definition whose name is token `name`.
fn visibility_before(toks: &[RTok<'_>], name: usize) -> Visibility {
    let mut i = name;
    while let Some(p) = i.checked_sub(1) {
        match (toks[p].kind, toks[p].text) {
            (RKind::Ident, "pub") => return Visibility::Public,
            (RKind::Ident, "fn" | "const" | "static" | "mut" | "async" | "unsafe" | "extern" | "default" | "safe")
            | (RKind::Str, _) => i = p,
            (RKind::Punct, ")") => {
                // `pub(crate)` and `pub(in a::b)`
                let open = (0..p).rev().take(24).find(|&k| toks[k].text == "(" && toks[k].kind == RKind::Punct);
                let restricted = open
                    .and_then(|o| o.checked_sub(1))
                    .is_some_and(|k| toks[k].kind == RKind::Ident && toks[k].text == "pub");
                return if restricted { Visibility::Crate } else { Visibility::Private };
            }
            _ => return Visibility::Private,
        }
    }
    Visibility::Private
}

/// `true` when the name at token `at` stands in a pattern: after `let` or `for`, between the
/// bars of a closure, or in front of `=>`.
fn is_pattern_name(toks: &[RTok<'_>], at: usize) -> bool {
    const REACH: usize = 48;
    for t in toks[..at].iter().rev().take(REACH) {
        match (t.kind, t.text) {
            (RKind::Ident, "let" | "for") | (RKind::Punct, "|") => return true,
            (RKind::Ident, "mut" | "ref") => {}
            (RKind::Ident, word) if is_rust_keyword(word) => break,
            (RKind::Ident, _) | (RKind::Punct, "," | "(" | ")" | "[" | "]" | "&" | "::" | "..") => {}
            (RKind::Punct, "{") => {}
            _ => break,
        }
    }
    let ahead = &toks[at + 1..];
    for (k, t) in ahead.iter().enumerate().take(REACH) {
        match (t.kind, t.text) {
            (RKind::Punct, "=>") => return true,
            (RKind::Ident, "mut" | "ref") => {}
            (RKind::Ident, word) if is_rust_keyword(word) => return false,
            (RKind::Punct, "}") => {
                // A pattern goes on after its brace; a block is followed by the next arm.
                if !ahead.get(k + 1).is_some_and(|n| matches!(n.text, "=>" | ")" | "," | "|")) {
                    return false;
                }
            }
            (RKind::Ident, _) | (RKind::Punct, "," | "(" | ")" | "[" | "]" | "&" | "::" | ".." | "|" | "@") => {}
            _ => return false,
        }
    }
    false
}

fn is_rust_keyword(word: &str) -> bool {
    matches!(
        word,
        "as" | "async" | "await" | "break" | "const" | "continue" | "else" | "enum" | "extern" | "fn"
            | "if" | "impl" | "in" | "loop" | "match" | "mod" | "move" | "pub" | "return" | "static"
            | "struct" | "trait" | "type" | "unsafe" | "use" | "where" | "while"
    )
}

/// Names that a format string takes from the code around it: `{name}`, `{name:?}`, `{:>name$}`.
fn format_captures(text: &str) -> impl Iterator<Item = &str> {
    let mut names = Vec::new();
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        rest = &rest[open + 1..];
        if let Some(escaped) = rest.strip_prefix('{') {
            rest = escaped;
            continue;
        }
        let Some(close) = rest.find('}') else { break };
        let (name, spec) = rest[..close].split_once(':').unwrap_or((&rest[..close], ""));
        names.push(name.split('.').next().unwrap_or(name).trim());
        for (at, _) in spec.match_indices('$') {
            let head = &spec[..at];
            let from = head
                .rfind(|c: char| !(c.is_alphanumeric() || c == '_'))
                .map_or(0, |p| p + head[p..].chars().next().map_or(1, char::len_utf8));
            names.push(&head[from..]);
        }
        rest = &rest[close + 1..];
    }
    names.into_iter().filter(|n| !n.is_empty())
}

fn name_looks_like_test_symbol(name: &str, decorators: Option<&str>) -> bool {
    if name.starts_with("test_") || name.starts_with("Test") || name.ends_with("_test") {
        return true;
    }
    decorators.is_some_and(|d| {
        let low = d.to_ascii_lowercase();
        low.contains("#[test") || low.contains("@test") || low.contains("pytest")
    })
}

fn file_is_config_or_build(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    matches!(
        base,
        "build.rs"
            | "setup.py"
            | "conftest.py"
            | "makefile"
            | "justfile"
            | "cargo.toml"
            | "package.json"
            | "go.mod"
            | "pyproject.toml"
    ) || lower.ends_with(".toml")
        || base.contains(".config.")
        || base.ends_with("config.js")
        || base.ends_with("config.ts")
        || base.ends_with("config.mjs")
}

fn file_is_migration(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("/migrations/")
        || lower.starts_with("migrations/")
        || lower.ends_with(".sql")
        || lower.contains("schema.prisma")
}

fn is_ffi_or_extern(name: &str, sig: Option<&str>, decorators: Option<&str>) -> bool {
    if name.starts_with("Java_") || name.starts_with("ffi_") {
        return true;
    }
    if let Some(s) = sig {
        let low = s.to_ascii_lowercase();
        if low.contains("extern \"c\"") || low.contains("extern \"system\"") {
            return true;
        }
    }
    decorators.is_some_and(|d| {
        let low = d.to_ascii_lowercase();
        low.contains("no_mangle")
            || low.contains("export_name")
            || low.contains("wasm_bindgen")
            || low.contains("napi")
            || low.contains("dllimport")
            || low.contains("dllexport")
    })
}

fn is_macro_or_meta(name: &str, sig: Option<&str>, decorators: Option<&str>) -> bool {
    if name.ends_with('!') || name.ends_with("_macro") {
        return true;
    }
    if let Some(s) = sig {
        if s.contains("macro_rules!") || s.contains("#define ") {
            return true;
        }
    }
    decorators.is_some_and(|d| {
        let low = d.to_ascii_lowercase();
        low.contains("proc_macro")
    })
}

fn is_framework_hook_or_decorated(
    name: &str,
    kind: NodeKind,
    decorators: Option<&str>,
) -> bool {
    if kind == NodeKind::Component {
        return true;
    }
    if matches!(
        name,
        "render"
            | "mount"
            | "unmount"
            | "ngOnInit"
            | "ngOnDestroy"
            | "componentDidMount"
            | "componentWillUnmount"
            | "useEffect"
            | "setup"
            | "teardown"
            | "beforeEach"
            | "afterEach"
            | "beforeAll"
            | "afterAll"
            | "middleware"
            | "configure"
            | "register"
    ) {
        return true;
    }
    decorators.is_some_and(|d| !d.trim().is_empty())
}

fn is_constructor_or_destructor(name: &str, qualified_name: &str) -> bool {
    if matches!(
        name,
        "new"
            | "constructor"
            | "init"
            | "__init__"
            | "__new__"
            | "__del__"
            | "drop"
            | "finalize"
            | "Dispose"
            | "dispose"
            | "deinit"
    ) {
        return true;
    }
    // Java/C++/C# constructor whose name matches its enclosing class (`Foo.Foo` or `Foo::Foo`).
    if let Some((owner, member)) = qualified_name
        .rsplit_once('.')
        .or_else(|| qualified_name.rsplit_once("::"))
    {
        let owner_tail = owner
            .rsplit_once('.')
            .or_else(|| owner.rsplit_once("::"))
            .map(|(_, t)| t)
            .unwrap_or(owner);
        if owner_tail == member || member == format!("~{owner_tail}") {
            return true;
        }
    }
    false
}

fn is_standard_trait_or_protocol_method(name: &str) -> bool {
    matches!(
        name,
        "fmt"
            | "clone"
            | "default"
            | "from"
            | "into"
            | "try_from"
            | "try_into"
            | "eq"
            | "ne"
            | "cmp"
            | "partial_cmp"
            | "hash"
            | "deref"
            | "deref_mut"
            | "as_ref"
            | "as_mut"
            | "bitor"
            | "bitand"
            | "bitxor"
            | "bitor_assign"
            | "bitand_assign"
            | "bitxor_assign"
            | "add_assign"
            | "sub_assign"
            | "mul_assign"
            | "div_assign"
            | "rem_assign"
            | "index_mut"
            | "serialize"
            | "deserialize"
            | "toString"
            | "equals"
            | "hashCode"
            | "compareTo"
            | "String"
            | "Error"
            | "ServeHTTP"
            | "Read"
            | "Write"
            | "Close"
            | "__str__"
            | "__repr__"
            | "__eq__"
            | "__hash__"
            | "__len__"
            | "__iter__"
            | "__next__"
            | "__enter__"
            | "__exit__"
            | "__getattr__"
            | "__dir__"
            | "__all__"
            | "__class_getitem__"
            | "__init_subclass__"
            | "__set_name__"
            | "__call__"
            | "__getitem__"
            | "__setitem__"
            | "__delitem__"
            | "__contains__"
            | "__bool__"
            | "__await__"
            | "__aiter__"
            | "__anext__"
            | "__aenter__"
            | "__aexit__"
            | "__post_init__"
            | "__setattr__"
            | "__delattr__"
            | "__getattribute__"
            | "__get__"
            | "__set__"
            | "__delete__"
            | "__copy__"
            | "__deepcopy__"
            | "__reduce__"
            | "__reduce_ex__"
    )
}

#[cfg(test)]
mod tests {
    use pano_core::{CliOverrides, EffectiveConfig, EnvOverrides, UserConfig};
    use pano_resolve::{IndexOptions, index_project};
    use tempfile::TempDir;

    use super::*;

    fn engine(files: &[(&str, &str)]) -> (TempDir, QueryEngine) {
        let dir = TempDir::new().expect("tempdir");
        for (path, text) in files {
            let full = dir.path().join(path);
            fs::create_dir_all(full.parent().expect("parent")).expect("create dirs");
            fs::write(full, text).expect("write fixture file");
        }
        let mut user = UserConfig::default();
        // Isolate tests from the machine-global ignore file.
        user.ignore.global_file = String::new();
        let config = EffectiveConfig::resolve(
            &user,
            None,
            &EnvOverrides::default(),
            &CliOverrides::default(),
        )
        .expect("resolve config");
        index_project(dir.path(), &config, &IndexOptions::default()).expect("index fixture");
        let engine = QueryEngine::open(dir.path()).expect("open engine");
        (dir, engine)
    }

    fn dead(engine: &QueryEngine) -> BTreeSet<String> {
        analyze_dead_code(engine, DeadMode::Private)
            .dead_symbols
            .into_iter()
            .map(|s| s.qualified_name)
            .collect()
    }

    fn orphans(engine: &QueryEngine) -> Vec<String> {
        find_unreachable_files(engine, OrphanMode::Src)
            .orphans
            .into_iter()
            .map(|o| o.path)
            .collect()
    }

    fn names(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    const CARGO: (&str, &str) = ("Cargo.toml", "[package]\nname = \"fx\"\nversion = \"0.1.0\"\n");

    #[test]
    fn self_calls_keep_a_method_alive_also_in_macros_and_split_impls() {
        let (_dir, e) = engine(&[
            CARGO,
            ("src/lib.rs", "pub mod walk;\n"),
            (
                "src/walk/mod.rs",
                "mod more;
pub struct Walker;
impl Walker {
    pub fn run(&self) { wrap!(self, self.n.get(self.offset_of(1))); Self::helper(); }
    fn offset_of(&self, n: u8) {}
    fn helper() {}
    fn from_child(&self) {}
    fn only_itself(&self) { self.only_itself(); }
    fn never(&self) {}
}
",
            ),
            (
                "src/walk/more.rs",
                "use super::Walker;\nimpl Walker { pub fn go(&self) { self.from_child(); } }\n",
            ),
            (
                "src/other.rs",
                "pub struct Walker;\nimpl Walker { pub fn go(&self) { wrap!(self.never()); } }\n",
            ),
        ]);
        assert_eq!(dead(&e), names(&["Walker::never", "Walker::only_itself"]));
    }

    #[test]
    fn functions_that_a_trait_asks_for_are_not_dead() {
        let (_dir, e) = engine(&[
            CARGO,
            (
                "src/lib.rs",
                "pub struct Flags(u32);
impl std::ops::BitOr for Flags {
    type Output = Self;
    fn bitor(self, o: Self) -> Self { Flags(self.0 | o.0) }
}
impl std::ops::Add for Flags {
    type Output = Self;
    fn add(self, o: Self) -> Self { Flags(self.0 + o.0) }
}
trait Unit { fn code(&self) -> u32; }
impl Unit for u8 { fn code(&self) -> u32 { 1 } }
impl Flags { fn sub(self) {} }
fn div() {}
",
            ),
        ]);
        assert_eq!(dead(&e), names(&["Flags::sub", "div"]));
        let report = analyze_dead_code(&e, DeadMode::Private);
        assert_eq!(report.exclusions[&ExclusionBucket::OverridesAndTraitImpls], 4);
    }

    #[test]
    fn functions_named_in_serde_attributes_are_used() {
        let (_dir, e) = engine(&[
            CARGO,
            (
                "src/lib.rs",
                "mod defaults;
use defaults::default_port;
#[derive(serde::Deserialize)]
pub struct Config {
    #[serde(default = \"default_true\")] on: bool,
    #[serde(default = \"default_port\")] port: u16,
    #[serde(serialize_with = \"defaults::put\")] raw: u16,
    // #[serde(default = \"commented_out\")]
    #[serde(rename = \"renamed\")] other: u16,
}
fn default_true() -> bool { true }
fn commented_out() -> bool { true }
fn renamed() -> bool { true }
",
            ),
            (
                "src/defaults.rs",
                "pub(super) fn default_port() -> u16 { 1 }
fn put() {}
fn default_true() -> bool { false }
",
            ),
        ]);
        let report = analyze_dead_code(&e, DeadMode::Private);
        let dead: Vec<(&str, &str)> = report
            .dead_symbols
            .iter()
            .map(|s| (s.file_path.as_str(), s.name.as_str()))
            .collect();
        assert_eq!(
            dead,
            [
                ("src/defaults.rs", "default_true"),
                ("src/lib.rs", "commented_out"),
                ("src/lib.rs", "renamed"),
            ]
        );
    }

    #[test]
    fn a_declared_module_is_never_an_orphan() {
        let (_dir, e) = engine(&[
            CARGO,
            (
                "src/lib.rs",
                "mod lua;\n#[path = \"odd_name.rs\"]\nmod nix;\nmod doc;\n// mod gone;\n",
            ),
            ("src/lua.rs", "fn a() {}\n"),
            ("src/odd_name.rs", "fn b() {}\n"),
            ("src/doc/mod.rs", "pub(crate) mod vue;\nmod inner { mod deep; }\n"),
            ("src/doc/vue.rs", "mod part;\n"),
            ("src/doc/vue/part.rs", "fn c() {}\n"),
            ("src/doc/inner/deep.rs", "fn d() {}\n"),
            ("src/gone.rs", "mod child;\n"),
            ("src/gone/child.rs", "fn e() {}\n"),
            ("src/nix.rs", "fn f() {}\n"),
        ]);
        assert_eq!(orphans(&e), ["src/gone.rs", "src/gone/child.rs", "src/nix.rs"]);
    }

    fn dead_at(engine: &QueryEngine) -> Vec<String> {
        analyze_dead_code(engine, DeadMode::Private)
            .dead_symbols
            .into_iter()
            .map(|s| format!("{} {}", s.file_path, s.qualified_name))
            .collect()
    }

    /// Each `{}` in `body` stands for the name under test. The names are short, because the
    /// resolver drops references to those.
    #[test]
    fn every_way_to_name_a_rust_symbol_keeps_it_alive() {
        let constants = [
            "pub fn go() -> String { format!(\"<b>{{}}</b>\") }",
            "pub fn go() { outln!(\"{{}:>4}\"); }",
            "pub fn go(n: u8) { println!(\"{n:>{}$}\"); }",
            "pub fn go() { anyhow::bail!(r#\"a \"{{}:?}\"\"#); }",
            "#[command(after_help = {})]\npub struct Go;",
            "#[error(\"{}\", show({}))]\npub struct Go;",
            "pub fn go(c: u8) -> bool { matches!(c, {} | 2) }",
            "pub fn go(c: u8) -> u8 { match c { {} => 1, _ => 2 } }",
            "pub fn go(c: &[u8]) -> &[u8] { &c[..{}] }",
        ];
        for body in constants {
            let src = format!("const LF: u8 = 1;\n{}\n", body.replace("{}", "LF"));
            let (_dir, e) = engine(&[CARGO, ("src/lib.rs", &src)]);
            assert!(dead(&e).is_empty(), "{src}");
        }
        let functions = [
            "pub fn go() { {}(1); }",
            "pub async fn go() { {}(1).await; }",
            "pub async fn go() { tokio::select! { x = rx.recv() => { {}(x).await; } } }",
            "pub fn go(v: &[u8]) { v.iter().for_each({}); }",
            "#[arg(value_parser = {})]\npub struct Go;",
            "pub mod tests2 { pub fn go() { super::{}(1); } }",
        ];
        for body in functions {
            let src = format!("fn of(n: u8) {{}}\n{}\n", body.replace("{}", "of"));
            let (_dir, e) = engine(&[CARGO, ("src/lib.rs", &src)]);
            assert!(dead(&e).is_empty(), "{src}");
        }
        for body in ["Kw::{}(1)", "k.{}(1)", "self.k.{}(1)", "v.iter().map(Kw::{})"] {
            let src = format!(
                "pub struct Kw;\nimpl Kw {{ fn is(&self, n: u8) {{}} }}\npub struct Go {{ k: Kw }}\nimpl Go {{ pub fn go(&self) {{ {}; }} }}\n",
                body.replace("{}", "is")
            );
            let (_dir, e) = engine(&[CARGO, ("src/lib.rs", &src)]);
            assert!(dead(&e).is_empty(), "{src}");
        }
    }

    #[test]
    fn a_name_that_means_something_else_does_not_keep_rust_code_alive() {
        let (_dir, e) = engine(&[
            CARGO,
            (
                "src/lib.rs",
                "mod a;
mod b;
// LF at(1) Kw::is
const LF: &str = \"LF {CR}\";
const CR: u8 = 1;
const _: () = assert!(true);
fn at(n: u8) { at(n - 1) }
fn of() {}
#[arg(of, of = 1)]
pub struct Kw { of: u8 }
impl Kw { fn is(&self) { self.is() } }
pub fn go(k: &Kw) -> u8 { let s = \"at(1)\"; let c = '\"'; k.of }
pub fn local(of: u8) -> u8 { show(of) }
",
            ),
            ("src/a.rs", "fn units() {}\npub(crate) fn used() {}\npub(crate) fn unused() {}\n"),
            ("src/b.rs", "fn units() {}\npub fn go() { units(); crate::a::used(); }\n"),
        ]);
        assert_eq!(
            dead_at(&e),
            [
                "src/a.rs units",
                "src/a.rs unused",
                "src/lib.rs LF",
                "src/lib.rs CR",
                "src/lib.rs at",
                "src/lib.rs of",
                "src/lib.rs Kw::is",
            ]
        );
    }

    #[test]
    fn imports_and_globs_reach_other_files_of_the_crate() {
        let (_dir, e) = engine(&[
            CARGO,
            ("src/lib.rs", "mod low;\nmod up;\nmod out;\n"),
            (
                "src/low.rs",
                "pub(crate) const A1: u8 = 1;\npub(crate) const B1: u8 = 1;\npub(crate) const C1: u8 = 1;\npub(crate) const D1: u8 = 1;\n",
            ),
            ("src/up.rs", "use crate::low::{self as l, A1};\npub fn go() -> u8 { l::B1 }\n"),
            ("src/out.rs", "use super::low::*;\npub fn go() -> u8 { C1 }\n"),
        ]);
        assert_eq!(dead_at(&e), ["src/low.rs D1"]);
    }

    #[test]
    fn generated_and_vendored_files_are_neither_dead_nor_orphans() {
        let c = "static int helper(void) { return 1; }\n";
        let marked = format!("/* Automatically @generated by tree-sitter */\n{c}");
        let (_dir, e) = engine(&[
            CARGO,
            ("src/lib.rs", "unsafe extern \"C\" { fn native_sum() -> i32; }\n"),
            (
                "build.rs",
                "fn main() {
    for lang in [\"x\"] { cc::Build::new().file(format!(\"native/{lang}/one.c\")).compile(\"n\"); }
    println!(\"cargo:rerun-if-changed=glue\");
}
",
            ),
            ("grammars/lua/parser.c", c),
            ("grammars/lua/src/scanner.cc", c),
            ("grammars/lua/tree_sitter/alloc.h", c),
            ("lib/odd.c", &marked),
            ("lib/api_generated.go", "package lib\nfunc helper() {}\n"),
            ("native/x/one.c", c),
            ("glue/two.c", c),
            ("ffi/sum.c", "int native_sum(void) { return 1; }\nstatic int inner(void) { return 1; }\n"),
            ("loose/three.c", "// See the docs. Do not edit by hand.\nstatic int lonely(void) { return 1; }\n"),
        ]);
        assert_eq!(orphans(&e), ["loose/three.c"]);
        assert_eq!(dead_at(&e), ["loose/three.c lonely"]);
        let report = analyze_dead_code(&e, DeadMode::Private);
        assert!(report.exclusions[&ExclusionBucket::GeneratedAndVendored] >= 5);
        assert!(report.exclusions[&ExclusionBucket::FfiAndExternBindings] >= 4);
    }

    #[test]
    fn server_objects_are_entrypoints_but_other_variables_are_not() {
        let (_dir, e) = engine(&[
            ("pyproject.toml", "[project]\nname = \"fx\"\n"),
            (
                "svc/api.py",
                "from fastapi import FastAPI, APIRouter
app: FastAPI = FastAPI(
    title=\"x\",
)
v1 = APIRouter()
unused_table = dict()


def _never_called():
    return 1
",
            ),
            ("svc/worker.py", "import celery\ncelery_app = celery.Celery('x')\n"),
        ]);
        let dead = dead_at(&e);
        assert!(dead.iter().any(|d| d.ends_with("_never_called")), "{dead:?}");
        for live in ["app", "v1", "celery_app"] {
            assert!(!dead.iter().any(|d| d.ends_with(&format!(" {live}"))), "{live}: {dead:?}");
        }
        assert_eq!(assigned_call("app = FastAPI()", "app"), Some("FastAPI"));
        assert_eq!(assigned_call("export const app = new Hono<Env>()", "app"), Some("Hono"));
        assert_eq!(assigned_call("if app == FastAPI():", "app"), None);
        assert_eq!(assigned_call("app = 1", "app"), None);
    }

    /// Broken source must not stop the check: any mix of tokens scans without a panic, and the
    /// lines of the tokens never go back.
    #[test]
    fn any_token_soup_scans() {
        const PARTS: [&str; 34] = [
            "fn", "use", "zz", "::", "{", "}", "(", ")", "[", "]", "#", "!", "\"", "'", "r#\"", "\"#",
            "//", "/*", "*/", "\n", "é", "\\", "=>", "=", ",", ".", "..", "as", "*", "{zz}", "let",
            "extern", "1.0", "|",
        ];
        let wanted = HashSet::from(["zz"]);
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..4000 {
            let mut src = String::new();
            for _ in 0..24 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                src.push_str(PARTS[(seed % 34) as usize]);
                if seed & 0x100_0000 != 0 {
                    src.push(' ');
                }
            }
            let _ = scan_rust_code(&src, &wanted);
            let _ = compiled_paths("a/build.rs", &src);
            let last = src.matches('\n').count() as u32 + 1;
            let lines: Vec<u32> = lex_rust(&src).iter().map(|t| t.line).collect();
            assert!(lines.is_sorted() && lines.iter().all(|&l| l <= last), "{src:?}");
        }
    }
}
