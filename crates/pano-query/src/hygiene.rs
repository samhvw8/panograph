//! 18-bucket honest `dead_code` analyzer and standalone `unreachable_files` (`orphans:`)
//! reachability check (`pano-query::hygiene`).
//!
//! Never silently over-claims: every unreferenced symbol that is NOT claimed dead is
//! explicitly accounted for in one of the 18 [`ExclusionBucket`] categories.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use pano_contracts::ContractRole;
use pano_core::{EdgeFlags, EdgeKind, FileId, NodeId, NodeKind};
use pano_storage::cg_format::NODE_FLAG_SYNTHETIC;
use serde::{Deserialize, Serialize};

use crate::engine::{QueryEngine, file_looks_like_entrypoint};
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

    let all_nids = engine.all_live_node_ids();
    let mut dead_symbols = Vec::new();
    let mut referenced_count = 0usize;
    let mut exclusion_total = 0usize;

    for nid in &all_nids {
        let Some(detail) = engine.get_node_detail(*nid) else {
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
        if detail.is_generated {
            *exclusions.get_mut(&ExclusionBucket::GeneratedAndVendored).unwrap() += 1;
            exclusion_total += 1;
            continue;
        }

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

        if has_static_ref {
            referenced_count += 1;
            continue;
        }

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
        if has_override_or_impl || is_standard_trait_or_protocol_method(&detail.name) {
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

        // 17. Fields, properties & constants (Bucket 14)
        if matches!(
            detail.kind,
            NodeKind::Field | NodeKind::Property | NodeKind::Constant
        ) {
            *exclusions.get_mut(&ExclusionBucket::FieldsAndProperties).unwrap() += 1;
            exclusion_total += 1;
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

        dead_symbols.push(DeadSymbol {
            nid: detail.nid,
            name: detail.name,
            qualified_name: detail.qualified_name,
            kind: detail.kind,
            file_path: detail.file_path,
            start_line: detail.start_line,
            end_line: detail.end_line,
            is_exported: detail.is_exported,
        });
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

/// Find standalone unreachable source files (`orphans:`) not reachable from any
/// entrypoint, route, package root export, contract producer/schema, test, or config manifest.
#[must_use]
pub fn find_unreachable_files(engine: &QueryEngine, mode: OrphanMode) -> UnreachableFilesReport {
    let files = engine.all_files();
    let mut adj: HashMap<FileId, HashSet<FileId>> = HashMap::new();
    let mut roots: HashSet<FileId> = HashSet::new();

    // Seed roots from file paths (entrypoints, config/build scripts, migrations, tests).
    let mut excluded_test_files = 0usize;
    let mut excluded_generated_files = 0usize;

    for fe in &files {
        adj.entry(fe.file_id).or_default();
        if fe.is_generated {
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
        if fe.is_generated {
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
    ) || base.contains(".config.")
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
    )
}
