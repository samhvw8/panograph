//! Recorded Salsa-style cross-file impact computation (`file_deps` fixpoint).
//!
//! Instead of maintaining brittle hand-coded inverse heuristics for every language and framework
//! coupling, Pass 1–5 record every cross-file lookup probe (hits **and** misses) in SQLite
//! `file_deps(dep_hash, file_id)` via [`crate::read_deps::ReadDepRecorder`].
//!
//! On `pano sync` and linked worktree overlay sync, [`affected_files`] computes the exact
//! invalidated [`ReadDep`] hashes from `added`, `modified`, and `deleted` files (comparing old
//! `PersistedFileSurface` snapshots + stored `nodes` against new `ExtractedFile`s to preserve
//! Salsa early cutoff), then runs a single generic transitive fixpoint over
//! `db.query_files_by_dep_hashes` (`<= 16` hops) to wake direct and transitive dependents
//! (barrels, multi-hop type hierarchies, stem twin shadows, Go package peers, `conftest.py`
//! subtrees, and language-scoped contract handlers).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

use pano_contracts::{FileFacts, http_contract_key};
use pano_core::{EdgeKind, FileId, NodeKind, PackageId};
use pano_extract::{ExtractedFile, ExtractedNode, ExtractedRef};
use pano_storage::PanoDb;
use pano_storage::cg_format::{NODE_FLAG_DEFAULT_EXPORT, NODE_FLAG_EXPORTED, NODE_FLAG_TEST};
use pano_workspace::DiscoveredPackage;
use rusqlite::params;

use crate::passes::{
    is_barrel_file, is_type_node_kind, owner_name_from_qname, parent_posix_dir,
};
use crate::read_deps::{
    LangFamily, ReadDep, canonical_contract_dep_key, satisfied_module_keys_for_path,
};
use crate::receiver::is_common_method_name;
use crate::surface_codec::{PersistedFileSurface, decode_surface};
use crate::{Result, language_name};

/// Maximum transitive propagation hops across barrels, type hierarchies, and router mount chains.
const MAX_FIXPOINT_HOPS: usize = 16;

/// Path, package and language of every file that is live after the change.
pub struct WorkspaceFiles<'a> {
    pub repo_root: &'a Path,
    pub packages: &'a [DiscoveredPackage],
    pub files: HashMap<FileId, (&'a str, PackageId, u8)>,
}

/// Position-independent symbol signature used to diff old vs. new definitions of a file.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SymbolSig {
    kind: NodeKind,
    name: String,
    qualified_name: String,
    signature: String,
    decorators: String,
    arity: u8,
    exported: bool,
    default_export: bool,
    test: bool,
}

impl SymbolSig {
    fn from_extracted(n: &ExtractedNode, default_export_name: Option<&str>) -> Self {
        Self {
            kind: n.kind,
            name: n.name.clone(),
            qualified_name: n.qualified_name.clone(),
            signature: n.signature.clone().unwrap_or_default(),
            decorators: n.decorators.join("\0"),
            arity: u8::try_from(n.arity).unwrap_or(255),
            exported: n.is_exported,
            default_export: default_export_name == Some(n.name.as_str())
                && !matches!(
                    n.kind,
                    NodeKind::File | NodeKind::Import | NodeKind::Export | NodeKind::Parameter
                ),
            test: n.is_test,
        }
    }

    fn owner(&self) -> Option<&str> {
        owner_name_from_qname(&self.qualified_name, &self.name)
    }
}

/// Files, outside the changed set, whose resolved edges or contracts can change.
pub(crate) fn affected_files(
    db: &PanoDb,
    workspace: &WorkspaceFiles<'_>,
    added: &[(FileId, &ExtractedFile)],
    modified: &[(FileId, &ExtractedFile)],
    deleted: &[FileId],
) -> Result<BTreeSet<FileId>> {
    let mut out = BTreeSet::new();
    let changed_files: HashSet<FileId> = added
        .iter()
        .chain(modified)
        .map(|(f, _)| *f)
        .chain(deleted.iter().copied())
        .collect();

    // Load persisted FileSurfaces for all modified and deleted files in one batched query.
    let prev_fids: Vec<FileId> = modified
        .iter()
        .map(|(f, _)| *f)
        .chain(deleted.iter().copied())
        .collect();
    let mut old_surfaces: HashMap<FileId, PersistedFileSurface> = HashMap::new();
    if !prev_fids.is_empty() {
        for (fid, blob) in db.load_file_surfaces(&prev_fids)? {
            if let Some(surf) = decode_surface(&blob) {
                old_surfaces.insert(fid, surf);
            }
        }
    }

    let mut frontier_hashes: BTreeSet<i64> = BTreeSet::new();
    let mut seed_woken: Vec<FileId> = Vec::new();

    // 1. Seed invalidation keys from ADDED files.
    for &(fid, ext) in added {
        let family = LangFamily::from_language(&ext.language);
        let pkg_root = pkg_root_for_file(workspace, fid);
        emit_path_and_dir_keys(&mut frontier_hashes, family, &ext.rel_path, pkg_root);
        let def_name = ext.file_facts.default_export.as_deref();
        for n in &ext.nodes {
            if n.kind == NodeKind::File {
                continue;
            }
            emit_symbol_keys(
                &mut frontier_hashes,
                family,
                &ext.language,
                &SymbolSig::from_extracted(n, def_name),
            );
        }
        emit_hierarchy_ref_keys(&mut frontier_hashes, family, &ext.refs);
        emit_contract_and_fact_keys(&mut frontier_hashes, family, &ext.file_facts, &[]);
        emit_const_keys(&mut frontier_hashes, family, &ext.file_facts);
        frontier_hashes.insert(ReadDep::ExportSurface { target_file_id: fid }.hash_i64());
    }

    // 2. Seed invalidation keys from DELETED files.
    for &fid in deleted {
        frontier_hashes.insert(ReadDep::ExportSurface { target_file_id: fid }.hash_i64());
        let old_contracts = load_file_contract_keys(db, fid)?;
        let old_syms = load_stored_symbol_sigs(db, fid)?;

        // Reverse-edge safety net: any live file with an existing incoming edge into `fid` wakes.
        for src_fid in load_incoming_edge_files(db, fid, None)? {
            if !changed_files.contains(&src_fid)
                && workspace.files.contains_key(&src_fid)
                && out.insert(src_fid)
            {
                seed_woken.push(src_fid);
            }
        }

        if let Some(old) = old_surfaces.get(&fid) {
            let family = LangFamily::from_language(&old.language);
            let rel_path = if !old.file_facts.rel_path.is_empty() {
                old.file_facts.rel_path.clone()
            } else {
                load_file_path_and_lang(db, fid)?
                    .map(|(p, _)| p)
                    .unwrap_or_default()
            };
            let pkg_root = pkg_root_for_path(workspace, &rel_path);
            emit_path_and_dir_keys(&mut frontier_hashes, family, &rel_path, pkg_root);
            for s in &old_syms {
                emit_symbol_keys(&mut frontier_hashes, family, &old.language, s);
            }
            emit_hierarchy_ref_keys(&mut frontier_hashes, family, &old.refs);
            emit_contract_and_fact_keys(&mut frontier_hashes, family, &old.file_facts, &old_contracts);
            emit_const_keys(&mut frontier_hashes, family, &old.file_facts);
        } else if let Some((rel_path, lang_code)) = load_file_path_and_lang(db, fid)? {
            let lang = language_name(lang_code);
            let family = LangFamily::from_lang_code(lang_code);
            let pkg_root = pkg_root_for_path(workspace, &rel_path);
            emit_path_and_dir_keys(&mut frontier_hashes, family, &rel_path, pkg_root);
            for s in &old_syms {
                emit_symbol_keys(&mut frontier_hashes, family, lang, s);
            }
            for k in &old_contracts {
                let ck = canonical_contract_dep_key(k);
                frontier_hashes.insert(ReadDep::ContractEndpoint { canonical_key: &ck }.hash_i64());
            }
        }
    }

    // 3. Seed invalidation keys from MODIFIED files (preserving Salsa early cutoff).
    for &(fid, ext) in modified {
        let family = LangFamily::from_language(&ext.language);
        let old_contracts = load_file_contract_keys(db, fid)?;
        let def_name = ext.file_facts.default_export.as_deref();
        let new_syms: HashSet<SymbolSig> = ext
            .nodes
            .iter()
            .filter(|n| n.kind != NodeKind::File)
            .map(|n| SymbolSig::from_extracted(n, def_name))
            .collect();
        let new_hier = normalized_hierarchy_refs(&ext.refs);
        let old_syms_vec = load_stored_symbol_sigs(db, fid)?;

        let Some(old) = old_surfaces.get(&fid) else {
            // No stored surface: conservatively invalidate every key this file can satisfy.
            let pkg_root = pkg_root_for_file(workspace, fid);
            emit_path_and_dir_keys(&mut frontier_hashes, family, &ext.rel_path, pkg_root);
            for s in new_syms.iter().chain(old_syms_vec.iter()) {
                emit_symbol_keys(&mut frontier_hashes, family, &ext.language, s);
            }
            emit_hierarchy_ref_keys(&mut frontier_hashes, family, &ext.refs);
            emit_contract_and_fact_keys(&mut frontier_hashes, family, &ext.file_facts, &old_contracts);
            emit_const_keys(&mut frontier_hashes, family, &ext.file_facts);
            frontier_hashes.insert(ReadDep::ExportSurface { target_file_id: fid }.hash_i64());
            continue;
        };

        let old_syms: HashSet<SymbolSig> = old_syms_vec.iter().cloned().collect();
        let differing_syms: Vec<SymbolSig> =
            new_syms.symmetric_difference(&old_syms).cloned().collect();
        let old_hier = normalized_hierarchy_refs(&old.refs);

        let exports_changed = export_surface_changed(old, ext)
            || differing_syms.iter().any(|s| s.default_export)
            || is_barrel_file(&ext.rel_path)
            || !ext.file_facts.reexports.is_empty()
            || ext.refs.iter().any(|r| r.edge_kind == EdgeKind::Exports)
            || (ext.language == "python" && !differing_syms.is_empty());
        let changed_consts = diff_string_consts(&old.file_facts, &ext.file_facts);
        let contracts_changed = contract_surface_changed(&old.file_facts, &ext.file_facts);
        let imports_changed_with_hier = (!old_hier.is_empty() || !new_hier.is_empty())
            && normalized_import_bindings(&old.file_facts)
                != normalized_import_bindings(&ext.file_facts);
        let hier_changed = old_hier != new_hier
            || imports_changed_with_hier
            || differing_syms.iter().any(|s| {
                is_type_node_kind(s.kind) || s.kind == NodeKind::TypeAlias || s.owner().is_some()
            });
        let is_conftest = ext.rel_path == "conftest.py" || ext.rel_path.ends_with("/conftest.py");
        let conftest_changed = is_conftest && (!differing_syms.is_empty() || contracts_changed);
        let go_dir_changed = family == LangFamily::Go
            && (!differing_syms.is_empty()
                || exports_changed
                || !changed_consts.is_empty()
                || contracts_changed);

        // Salsa early cutoff: comment-only or private-body-only edit emits zero invalidation keys.
        if differing_syms.is_empty()
            && !exports_changed
            && changed_consts.is_empty()
            && !contracts_changed
            && !hier_changed
            && !conftest_changed
            && !go_dir_changed
        {
            continue;
        }

        // Reverse-edge safety net for modified/removed symbols of `fid`.
        let mut diff_names: BTreeSet<&str> = BTreeSet::new();
        for s in &differing_syms {
            emit_symbol_keys(&mut frontier_hashes, family, &ext.language, s);
            diff_names.insert(&s.name);
        }
        for name in diff_names {
            for src_fid in load_incoming_edge_files(db, fid, Some(name))? {
                if !changed_files.contains(&src_fid)
                    && workspace.files.contains_key(&src_fid)
                    && out.insert(src_fid)
                {
                    seed_woken.push(src_fid);
                }
            }
        }

        if exports_changed || !changed_consts.is_empty() {
            frontier_hashes.insert(ReadDep::ExportSurface { target_file_id: fid }.hash_i64());
        }
        if exports_changed {
            for src_fid in load_incoming_edge_files(db, fid, None)? {
                if !changed_files.contains(&src_fid)
                    && workspace.files.contains_key(&src_fid)
                    && out.insert(src_fid)
                {
                    seed_woken.push(src_fid);
                }
            }
        }
        for k in &changed_consts {
            frontier_hashes.insert(
                ReadDep::SymbolLookup {
                    family,
                    symbol_name: k,
                }
                .hash_i64(),
            );
        }
        if hier_changed {
            for s in new_syms.iter().chain(old_syms_vec.iter()) {
                if is_type_node_kind(s.kind) || s.kind == NodeKind::TypeAlias {
                    frontier_hashes.insert(
                        ReadDep::TypeHierarchy {
                            family,
                            type_name: &s.name,
                        }
                        .hash_i64(),
                    );
                }
                if let Some(owner) = s.owner() {
                    frontier_hashes.insert(
                        ReadDep::TypeHierarchy {
                            family,
                            type_name: owner,
                        }
                        .hash_i64(),
                    );
                }
            }
            emit_hierarchy_ref_keys(&mut frontier_hashes, family, &ext.refs);
            emit_hierarchy_ref_keys(&mut frontier_hashes, family, &old.refs);
            frontier_hashes.insert(ReadDep::ExportSurface { target_file_id: fid }.hash_i64());
        }
        if contracts_changed {
            emit_contract_and_fact_keys(&mut frontier_hashes, family, &ext.file_facts, &old_contracts);
            emit_contract_and_fact_keys(&mut frontier_hashes, family, &old.file_facts, &[]);
            frontier_hashes.insert(ReadDep::ExportSurface { target_file_id: fid }.hash_i64());
        }
        if conftest_changed {
            frontier_hashes.insert(
                ReadDep::AncestorConfig {
                    rel_path: &ext.rel_path,
                }
                .hash_i64(),
            );
        }
        if go_dir_changed {
            emit_go_dir_keys(&mut frontier_hashes, &ext.rel_path);
        }
    }

    // Propagate any files seeded via the reverse-edge safety net into the fixpoint frontier.
    if !seed_woken.is_empty() {
        propagate_woken_files(db, workspace, &seed_woken, &mut frontier_hashes)?;
    }

    // 4. Generic transitive fixpoint over `file_deps` (barrels, multi-hop type hierarchies,
    //    and chained router mounts / HTTP client wrappers).
    let mut queried_hashes: HashSet<i64> = HashSet::new();
    let mut hop = 0usize;

    while !frontier_hashes.is_empty() && hop < MAX_FIXPOINT_HOPS {
        hop += 1;
        let batch: Vec<i64> = frontier_hashes
            .iter()
            .copied()
            .filter(|h| queried_hashes.insert(*h))
            .collect();
        frontier_hashes.clear();
        if batch.is_empty() {
            break;
        }

        let candidates = db.query_files_by_dep_hashes(&batch)?;
        let newly_woken: Vec<FileId> = candidates
            .into_iter()
            .filter(|fid| !changed_files.contains(fid) && workspace.files.contains_key(fid))
            .filter(|fid| out.insert(*fid))
            .collect();
        if newly_woken.is_empty() {
            break;
        }

        propagate_woken_files(db, workspace, &newly_woken, &mut frontier_hashes)?;
    }

    Ok(out)
}

fn propagate_woken_files(
    db: &PanoDb,
    workspace: &WorkspaceFiles<'_>,
    newly_woken: &[FileId],
    frontier_hashes: &mut BTreeSet<i64>,
) -> Result<()> {
    let woken_blobs = db.load_file_surfaces(newly_woken)?;
    for (wfid, blob) in woken_blobs {
        let Some(surf) = decode_surface(&blob) else {
            continue;
        };
        let wfamily = LangFamily::from_language(&surf.language);
        let rel_path = workspace
            .files
            .get(&wfid)
            .map(|(p, _, _)| *p)
            .unwrap_or(surf.file_facts.rel_path.as_str());

        // Propagate through barrels, re-exporters, and Python wildcard/`__all__` modules.
        let is_reexporter = is_barrel_file(rel_path)
            || !surf.file_facts.reexports.is_empty()
            || surf.refs.iter().any(|r| r.edge_kind == EdgeKind::Exports)
            || (surf.language == "python"
                && (surf.file_facts.py_all.is_some()
                    || surf
                        .file_facts
                        .imports
                        .iter()
                        .any(|i| i.imported_names.iter().any(|n| n == "*"))));
        if is_reexporter {
            frontier_hashes.insert(ReadDep::ExportSurface { target_file_id: wfid }.hash_i64());
        }

        // Propagate through subclasses / trait impls / type aliases so callers of a
        // transitive subtype wake when an intermediate base class was added or repaired.
        let defines_subtype = surf
            .refs
            .iter()
            .any(|r| matches!(r.edge_kind, EdgeKind::Extends | EdgeKind::Implements));
        if defines_subtype {
            for s in load_stored_symbol_sigs(db, wfid)? {
                if is_type_node_kind(s.kind) || s.kind == NodeKind::TypeAlias {
                    frontier_hashes.insert(
                        ReadDep::TypeHierarchy {
                            family: wfamily,
                            type_name: &s.name,
                        }
                        .hash_i64(),
                    );
                }
            }
        }

        // Propagate through intermediate router mounts, route files, and wrapper definitions
        // (e.g. `app.py` -> `api_router.py` -> `orders.py` -> `client.ts`).
        if !surf.file_facts.mounts.is_empty() || !surf.file_facts.routes.is_empty() {
            frontier_hashes.insert(ReadDep::ExportSurface { target_file_id: wfid }.hash_i64());
            let old_c = load_file_contract_keys(db, wfid)?;
            emit_contract_and_fact_keys(frontier_hashes, wfamily, &surf.file_facts, &old_c);
        }
    }
    Ok(())
}

fn pkg_root_for_file<'a>(workspace: &'a WorkspaceFiles<'a>, fid: FileId) -> &'a str {
    let Some(&(_, pkg_id, _)) = workspace.files.get(&fid) else {
        return "";
    };
    workspace
        .packages
        .iter()
        .find(|p| p.id == pkg_id)
        .map_or("", |p| p.root_path.as_str())
}

fn pkg_root_for_path<'a>(workspace: &'a WorkspaceFiles<'a>, rel_path: &str) -> &'a str {
    let mut best = "";
    for p in workspace.packages {
        let r = p.root_path.as_str();
        if !r.is_empty()
            && rel_path.starts_with(r)
            && rel_path.as_bytes().get(r.len()) == Some(&b'/')
            && r.len() > best.len()
        {
            best = r;
        }
    }
    best
}

fn emit_path_and_dir_keys(
    hashes: &mut BTreeSet<i64>,
    family: LangFamily,
    rel_path: &str,
    pkg_root: &str,
) {
    for k in satisfied_module_keys_for_path(family, rel_path, pkg_root) {
        hashes.insert(
            ReadDep::ModuleSpec {
                family,
                stem_key: &k,
            }
            .hash_i64(),
        );
    }
    if family == LangFamily::Go {
        emit_go_dir_keys(hashes, rel_path);
    } else if family == LangFamily::Jvm {
        let dir = parent_posix_dir(rel_path);
        if !dir.is_empty() {
            hashes.insert(
                ReadDep::PackageDir {
                    family: LangFamily::Jvm,
                    dir_path: dir,
                }
                .hash_i64(),
            );
            let parts: Vec<&str> = dir.split('/').collect();
            for i in 1..parts.len() {
                let suffix = parts[i..].join("/");
                hashes.insert(
                    ReadDep::PackageDir {
                        family: LangFamily::Jvm,
                        dir_path: &suffix,
                    }
                    .hash_i64(),
                );
            }
        }
    }
    if rel_path == "conftest.py"
        || rel_path.ends_with("/conftest.py")
        || rel_path == "__init__.py"
        || rel_path.ends_with("/__init__.py")
    {
        hashes.insert(ReadDep::AncestorConfig { rel_path }.hash_i64());
    }
}

fn emit_go_dir_keys(hashes: &mut BTreeSet<i64>, rel_path: &str) {
    let dir = parent_posix_dir(rel_path);
    hashes.insert(
        ReadDep::PackageDir {
            family: LangFamily::Go,
            dir_path: dir,
        }
        .hash_i64(),
    );
    if !dir.is_empty() {
        let parts: Vec<&str> = dir.split('/').collect();
        for i in 1..parts.len() {
            let suffix = parts[i..].join("/");
            hashes.insert(
                ReadDep::PackageDir {
                    family: LangFamily::Go,
                    dir_path: &suffix,
                }
                .hash_i64(),
            );
        }
    }
}

fn emit_symbol_keys(hashes: &mut BTreeSet<i64>, family: LangFamily, lang: &str, sym: &SymbolSig) {
    if is_type_node_kind(sym.kind) || sym.kind == NodeKind::TypeAlias {
        hashes.insert(
            ReadDep::TypeHierarchy {
                family,
                type_name: &sym.name,
            }
            .hash_i64(),
        );
    }
    if let Some(owner) = sym.owner() {
        hashes.insert(
            ReadDep::TypeHierarchy {
                family,
                type_name: owner,
            }
            .hash_i64(),
        );
        if !sym.test && !is_common_method_name(&sym.name) {
            hashes.insert(
                ReadDep::SymbolLookup {
                    family,
                    symbol_name: &sym.name,
                }
                .hash_i64(),
            );
        }
        if !sym.test && matches!(sym.kind, NodeKind::Method | NodeKind::Function) {
            hashes.insert(
                ReadDep::ContractHandlerSymbol {
                    family,
                    symbol_name: &sym.name,
                }
                .hash_i64(),
            );
        }
    } else {
        if !sym.test || lang == "python" {
            hashes.insert(
                ReadDep::SymbolLookup {
                    family,
                    symbol_name: &sym.name,
                }
                .hash_i64(),
            );
        }
        if !sym.test
            && matches!(
                sym.kind,
                NodeKind::Function
                    | NodeKind::Method
                    | NodeKind::Class
                    | NodeKind::Variable
                    | NodeKind::Constant
            )
        {
            hashes.insert(
                ReadDep::ContractHandlerSymbol {
                    family,
                    symbol_name: &sym.name,
                }
                .hash_i64(),
            );
        }
    }
}

fn emit_hierarchy_ref_keys(hashes: &mut BTreeSet<i64>, family: LangFamily, refs: &[ExtractedRef]) {
    for r in refs {
        if matches!(r.edge_kind, EdgeKind::Extends | EdgeKind::Implements) {
            let base = r
                .target_name
                .rsplit(['.', ':'])
                .next()
                .unwrap_or(&r.target_name)
                .trim();
            if !base.is_empty() {
                hashes.insert(
                    ReadDep::TypeHierarchy {
                        family,
                        type_name: base,
                    }
                    .hash_i64(),
                );
            }
        }
    }
}

fn emit_contract_and_fact_keys(
    hashes: &mut BTreeSet<i64>,
    family: LangFamily,
    facts: &FileFacts,
    resolved_contract_keys: &[String],
) {
    for r in &facts.routes {
        let ck = canonical_contract_dep_key(&http_contract_key(&r.method, &r.path));
        hashes.insert(ReadDep::ContractEndpoint { canonical_key: &ck }.hash_i64());
        if let Some(owner) = r.owner.as_deref() {
            let mk = format!("mount:{owner}");
            hashes.insert(ReadDep::ContractEndpoint { canonical_key: &mk }.hash_i64());
        }
        if let Some(h) = r.handler.as_deref() {
            let tail = h.rsplit(['.', ':']).next().unwrap_or(h).trim();
            if !tail.is_empty() {
                hashes.insert(
                    ReadDep::ContractHandlerSymbol {
                        family,
                        symbol_name: tail,
                    }
                    .hash_i64(),
                );
            }
        }
    }
    for c in &facts.client_calls {
        let ck = canonical_contract_dep_key(&http_contract_key(&c.method, &c.url));
        hashes.insert(ReadDep::ContractEndpoint { canonical_key: &ck }.hash_i64());
        if let Some(recv) = c.receiver.as_deref() {
            let mk = format!("mount:{recv}");
            hashes.insert(ReadDep::ContractEndpoint { canonical_key: &mk }.hash_i64());
        }
    }
    for m in &facts.mounts {
        let mk = format!("mount:{}", m.target);
        hashes.insert(ReadDep::ContractEndpoint { canonical_key: &mk }.hash_i64());
        if let Some(owner) = m.owner.as_deref() {
            let omk = format!("mount:{owner}");
            hashes.insert(ReadDep::ContractEndpoint { canonical_key: &omk }.hash_i64());
        }
    }
    for t in &facts.topic_events {
        let ck = canonical_contract_dep_key(&t.key);
        hashes.insert(ReadDep::ContractEndpoint { canonical_key: &ck }.hash_i64());
    }
    for k in resolved_contract_keys {
        let ck = canonical_contract_dep_key(k);
        hashes.insert(ReadDep::ContractEndpoint { canonical_key: &ck }.hash_i64());
    }
}

fn emit_const_keys(hashes: &mut BTreeSet<i64>, family: LangFamily, facts: &FileFacts) {
    for k in facts
        .string_constants
        .keys()
        .chain(facts.url_defs.keys())
    {
        hashes.insert(
            ReadDep::SymbolLookup {
                family,
                symbol_name: k,
            }
            .hash_i64(),
        );
    }
}

fn load_file_contract_keys(db: &PanoDb, fid: FileId) -> Result<Vec<String>> {
    let mut stmt = db
        .conn()
        .prepare_cached("SELECT key FROM contracts WHERE file_id = ?1")?;
    let rows = stmt.query_map(params![i64::from(fid.raw())], |r| r.get::<_, String>(0))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn load_file_path_and_lang(db: &PanoDb, fid: FileId) -> Result<Option<(String, u8)>> {
    let mut stmt = db
        .conn()
        .prepare_cached("SELECT path, language FROM files WHERE file_id = ?1")?;
    let mut rows = stmt.query(params![i64::from(fid.raw())])?;
    if let Some(row) = rows.next()? {
        Ok(Some((row.get(0)?, row.get(1)?)))
    } else {
        Ok(None)
    }
}

fn load_stored_symbol_sigs(db: &PanoDb, fid: FileId) -> Result<Vec<SymbolSig>> {
    let mut stmt = db.conn().prepare_cached(
        "SELECT kind, name, qualified_name, signature, decorators, arity, flags
         FROM nodes WHERE file_id = ?1 AND kind != 0",
    )?;
    let rows = stmt.query_map(params![i64::from(fid.raw())], |r| {
        let flags: u32 = r.get(6)?;
        Ok(SymbolSig {
            kind: NodeKind::from_u8(r.get::<_, u8>(0)?).unwrap_or(NodeKind::Function),
            name: r.get(1)?,
            qualified_name: r.get(2)?,
            signature: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
            decorators: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
            arity: r.get(5)?,
            exported: flags & NODE_FLAG_EXPORTED != 0,
            default_export: flags & NODE_FLAG_DEFAULT_EXPORT != 0,
            test: flags & NODE_FLAG_TEST != 0,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn load_incoming_edge_files(
    db: &PanoDb,
    target_fid: FileId,
    symbol_name: Option<&str>,
) -> Result<Vec<FileId>> {
    let mut out = Vec::new();
    if let Some(name) = symbol_name {
        let mut stmt = db.conn().prepare_cached(
            "SELECT DISTINCT s.file_id FROM nodes d
             JOIN edges e ON e.dst = d.nid
             JOIN nodes s ON s.nid = e.src
             WHERE d.file_id = ?1 AND d.name = ?2",
        )?;
        let rows = stmt.query_map(params![i64::from(target_fid.raw()), name], |r| {
            Ok(FileId(r.get(0)?))
        })?;
        for r in rows {
            out.push(r?);
        }
    } else {
        let mut stmt = db.conn().prepare_cached(
            "SELECT DISTINCT s.file_id FROM nodes d
             JOIN edges e ON e.dst = d.nid
             JOIN nodes s ON s.nid = e.src
             WHERE d.file_id = ?1",
        )?;
        let rows = stmt.query_map(params![i64::from(target_fid.raw())], |r| {
            Ok(FileId(r.get(0)?))
        })?;
        for r in rows {
            out.push(r?);
        }
    }
    Ok(out)
}

fn normalized_hierarchy_refs(refs: &[ExtractedRef]) -> BTreeSet<(u8, String, String)> {
    refs.iter()
        .filter(|r| matches!(r.edge_kind, EdgeKind::Extends | EdgeKind::Implements))
        .map(|r| {
            let base = r
                .target_name
                .rsplit(['.', ':'])
                .next()
                .unwrap_or(&r.target_name)
                .to_owned();
            (r.edge_kind as u8, r.from_key.clone(), base)
        })
        .collect()
}

fn normalized_import_bindings(facts: &FileFacts) -> BTreeSet<(String, String, Option<String>)> {
    facts
        .import_bindings
        .iter()
        .map(|b| (b.local.clone(), b.module.clone(), b.exported.clone()))
        .collect()
}

fn export_surface_changed(old: &PersistedFileSurface, ext: &ExtractedFile) -> bool {
    if old.file_facts.default_export != ext.file_facts.default_export {
        return true;
    }
    if old.file_facts.py_all != ext.file_facts.py_all {
        return true;
    }
    let old_rx: BTreeSet<(&Option<String>, &str, &str)> = old
        .file_facts
        .reexports
        .iter()
        .map(|r| (&r.module, r.imported.as_str(), r.exported.as_str()))
        .collect();
    let new_rx: BTreeSet<(&Option<String>, &str, &str)> = ext
        .file_facts
        .reexports
        .iter()
        .map(|r| (&r.module, r.imported.as_str(), r.exported.as_str()))
        .collect();
    if old_rx != new_rx {
        return true;
    }
    let old_exp: BTreeSet<&str> = old
        .refs
        .iter()
        .filter(|r| r.edge_kind == EdgeKind::Exports)
        .map(|r| r.target_name.as_str())
        .collect();
    let new_exp: BTreeSet<&str> = ext
        .refs
        .iter()
        .filter(|r| r.edge_kind == EdgeKind::Exports)
        .map(|r| r.target_name.as_str())
        .collect();
    if old_exp != new_exp {
        return true;
    }
    if ext.language == "python" {
        let old_stars: BTreeSet<&str> = old
            .file_facts
            .imports
            .iter()
            .filter(|i| i.imported_names.iter().any(|n| n == "*"))
            .map(|i| i.module_path.as_str())
            .collect();
        let new_stars: BTreeSet<&str> = ext
            .file_facts
            .imports
            .iter()
            .filter(|i| i.imported_names.iter().any(|n| n == "*"))
            .map(|i| i.module_path.as_str())
            .collect();
        if old_stars != new_stars {
            return true;
        }
    }
    false
}

fn diff_string_consts(old: &FileFacts, new: &FileFacts) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for (k, v) in &old.string_constants {
        if new.string_constants.get(k) != Some(v) {
            out.insert(k.clone());
        }
    }
    for (k, v) in &new.string_constants {
        if old.string_constants.get(k) != Some(v) {
            out.insert(k.clone());
        }
    }
    for (k, v) in &old.url_defs {
        if new.url_defs.get(k) != Some(v) {
            out.insert(k.clone());
        }
    }
    for (k, v) in &new.url_defs {
        if old.url_defs.get(k) != Some(v) {
            out.insert(k.clone());
        }
    }
    out
}

fn contract_surface_changed(old: &FileFacts, new: &FileFacts) -> bool {
    let old_routes: BTreeSet<_> = old
        .routes
        .iter()
        .map(|r| (&r.pack_id, &r.method, &r.path, &r.handler, &r.owner, &r.owner_scope))
        .collect();
    let new_routes: BTreeSet<_> = new
        .routes
        .iter()
        .map(|r| (&r.pack_id, &r.method, &r.path, &r.handler, &r.owner, &r.owner_scope))
        .collect();
    if old_routes != new_routes {
        return true;
    }

    let old_calls: BTreeSet<_> = old
        .client_calls
        .iter()
        .map(|c| {
            (
                &c.pack_id,
                &c.method,
                &c.url,
                &c.prefix_symbol,
                &c.receiver,
                c.confirmed,
                &c.enclosing_symbol,
            )
        })
        .collect();
    let new_calls: BTreeSet<_> = new
        .client_calls
        .iter()
        .map(|c| {
            (
                &c.pack_id,
                &c.method,
                &c.url,
                &c.prefix_symbol,
                &c.receiver,
                c.confirmed,
                &c.enclosing_symbol,
            )
        })
        .collect();
    if old_calls != new_calls {
        return true;
    }

    let old_mounts: BTreeSet<_> = old
        .mounts
        .iter()
        .map(|m| {
            (
                &m.pack_id,
                &m.owner,
                &m.owner_scope,
                &m.target,
                m.target_is_module,
                &m.prefix,
                &m.prefix_symbol,
                &m.default_method,
            )
        })
        .collect();
    let new_mounts: BTreeSet<_> = new
        .mounts
        .iter()
        .map(|m| {
            (
                &m.pack_id,
                &m.owner,
                &m.owner_scope,
                &m.target,
                m.target_is_module,
                &m.prefix,
                &m.prefix_symbol,
                &m.default_method,
            )
        })
        .collect();
    if old_mounts != new_mounts {
        return true;
    }

    let old_topics: BTreeSet<_> = old
        .topic_events
        .iter()
        .map(|t| (&t.pack_id, t.contract_kind as u8, &t.key, t.role, &t.symbol))
        .collect();
    let new_topics: BTreeSet<_> = new
        .topic_events
        .iter()
        .map(|t| (&t.pack_id, t.contract_kind as u8, &t.key, t.role, &t.symbol))
        .collect();
    if old_topics != new_topics {
        return true;
    }

    let old_schemas: BTreeSet<_> = old
        .schemas
        .iter()
        .map(|s| (s.kind as u8, &s.name, &s.parent, s.seq_order))
        .collect();
    let new_schemas: BTreeSet<_> = new
        .schemas
        .iter()
        .map(|s| (s.kind as u8, &s.name, &s.parent, s.seq_order))
        .collect();
    if old_schemas != new_schemas {
        return true;
    }

    let old_attrs: BTreeSet<_> = old
        .attrs
        .iter()
        .map(|a| (&a.name, &a.args, &a.named_args, &a.target_symbol))
        .collect();
    let new_attrs: BTreeSet<_> = new
        .attrs
        .iter()
        .map(|a| (&a.name, &a.args, &a.named_args, &a.target_symbol))
        .collect();
    if old_attrs != new_attrs {
        return true;
    }

    let old_lits: BTreeSet<_> = old
        .literals
        .iter()
        .map(|l| (format!("{:?}", l.kind), &l.value))
        .collect();
    let new_lits: BTreeSet<_> = new
        .literals
        .iter()
        .map(|l| (format!("{:?}", l.kind), &l.value))
        .collect();
    if old_lits != new_lits {
        return true;
    }

    let old_hints: BTreeSet<_> = old
        .call_hints
        .iter()
        .map(|h| (&h.pack_id, &h.from, &h.to, &h.label))
        .collect();
    let new_hints: BTreeSet<_> = new
        .call_hints
        .iter()
        .map(|h| (&h.pack_id, &h.from, &h.to, &h.label))
        .collect();
    old_hints != new_hints
}
