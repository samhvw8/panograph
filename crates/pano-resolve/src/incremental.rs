//! Salsa interface-hash early cutoff & DBSP Z-set incremental delta algebra
//! (`pano-resolve::incremental`).
//!
//! - [`compute_interface_hash`]: position-independent `blake3` over a file's public/declared
//!   symbol `(kind, qualified_name, signature, arity)` and exported/schema contract surface,
//!   explicitly excluding line spans and function bodies.
//! - [`compute_dirty_plan`]: implements Salsa early cutoff (`new_hash == old_hash` -> `O(1)`
//!   dirty scope = only the changed file) vs interface-changed 1-hop expansion (direct importers,
//!   reverse callers, contract peers, and the name-based dependents that `crate::impact` keeps).
//! - [`build_cumulative_delta`]: constructs an exact DBSP Z-set [`DeltaGraph`] against the active
//!   immutable `graph.<epoch>.cg` base snapshot (`tombstone_nids`, `replaced_source_nids`,
//!   `added_nodes`, and updated edges) so `StackedGraph(base + delta)` is 100% isomorphic to a
//!   fresh full index.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use pano_core::{EdgeFlags, EdgeKind, FileId, NodeId, NodeKind, PackageId};
use pano_extract::ExtractedFile;
use pano_storage::{
    CgSnapshot, CsrEdgeInput, DeltaGraph, DeltaGraphBuilder, NodeRecord, PanoDb,
};
use rusqlite::params;
use serde::{Deserialize, Serialize};

use crate::Result;
use crate::impact::{WorkspaceFiles, affected_files};

/// 32-byte position-independent `blake3` interface hash for one file.
pub type FileInterfaceHash = [u8; 32];

/// Compute a position-independent `blake3` interface hash for `file`.
///
/// Explicitly **excludes** line numbers, column spans, docstrings, and function bodies so
/// editing a function body (even adding/removing dozens of lines and shifting every symbol's
/// `start_line`/`end_line` below it) produces the exact same hash and triggers Salsa early
/// cutoff (`O(1)` dirty scope).
///
/// Includes:
/// - Every symbol's `(kind, name, qualified_name, signature, arity, is_exported, is_test, decorators)`
///   sorted canonically (excluding `NodeKind::File` and excluding `Span`).
/// - Exported `EdgeKind::Exports` target names (excluding lines).
/// - Schema / DDL / route-producer contract surface from `file.file_facts` (excluding lines).
#[must_use]
pub fn compute_interface_hash(file: &ExtractedFile) -> FileInterfaceHash {
    let mut symbol_entries: Vec<String> = Vec::with_capacity(file.nodes.len());
    for node in &file.nodes {
        if node.kind == NodeKind::File {
            continue;
        }
        // Only hash interface-relevant fields — NEVER `node.span` or body content!
        let sig = node.signature.as_deref().unwrap_or("");
        let mut decs = node.decorators.clone();
        decs.sort();
        let dec_joined = decs.join(",");
        symbol_entries.push(format!(
            "S|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            node.kind as u8,
            node.name,
            node.qualified_name,
            sig,
            node.arity,
            u8::from(node.is_exported),
            u8::from(node.is_test),
            u8::from(node.validated_must),
            u8::from(node.validated_may),
            dec_joined,
        ));
    }
    // Include inheritance / interface clauses (position-independent) so adding, removing, or
    // changing `extends`/`implements` always breaks Salsa early cutoff even when a language's
    // class `signature` omits its base classes.
    for eref in &file.refs {
        if matches!(eref.edge_kind, EdgeKind::Extends | EdgeKind::Implements) {
            symbol_entries.push(format!(
                "EXT|{}|{}|{}|{}",
                eref.from_key,
                eref.edge_kind as u8,
                eref.receiver.as_deref().unwrap_or(""),
                eref.target_name,
            ));
        }
    }
    symbol_entries.sort();

    // Include barrel re-export specifiers (without line numbers) and JS/TS default export +
    // explicit re-export surface (`export *`, `export { a as b } from ...`, local `export { a as b }`).
    let mut export_entries: Vec<String> = file
        .refs
        .iter()
        .filter(|r| r.edge_kind == EdgeKind::Exports)
        .map(|r| format!("E|{}", r.target_name))
        .collect();
    if let Some(ref def_name) = file.file_facts.default_export {
        export_entries.push(format!("DF|{def_name}"));
    }
    for rx in &file.file_facts.reexports {
        export_entries.push(format!(
            "RX|{}|{}|{}",
            rx.module.as_deref().unwrap_or(""),
            rx.imported,
            rx.exported,
        ));
    }
    if let Some(ref py_all) = file.file_facts.py_all {
        let mut sorted = py_all.clone();
        sorted.sort();
        sorted.dedup();
        export_entries.push(format!("PY_ALL|{}", sorted.join(",")));
    }
    export_entries.sort();
    export_entries.dedup();

    // Include contract-defining surface (schemas, route/DI attributes, `.env` definitions,
    // and builder route/server calls) without line numbers so cross-tier contract changes
    // invalidate peers while body-only edits stay cutoff.
    let mut contract_entries: Vec<String> = Vec::new();
    for s in &file.file_facts.schemas {
        contract_entries.push(format!(
            "SC|{:?}|{}|{}|{}",
            s.kind,
            s.name,
            s.parent.as_deref().unwrap_or(""),
            s.seq_order.unwrap_or(0),
        ));
    }
    for a in &file.file_facts.attrs {
        let mut named: Vec<String> = a
            .named_args
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        named.sort();
        contract_entries.push(format!(
            "AT|{}|{}|{}|{}",
            a.name,
            a.args.join(","),
            named.join(","),
            a.target_symbol.as_deref().unwrap_or(""),
        ));
    }
    for lit in &file.file_facts.literals {
        contract_entries.push(format!("LT|{:?}|{}", lit.kind, lit.value));
    }
    for c in &file.file_facts.calls {
        // Only route-registration / DI / topic-pub calls affect external contract producers.
        if is_contract_producer_callee(&c.callee) {
            contract_entries.push(format!(
                "CL|{}|{}|{}",
                c.receiver.as_deref().unwrap_or(""),
                c.callee,
                c.args.first().map(String::as_str).unwrap_or(""),
            ));
        }
    }
    // Router mounts, client base URLs and prefix constants decide paths in other files.
    for m in &file.file_facts.mounts {
        contract_entries.push(format!(
            "MT|{}|{:?}|{:?}|{}|{}|{}|{:?}|{:?}",
            m.pack_id,
            m.owner,
            m.owner_scope,
            m.target,
            m.target_is_module,
            m.prefix,
            m.prefix_symbol,
            m.default_method,
        ));
    }
    for (name, value) in &file.file_facts.string_constants {
        contract_entries.push(format!("SC_CONST|{name}|{value}"));
    }
    for (name, value) in &file.file_facts.url_defs {
        contract_entries.push(format!("URL_DEF|{name}|{value}"));
    }
    for r in &file.file_facts.routes {
        contract_entries.push(format!(
            "RT|{}|{}|{}|{:?}|{:?}|{:?}",
            r.pack_id, r.method, r.path, r.handler, r.owner, r.owner_scope
        ));
    }
    for c in &file.file_facts.client_calls {
        contract_entries.push(format!(
            "CC|{}|{}|{}|{:?}|{:?}|{}|{:?}",
            c.pack_id,
            c.method,
            c.url,
            c.prefix_symbol,
            c.receiver,
            c.confirmed,
            c.enclosing_symbol
        ));
    }
    for t in &file.file_facts.topic_events {
        contract_entries.push(format!(
            "TE|{}|{:?}|{}|{:?}|{:?}",
            t.pack_id, t.contract_kind, t.key, t.role, t.symbol
        ));
    }
    for h in &file.file_facts.call_hints {
        contract_entries.push(format!(
            "CH|{}|{:?}|{}|{}",
            h.pack_id, h.from, h.to, h.label
        ));
    }
    // Python wildcard imports (`from mod import *`) re-expose imported symbols to importers.
    if file.language == "python" {
        for imp in &file.file_facts.imports {
            if imp.imported_names.iter().any(|n| n == "*") {
                export_entries.push(format!("PY_STAR|{}", imp.module_path));
            }
        }
    }
    // If the file has inheritance edges, changing which module a base class is imported from
    // changes the resolved type hierarchy for downstream callers.
    if file.refs.iter().any(|r| {
        matches!(r.edge_kind, EdgeKind::Extends | EdgeKind::Implements)
    }) {
        for b in &file.file_facts.import_bindings {
            export_entries.push(format!("HIER_IMP|{}|{}|{:?}", b.local, b.module, b.exported));
        }
    }
    export_entries.sort();
    export_entries.dedup();
    contract_entries.sort();
    contract_entries.dedup();

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"pano.iface.v1\0");
    hasher.update(file.language.as_bytes());
    hasher.update(&[0x00]);
    for entry in &symbol_entries {
        hasher.update(entry.as_bytes());
        hasher.update(&[0x00]);
    }
    hasher.update(&[0x01]);
    for entry in &export_entries {
        hasher.update(entry.as_bytes());
        hasher.update(&[0x00]);
    }
    hasher.update(&[0x02]);
    for entry in &contract_entries {
        hasher.update(entry.as_bytes());
        hasher.update(&[0x00]);
    }
    *hasher.finalize().as_bytes()
}

fn is_contract_producer_callee(callee: &str) -> bool {
    let lower = callee.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "get"
            | "post"
            | "put"
            | "patch"
            | "delete"
            | "head"
            | "options"
            | "all"
            | "use"
            | "route"
            | "handle"
            | "handlefunc"
            | "publish"
            | "emit"
            | "subscribe"
            | "on"
            | "addscoped"
            | "addsingleton"
            | "addtransient"
            | "provide"
    )
}

/// Dirty-scope plan produced by Salsa early-cutoff analysis.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirtyPlan {
    /// Files whose `interface_hash` was unchanged — Salsa early cutoff (`O(1)` scope).
    pub early_cutoff_files: BTreeSet<FileId>,
    /// Files whose `interface_hash` changed (or that were added/deleted).
    pub interface_changed_files: BTreeSet<FileId>,
    /// Complete set of live files that must be re-resolved in Passes 0–5.
    pub re_resolve_files: BTreeSet<FileId>,
    /// Deleted (or newly ignored) file IDs whose nodes must be tombstoned.
    pub deleted_files: BTreeSet<FileId>,
}

/// Summary of an incremental delta build.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IncrementalDeltaPlan {
    pub tombstoned_count: usize,
    pub replaced_source_count: usize,
    pub added_node_count: usize,
    pub edge_count: usize,
}

/// Compute the minimal dirty re-resolution plan using Salsa early cutoff.
///
/// - Modified files with `new_interface_hash == old_interface_hash` trigger **Salsa early cutoff**:
///   only that file itself enters `re_resolve_files` (never its importers or callers!).
/// - Added, deleted, or interface-changed files expand `re_resolve_files` to:
///   1. Files whose references a changed symbol can alter (see [`crate::impact`]).
///   2. Direct contract peers (files sharing a `contracts.key` with old or new contracts).
pub fn compute_dirty_plan(
    db: &PanoDb,
    workspace: &WorkspaceFiles<'_>,
    added_files: &[(FileId, &ExtractedFile, FileInterfaceHash)],
    modified_files: &[(FileId, &ExtractedFile, FileInterfaceHash)],
    deleted_files: &[FileId],
    old_interface_hashes: &HashMap<FileId, FileInterfaceHash>,
) -> Result<DirtyPlan> {
    let mut plan = DirtyPlan::default();
    let deleted_set: HashSet<FileId> = deleted_files.iter().copied().collect();
    for &fid in deleted_files {
        plan.deleted_files.insert(fid);
        plan.interface_changed_files.insert(fid);
    }

    let mut changed_contract_keys: BTreeSet<String> = BTreeSet::new();

    // Classify added files (always interface-changed).
    for &(fid, extracted, _new_hash) in added_files {
        plan.interface_changed_files.insert(fid);
        plan.re_resolve_files.insert(fid);
        collect_potential_contract_keys(extracted, &mut changed_contract_keys);
    }

    // Classify modified files: Salsa early cutoff when interface hash matches!
    let mut interface_changed: Vec<(FileId, &ExtractedFile)> = Vec::new();
    for &(fid, extracted, new_hash) in modified_files {
        plan.re_resolve_files.insert(fid);
        let unchanged = old_interface_hashes
            .get(&fid)
            .is_some_and(|old| *old == new_hash);
        if unchanged {
            plan.early_cutoff_files.insert(fid);
        } else {
            plan.interface_changed_files.insert(fid);
            interface_changed.push((fid, extracted));
            collect_potential_contract_keys(extracted, &mut changed_contract_keys);
        }
    }

    // If every change hit Salsa early cutoff, we are done — O(1) dirty scope!
    if plan.interface_changed_files.is_empty() {
        return Ok(plan);
    }

    let conn = db.conn();

    // Expansion A: importers, callers and name-based dependents of the changed symbols.
    let added: Vec<(FileId, &ExtractedFile)> =
        added_files.iter().map(|&(fid, ext, _)| (fid, ext)).collect();
    plan.re_resolve_files.extend(affected_files(
        db,
        workspace,
        &added,
        &interface_changed,
        deleted_files,
    )?);

    // Old contract keys of all interface-changed / deleted files.
    for &fid in &plan.interface_changed_files {
        let mut cstmt = conn.prepare("SELECT key FROM contracts WHERE file_id = ?1")?;
        let crows = cstmt.query_map(params![i64::from(fid.raw())], |r| r.get::<_, String>(0))?;
        for row in crows {
            changed_contract_keys.insert(row?);
        }
    }

    // Expansion B: contract peers sharing any affected contract key (including normalized
    // table/env/http prefixes).
    if !changed_contract_keys.is_empty() {
        let mut stmt = conn.prepare("SELECT DISTINCT file_id, key FROM contracts")?;
        let rows = stmt.query_map([], |r| Ok((FileId(r.get::<_, u32>(0)?), r.get::<_, String>(1)?)))?;
        for row in rows {
            let (peer_fid, key) = row?;
            if deleted_set.contains(&peer_fid) {
                continue;
            }
            if changed_contract_keys.contains(&key)
                || changed_contract_keys.iter().any(|ck| {
                    key.ends_with(ck.as_str())
                        || ck.ends_with(key.as_str())
                        || http_keys_may_template_match(&key, ck)
                })
            {
                plan.re_resolve_files.insert(peer_fid);
            }
        }
    }

    Ok(plan)
}

fn http_keys_may_template_match(a: &str, b: &str) -> bool {
    let Some((_, pa)) = pano_contracts::parse_http_contract_key(a) else {
        return false;
    };
    let pb = pano_contracts::parse_http_contract_key(b)
        .map(|(_, p)| p)
        .unwrap_or(b);
    pano_contracts::http_template_specificity(pa, pb).is_some()
        || pano_contracts::http_template_specificity(pb, pa).is_some()
}

fn collect_potential_contract_keys(extracted: &ExtractedFile, out: &mut BTreeSet<String>) {
    for s in &extracted.file_facts.schemas {
        out.insert(format!("table::{}", s.name.to_ascii_lowercase()));
    }
    for lit in &extracted.file_facts.literals {
        out.insert(format!("env::{}", lit.value));
        if lit.value.starts_with('/') {
            out.insert(lit.value.clone());
        }
    }
}

/// Construct a cumulative DBSP Z-set [`DeltaGraph`] paired with immutable `base` (`graph.<epoch>.cg`)
/// reflecting every file in `touched_files` against the already-committed transactional `db`.
///
/// Guarantees exact algebraic isomorphism:
/// `StackedGraph(base, Some(delta), None)` has identical live vertices, forward edges, and
/// reverse edges to a fresh full snapshot built from `db`.
pub fn build_cumulative_delta(
    base: &CgSnapshot,
    db: &PanoDb,
    touched_files: &BTreeSet<FileId>,
    delta_seq: u32,
) -> Result<(DeltaGraph, IncrementalDeltaPlan)> {
    let header = base.header();
    let mut builder =
        DeltaGraphBuilder::new_delta(header.snapshot_epoch, header.snapshot_nonce, delta_seq);

    let conn = db.conn();

    // 1. Collect all current live nodes in `db` belonging to any file in `touched_files`.
    let mut current_nodes: BTreeMap<NodeId, NodeRecord> = BTreeMap::new();
    {
        let mut stmt = conn.prepare_cached(
            "SELECT nid, file_id, pkg_id, kind, language, flags, arity, start_line, end_line, name, qualified_name
             FROM nodes WHERE file_id = ?1 ORDER BY nid ASC",
        )?;
        for &fid in touched_files {
            let rows = stmt.query_map(params![i64::from(fid.raw())], |r| {
                let kind = NodeKind::from_u8(r.get::<_, u8>(3)?).unwrap_or(NodeKind::Function);
                Ok(NodeRecord {
                    nid: NodeId(r.get::<_, u32>(0)?),
                    file_id: FileId(r.get::<_, u32>(1)?),
                    pkg_id: PackageId(r.get::<_, u32>(2)?),
                    kind,
                    lang: r.get::<_, u8>(4)?,
                    flags: r.get::<_, u32>(5)?,
                    arity: r.get::<_, u8>(6)?,
                    start_line: r.get::<_, u32>(7)?,
                    end_line: r.get::<_, u32>(8)?,
                    name: r.get::<_, String>(9)?,
                    qualified_name: r.get::<_, String>(10)?,
                })
            })?;
            for row in rows {
                let rec = row?;
                current_nodes.insert(rec.nid, rec);
            }
        }
    }

    // 2. Zero-alloc scan of base snapshot `file_id` column for `touched_files`:
    //    - Absent from `current_nodes` -> `tombstone_nids` (`T`)!
    //    - Present in `current_nodes` -> `replaced_source_nids` (`R`) so stale base outgoing
    //      edges (and reverse callers) drop cleanly!
    let mut stats = IncrementalDeltaPlan::default();
    for base_nid in base.nids_matching_files(|fid| touched_files.contains(&fid)) {
        if current_nodes.contains_key(&base_nid) {
            builder.replace_source(base_nid);
            stats.replaced_source_count += 1;
        } else {
            builder.tombstone(base_nid);
            stats.tombstoned_count += 1;
        }
    }

    // 3. Emit all current nodes for `touched_files` into `added_nodes` and all their current
    //    outgoing edges into `delta.edges`.
    {
        let mut estmt = conn.prepare_cached(
            "SELECT dst, kind, callsite_line, flags, confidence FROM edges WHERE src = ?1",
        )?;
        for (nid, node) in &current_nodes {
            builder.add_node(node.clone());
            stats.added_node_count += 1;

            let erows = estmt.query_map(params![i64::from(nid.raw())], |r| {
                let kind = EdgeKind::from_u8(r.get::<_, u8>(1)?).unwrap_or(EdgeKind::References);
                let flags = EdgeFlags::from_bits_truncate(r.get::<_, u16>(3)?);
                let raw_conf: u8 = r.get::<_, u8>(4).unwrap_or(0);
                let confidence = if raw_conf == 0 {
                    flags.provenance().default_confidence_u8()
                } else {
                    raw_conf.min(100)
                };
                Ok(CsrEdgeInput {
                    src: *nid,
                    dst: NodeId(r.get::<_, u32>(0)?),
                    kind,
                    flags,
                    callsite_line: r.get::<_, u32>(2)?,
                    confidence,
                })
            })?;
            for row in erows {
                builder.add_edge(row?);
                stats.edge_count += 1;
            }
        }
    }

    Ok((builder.build(), stats))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pano_extract::extract_file;

    #[test]
    fn interface_hash_ignores_line_shifts_and_body_edits_but_detects_sig_changes() {
        let v1 = extract_file(
            "src/math.ts",
            b"export function add(a: number, b: number): number {\n  return a + b;\n}\nexport function sub(a: number, b: number): number {\n  return a - b;\n}\n",
        )
        .unwrap();
        let v2_body_only = extract_file(
            "src/math.ts",
            b"export function add(a: number, b: number): number {\n  // many extra lines\n  const x = a;\n  const y = b;\n  return x + y + 0;\n}\n\n\n\nexport function sub(a: number, b: number): number {\n  return a - b;\n}\n",
        )
        .unwrap();
        let v3_arity_change = extract_file(
            "src/math.ts",
            b"export function add(a: number, b: number, c: number): number {\n  return a + b + c;\n}\nexport function sub(a: number, b: number): number {\n  return a - b;\n}\n",
        )
        .unwrap();

        assert_eq!(
            compute_interface_hash(&v1),
            compute_interface_hash(&v2_body_only),
            "body-only edit shifting line spans must yield identical interface_hash"
        );
        assert_ne!(
            compute_interface_hash(&v1),
            compute_interface_hash(&v3_arity_change),
            "arity/signature change must invalidate interface_hash"
        );
    }
}
