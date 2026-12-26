//! `<10 ms` pre-edit virtual blast-radius simulator (`pano-query::simulate`).
//!
//! Evaluates hypothetical refactors (`Rename`, `Remove`, `ChangeSig`, `DropColumn`,
//! `ChangeRoute`) purely in memory over [`QueryEngine`] without touching disk,
//! computing exact broken callers, drifted cross-tier contracts, name collisions,
//! and minimal affected tests (`[OBS]` + static).

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::fs;
use std::time::Instant;

use pano_core::{ContractKind, EdgeFlags, EdgeKind, NodeId, NodeKind};
use serde::{Deserialize, Serialize};

use crate::engine::{
    ContractEndpoint, ContractGroup, ContractQuery, ImpactedSymbol, NodeDetail, QueryEngine,
    estimate_arity_from_signature, is_method_drift, normalize_contract_key, normalize_table_name,
    route_matches,
    same_table, split_http_method_and_path,
};
use crate::observed::{AffectedTest, tia_for_symbols};
use crate::Result;

/// Hypothetical code or contract edit to simulate pre-edit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VirtualEdit {
    /// Rename a symbol (checks callers, importers, overrides, and same-scope collisions).
    Rename { symbol: String, new_name: String },
    /// Delete a symbol (checks direct & transitive callers, implementors, and bound contracts).
    Remove { symbol: String },
    /// Change a function/method signature (checks arity/signature mismatch across callers).
    ChangeSig { symbol: String, new_sig: String },
    /// Drop a SQL table column (checks SQL/migration contracts and consumers referencing the column).
    DropColumn { table: String, column: String },
    /// Change an HTTP/gRPC/WS route path (checks all contract consumers still calling `old_route`).
    ChangeRoute { old_route: String, new_route: String },
}

/// Severity of a simulated breakage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakSeverity {
    Breaking,
    Warning,
}

/// Caller or reference broken by a [`VirtualEdit`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokenCaller {
    pub nid: NodeId,
    pub name: String,
    pub qualified_name: String,
    pub file_path: String,
    pub line: u32,
    pub edge_kind: EdgeKind,
    pub severity: BreakSeverity,
    pub reason: String,
}

/// Cross-tier contract broken or drifted by a [`VirtualEdit`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftedContract {
    pub contract_type: ContractKind,
    pub key: String,
    pub consumer_file: String,
    pub consumer_line: u32,
    pub consumer_nid: Option<NodeId>,
    pub consumer_symbol: Option<String>,
    pub severity: BreakSeverity,
    pub reason: String,
}

/// Name collision detected by [`VirtualEdit::Rename`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NameCollision {
    pub existing_nid: NodeId,
    pub existing_qualified_name: String,
    pub file_path: String,
    pub line: u32,
}

/// Complete virtual pre-edit impact report returned by [`simulate_edit`].
#[derive(Debug, Clone, Serialize)]
pub struct SimulationReport {
    pub edit: VirtualEdit,
    /// False when the edit names a symbol, route, table or column that is not in the index.
    /// Nothing was simulated in that case, so `breaking` is `None`.
    pub target_resolved: bool,
    /// Why the target did not resolve, with the closest known names.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unresolved_reason: Option<String>,
    pub resolved_targets: Vec<NodeDetail>,
    pub broken_callers: Vec<BrokenCaller>,
    pub transitive_impact: Vec<ImpactedSymbol>,
    pub drifted_contracts: Vec<DriftedContract>,
    pub name_collisions: Vec<NameCollision>,
    pub affected_tests: Vec<AffectedTest>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// Verdict: `None` (JSON `null`) means unknown, because the target did not resolve.
    #[serde(rename = "is_breaking")]
    pub breaking: Option<bool>,
    /// In-process shorthand for `breaking == Some(true)`. Not serialized: `false` here also
    /// covers "unknown", which a caller must not read as "safe".
    #[serde(skip)]
    pub is_breaking: bool,
    pub elapsed_us: u64,
    pub summary: String,
}

impl SimulationReport {
    /// Verdict as text: `true`, `false` or `unknown`.
    #[must_use]
    pub const fn breaking_label(&self) -> &'static str {
        match self.breaking {
            Some(true) => "true",
            Some(false) => "false",
            None => "unknown",
        }
    }

    fn unresolved(edit: VirtualEdit, reason: String, start: Instant) -> Self {
        Self {
            edit,
            target_resolved: false,
            summary: format!("target not resolved: {reason}"),
            unresolved_reason: Some(reason),
            resolved_targets: Vec::new(),
            broken_callers: Vec::new(),
            transitive_impact: Vec::new(),
            drifted_contracts: Vec::new(),
            name_collisions: Vec::new(),
            affected_tests: Vec::new(),
            warnings: Vec::new(),
            breaking: None,
            is_breaking: false,
            elapsed_us: start.elapsed().as_micros() as u64,
        }
    }
}

/// Simulate a [`VirtualEdit`] purely in memory without modifying disk.
pub fn simulate_edit(engine: &QueryEngine, edit: VirtualEdit) -> Result<SimulationReport> {
    let start = Instant::now();
    let mut resolved_targets: Vec<NodeDetail>;
    let mut broken_callers = Vec::new();
    let mut drifted_contracts = Vec::new();
    let mut name_collisions = Vec::new();
    let mut warnings = Vec::new();
    let seed_nids: Vec<NodeId>;
    let mut custom_prop_seeds: Option<Vec<NodeId>> = None;
    let mut extra_prop_seeds: Vec<NodeId> = Vec::new();
    // Edges (target, source) that the edit leaves intact.
    let mut unaffected: HashSet<(NodeId, NodeId)> = HashSet::new();

    match &edit {
        VirtualEdit::Rename { symbol, new_name } => {
            seed_nids = match resolve_symbol_targets(engine, symbol) {
                Ok(nids) => nids,
                Err(reason) => return Ok(SimulationReport::unresolved(edit, reason, start)),
            };
            resolved_targets = seed_nids
                .iter()
                .filter_map(|&n| engine.get_node_detail(n))
                .collect();

            let trimmed_new = new_name.trim();
            if !is_valid_rename_identifier(trimmed_new) {
                warnings.push(format!("`{trimmed_new}` is not a valid identifier"));
            }
            let target_groups = engine.contract_target_groups(symbol);
            let target_is_contract = !target_groups.is_empty();
            if target_is_contract {
                let target_keys: HashSet<&str> =
                    target_groups.iter().map(|g| g.key.as_str()).collect();
                let all_same_name = target_groups.iter().all(|g| {
                    let tail = g.key.rsplit("::").next().unwrap_or(&g.key);
                    tail == trimmed_new || g.key == trimmed_new
                });
                let seed_set: HashSet<NodeId> = seed_nids.iter().copied().collect();
                if !all_same_name {
                    let mut target_consumer_nids: HashSet<NodeId> = HashSet::new();
                    for g in &target_groups {
                        for cons in &g.consumers {
                            if let Some(n) = cons.nid {
                                target_consumer_nids.insert(n);
                            }
                            if let Some(rec) = engine.resolve_contract_endpoint_node(cons) {
                                target_consumer_nids.insert(rec.nid);
                            }
                        }
                    }
                    let mut reported_consumers: HashSet<(NodeId, u32)> = HashSet::new();
                    for &tid in &seed_nids {
                        for edge in engine.reverse_neighbors(tid) {
                            if edge.kind == EdgeKind::Contains || seed_set.contains(&edge.peer) {
                                continue;
                            }
                            if let Some(caller) = engine.get_node_detail(edge.peer) {
                                if caller.kind == NodeKind::Route
                                    || !edge.flags.contains(EdgeFlags::CROSS_TIER)
                                    || !target_consumer_nids.contains(&caller.nid)
                                {
                                    unaffected.insert((tid, caller.nid));
                                    continue;
                                }
                                let call_line = if edge.callsite_line > 0 {
                                    edge.callsite_line
                                } else {
                                    caller.start_line
                                };
                                reported_consumers.insert((caller.nid, call_line));
                                broken_callers.push(BrokenCaller {
                                    nid: caller.nid,
                                    name: caller.name,
                                    qualified_name: caller.qualified_name,
                                    file_path: caller.file_path,
                                    line: call_line,
                                    edge_kind: edge.kind,
                                    severity: BreakSeverity::Breaking,
                                    reason: format!(
                                        "{} references `{symbol}` which would be renamed to `{new_name}`",
                                        edge.kind.as_str()
                                    ),
                                });
                            }
                        }
                    }
                    for g in &target_groups {
                        let edge_kind = match g.contract_type {
                            ContractKind::Table
                            | ContractKind::Migration
                            | ContractKind::Env => EdgeKind::References,
                            _ => EdgeKind::Calls,
                        };
                        for cons in &g.consumers {
                            if let Some(rec) = engine.resolve_contract_endpoint_node(cons)
                                && !seed_set.contains(&rec.nid)
                                && !reported_consumers.iter().any(|(nid, _)| *nid == rec.nid)
                                && let Some(caller) = engine.get_node_detail(rec.nid)
                            {
                                let call_line = if cons.line > 0 {
                                    cons.line
                                } else {
                                    caller.start_line
                                };
                                reported_consumers.insert((caller.nid, call_line));
                                broken_callers.push(BrokenCaller {
                                    nid: caller.nid,
                                    name: caller.name,
                                    qualified_name: caller.qualified_name,
                                    file_path: caller.file_path,
                                    line: call_line,
                                    edge_kind,
                                    severity: BreakSeverity::Breaking,
                                    reason: format!(
                                        "{} references `{symbol}` which would be renamed to `{new_name}`",
                                        edge_kind.as_str()
                                    ),
                                });
                            }
                        }
                    }
                    collect_bound_contract_drift(
                        engine,
                        &seed_set,
                        &format!("contract `{symbol}` renamed to `{new_name}`"),
                        BreakSeverity::Breaking,
                        |group| target_keys.contains(group.key.as_str()),
                        |_| true,
                        &mut drifted_contracts,
                    )?;
                } else {
                    for &tid in &seed_nids {
                        for edge in engine.reverse_neighbors(tid) {
                            unaffected.insert((tid, edge.peer));
                        }
                    }
                }
                custom_prop_seeds = Some(Vec::new());
            } else {
            for target in &resolved_targets {
                if target.name == trimmed_new {
                    for edge in engine.reverse_neighbors(target.nid) {
                        unaffected.insert((target.nid, edge.peer));
                    }
                }
            }
            let changed_targets: Vec<&NodeDetail> = resolved_targets
                .iter()
                .filter(|d| d.name != trimmed_new)
                .collect();
            let changed_nids: Vec<NodeId> = changed_targets.iter().map(|d| d.nid).collect();
            let changed_set: HashSet<NodeId> = changed_nids.iter().copied().collect();

            // Check same-file / same-package name collisions with `new_name`.
            let target_files: HashSet<_> = changed_targets.iter().map(|d| d.file_id).collect();
            let seed_set: HashSet<NodeId> = seed_nids.iter().copied().collect();
            if !target_files.is_empty() {
                for existing_nid in engine.lookup_symbol_nodes(trimmed_new) {
                    if seed_set.contains(&existing_nid) {
                        continue;
                    }
                    if let Some(ed) = engine.get_node_detail(existing_nid) {
                        if target_files.contains(&ed.file_id) && ed.name == trimmed_new {
                            name_collisions.push(NameCollision {
                                existing_nid: ed.nid,
                                existing_qualified_name: ed.qualified_name,
                                file_path: ed.file_path,
                                line: ed.start_line,
                            });
                        }
                    }
                }
            }

            let old_names: HashSet<&str> =
                changed_targets.iter().map(|d| d.name.as_str()).collect();
            if !changed_set.is_empty() {
                let report = engine.contracts(&ContractQuery::default())?;
                let mut name_consumers: HashSet<NodeId> = HashSet::new();
                for group in &report.groups {
                    if defines_contract(group, &changed_set) && is_keyed_by_name(group, &old_names)
                    {
                        name_consumers.extend(group.consumers.iter().filter_map(|c| c.nid));
                    }
                }
                for target in &changed_targets {
                    for edge in engine.reverse_neighbors(target.nid) {
                        let spells_name = if edge.flags.contains(EdgeFlags::CROSS_TIER) {
                            name_consumers.contains(&edge.peer)
                        } else {
                            !is_decorator_of(engine, edge.peer, target)
                        };
                        if !spells_name {
                            unaffected.insert((target.nid, edge.peer));
                        }
                    }
                }
                for &tid in &changed_nids {
                    for edge in engine.reverse_neighbors(tid) {
                        if edge.kind == EdgeKind::Contains
                            || seed_set.contains(&edge.peer)
                            || unaffected.contains(&(tid, edge.peer))
                        {
                            continue;
                        }
                        if let Some(caller) = engine.get_node_detail(edge.peer) {
                            broken_callers.push(BrokenCaller {
                                nid: caller.nid,
                                name: caller.name,
                                qualified_name: caller.qualified_name,
                                file_path: caller.file_path,
                                line: if edge.callsite_line > 0 {
                                    edge.callsite_line
                                } else {
                                    caller.start_line
                                },
                                edge_kind: edge.kind,
                                severity: BreakSeverity::Breaking,
                                reason: format!(
                                    "{} references `{symbol}` which would be renamed to `{new_name}`",
                                    edge.kind.as_str()
                                ),
                            });
                        }
                    }
                    for iface_m in interface_override_targets(engine, tid) {
                        if !extra_prop_seeds.contains(&iface_m) {
                            extra_prop_seeds.push(iface_m);
                        }
                        let iface_label = engine
                            .get_node_detail(iface_m)
                            .map(|d| d.qualified_name)
                            .unwrap_or_else(|| symbol.clone());
                        for edge in engine.reverse_neighbors(iface_m) {
                            if matches!(edge.kind, EdgeKind::Contains | EdgeKind::Overrides)
                                || seed_set.contains(&edge.peer)
                            {
                                continue;
                            }
                            if let Some(caller) = engine.get_node_detail(edge.peer) {
                                broken_callers.push(BrokenCaller {
                                    nid: caller.nid,
                                    name: caller.name,
                                    qualified_name: caller.qualified_name,
                                    file_path: caller.file_path,
                                    line: if edge.callsite_line > 0 {
                                        edge.callsite_line
                                    } else {
                                        caller.start_line
                                    },
                                    edge_kind: edge.kind,
                                    severity: BreakSeverity::Breaking,
                                    reason: format!(
                                        "{} dispatches through interface `{iface_label}` implemented by `{symbol}` (renamed to `{new_name}`)",
                                        edge.kind.as_str()
                                    ),
                                });
                            }
                        }
                    }
                }

                collect_bound_contract_drift(
                    engine,
                    &changed_set,
                    &format!("symbol `{symbol}` renamed to `{new_name}`"),
                    BreakSeverity::Warning,
                    |group| is_keyed_by_name(group, &old_names),
                    |_| true,
                    &mut drifted_contracts,
                )?;
            }
            custom_prop_seeds = Some(changed_nids);
            }
        }

        VirtualEdit::Remove { symbol } => {
            seed_nids = match resolve_symbol_targets(engine, symbol) {
                Ok(nids) => nids,
                Err(reason) => return Ok(SimulationReport::unresolved(edit, reason, start)),
            };
            resolved_targets = seed_nids
                .iter()
                .filter_map(|&n| engine.get_node_detail(n))
                .collect();
            let seed_set: HashSet<NodeId> = seed_nids.iter().copied().collect();

            let report = engine.contracts(&ContractQuery::default())?;
            let served = served_paths(&report.groups, |_, p| {
                p.nid.is_some_and(|n| seed_set.contains(&n))
            });
            let dynamic = dynamic_method_callers(&report.groups, &seed_set, &served);
            let target_groups = engine.contract_target_groups(symbol);
            let target_is_contract = !target_groups.is_empty();
            let target_keys: HashSet<&str> =
                target_groups.iter().map(|g| g.key.as_str()).collect();
            let mut target_consumer_nids: HashSet<NodeId> = HashSet::new();
            for g in &target_groups {
                for cons in &g.consumers {
                    if let Some(n) = cons.nid {
                        target_consumer_nids.insert(n);
                    }
                    if let Some(rec) = engine.resolve_contract_endpoint_node(cons) {
                        target_consumer_nids.insert(rec.nid);
                    }
                }
            }
            for &tid in &seed_nids {
                for edge in engine.reverse_neighbors(tid) {
                    if edge.kind == EdgeKind::Contains || seed_set.contains(&edge.peer) {
                        continue;
                    }
                    if let Some(caller) = engine.get_node_detail(edge.peer) {
                        if target_is_contract
                            && (caller.kind == NodeKind::Route
                                || !edge.flags.contains(EdgeFlags::CROSS_TIER)
                                || !target_consumer_nids.contains(&caller.nid))
                        {
                            unaffected.insert((tid, caller.nid));
                            continue;
                        }
                        let (severity, note) = consumer_severity(
                            edge.flags.contains(EdgeFlags::CROSS_TIER)
                                && dynamic.contains(&caller.nid),
                            BreakSeverity::Breaking,
                        );
                        broken_callers.push(BrokenCaller {
                            nid: caller.nid,
                            name: caller.name,
                            qualified_name: caller.qualified_name,
                            file_path: caller.file_path,
                            line: if edge.callsite_line > 0 {
                                edge.callsite_line
                            } else {
                                caller.start_line
                            },
                            edge_kind: edge.kind,
                            severity,
                            reason: format!(
                                "{note}dangling {} to removed symbol `{symbol}`",
                                edge.kind.as_str()
                            ),
                        });
                    }
                }
                if !target_is_contract {
                    for iface_m in interface_override_targets(engine, tid) {
                        if !extra_prop_seeds.contains(&iface_m) {
                            extra_prop_seeds.push(iface_m);
                        }
                        let iface_label = engine
                            .get_node_detail(iface_m)
                            .map(|d| d.qualified_name)
                            .unwrap_or_else(|| symbol.clone());
                        for edge in engine.reverse_neighbors(iface_m) {
                            if matches!(edge.kind, EdgeKind::Contains | EdgeKind::Overrides)
                                || seed_set.contains(&edge.peer)
                            {
                                continue;
                            }
                            if let Some(caller) = engine.get_node_detail(edge.peer) {
                                broken_callers.push(BrokenCaller {
                                    nid: caller.nid,
                                    name: caller.name,
                                    qualified_name: caller.qualified_name,
                                    file_path: caller.file_path,
                                    line: if edge.callsite_line > 0 {
                                        edge.callsite_line
                                    } else {
                                        caller.start_line
                                    },
                                    edge_kind: edge.kind,
                                    severity: BreakSeverity::Breaking,
                                    reason: format!(
                                        "dangling {} through interface `{iface_label}` implemented by removed symbol `{symbol}`",
                                        edge.kind.as_str()
                                    ),
                                });
                            }
                        }
                    }
                }
            }

            collect_bound_contract_drift(
                engine,
                &seed_set,
                &format!("producer symbol `{symbol}` removed"),
                BreakSeverity::Breaking,
                |group| !target_is_contract || target_keys.contains(group.key.as_str()),
                |group| is_served(group, &served),
                &mut drifted_contracts,
            )?;

            // Flag HTTP consumers whose URL has an unresolved base-URL prefix
            // (`/{unresolved_prefix}/...`) whose suffix matches a removed producer route.
            let unresolved_marker = pano_contracts::escape::UNRESOLVED_PREFIX;
            let mut seen_unresolved: HashSet<(String, String, u32)> = HashSet::new();
            for group in &report.groups {
                if group.contract_type != ContractKind::Http
                    || !defines_contract(group, &seed_set)
                    || (target_is_contract && !target_keys.contains(group.key.as_str()))
                {
                    continue;
                }
                let Some((prod_verb, prod_path)) = split_http_method_and_path(&group.key) else {
                    continue;
                };
                let prod_label = route_label(group);
                for other in &report.groups {
                    if other.contract_type != ContractKind::Http || other.consumers.is_empty() {
                        continue;
                    }
                    let Some((cons_verb, cons_path)) = split_http_method_and_path(&other.key) else {
                        continue;
                    };
                    let Some(suffix) = cons_path.strip_prefix(unresolved_marker) else {
                        continue;
                    };
                    if suffix.is_empty() || suffix == "/" || !suffix.starts_with('/') {
                        continue;
                    }
                    let verb_matches = cons_verb == prod_verb
                        || cons_verb == "ANY"
                        || prod_verb == "ANY";
                    if !verb_matches
                        || !unresolved_suffix_matches_route(&prod_path, suffix)
                        || http_path_segment_count(&prod_path)
                            != unresolved_prefix_max_segments(&report.groups, &cons_verb, suffix)
                    {
                        continue;
                    }
                    for cons in &other.consumers {
                        if seen_unresolved.insert((
                            other.key.clone(),
                            cons.file_path.clone(),
                            cons.line,
                        )) {
                            drifted_contracts.push(DriftedContract {
                                contract_type: other.contract_type,
                                key: other.key.clone(),
                                consumer_file: cons.file_path.clone(),
                                consumer_line: cons.line,
                                consumer_nid: cons.nid,
                                consumer_symbol: cons.symbol_name.clone(),
                                severity: BreakSeverity::Breaking,
                                reason: format!(
                                    "[Unresolved base URL] consumer calls `{cons_verb} {cons_path}` whose suffix matches removed `{prod_label}`"
                                ),
                            });
                        }
                        if let Some(cnid) = cons.nid
                            && !seed_set.contains(&cnid)
                            && let Some(cd) = engine.get_node_detail(cnid)
                        {
                            broken_callers.push(BrokenCaller {
                                nid: cd.nid,
                                name: cd.name,
                                qualified_name: cd.qualified_name,
                                file_path: cd.file_path,
                                line: cons.line,
                                edge_kind: EdgeKind::Calls,
                                severity: BreakSeverity::Breaking,
                                reason: format!(
                                    "[Unresolved base URL] calls `{cons_verb} {cons_path}` which may target removed `{prod_label}`"
                                ),
                            });
                        }
                    }
                }
            }
            if target_is_contract {
                custom_prop_seeds = Some(Vec::new());
            }
        }

        VirtualEdit::ChangeSig { symbol, new_sig } => {
            seed_nids = match resolve_symbol_targets(engine, symbol) {
                Ok(nids) => nids,
                Err(reason) => return Ok(SimulationReport::unresolved(edit, reason, start)),
            };
            resolved_targets = seed_nids
                .iter()
                .filter_map(|&n| engine.get_node_detail(n))
                .collect();
            let seed_set: HashSet<NodeId> = seed_nids.iter().copied().collect();
            let new_parsed = ParsedSig::parse(new_sig);
            let new_arity = new_parsed.as_ref().map_or_else(
                || estimate_arity_from_signature(new_sig),
                |p| {
                    u8::try_from(
                        p.regular_params.len()
                            + usize::from(p.has_var_pos)
                            + usize::from(p.has_var_kwargs),
                    )
                    .unwrap_or(255)
                },
            );

            for target in &resolved_targets {
                let old_parsed = target.signature.as_deref().and_then(ParsedSig::parse);
                let is_noop = target
                    .signature
                    .as_deref()
                    .is_some_and(|s| s.trim() == new_sig.trim())
                    || (old_parsed.is_some() && old_parsed == new_parsed);
                if is_noop {
                    for edge in engine.reverse_neighbors(target.nid) {
                        unaffected.insert((target.nid, edge.peer));
                    }
                    continue;
                }
                let old_arity = old_parsed.as_ref().map_or(target.arity, |p| {
                    u8::try_from(
                        p.regular_params.len()
                            + usize::from(p.has_var_pos)
                            + usize::from(p.has_var_kwargs),
                    )
                    .unwrap_or(255)
                });
                let arity_changed = old_arity != 255 && new_arity != 255 && old_arity != new_arity;
                let sig_changed = target.signature.as_deref() != Some(new_sig.as_str());
                let optional_only =
                    is_backward_compatible_sig_addition(target.signature.as_deref(), new_sig);
                let severity = if optional_only {
                    BreakSeverity::Warning
                } else if arity_changed || sig_changed {
                    BreakSeverity::Breaking
                } else {
                    BreakSeverity::Warning
                };

                for edge in engine.reverse_neighbors(target.nid) {
                    if !matches!(
                        edge.kind,
                        EdgeKind::Calls | EdgeKind::Overrides | EdgeKind::Instantiates | EdgeKind::References
                    ) || edge.flags.contains(EdgeFlags::CROSS_TIER)
                        || seed_set.contains(&edge.peer)
                    {
                        continue;
                    }
                    if let Some(caller) = engine.get_node_detail(edge.peer) {
                        let call_line = if edge.callsite_line > 0 {
                            edge.callsite_line
                        } else {
                            caller.start_line
                        };
                        if edge.kind == EdgeKind::Calls
                            && !optional_only
                            && callsite_is_compatible_with_new_sig(
                                engine,
                                &caller.file_path,
                                call_line,
                                &target.name,
                                target.signature.as_deref(),
                                new_sig,
                            )
                        {
                            continue;
                        }
                        let reason = if optional_only {
                            format!(
                                "optional trailing parameter added to `{}` -> `{new_sig}` ({} site remains compatible)",
                                target.qualified_name,
                                edge.kind.as_str()
                            )
                        } else if arity_changed {
                            format!(
                                "arity change on `{}` ({} -> {} params) breaks {} site",
                                target.qualified_name,
                                old_arity,
                                new_arity,
                                edge.kind.as_str()
                            )
                        } else {
                            format!(
                                "signature change on `{}` -> `{new_sig}` affects {} site",
                                target.qualified_name,
                                edge.kind.as_str()
                            )
                        };
                        broken_callers.push(BrokenCaller {
                            nid: caller.nid,
                            name: caller.name,
                            qualified_name: caller.qualified_name,
                            file_path: caller.file_path,
                            line: call_line,
                            edge_kind: edge.kind,
                            severity,
                            reason,
                        });
                    }
                }
                for iface_m in interface_override_targets(engine, target.nid) {
                    if !extra_prop_seeds.contains(&iface_m) {
                        extra_prop_seeds.push(iface_m);
                    }
                    let iface_label = engine
                        .get_node_detail(iface_m)
                        .map(|d| d.qualified_name)
                        .unwrap_or_else(|| target.qualified_name.clone());
                    for edge in engine.reverse_neighbors(iface_m) {
                        if !matches!(
                            edge.kind,
                            EdgeKind::Calls | EdgeKind::Instantiates | EdgeKind::References
                        ) || edge.flags.contains(EdgeFlags::CROSS_TIER)
                            || seed_set.contains(&edge.peer)
                        {
                            continue;
                        }
                        if let Some(caller) = engine.get_node_detail(edge.peer) {
                            let call_line = if edge.callsite_line > 0 {
                                edge.callsite_line
                            } else {
                                caller.start_line
                            };
                            broken_callers.push(BrokenCaller {
                                nid: caller.nid,
                                name: caller.name,
                                qualified_name: caller.qualified_name,
                                file_path: caller.file_path,
                                line: call_line,
                                edge_kind: edge.kind,
                                severity,
                                reason: format!(
                                    "signature change on `{}` -> `{new_sig}` affects {} site via interface `{iface_label}`",
                                    target.qualified_name,
                                    edge.kind.as_str()
                                ),
                            });
                        }
                    }
                }
            }

            collect_bound_contract_drift(
                engine,
                &seed_set,
                &format!("signature of `{symbol}` changed to `{new_sig}`"),
                BreakSeverity::Warning,
                |group| {
                    matches!(
                        group.contract_type,
                        ContractKind::Grpc | ContractKind::GraphQl
                    )
                },
                |_| true,
                &mut drifted_contracts,
            )?;
        }

        VirtualEdit::DropColumn { table, column } => {
            let mut touched_nids = BTreeSet::new();
            if let Err(reason) = simulate_drop_column(
                engine,
                table,
                column,
                &mut drifted_contracts,
                &mut touched_nids,
            )? {
                return Ok(SimulationReport::unresolved(edit, reason, start));
            }
            seed_nids = touched_nids.into_iter().collect();
            resolved_targets = seed_nids
                .iter()
                .filter_map(|&n| engine.get_node_detail(n))
                .collect();
        }

        VirtualEdit::ChangeRoute {
            old_route,
            new_route,
        } => {
            let report = engine.contracts(&ContractQuery {
                types: vec![ContractKind::Http, ContractKind::Grpc, ContractKind::Ws],
                ..ContractQuery::default()
            })?;
            let groups = match resolve_route_groups(engine, &report.groups, old_route) {
                Ok(groups) => groups,
                Err(reason) => return Ok(SimulationReport::unresolved(edit, reason, start)),
            };

            let moved: HashSet<&str> = groups
                .iter()
                .filter(|g| !route_matches(g, new_route))
                .map(|g| g.key.as_str())
                .collect();
            let mut served = served_paths(&report.groups, |g, _| moved.contains(g.key.as_str()));
            // `GET /a` -> `POST /a` changes the method only, so the path keeps its handler.
            let new_key = normalize_contract_key(ContractKind::Http, new_route);
            served.extend(split_http_method_and_path(&new_key).map(|(_, path)| path));

            let mut touched_nids = BTreeSet::new();
            for group in &groups {
                touched_nids.extend(group.producers.iter().filter_map(|prod| prod.nid));
                if !moved.contains(group.key.as_str()) {
                    continue;
                }
                let old_label = route_label(group);
                let served = is_served(group, &served);
                for cons in &group.consumers {
                    let (severity, note) =
                        consumer_severity(cons.any_method && served, BreakSeverity::Breaking);
                    drifted_contracts.push(DriftedContract {
                        contract_type: group.contract_type,
                        key: group.key.clone(),
                        consumer_file: cons.file_path.clone(),
                        consumer_line: cons.line,
                        consumer_nid: cons.nid,
                        consumer_symbol: cons.symbol_name.clone(),
                        severity,
                        reason: format!(
                            "{note}consumer still calls `{old_label}` after route change to `{new_route}`"
                        ),
                    });
                    if let Some(cnid) = cons.nid {
                        touched_nids.insert(cnid);
                        if let Some(cd) = engine.get_node_detail(cnid) {
                            broken_callers.push(BrokenCaller {
                                nid: cd.nid,
                                name: cd.name,
                                qualified_name: cd.qualified_name,
                                file_path: cd.file_path,
                                line: cons.line,
                                edge_kind: EdgeKind::Calls,
                                severity,
                                reason: format!(
                                    "{note}calls old route `{old_label}` (changed to `{new_route}`)"
                                ),
                            });
                        }
                    }
                }
            }

            // Consumers whose base URL could not be statically resolved (`/{unresolved_prefix}/...`)
            // may target any moved route sharing their path suffix and compatible HTTP verb.
            let unresolved_marker = pano_contracts::escape::UNRESOLVED_PREFIX;
            for group in &groups {
                if !moved.contains(group.key.as_str()) {
                    continue;
                }
                let Some((prod_verb, prod_path)) = split_http_method_and_path(&group.key) else {
                    continue;
                };
                let old_label = route_label(group);
                for other in &report.groups {
                    if other.consumers.is_empty() {
                        continue;
                    }
                    let Some((cons_verb, cons_path)) = split_http_method_and_path(&other.key) else {
                        continue;
                    };
                    let Some(suffix) = cons_path.strip_prefix(unresolved_marker) else {
                        continue;
                    };
                    if suffix.is_empty() || suffix == "/" || !suffix.starts_with('/') {
                        continue;
                    }
                    let path_matches = unresolved_suffix_matches_route(&prod_path, suffix);
                    let verb_matches = cons_verb == prod_verb
                        || cons_verb == "ANY"
                        || prod_verb == "ANY";
                    if !path_matches || !verb_matches {
                        continue;
                    }
                    for cons in &other.consumers {
                        drifted_contracts.push(DriftedContract {
                            contract_type: other.contract_type,
                            key: other.key.clone(),
                            consumer_file: cons.file_path.clone(),
                            consumer_line: cons.line,
                            consumer_nid: cons.nid,
                            consumer_symbol: cons.symbol_name.clone(),
                            severity: BreakSeverity::Breaking,
                            reason: format!(
                                "[Unresolved base URL] consumer calls `{cons_verb} {cons_path}` whose suffix matches `{old_label}` (changed to `{new_route}`)"
                            ),
                        });
                        if let Some(cnid) = cons.nid {
                            touched_nids.insert(cnid);
                            if let Some(cd) = engine.get_node_detail(cnid) {
                                broken_callers.push(BrokenCaller {
                                    nid: cd.nid,
                                    name: cd.name,
                                    qualified_name: cd.qualified_name,
                                    file_path: cd.file_path,
                                    line: cons.line,
                                    edge_kind: EdgeKind::Calls,
                                    severity: BreakSeverity::Breaking,
                                    reason: format!(
                                        "[Unresolved base URL] calls `{cons_verb} {cons_path}` which may target `{old_label}` (changed to `{new_route}`)"
                                    ),
                                });
                            }
                        }
                    }
                }
            }

            let moved_keys: HashSet<&str> = groups.iter().map(|g| g.key.as_str()).collect();
            for other in &report.groups {
                if moved_keys.contains(other.key.as_str()) || !route_matches(other, new_route) {
                    continue;
                }
                for prod in &other.producers {
                    name_collisions.push(NameCollision {
                        existing_nid: prod.nid.unwrap_or(NodeId::INVALID),
                        existing_qualified_name: format!(
                            "{} ({})",
                            route_label(other),
                            prod.symbol_name.as_deref().unwrap_or(&prod.file_path)
                        ),
                        file_path: prod.file_path.clone(),
                        line: prod.line,
                    });
                }
            }

            seed_nids = touched_nids.into_iter().collect();
            resolved_targets = seed_nids
                .iter()
                .filter_map(|&n| engine.get_node_detail(n))
                .collect();
        }
    }

    // Propagate transitive impact (2 hops beyond broken callers / seeds)
    let mut prop_seeds: Vec<NodeId> = custom_prop_seeds.unwrap_or_else(|| seed_nids.clone());
    for extra in extra_prop_seeds {
        if !prop_seeds.contains(&extra) {
            prop_seeds.push(extra);
        }
    }
    for bc in &broken_callers {
        if !prop_seeds.contains(&bc.nid) {
            prop_seeds.push(bc.nid);
        }
    }
    let transitive_impact = collect_transitive_impact(engine, &prop_seeds, &unaffected, 2);
    let tia = tia_for_symbols(engine, &prop_seeds, 3);

    name_collisions.sort_by(|a, b| {
        a.file_path
            .cmp(&b.file_path)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.existing_qualified_name.cmp(&b.existing_qualified_name))
            .then_with(|| a.existing_nid.cmp(&b.existing_nid))
    });
    name_collisions.dedup_by(|a, b| {
        a.file_path == b.file_path
            && a.line == b.line
            && a.existing_qualified_name == b.existing_qualified_name
    });

    broken_callers.sort_by(|a, b| {
        a.nid
            .cmp(&b.nid)
            .then_with(|| {
                (a.severity != BreakSeverity::Breaking)
                    .cmp(&(b.severity != BreakSeverity::Breaking))
            })
            .then_with(|| a.line.cmp(&b.line))
    });
    broken_callers.dedup_by(|a, b| a.nid == b.nid);
    broken_callers.sort_by(|a, b| {
        a.file_path
            .cmp(&b.file_path)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.qualified_name.cmp(&b.qualified_name))
    });

    let is_breaking = !name_collisions.is_empty()
        || broken_callers
            .iter()
            .any(|c| c.severity == BreakSeverity::Breaking)
        || drifted_contracts
            .iter()
            .any(|d| d.severity == BreakSeverity::Breaking);

    let elapsed_us = start.elapsed().as_micros() as u64;
    let breaking_caller_count = broken_callers
        .iter()
        .filter(|c| c.severity == BreakSeverity::Breaking)
        .count();
    let warning_caller_count = broken_callers.len() - breaking_caller_count;
    let caller_summary = if warning_caller_count > 0 {
        format!(
            "{breaking_caller_count} broken caller(s), {warning_caller_count} compatible/warning caller(s)"
        )
    } else {
        format!("{breaking_caller_count} broken caller(s)")
    };
    let summary = format!(
        "{caller_summary}, {} drifted contract(s), {} collision(s), {} affected test(s) ({:.2} ms)",
        drifted_contracts.len(),
        name_collisions.len(),
        tia.affected_tests.len(),
        (elapsed_us as f64) / 1000.0
    );

    resolved_targets.sort_by(|a, b| {
        a.file_path
            .cmp(&b.file_path)
            .then_with(|| a.start_line.cmp(&b.start_line))
            .then_with(|| a.qualified_name.cmp(&b.qualified_name))
            .then_with(|| a.nid.cmp(&b.nid))
    });

    Ok(SimulationReport {
        edit,
        target_resolved: true,
        unresolved_reason: None,
        resolved_targets,
        broken_callers,
        transitive_impact,
        drifted_contracts,
        name_collisions,
        affected_tests: tia.affected_tests,
        warnings,
        breaking: Some(is_breaking),
        is_breaking,
        elapsed_us,
        summary,
    })
}

fn is_valid_rename_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_alphabetic() || first == '_' || first == '$') {
        return false;
    }
    chars.all(|c| c.is_alphanumeric() || matches!(c, '_' | '$' | '?' | '!'))
}

fn interface_override_targets(engine: &QueryEngine, tid: NodeId) -> Vec<NodeId> {
    let mut out = Vec::new();
    for edge in engine.forward_neighbors(tid) {
        if edge.kind != EdgeKind::Overrides {
            continue;
        }
        let is_iface_member = engine.reverse_neighbors(edge.peer).into_iter().any(|rev| {
            rev.kind == EdgeKind::Contains
                && engine.get_node(rev.peer).is_some_and(|p| {
                    matches!(
                        p.kind,
                        NodeKind::Interface | NodeKind::Trait | NodeKind::Protocol
                    )
                })
        });
        if is_iface_member && !out.contains(&edge.peer) {
            out.push(edge.peer);
        }
    }
    out
}

/// True when an unresolved-prefix client path suffix (e.g. `/things/3`) matches a producer
/// route template (`/things/{param}` or `/api/v1/things/{param}`).
pub(crate) fn http_path_segment_count(path: &str) -> usize {
    path.split('/').filter(|s| !s.is_empty()).count()
}

pub(crate) fn unresolved_prefix_max_segments(
    groups: &[ContractGroup],
    cons_verb: &str,
    suffix: &str,
) -> usize {
    groups
        .iter()
        .filter(|g| {
            g.contract_type == ContractKind::Http
                && (!g.producers.is_empty() || !g.schemas.is_empty())
        })
        .filter_map(|g| split_http_method_and_path(&g.key))
        .filter(|(g_verb, g_path)| {
            (cons_verb == g_verb || cons_verb == "ANY" || g_verb == "ANY")
                && unresolved_suffix_matches_route(g_path, suffix)
        })
        .map(|(_, g_path)| http_path_segment_count(&g_path))
        .max()
        .unwrap_or(0)
}

pub(crate) fn unresolved_suffix_matches_route(prod_path: &str, suffix: &str) -> bool {
    if prod_path == suffix || prod_path.ends_with(suffix) {
        return true;
    }
    if pano_contracts::http_template_specificity(prod_path, suffix).is_some() {
        return true;
    }
    for (idx, ch) in prod_path.char_indices() {
        if idx > 0
            && ch == '/'
            && pano_contracts::http_template_specificity(&prod_path[idx..], suffix).is_some()
        {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedParam {
    name: String,
    type_norm: Option<String>,
    core: String,
    optional: bool,
    positional_only: bool,
    keyword_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedSig {
    regular_params: Vec<ParsedParam>,
    has_var_pos: bool,
    var_pos_idx: usize,
    var_pos_type: Option<String>,
    has_var_kwargs: bool,
    return_type: Option<String>,
}

impl ParsedSig {
    fn parse(sig: &str) -> Option<Self> {
        let raw_params = extract_param_list(sig)?;
        let mut regular_params: Vec<ParsedParam> = Vec::new();
        let mut has_var_pos = false;
        let mut var_pos_idx = 0usize;
        let mut var_pos_type = None;
        let mut has_var_kwargs = false;
        let mut seen_bare_star = false;

        for raw in raw_params {
            let trimmed = raw.trim();
            if trimmed.is_empty() || is_receiver_param(trimmed) {
                continue;
            }
            if trimmed == "*" {
                seen_bare_star = true;
                continue;
            }
            if trimmed == "/" {
                for p in &mut regular_params {
                    p.positional_only = true;
                }
                continue;
            }
            if trimmed.starts_with("**") {
                has_var_kwargs = true;
                continue;
            }
            if trimmed.starts_with("...") || trimmed.starts_with('*') {
                if !has_var_pos {
                    has_var_pos = true;
                    var_pos_idx = regular_params.len();
                    let no_default = trimmed.split('=').next().unwrap_or(trimmed).trim();
                    var_pos_type = no_default
                        .split_once(':')
                        .map(|(_, rhs)| rhs.split_whitespace().collect::<Vec<_>>().join(" "))
                        .filter(|s| !s.is_empty());
                }
                continue;
            }
            let no_default = trimmed.split('=').next().unwrap_or(trimmed).trim();
            let (lhs, type_norm) = match no_default.split_once(':') {
                Some((l, r)) => {
                    let tn = r.split_whitespace().collect::<Vec<_>>().join(" ");
                    (l.trim(), (!tn.is_empty()).then_some(tn))
                }
                None => (no_default, None),
            };
            let optional = trimmed.contains('=') || lhs.ends_with('?');
            let name = lhs
                .trim_end_matches('?')
                .trim()
                .trim_start_matches("mut ")
                .trim()
                .to_owned();
            let core = normalize_param_core(trimmed);
            regular_params.push(ParsedParam {
                name,
                type_norm,
                core,
                optional,
                positional_only: false,
                keyword_only: seen_bare_star,
            });
        }

        Some(Self {
            regular_params,
            has_var_pos,
            var_pos_idx,
            var_pos_type,
            has_var_kwargs,
            return_type: extract_return_type(sig),
        })
    }
}

/// True when `new_sig` keeps every existing parameter in order and only appends trailing
/// optional or variadic parameters (e.g. `def f(a)` -> `def f(a, b=None)`, `f(a: number)` ->
/// `f(a: number, b?: string)`).
fn is_backward_compatible_sig_addition(old_sig: Option<&str>, new_sig: &str) -> bool {
    let Some(old_sig) = old_sig else {
        return false;
    };
    let (Some(old), Some(new)) = (ParsedSig::parse(old_sig), ParsedSig::parse(new_sig)) else {
        return false;
    };
    if let (Some(or), Some(nr)) = (&old.return_type, &new.return_type)
        && or != nr
    {
        return false;
    }
    if new.regular_params.len() < old.regular_params.len() {
        return false;
    }
    let added_regular = new.regular_params.len() > old.regular_params.len();
    let added_var =
        (!old.has_var_pos && new.has_var_pos) || (!old.has_var_kwargs && new.has_var_kwargs);
    if !added_regular && !added_var {
        return false;
    }
    for (o, n) in old.regular_params.iter().zip(new.regular_params.iter()) {
        if o.core != n.core || (!o.keyword_only && n.keyword_only) || (!o.positional_only && n.positional_only) {
            return false;
        }
    }
    new.regular_params[old.regular_params.len()..]
        .iter()
        .all(|p| p.optional)
}

fn is_receiver_param(param: &str) -> bool {
    let clean = param.trim();
    matches!(clean, "self" | "&self" | "&mut self" | "mut self" | "this" | "cls")
        || clean.starts_with("self:")
        || clean.starts_with("this:")
}

/// Normalize a parameter declaration (`a?: number = 1` -> `a: number`) so comparing prefix
/// parameters ignores only optionality/default changes while catching type/name changes.
fn normalize_param_core(param: &str) -> String {
    let no_default = param.split('=').next().unwrap_or(param).trim();
    let core = if let Some((lhs, rhs)) = no_default.split_once(':') {
        format!(
            "{}: {}",
            lhs.trim().trim_end_matches('?').trim(),
            rhs.trim()
        )
    } else {
        no_default.trim_end_matches('?').trim().to_owned()
    };
    core.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Extract the normalized return-type suffix following the closing `)` of a signature
/// (e.g. `(a: number): number` -> `Some("number")`, `(a: i32) -> bool` -> `Some("bool")`).
fn extract_return_type(sig: &str) -> Option<String> {
    let open = sig.find('(')?;
    let mut depth = 0usize;
    let mut close = None;
    for (i, ch) in sig[open..].char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    close = Some(open + i);
                    break;
                }
            }
            _ => {}
        }
    }
    let tail = sig[close? + 1..].trim();
    let stripped = tail
        .strip_prefix("->")
        .or_else(|| tail.strip_prefix(':'))
        .map(str::trim)?;
    if stripped.is_empty() {
        return None;
    }
    Some(stripped.split_whitespace().collect::<Vec<_>>().join(" "))
}

/// If a call argument is a named keyword argument (`ident = expr`) at nesting depth 0
/// (excluding `==`, `!=`, `<=`, `>=`, `=>`, and `=` inside quotes), return `Some(ident)`.
fn split_named_keyword_arg(arg: &str) -> Option<&str> {
    let bytes = arg.as_bytes();
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' | b'"' | b'`' => quote = Some(b),
            b'(' | b'[' | b'{' | b'<' => depth += 1,
            b')' | b']' | b'}' | b'>' => depth = depth.saturating_sub(1),
            b'=' if depth == 0 => {
                let prev = i.checked_sub(1).map(|p| bytes[p]);
                let next = bytes.get(i + 1).copied();
                if matches!(prev, Some(b'=' | b'!' | b'<' | b'>'))
                    || matches!(next, Some(b'=' | b'>'))
                {
                    i += 1;
                    continue;
                }
                let lhs = arg[..i].trim();
                if !lhs.is_empty()
                    && lhs
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'_')
                    && !lhs.as_bytes()[0].is_ascii_digit()
                {
                    return Some(lhs);
                }
                return None;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Inspect the actual callsite at `file_path:call_line` and return `true` when every call to
/// `callee_name` on `call_line` remains valid under `new_sig` (covering positional counts,
/// Python `*`/`/` keyword-only & positional-only separators, named keyword args, `**kwargs`,
/// variadic/spread calls, parameter types, and explicit return types).
fn callsite_is_compatible_with_new_sig(
    engine: &QueryEngine,
    file_path: &str,
    call_line: u32,
    callee_name: &str,
    old_sig: Option<&str>,
    new_sig: &str,
) -> bool {
    let (Some(old), Some(new)) = (old_sig.and_then(ParsedSig::parse), ParsedSig::parse(new_sig))
    else {
        return false;
    };
    if let (Some(old_ret), Some(new_ret)) = (&old.return_type, &new.return_type)
        && old_ret != new_ret
    {
        return false;
    }

    let Some(lines) = engine.read_source_lines(file_path, call_line, call_line.saturating_add(4))
    else {
        return false;
    };
    let first_line_len = lines.first().map_or(0, |(_, text)| text.len());
    let snippet: String = lines
        .into_iter()
        .map(|(_, text)| text)
        .collect::<Vec<_>>()
        .join("\n");
    let leaf = callee_name
        .rsplit(['.', ':'])
        .next()
        .unwrap_or(callee_name);
    if leaf.is_empty() {
        return false;
    }

    // Locate every `<leaf>(...)` call starting on `call_line` (allowing optional TS generic
    // `<...>` and multiline argument lists across `snippet`).
    let bytes = snippet.as_bytes();
    let mut search_from = 0usize;
    let mut matched_calls: Vec<Vec<String>> = Vec::new();
    while search_from < first_line_len
        && let Some(rel) = snippet[search_from..first_line_len].find(leaf)
    {
        let start = search_from + rel;
        let end = start + leaf.len();
        search_from = end;
        let prev_ok = start == 0
            || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        let next_ok =
            end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if !prev_ok || !next_ok {
            continue;
        }
        // Skip function/method declarations (`function f(...)`, `def f(...)`, `fn f(...)`, `func f(...)`).
        let before = snippet[..start].trim_end();
        let prev_word = before
            .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .next()
            .unwrap_or("");
        if matches!(prev_word, "function" | "fn" | "def" | "func") {
            continue;
        }
        let mut cursor = end;
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if cursor < bytes.len() && bytes[cursor] == b'<' {
            let mut depth = 0usize;
            while cursor < bytes.len() {
                match bytes[cursor] {
                    b'<' => depth += 1,
                    b'>' => {
                        depth = depth.saturating_sub(1);
                        cursor += 1;
                        if depth == 0 {
                            break;
                        }
                        continue;
                    }
                    _ => {}
                }
                cursor += 1;
            }
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
        }
        if cursor < bytes.len() && bytes[cursor] == b'(' {
            let Some(args) = extract_param_list(&snippet[cursor..]) else {
                return false;
            };
            matched_calls.push(args);
        }
    }

    if matched_calls.is_empty() {
        return false;
    }

    for args in matched_calls {
        let mut supplied = vec![false; new.regular_params.len()];
        let mut pos_idx = 0usize;
        let mut saw_keyword = false;

        for raw_arg in args {
            let t = raw_arg.trim();
            if t.starts_with("**") {
                if !new.has_var_kwargs {
                    return false;
                }
                saw_keyword = true;
                continue;
            }
            if t.starts_with("...") || t.starts_with('*') {
                if !new.has_var_pos {
                    return false;
                }
                if let (Some(ot), Some(nt)) = (&old.var_pos_type, &new.var_pos_type)
                    && ot != nt
                {
                    return false;
                }
                continue;
            }
            if let Some(kw) = split_named_keyword_arg(t) {
                saw_keyword = true;
                if let Some(idx) = new.regular_params.iter().position(|p| p.name == kw) {
                    let np = &new.regular_params[idx];
                    if np.positional_only || supplied[idx] {
                        return false;
                    }
                    if let Some(op) = old.regular_params.iter().find(|p| p.name == kw)
                        && let (Some(ot), Some(nt)) = (&op.type_norm, &np.type_norm)
                        && ot != nt
                    {
                        return false;
                    }
                    supplied[idx] = true;
                } else if !new.has_var_kwargs {
                    return false;
                }
                continue;
            }
            // Positional argument
            if saw_keyword {
                return false;
            }
            if new.has_var_pos && pos_idx >= new.var_pos_idx {
                if !old.has_var_pos && pos_idx >= old.regular_params.len() {
                    return false;
                }
                pos_idx += 1;
                continue;
            }
            if pos_idx >= new.regular_params.len() {
                return false;
            }
            let np = &new.regular_params[pos_idx];
            if np.keyword_only || supplied[pos_idx] {
                return false;
            }
            if pos_idx >= old.regular_params.len() || old.regular_params[pos_idx].core != np.core {
                return false;
            }
            supplied[pos_idx] = true;
            pos_idx += 1;
        }

        for (i, np) in new.regular_params.iter().enumerate() {
            if !np.optional && !supplied[i] {
                return false;
            }
        }
    }
    true
}

fn extract_param_list(sig: &str) -> Option<Vec<String>> {
    let open = sig.find('(')?;
    let mut depth = 0usize;
    let mut close = None;
    for (i, ch) in sig[open..].char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    close = Some(open + i);
                    break;
                }
            }
            _ => {}
        }
    }
    let inner = sig[open + 1..close?].trim();
    if inner.is_empty() {
        return Some(Vec::new());
    }
    let mut params = Vec::new();
    let mut cur = String::new();
    let mut nesting = 0usize;
    for ch in inner.chars() {
        match ch {
            '(' | '[' | '{' | '<' => {
                nesting += 1;
                cur.push(ch);
            }
            ')' | ']' | '}' | '>' => {
                nesting = nesting.saturating_sub(1);
                cur.push(ch);
            }
            ',' if nesting == 0 => {
                let p = cur.trim();
                if !p.is_empty() {
                    params.push(p.to_owned());
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let tail = cur.trim();
    if !tail.is_empty() {
        params.push(tail.to_owned());
    }
    Some(params)
}

/// HTTP paths that keep a handler after an edit. `gone` marks the producers that the edit takes
/// away from their path.
fn served_paths(
    groups: &[ContractGroup],
    gone: impl Fn(&ContractGroup, &ContractEndpoint) -> bool,
) -> HashSet<String> {
    groups
        .iter()
        .filter(|g| !is_method_drift(g) && g.producers.iter().any(|p| !gone(g, p)))
        .filter_map(|g| split_http_method_and_path(&g.key))
        .map(|(_, path)| path)
        .collect()
}

fn is_served(group: &ContractGroup, served: &HashSet<String>) -> bool {
    split_http_method_and_path(&group.key).is_some_and(|(_, path)| served.contains(&path))
}

/// Severity of a break at a consumer, with a note for its reason. The code of a `dynamic` consumer
/// does not say which HTTP method it uses. While its path keeps another handler, it breaks only if
/// it uses the edited method. Without any handler on the path it always breaks, so the caller then
/// passes `false`.
const fn consumer_severity(dynamic: bool, severity: BreakSeverity) -> (BreakSeverity, &'static str) {
    if dynamic {
        (BreakSeverity::Warning, "[Dynamic method] ")
    } else {
        (severity, "")
    }
}

/// Symbols that consume a contract of `seeds` **only** through calls with an unknown HTTP method,
/// on paths that are still `served`.
fn dynamic_method_callers(
    groups: &[ContractGroup],
    seeds: &HashSet<NodeId>,
    served: &HashSet<String>,
) -> HashSet<NodeId> {
    let bound = groups.iter().filter(|g| defines_contract(g, seeds));
    let (dynamic, known): (Vec<_>, Vec<_>) = bound
        .flat_map(|g| g.consumers.iter().map(move |c| (g, c)))
        .partition(|(g, c)| c.any_method && is_served(g, served));
    let nids = |eps: Vec<(&ContractGroup, &ContractEndpoint)>| -> HashSet<NodeId> {
        eps.into_iter().filter_map(|(_, ep)| ep.nid).collect()
    };
    &nids(dynamic) - &nids(known)
}

/// True when one of `seeds` defines the contract. With method drift the producers serve another
/// method, so an edit of them changes nothing for the consumers.
fn defines_contract(group: &ContractGroup, seeds: &HashSet<NodeId>) -> bool {
    !is_method_drift(group)
        && group
            .producers
            .iter()
            .chain(&group.schemas)
            .any(|ep| ep.nid.is_some_and(|n| seeds.contains(&n)))
}

/// True when both sides of the contract spell the name of the symbol, as in `invoke("save_file")`
/// for a Tauri command, an RPC method or a type bound in a DI container. A URL, a table, a topic or
/// an environment variable has a name of its own, which a rename of the code does not touch.
fn is_keyed_by_name(group: &ContractGroup, names: &HashSet<&str>) -> bool {
    let spells_symbol = group.key.starts_with("di::")
        || matches!(
            group.contract_type,
            ContractKind::Grpc | ContractKind::GraphQl | ContractKind::Temporal
        );
    let last = group.key.rsplit(['.', ':']).next().unwrap_or(&group.key);
    spells_symbol && names.contains(last)
}

/// True when `route` is written as a decorator or attribute on `handler` (`@app.post("/x")`,
/// `#[get("/x")]`). It belongs to the function below it, whatever the function is called.
fn is_decorator_of(engine: &QueryEngine, route: NodeId, handler: &NodeDetail) -> bool {
    let Some(route) = engine.node_facts(route).filter(|r| r.kind == NodeKind::Route) else {
        return false;
    };
    let line = route.start_line;
    route.file_id == handler.file_id
        && line <= handler.end_line
        && engine
            .read_source_lines(&handler.file_path, line, line)
            .is_some_and(|lines| {
                lines.iter().any(|(_, text)| text.trim_start().starts_with(['@', '#', '[']))
            })
}

fn collect_bound_contract_drift(
    engine: &QueryEngine,
    seed_set: &HashSet<NodeId>,
    reason_prefix: &str,
    severity: BreakSeverity,
    is_affected: impl Fn(&ContractGroup) -> bool,
    keeps_handler: impl Fn(&ContractGroup) -> bool,
    out: &mut Vec<DriftedContract>,
) -> Result<()> {
    if seed_set.is_empty() {
        return Ok(());
    }
    let report = engine.contracts(&ContractQuery::default())?;
    for group in report.groups {
        if !defines_contract(&group, seed_set) || !is_affected(&group) {
            continue;
        }
        let served = keeps_handler(&group);
        for cons in &group.consumers {
            let (severity, note) = consumer_severity(cons.any_method && served, severity);
            out.push(DriftedContract {
                contract_type: group.contract_type,
                key: group.key.clone(),
                consumer_file: cons.file_path.clone(),
                consumer_line: cons.line,
                consumer_nid: cons.nid,
                consumer_symbol: cons.symbol_name.clone(),
                severity,
                reason: format!("{note}{reason_prefix}; consumer on `{}` impacted", group.key),
            });
        }
    }
    Ok(())
}

fn collect_transitive_impact(
    engine: &QueryEngine,
    seeds: &[NodeId],
    unaffected: &HashSet<(NodeId, NodeId)>,
    depth: u8,
) -> Vec<ImpactedSymbol> {
    let mut visited: HashSet<NodeId> = seeds.iter().copied().collect();
    let mut queue: VecDeque<(NodeId, u8)> = seeds.iter().map(|&n| (n, 0)).collect();
    let mut out = Vec::new();

    while let Some((curr, dist)) = queue.pop_front() {
        if dist >= depth {
            continue;
        }
        for edge in engine.reverse_neighbors(curr) {
            if edge.kind == EdgeKind::Contains || unaffected.contains(&(curr, edge.peer)) {
                continue;
            }
            if !visited.insert(edge.peer) {
                continue;
            }
            if let Some(detail) = engine.get_node_detail(edge.peer) {
                if !detail.is_test && detail.kind != NodeKind::File {
                    out.push(ImpactedSymbol {
                        nid: detail.nid,
                        name: detail.name,
                        qualified_name: detail.qualified_name,
                        kind: detail.kind,
                        file_path: detail.file_path,
                        start_line: detail.start_line,
                        end_line: detail.end_line,
                        distance: dist + 1,
                        via_edge_kind: edge.kind,
                        observed: edge.flags.contains(EdgeFlags::OBSERVED),
                        cross_tier: edge.flags.contains(EdgeFlags::CROSS_TIER),
                        signature: detail.signature,
                    });
                }
            }
            queue.push_back((edge.peer, dist + 1));
        }
    }
    out.sort_by(|a, b| {
        a.distance
            .cmp(&b.distance)
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.start_line.cmp(&b.start_line))
    });
    out
}

// ============================================================================
// Target Resolution
// ============================================================================

/// Case-, separator- and underscore-insensitive form of a symbol name, so `issueJwt`,
/// `issue_jwt` and `Auth::issue_jwt` / `Auth.issue_jwt` compare equal.
pub(crate) fn fold_symbol(name: &str) -> String {
    name.trim()
        .to_ascii_lowercase()
        .replace("::", ".")
        .replace('_', "")
}

/// Resolve the symbol an edit names. The index lookup falls back to full-text hits; an edit
/// must not run against those, so only a name or qualified-suffix match counts.
fn resolve_symbol_targets(
    engine: &QueryEngine,
    symbol: &str,
) -> std::result::Result<Vec<NodeId>, String> {
    let trimmed = symbol.trim();
    if crate::engine::is_contract_shaped(trimmed) {
        let groups = engine.contract_target_groups(trimmed);
        let mut route_nids: Vec<NodeId> = Vec::new();
        for group in &groups {
            if is_method_drift(group) {
                continue;
            }
            for ep in group.producers.iter().chain(&group.schemas) {
                if let Some(rec) = engine.resolve_contract_endpoint_node(ep)
                    && !route_nids.contains(&rec.nid)
                {
                    route_nids.push(rec.nid);
                }
            }
        }
        if !route_nids.is_empty() {
            return Ok(route_nids);
        }
        return Err(format!("no symbol or contract named `{trimmed}` in the index"));
    }
    // Support scoped Selector Algebra expressions (e.g. `ff file:lib/x.ts`, `ff & ~test:`)
    // with the same exactness rules as `blast`. When a bare slash-less token like `A.go`
    // matches no file in the repository, treat it as a qualified symbol (`A.go`) instead of
    // an empty `file:` selector.
    if !crate::engine::is_contract_shaped(trimmed)
        && let Ok(expr) = crate::selector::parse_selector(trimmed)
        && expr.as_bare_symbol_bag().as_deref() != Some(&[trimmed])
        && !(!trimmed.starts_with("file:")
            && matches!(
                expr,
                crate::selector::SelectorExpr::Predicate(crate::selector::Predicate::File(ref pat))
                    if !pat.contains('/') && engine.match_files_by_pattern(pat).is_empty()
            ))
    {
        if let Ok(eval) = engine.eval_selector(&expr) {
            let mut requested = Vec::new();
            expr.requested_symbols(&mut requested);
            let mut exact: Vec<NodeId> = eval.node_ids;
            if !requested.is_empty()
                && !requested.iter().any(|r| r.contains('*') || r.contains('?'))
            {
                let wanted: Vec<(String, String)> = requested
                    .iter()
                    .map(|r| {
                        let w = fold_symbol(r);
                        let s = format!(".{w}");
                        (w, s)
                    })
                    .collect();
                exact.retain(|&nid| {
                    engine.get_node(nid).is_some_and(|rec| {
                        if matches!(rec.kind, NodeKind::File | NodeKind::Import | NodeKind::Export) {
                            return false;
                        }
                        let rn = fold_symbol(&rec.name);
                        let rq = fold_symbol(&rec.qualified_name);
                        wanted
                            .iter()
                            .any(|(w, suf)| rn == *w || rq == *w || rq.ends_with(suf))
                    })
                });
            }
            if !exact.is_empty() {
                if requested.len() == 1 {
                    exact = engine.prefer_exact_case(requested[0], exact);
                }
                return Ok(exact);
            }
            return Err(format!("no symbol matching `{trimmed}` in the index"));
        }
    }

    let candidates = engine.lookup_symbol_nodes(symbol);
    let is_glob = symbol.contains('*') || symbol.contains('?');
    let want = fold_symbol(symbol);
    let suffix = format!(".{want}");
    let mut near: Vec<String> = Vec::new();
    let mut exact: Vec<NodeId> = Vec::new();
    for nid in candidates {
        let Some(rec) = engine.get_node(nid) else {
            continue;
        };
        if matches!(rec.kind, NodeKind::File | NodeKind::Import | NodeKind::Export) {
            continue;
        }
        let qualified = fold_symbol(&rec.qualified_name);
        if is_glob
            || fold_symbol(&rec.name) == want
            || qualified == want
            || qualified.ends_with(&suffix)
        {
            exact.push(nid);
        } else {
            near.push(rec.qualified_name);
        }
    }
    if !exact.is_empty()
        && (is_glob
            || engine.has_exact_case_symbol(trimmed)
            || engine.contract_target_groups(trimmed).is_empty())
    {
        return Ok(engine.prefer_exact_case(symbol, exact));
    }
    let groups = engine.contract_target_groups(symbol);
    if !groups.is_empty() {
        let mut route_nids: Vec<NodeId> = Vec::new();
        for group in &groups {
            if is_method_drift(group) {
                continue;
            }
            for ep in group.producers.iter().chain(&group.schemas) {
                if let Some(rec) = engine.resolve_contract_endpoint_node(ep)
                    && !route_nids.contains(&rec.nid)
                {
                    route_nids.push(rec.nid);
                }
            }
        }
        if !route_nids.is_empty() {
            return Ok(route_nids);
        }
    }
    let mut reason = format!("no symbol named `{}` in the index", symbol.trim());
    near.sort();
    near.dedup();
    near.truncate(3);
    if !near.is_empty() {
        reason.push_str(&format!(" (closest: `{}`)", near.join("`, `")));
    }
    Err(reason)
}

/// Human-readable route of a contract group (`POST /api/orders`, or the raw gRPC/WS key).
fn route_label(group: &ContractGroup) -> String {
    split_http_method_and_path(&group.key)
        .map_or_else(|| group.key.clone(), |(verb, path)| format!("{verb} {path}"))
}

/// Find the contract groups an edit's `old_route` names: a route path or key first, then the
/// route(s) served by a handler symbol of that name.
fn resolve_route_groups<'a>(
    engine: &QueryEngine,
    groups: &'a [ContractGroup],
    old_route: &str,
) -> std::result::Result<Vec<&'a ContractGroup>, String> {
    let direct: Vec<&ContractGroup> = groups
        .iter()
        .filter(|g| {
            route_matches(g, old_route)
                && (!g.producers.is_empty() || !g.schemas.is_empty())
                && !is_method_drift(g)
        })
        .collect();
    if !direct.is_empty() {
        return Ok(direct);
    }

    let handlers = resolve_symbol_targets(engine, old_route).unwrap_or_default();
    let mut owner_nids: HashSet<NodeId> = handlers.iter().copied().collect();
    let mut route_sites: HashSet<(String, u32)> = HashSet::new();
    for &handler in &handlers {
        for edge in engine.reverse_neighbors(handler) {
            if let Some(route) = engine
                .get_node_detail(edge.peer)
                .filter(|d| d.kind == NodeKind::Route)
            {
                owner_nids.insert(route.nid);
                route_sites.insert((route.file_path, route.start_line));
            }
        }
    }
    let served: Vec<&ContractGroup> = groups
        .iter()
        .filter(|g| {
            g.producers.iter().any(|p| {
                p.nid.is_some_and(|n| owner_nids.contains(&n))
                    || route_sites.contains(&(p.file_path.clone(), p.line))
            })
        })
        .collect();
    if !served.is_empty() {
        return Ok(served);
    }

    let target = old_route.trim();
    let mut reason = if handlers.is_empty() {
        format!("`{target}` is not a known route or route handler")
    } else {
        format!("symbol `{target}` exists, but no known route points to it")
    };
    let leaf = target.rsplit('/').next().unwrap_or(target).to_ascii_lowercase();
    if !leaf.is_empty() {
        let near: Vec<String> = groups
            .iter()
            .filter(|g| {
                (!g.producers.is_empty() || !g.schemas.is_empty())
                    && g.status != crate::ContractStatus::Drift
                    && g.key.to_ascii_lowercase().contains(&leaf)
            })
            .take(3)
            .map(route_label)
            .collect();
        if !near.is_empty() {
            reason.push_str(&format!(" (closest: `{}`)", near.join("`, `")));
        }
    }
    Err(reason)
}

// ============================================================================
// Drop-Column Simulation
// ============================================================================

/// Upper bound on files whose SQL is scanned for the dropped column.
const SQL_SCAN_FILE_LIMIT: usize = 2_000;
/// Longest gap searched backwards from a table reference to its SQL verb.
const SQL_VERB_WINDOW: usize = 4_000;
/// Files larger than this are generated or vendored; the scan skips them.
const SQL_SCAN_MAX_BYTES: usize = 2 * 1024 * 1024;

/// One SQL statement that references the target table.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SqlSite {
    /// First line of the SQL text (the callsite line).
    line: u32,
    end_line: u32,
    names_column: bool,
    /// `SELECT *` or `INSERT INTO t VALUES (..)`: uses every column without a name.
    takes_all_columns: bool,
}

/// Collect every SQL and contract site hit by dropping `table.column`. The inner `Err` holds
/// the reason when the table or column is unknown.
fn simulate_drop_column(
    engine: &QueryEngine,
    table: &str,
    column: &str,
    drifted: &mut Vec<DriftedContract>,
    touched: &mut BTreeSet<NodeId>,
) -> Result<std::result::Result<(), String>> {
    let table_name = normalize_table_name(table);
    let col_low = column.trim().to_ascii_lowercase();
    let key = format!("{table_name}.{}", column.trim());
    let report = engine.contracts(&ContractQuery {
        types: vec![ContractKind::Table, ContractKind::Migration],
        ..ContractQuery::default()
    })?;
    let groups: Vec<&ContractGroup> = report
        .groups
        .iter()
        .filter(|g| {
            let gkey = normalize_table_name(&g.key);
            same_table(&gkey, &table_name) || gkey == format!("{table_name}.{col_low}")
        })
        .collect();

    // Scan each file that names the column, plus each file with a persisted consumer.
    let mut scan_files: BTreeSet<String> = groups
        .iter()
        .flat_map(|g| &g.consumers)
        .map(|c| c.file_path.clone())
        .collect();
    for hit in engine.search_literals(column, SQL_SCAN_FILE_LIMIT) {
        if engine.file_entry(hit.file_id).is_some_and(|f| !f.is_test) && !is_doc_path(&hit.file_path)
        {
            scan_files.insert(hit.file_path);
        }
    }
    let mut sites: BTreeMap<String, Vec<SqlSite>> = BTreeMap::new();
    for path in scan_files {
        let Ok(text) = fs::read_to_string(engine.repo_root().join(&path)) else {
            continue;
        };
        if text.len() <= SQL_SCAN_MAX_BYTES {
            let found = scan_sql_sites(&text, path.ends_with(".sql"), &table_name, &col_low);
            sites.insert(path, found);
        }
    }

    let mut column_known = sites.values().flatten().any(|s| s.names_column);
    let table_known = !groups.is_empty() || sites.values().any(|s| !s.is_empty());

    // 1. Persisted contract consumers.
    let mut covered: HashSet<(String, u32)> = HashSet::new();
    let mut hits: Vec<DriftedContract> = Vec::new();
    for group in &groups {
        for cons in &group.consumers {
            if !covered.insert((cons.file_path.clone(), cons.line)) {
                continue;
            }
            let statements: Vec<&SqlSite> = sites
                .get(&cons.file_path)
                .into_iter()
                .flatten()
                .filter(|s| s.line <= cons.line && cons.line <= s.end_line)
                .collect();
            // `None`: the site does not say which columns it uses.
            let names_column = if statements.is_empty() {
                // Not a SQL literal (ORM call, query builder): use metadata, then nearby source.
                let meta = cons.meta_json.as_deref().unwrap_or("").to_ascii_lowercase();
                let explicit = contains_word(&meta, &col_low)
                    || contains_word(&group.key.to_ascii_lowercase(), &col_low)
                    || engine
                        .read_source_lines(
                            &cons.file_path,
                            cons.line.saturating_sub(2),
                            cons.line + 4,
                        )
                        .is_some_and(|lines| {
                            lines
                                .iter()
                                .any(|(_, txt)| contains_word(&txt.to_ascii_lowercase(), &col_low))
                        });
                column_known |= explicit;
                if explicit {
                    Some(true)
                } else {
                    meta.contains("\"column").then_some(false)
                }
            } else if statements.iter().any(|s| s.names_column) {
                Some(true)
            } else {
                (!statements.iter().any(|s| s.takes_all_columns)).then_some(false)
            };
            for s in statements {
                covered.insert((cons.file_path.clone(), s.line));
            }
            let (severity, reason) = match names_column {
                Some(true) => (
                    BreakSeverity::Breaking,
                    format!("SQL consumer references dropped column `{key}`"),
                ),
                // It names its columns, and the dropped one is not among them.
                Some(false) => continue,
                None => (
                    BreakSeverity::Warning,
                    format!(
                        "uses table `{table_name}` without naming its columns (`SELECT *`, positional insert or ORM call); check it for `{}`",
                        column.trim()
                    ),
                ),
            };
            hits.push(DriftedContract {
                contract_type: group.contract_type,
                key: key.clone(),
                consumer_file: cons.file_path.clone(),
                consumer_line: cons.line,
                consumer_nid: cons.nid,
                consumer_symbol: cons.symbol_name.clone(),
                severity,
                reason,
            });
        }
    }

    // 2. SQL statements that name the column but have no persisted consumer row.
    for (path, file_sites) in &sites {
        for site in file_sites.iter().filter(|s| s.names_column) {
            if !covered.insert((path.clone(), site.line)) {
                continue;
            }
            let enclosing = engine
                .file_by_path(path)
                .and_then(|fe| engine.find_enclosing_node(fe.file_id, site.line));
            hits.push(DriftedContract {
                contract_type: ContractKind::Table,
                key: key.clone(),
                consumer_file: path.clone(),
                consumer_line: site.line,
                consumer_nid: enclosing.as_ref().map(|r| r.nid),
                consumer_symbol: enclosing.map(|r| r.qualified_name),
                severity: BreakSeverity::Breaking,
                reason: format!("SQL query references dropped column `{key}`"),
            });
        }
    }

    if !table_known {
        return Ok(Err(format!(
            "no table `{table_name}` in schemas, migrations or SQL queries"
        )));
    }
    if !column_known {
        column_known = groups
            .iter()
            .flat_map(|g| g.schemas.iter().chain(&g.migrations).chain(&g.producers))
            .any(|def| {
                def.meta_json
                    .as_deref()
                    .is_some_and(|m| contains_word(&m.to_ascii_lowercase(), &col_low))
                    || definition_names_column(engine, &def.file_path, def.line, &col_low)
            });
    }
    if !column_known {
        return Ok(Err(format!(
            "table `{table_name}` is known, but no schema, migration or query names column `{}`",
            column.trim()
        )));
    }

    hits.sort_by(|a, b| {
        (&a.consumer_file, a.consumer_line).cmp(&(&b.consumer_file, b.consumer_line))
    });
    // Each site is one entry, here and never in the broken callers too. It names the symbol it is in.
    for mut hit in hits {
        if let Some(user) = hit.consumer_nid.and_then(|n| engine.get_node_detail(n)) {
            touched.insert(user.nid);
            hit.reason = format!("in `{}`: {}", user.name, hit.reason);
        }
        drifted.push(hit);
    }
    Ok(Ok(()))
}

fn is_doc_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [".md", ".mdx", ".rst", ".txt", ".adoc"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

/// True when the table definition starting at `line` names `column` before its closing `;`
/// (or within 200 lines for an ORM model, which has none).
fn definition_names_column(engine: &QueryEngine, path: &str, line: u32, column: &str) -> bool {
    for (_, text) in engine
        .read_source_lines(path, line, line.saturating_add(200))
        .unwrap_or_default()
    {
        if contains_word(&text.to_ascii_lowercase(), column) {
            return true;
        }
        if path.ends_with(".sql") && text.contains(';') {
            return false;
        }
    }
    false
}

const fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80
}

/// Byte offsets of whole-identifier occurrences of `word` in `text` (both lowercase).
fn word_offsets<'a>(text: &'a str, word: &'a str) -> impl Iterator<Item = usize> + 'a {
    let bytes = text.as_bytes();
    text.match_indices(word)
        .map(|(at, _)| at)
        .filter(move |&at| {
            !word.is_empty()
                && (at == 0 || !is_ident_byte(bytes[at - 1]))
                && bytes
                    .get(at + word.len())
                    .is_none_or(|&b| !is_ident_byte(b))
        })
}

fn contains_word(text: &str, word: &str) -> bool {
    word_offsets(text, word).next().is_some()
}

/// Find every SQL statement in `text` that reads or writes `table`.
///
/// The scan is lexical: a table reference counts only after `FROM`, `JOIN`, `INTO` or
/// `UPDATE`, inside the same string literal (or `;`-terminated `.sql` statement) as its
/// `SELECT`/`INSERT`/`UPDATE`/`DELETE` verb. The bounds keep a neighbouring query on another
/// table from lending its columns to this one.
fn scan_sql_sites(text: &str, is_sql_file: bool, table: &str, column: &str) -> Vec<SqlSite> {
    let low = text.to_ascii_lowercase();
    let (schema, leaf) = match table.rsplit_once('.') {
        Some((schema, leaf)) => (Some(schema), leaf),
        None => (None, table),
    };
    let mut spans: BTreeMap<usize, usize> = BTreeMap::new();
    for at in word_offsets(&low, leaf) {
        if !is_table_position(&low[..at], schema) {
            continue;
        }
        let Some((start, end)) = enclosing_statement(&low, at, is_sql_file) else {
            continue;
        };
        spans.insert(start, end);
    }
    let line_of = |offset: usize| {
        low.as_bytes()[..offset]
            .iter()
            .filter(|&&b| b == b'\n')
            .count() as u32
            + 1
    };
    spans
        .into_iter()
        .map(|(start, end)| SqlSite {
            line: line_of(start),
            end_line: line_of(end),
            names_column: contains_word(&low[start..end], column),
            takes_all_columns: takes_all_columns(&low[start..end], leaf),
        })
        .collect()
}

/// True when a lowercase statement uses the columns of `table` by position: `SELECT *`, `t.*`,
/// `RETURNING *`, or an `INSERT` without a column list.
fn takes_all_columns(statement: &str, table: &str) -> bool {
    let star = statement.match_indices('*').any(|(at, _)| {
        let head = statement[..at].trim_end();
        head.ends_with(['.', ','])
            || ["select", "distinct", "all", "returning"]
                .iter()
                .any(|kw| word_offsets(head, kw).last().is_some_and(|k| k + kw.len() == head.len()))
    });
    let positional = || {
        word_offsets(statement, "into").any(|at| {
            let target = &statement[at + "into".len()..];
            word_offsets(target, table).next().is_some_and(|t| {
                let rest = target[t + table.len()..].trim_start_matches(['"', '`', ']', '\\', ' ', '\n', '\t', '\r']);
                ["values", "select"].iter().any(|kw| rest.starts_with(kw))
            })
        })
    };
    star || positional()
}

/// True when the text before a name puts that name in table position.
fn is_table_position(before: &str, schema: Option<&str>) -> bool {
    let quotes: &[char] = &['"', '`', '[', ']', '\\'];
    let mut head = before.trim_end_matches(quotes);
    if let Some(rest) = head.strip_suffix('.') {
        let rest = rest.trim_end_matches(quotes);
        let name_len = rest.bytes().rev().take_while(|&b| is_ident_byte(b)).count();
        let (prefix, name) = rest.split_at(rest.len() - name_len);
        if name.is_empty() || schema.is_some_and(|s| s != name) {
            return false;
        }
        head = prefix.trim_end_matches(quotes);
    }
    let keyword_follows = |s: &str| {
        let word_len = s.bytes().rev().take_while(|&b| is_ident_byte(b)).count();
        matches!(
            &s[s.len() - word_len..],
            "from" | "join" | "into" | "update" | "only"
        )
    };
    let trimmed = head.trim_end();
    if trimmed.len() < head.len() && keyword_follows(trimmed) {
        return true;
    }
    // Comma list: `FROM customers c, orders o`.
    let Some(list) = trimmed.strip_suffix(',') else {
        return false;
    };
    let names = list.trim_end_matches(|c: char| {
        c.is_ascii_alphanumeric() || c.is_whitespace() || matches!(c, '_' | '.' | ',' | '"' | '`')
    });
    let tail = &list[names.len()..];
    word_offsets(tail, "from").last().is_some_and(|from| {
        !["where", "select", "set", "on", "group", "order"]
            .iter()
            .any(|kw| contains_word(&tail[from..], kw))
    })
}

/// Byte span of the SQL statement holding offset `at`, or `None` when `at` is not in one.
fn enclosing_statement(low: &str, at: usize, is_sql_file: bool) -> Option<(usize, usize)> {
    let mut floor = at.saturating_sub(SQL_VERB_WINDOW);
    while !low.is_char_boundary(floor) {
        floor += 1;
    }
    let window = &low[floor..at];
    let verb = ["select", "insert", "update", "delete", "merge", "replace"]
        .iter()
        .filter_map(|v| word_offsets(window, v).last())
        .max()?
        + floor;

    if is_sql_file {
        if low[verb..at].contains(';') {
            return None;
        }
        let end = low[at..].find(';').map_or(low.len(), |i| at + i);
        return Some((verb, end));
    }

    // The nearest quote before the verb opens the literal (`"`, `'`, `` ` `` or a triple quote).
    let open = low[floor..verb].rfind(['"', '\'', '`'])? + floor;
    let quote = low.as_bytes()[open];
    let run = low.as_bytes()[..=open]
        .iter()
        .rev()
        .take_while(|&&b| b == quote)
        .count();
    let width = if run >= 3 { 3 } else { 1 };
    let mut end = close_literal(low, open + 1, quote, width)?;
    // Follow adjacent and concatenated literals (`"SELECT a " "FROM t"`, `"..." + "..."`).
    if width == 1 {
        loop {
            let rest = &low[end + 1..];
            let gap = rest.len()
                - rest
                    .trim_start_matches(|c: char| c.is_whitespace() || matches!(c, '+' | '\\' | '&'))
                    .len();
            let next = end + 1 + gap;
            if low.as_bytes().get(next) != Some(&quote) {
                break;
            }
            end = close_literal(low, next + 1, quote, width)?;
        }
    }
    (end >= at).then_some((open, end))
}

/// Offset of the unescaped closing delimiter of a literal whose content starts at `from`.
fn close_literal(low: &str, from: usize, quote: u8, width: usize) -> Option<usize> {
    let bytes = low.as_bytes();
    let mut i = from;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == quote && (width == 1 || bytes[i..].starts_with(&[quote; 3])) {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines_naming(text: &str, sql_file: bool, table: &str, column: &str) -> Vec<u32> {
        scan_sql_sites(text, sql_file, table, column)
            .into_iter()
            .filter(|s| s.names_column)
            .map(|s| s.line)
            .collect()
    }

    #[test]
    fn sql_scan_finds_all_four_verbs_and_ignores_other_tables() {
        let src = r#"
db.run("SELECT id, total_cents FROM orders");
db.run("INSERT INTO orders (id, total_cents) VALUES (1, 2)");
db.run("UPDATE orders SET total_cents = 1");
db.run("DELETE FROM orders WHERE total_cents < 1");
db.run("SELECT total_cents FROM customers");
db.run("DELETE FROM orders WHERE id = 1");
db.run("SELECT total_cents FROM orders_archive");
"#;
        assert_eq!(lines_naming(src, false, "orders", "total_cents"), [2, 3, 4, 5]);
        assert_eq!(scan_sql_sites(src, false, "orders", "total_cents").len(), 5);
    }

    #[test]
    fn sql_scan_handles_multiline_concatenated_quoted_and_joined_statements() {
        let src = r#"
cur.execute("""
    SELECT o.id,
           o.total_cents
    FROM public.orders o
""")
cur.execute("SELECT id, total_cents "
            "FROM orders")
q = 'SELECT c.id, total_cents FROM customers c, orders o'
j = `SELECT total_cents FROM customers JOIN "orders" ON 1=1`
from orders import total_cents
"#;
        assert_eq!(lines_naming(src, false, "orders", "total_cents"), [2, 7, 9, 10]);
        assert_eq!(lines_naming(src, false, "public.orders", "total_cents"), [2, 7, 9, 10]);
        assert_eq!(lines_naming(src, false, "audit.orders", "total_cents"), [7, 9, 10]);
    }

    #[test]
    fn statements_that_use_columns_by_position_are_marked() {
        for (sql, all) in [
            ("select * from orders", true),
            ("select distinct * from orders", true),
            ("select o.* from orders o", true),
            ("select id, * from orders", true),
            ("insert into orders values (1, 2)", true),
            ("insert into \"orders\"\n select 1, 2", true),
            ("delete from orders where id = 1 returning *", true),
            ("select id from orders", false),
            ("select count(*) from orders", false),
            ("select id, price * 2 from orders", false),
            ("insert into orders (id) values (1)", false),
        ] {
            let text = format!("q = '{sql}'");
            let sites = scan_sql_sites(&text, false, "orders", "status");
            assert_eq!(sites.len(), 1, "{sql}");
            assert_eq!(sites[0].takes_all_columns, all, "{sql}");
        }
    }

    #[test]
    fn sql_file_statements_end_at_semicolons() {
        let src = "SELECT id FROM orders;\nSELECT total_cents FROM customers;\nUPDATE orders\nSET total_cents = 1;\n";
        assert_eq!(lines_naming(src, true, "orders", "total_cents"), [3]);
    }

    #[test]
    fn sql_scan_never_panics_on_multibyte_or_unterminated_input() {
        for text in ["é\"select é from orders", "```select x from orders", "'\\", "update orders", ""] {
            for sql in [true, false] {
                let _ = scan_sql_sites(text, sql, "orders", "é");
            }
        }
    }

    #[test]
    fn table_names_match_with_and_without_contract_prefix_or_schema() {
        assert_eq!(normalize_table_name("table::Orders"), "orders");
        assert!(same_table("orders", "public.orders"));
        assert!(same_table("public.orders", "orders"));
        assert!(!same_table("audit.orders", "public.orders"));
        assert!(!same_table("orders", "orders_archive"));
    }
}
