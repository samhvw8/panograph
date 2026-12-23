//! `<10 ms` pre-edit virtual blast-radius simulator (`pano-query::simulate`).
//!
//! Evaluates hypothetical refactors (`Rename`, `Remove`, `ChangeSig`, `DropColumn`,
//! `ChangeRoute`) purely in memory over [`QueryEngine`] without touching disk,
//! computing exact broken callers, drifted cross-tier contracts, name collisions,
//! and minimal affected tests (`[OBS]` + static).

use std::collections::{HashSet, VecDeque};
use std::time::Instant;

use pano_core::{ContractKind, EdgeKind, NodeId, NodeKind};
use serde::{Deserialize, Serialize};

use crate::engine::{
    ContractQuery, ImpactedSymbol, NodeDetail, QueryEngine, estimate_arity_from_signature,
    normalize_contract_key,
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
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulationReport {
    pub edit: VirtualEdit,
    pub resolved_targets: Vec<NodeDetail>,
    pub broken_callers: Vec<BrokenCaller>,
    pub transitive_impact: Vec<ImpactedSymbol>,
    pub drifted_contracts: Vec<DriftedContract>,
    pub name_collisions: Vec<NameCollision>,
    pub affected_tests: Vec<AffectedTest>,
    pub is_breaking: bool,
    pub elapsed_us: u64,
    pub summary: String,
}

/// Simulate a [`VirtualEdit`] purely in memory without modifying disk.
pub fn simulate_edit(engine: &QueryEngine, edit: VirtualEdit) -> Result<SimulationReport> {
    let start = Instant::now();
    let resolved_targets: Vec<NodeDetail>;
    let mut broken_callers = Vec::new();
    let mut drifted_contracts = Vec::new();
    let mut name_collisions = Vec::new();
    let seed_nids: Vec<NodeId>;

    match &edit {
        VirtualEdit::Rename { symbol, new_name } => {
            seed_nids = engine.lookup_symbol_nodes(symbol);
            resolved_targets = seed_nids
                .iter()
                .filter_map(|&n| engine.get_node_detail(n))
                .collect();

            // Check same-file / same-package name collisions with `new_name`.
            let target_files: HashSet<_> = resolved_targets.iter().map(|d| d.file_id).collect();
            let seed_set: HashSet<NodeId> = seed_nids.iter().copied().collect();
            for existing_nid in engine.lookup_symbol_nodes(new_name) {
                if seed_set.contains(&existing_nid) {
                    continue;
                }
                if let Some(ed) = engine.get_node_detail(existing_nid) {
                    if target_files.contains(&ed.file_id) && ed.name == *new_name {
                        name_collisions.push(NameCollision {
                            existing_nid: ed.nid,
                            existing_qualified_name: ed.qualified_name,
                            file_path: ed.file_path,
                            line: ed.start_line,
                        });
                    }
                }
            }

            for &tid in &seed_nids {
                for edge in engine.reverse_neighbors(tid) {
                    if edge.kind == EdgeKind::Contains || seed_set.contains(&edge.peer) {
                        continue;
                    }
                    if let Some(caller) = engine.get_node_detail(edge.peer) {
                        if caller.is_test {
                            continue;
                        }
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
            }

            collect_bound_contract_drift(
                engine,
                &seed_set,
                &format!("symbol `{symbol}` renamed to `{new_name}`"),
                BreakSeverity::Warning,
                &mut drifted_contracts,
            )?;
        }

        VirtualEdit::Remove { symbol } => {
            seed_nids = engine.lookup_symbol_nodes(symbol);
            resolved_targets = seed_nids
                .iter()
                .filter_map(|&n| engine.get_node_detail(n))
                .collect();
            let seed_set: HashSet<NodeId> = seed_nids.iter().copied().collect();

            for &tid in &seed_nids {
                for edge in engine.reverse_neighbors(tid) {
                    if edge.kind == EdgeKind::Contains || seed_set.contains(&edge.peer) {
                        continue;
                    }
                    if let Some(caller) = engine.get_node_detail(edge.peer) {
                        if caller.is_test {
                            continue;
                        }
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
                                "dangling {} to removed symbol `{symbol}`",
                                edge.kind.as_str()
                            ),
                        });
                    }
                }
            }

            collect_bound_contract_drift(
                engine,
                &seed_set,
                &format!("producer symbol `{symbol}` removed"),
                BreakSeverity::Breaking,
                &mut drifted_contracts,
            )?;
        }

        VirtualEdit::ChangeSig { symbol, new_sig } => {
            seed_nids = engine.lookup_symbol_nodes(symbol);
            resolved_targets = seed_nids
                .iter()
                .filter_map(|&n| engine.get_node_detail(n))
                .collect();
            let seed_set: HashSet<NodeId> = seed_nids.iter().copied().collect();
            let new_arity = estimate_arity_from_signature(new_sig);

            for target in &resolved_targets {
                let arity_changed = target.arity != 255 && new_arity != 255 && target.arity != new_arity;
                let sig_changed = target.signature.as_deref() != Some(new_sig.as_str());
                let severity = if arity_changed || sig_changed {
                    BreakSeverity::Breaking
                } else {
                    BreakSeverity::Warning
                };

                for edge in engine.reverse_neighbors(target.nid) {
                    if !matches!(
                        edge.kind,
                        EdgeKind::Calls | EdgeKind::Overrides | EdgeKind::Instantiates | EdgeKind::References
                    ) || seed_set.contains(&edge.peer)
                    {
                        continue;
                    }
                    if let Some(caller) = engine.get_node_detail(edge.peer) {
                        if caller.is_test {
                            continue;
                        }
                        let reason = if arity_changed {
                            format!(
                                "arity change on `{}` ({} -> {} params) breaks {} site",
                                target.qualified_name,
                                target.arity,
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
                            line: if edge.callsite_line > 0 {
                                edge.callsite_line
                            } else {
                                caller.start_line
                            },
                            edge_kind: edge.kind,
                            severity,
                            reason,
                        });
                    }
                }
            }

            collect_bound_contract_drift(
                engine,
                &seed_set,
                &format!("signature of `{symbol}` changed to `{new_sig}`"),
                BreakSeverity::Warning,
                &mut drifted_contracts,
            )?;
        }

        VirtualEdit::DropColumn { table, column } => {
            let table_low = table.to_ascii_lowercase();
            let col_low = column.to_ascii_lowercase();
            let report = engine.contracts(&ContractQuery {
                types: vec![ContractKind::Table, ContractKind::Migration],
                ..ContractQuery::default()
            })?;

            let mut touched_nids = HashSet::new();
            for group in &report.groups {
                let gkey = group.key.to_ascii_lowercase();
                let matches_table = gkey == table_low
                    || gkey.starts_with(&format!("{table_low}."))
                    || gkey.ends_with(&format!(".{table_low}"))
                    || gkey.contains(&format!("{table_low}.{col_low}"));
                if !matches_table {
                    continue;
                }
                for cons in &group.consumers {
                    let meta_low = cons
                        .meta_json
                        .as_deref()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    let explicit_col_key = gkey.contains(&col_low) || meta_low.contains(&col_low);
                    // Also check source line on disk if meta_json didn't enumerate columns.
                    let source_mentions_col = explicit_col_key
                        || engine
                            .read_source_lines(&cons.file_path, cons.line.saturating_sub(2), cons.line + 4)
                            .is_some_and(|lines| {
                                lines
                                    .iter()
                                    .any(|(_, txt)| txt.to_ascii_lowercase().contains(&col_low))
                            })
                        || meta_low.is_empty();

                    if source_mentions_col {
                        drifted_contracts.push(DriftedContract {
                            contract_type: group.contract_type,
                            key: format!("{table}.{column}"),
                            consumer_file: cons.file_path.clone(),
                            consumer_line: cons.line,
                            consumer_nid: cons.nid,
                            consumer_symbol: cons.symbol_name.clone(),
                            severity: BreakSeverity::Breaking,
                            reason: format!(
                                "SQL consumer on `{}` references dropped column `{table}.{column}`",
                                group.key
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
                                    edge_kind: EdgeKind::References,
                                    severity: BreakSeverity::Breaking,
                                    reason: format!("reads dropped column `{table}.{column}`"),
                                });
                            }
                        }
                    }
                }
            }

            // Also catch literal SQL references via `search_literals` when no consumer contract row existed.
            if drifted_contracts.is_empty() {
                for hit in engine.search_literals(column, 20) {
                    if hit.snippet.to_ascii_lowercase().contains(&table_low) {
                        drifted_contracts.push(DriftedContract {
                            contract_type: ContractKind::Table,
                            key: format!("{table}.{column}"),
                            consumer_file: hit.file_path,
                            consumer_line: hit.line,
                            consumer_nid: hit.nid,
                            consumer_symbol: hit.symbol_name,
                            severity: BreakSeverity::Breaking,
                            reason: format!("query literal references dropped column `{table}.{column}`"),
                        });
                        if let Some(nid) = hit.nid {
                            touched_nids.insert(nid);
                        }
                    }
                }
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
            let norm_old = normalize_contract_key(ContractKind::Http, old_route).to_ascii_lowercase();
            let norm_new = normalize_contract_key(ContractKind::Http, new_route).to_ascii_lowercase();

            let report = engine.contracts(&ContractQuery {
                types: vec![ContractKind::Http, ContractKind::Grpc, ContractKind::Ws],
                ..ContractQuery::default()
            })?;

            let mut touched_nids = HashSet::new();
            for group in &report.groups {
                let gkey = normalize_contract_key(group.contract_type, &group.key).to_ascii_lowercase();
                if gkey != norm_old && !gkey.ends_with(&norm_old) {
                    continue;
                }
                for prod in &group.producers {
                    if let Some(pnid) = prod.nid {
                        touched_nids.insert(pnid);
                    }
                }
                if norm_old == norm_new {
                    continue;
                }
                for cons in &group.consumers {
                    drifted_contracts.push(DriftedContract {
                        contract_type: group.contract_type,
                        key: group.key.clone(),
                        consumer_file: cons.file_path.clone(),
                        consumer_line: cons.line,
                        consumer_nid: cons.nid,
                        consumer_symbol: cons.symbol_name.clone(),
                        severity: BreakSeverity::Breaking,
                        reason: format!(
                            "consumer still calls `{old_route}` after route change to `{new_route}`"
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
                                    "calls old route `{old_route}` (changed to `{new_route}`)"
                                ),
                            });
                        }
                    }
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
    let mut prop_seeds: Vec<NodeId> = seed_nids.clone();
    for bc in &broken_callers {
        if !prop_seeds.contains(&bc.nid) {
            prop_seeds.push(bc.nid);
        }
    }
    let transitive_impact = collect_transitive_impact(engine, &prop_seeds, 2);
    let tia = tia_for_symbols(engine, &prop_seeds, 3);

    broken_callers.sort_by(|a, b| {
        a.file_path
            .cmp(&b.file_path)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.qualified_name.cmp(&b.qualified_name))
    });
    broken_callers.dedup_by(|a, b| a.nid == b.nid && a.line == b.line && a.edge_kind == b.edge_kind);

    let is_breaking = !name_collisions.is_empty()
        || broken_callers
            .iter()
            .any(|c| c.severity == BreakSeverity::Breaking)
        || drifted_contracts
            .iter()
            .any(|d| d.severity == BreakSeverity::Breaking);

    let elapsed_us = start.elapsed().as_micros() as u64;
    let summary = format!(
        "{} broken caller(s), {} drifted contract(s), {} collision(s), {} affected test(s) ({:.2} ms)",
        broken_callers.len(),
        drifted_contracts.len(),
        name_collisions.len(),
        tia.affected_tests.len(),
        (elapsed_us as f64) / 1000.0
    );

    Ok(SimulationReport {
        edit,
        resolved_targets,
        broken_callers,
        transitive_impact,
        drifted_contracts,
        name_collisions,
        affected_tests: tia.affected_tests,
        is_breaking,
        elapsed_us,
        summary,
    })
}

fn collect_bound_contract_drift(
    engine: &QueryEngine,
    seed_set: &HashSet<NodeId>,
    reason_prefix: &str,
    severity: BreakSeverity,
    out: &mut Vec<DriftedContract>,
) -> Result<()> {
    if seed_set.is_empty() {
        return Ok(());
    }
    let report = engine.contracts(&ContractQuery::default())?;
    for group in report.groups {
        let touches_producer = group
            .producers
            .iter()
            .chain(&group.schemas)
            .any(|ep| ep.nid.is_some_and(|n| seed_set.contains(&n)));
        if !touches_producer {
            continue;
        }
        for cons in &group.consumers {
            out.push(DriftedContract {
                contract_type: group.contract_type,
                key: group.key.clone(),
                consumer_file: cons.file_path.clone(),
                consumer_line: cons.line,
                consumer_nid: cons.nid,
                consumer_symbol: cons.symbol_name.clone(),
                severity,
                reason: format!("{reason_prefix}; consumer on `{}` impacted", group.key),
            });
        }
    }
    Ok(())
}

fn collect_transitive_impact(
    engine: &QueryEngine,
    seeds: &[NodeId],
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
            if edge.kind == EdgeKind::Contains {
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
                        observed: edge.flags.contains(pano_core::EdgeFlags::OBSERVED),
                        cross_tier: edge.flags.contains(pano_core::EdgeFlags::CROSS_TIER),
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
