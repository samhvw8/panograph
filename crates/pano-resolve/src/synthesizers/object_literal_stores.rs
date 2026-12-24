//! Actions of a Zustand, Pinia or Vuex store, called through the store hook or by name.
//!
//! Facts keyed by the store variable (`useCart`): `Define { target: action }` and
//! `Call { target: action }`. Vuex dispatches by string, so its keys are `dispatch/login` and
//! `commit/SET_USER`, with the module namespace in `receiver`. `slot` is the [`Library`].

use std::collections::HashMap;

use pano_core::NodeId;

use super::link::{EdgeSink, Group, LinkContext, Site, is_callable};
use super::{Anchors, Role, SynthFact, SynthPass};
use crate::lexer::Tokens;
use crate::passes::path_container_names;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Library {
    Zustand = 1,
    Pinia = 2,
    Vuex = 3,
}

fn synth_name(slot: u16) -> &'static str {
    match slot {
        s if s == Library::Pinia as u16 => "pinia-store",
        s if s == Library::Vuex as u16 => "vuex-dispatch",
        _ => "zustand-store",
    }
}

/// `(name, token)` of the members of the object literal that opens at `open`.
fn object_keys<'a>(t: &Tokens<'a>, open: usize) -> Vec<(&'a str, usize)> {
    t.items(open)
        .into_iter()
        .filter_map(|(s, _)| {
            let at = if t.text(s) == "async" && t.ident(s + 1).is_some() { s + 1 } else { s };
            t.ident(at).map(|n| (n, at))
        })
        .collect()
}

/// Opener of the object literal behind `key:` directly inside `open`.
fn member_object(t: &Tokens<'_>, open: usize, key: &str) -> Option<usize> {
    object_keys(t, open)
        .into_iter()
        .find(|&(n, at)| n == key && t.is(at + 1, ":") && t.is(at + 2, "{"))
        .map(|(_, at)| at + 2)
}

/// The object that a store initializer returns: `=> ({ .. })` or `return { .. }`.
fn returned_object(t: &Tokens<'_>, start: usize, end: usize) -> Option<usize> {
    let arrow = (start..end).find(|&i| t.is(i, "=>"))?;
    if t.is(arrow + 1, "(") && t.is(arrow + 2, "{") {
        return Some(arrow + 2);
    }
    let body = arrow + 1;
    let close = t.close_of(body).filter(|_| t.is(body, "{"))?;
    (body + 1..close)
        .find(|&i| t.text(i) == "return" && t.is(i + 1, "{") && t.open_of(i) == Some(body))
        .map(|i| i + 1)
}

/// `const useCart = defineStore(..)`: the store name and the token of the call's `(`.
fn store_at<'a>(t: &Tokens<'a>, i: usize) -> Option<(&'a str, usize, Library)> {
    let name = t.ident(i).filter(|_| t.is(i + 1, "="))?;
    if !matches!(t.text(i.checked_sub(1)?), "const" | "let" | "var") {
        return None;
    }
    let library = match t.text(i + 2) {
        "create" | "createWithEqualityFn" => Library::Zustand,
        "defineStore" => Library::Pinia,
        _ => return None,
    };
    let mut open = t.angle_end(i + 3).unwrap_or(i + 3);
    // `create<State>()((set) => ..)`
    if t.is(open, "(") && t.close_of(open) == Some(open + 1) {
        open += 2;
    }
    t.is(open, "(").then_some((name, open, library))
}

pub(crate) fn collect_definitions(t: &Tokens<'_>, out: &mut Vec<SynthFact>) {
    let is_vuex = (0..t.len()).any(|i| t.text(i) == "mutations");
    for i in 0..t.len() {
        if is_vuex && matches!(t.text(i), "actions" | "mutations") {
            let kind = if t.text(i) == "actions" { "dispatch" } else { "commit" };
            if matches!(t.text(i + 1), ":" | "=") && t.is(i + 2, "{") {
                for (action, at) in object_keys(t, i + 2) {
                    let key = format!("{kind}/{action}");
                    out.push(
                        SynthFact::at(t, at, SynthPass::ObjectLiteralStores, Role::Define, key)
                            .target(action)
                            .slot(Library::Vuex as u16),
                    );
                }
            }
            continue;
        }
        let Some((store, open, library)) = store_at(t, i) else { continue };
        let Some(close) = t.close_of(open) else { continue };
        let mut objects = Vec::new();
        if library == Library::Pinia
            && let Some(&(options, _)) = t.items(open).last()
            && t.is(options, "{")
        {
            objects.extend(member_object(t, options, "actions"));
            objects.extend(member_object(t, options, "getters"));
        } else {
            objects.extend(returned_object(t, open + 1, close));
        }
        for (action, _) in objects.into_iter().flat_map(|o| object_keys(t, o)) {
            out.push(
                SynthFact::at(t, i, SynthPass::ObjectLiteralStores, Role::Define, store)
                    .target(action)
                    .slot(library as u16),
            );
        }
        // `get().add()` inside a Zustand store.
        for k in open + 1..close {
            if library == Library::Zustand
                && t.text(k) == "get"
                && t.is(k + 1, "(")
                && t.is(k + 2, ")")
                && t.is(k + 3, ".")
                && t.is(k + 5, "(")
                && let Some(action) = t.ident(k + 4)
            {
                out.push(
                    SynthFact::at(t, k + 4, SynthPass::ObjectLiteralStores, Role::Call, store)
                        .target(action),
                );
            }
        }
    }
}

pub(crate) fn collect_uses(t: &Tokens<'_>, anchors: &Anchors, out: &mut Vec<SynthFact>) {
    if !anchors.has_pass(SynthPass::ObjectLiteralStores) {
        return;
    }
    let mut call = |i: usize, key: &str, action: &str| {
        out.push(
            SynthFact::at(t, i, SynthPass::ObjectLiteralStores, Role::Call, key).target(action),
        );
    };
    for i in 0..t.len() {
        let Some(name) = t.ident(i) else { continue };
        if matches!(name, "dispatch" | "commit")
            && t.is(i + 1, "(")
            && let Some(path) = t.string(i + 2)
        {
            let action = path.rsplit('/').next().unwrap_or(path);
            let key = format!("{name}/{action}");
            if anchors.has(SynthPass::ObjectLiteralStores, &key) {
                call(i, &key, path);
            }
            continue;
        }
        if i > 0 && t.is(i - 1, ".") || !anchors.has(SynthPass::ObjectLiteralStores, name) {
            continue;
        }
        // `useCart.getState().add()`
        let mut after = i + 1;
        if t.is(after, ".") && t.text(after + 1) == "getState" {
            after += 2;
        }
        let Some(close) = t.close_of(after).filter(|_| t.is(after, "(")) else {
            continue;
        };
        if t.is(close + 1, ".") {
            if let Some(action) = t.ident(close + 2).filter(|_| t.is(close + 3, "(")) {
                call(close + 2, name, action);
            }
            continue;
        }
        if i < 2 || !t.is(i - 1, "=") {
            continue;
        }
        let (_, block_end) = t.block_around(i);
        let mut aliases: HashMap<&str, &str> = HashMap::new();
        let mut instance = None;
        if t.is(i - 2, "}") {
            // `const { add, clear: reset } = useCart()`
            for (s, e) in t.open_of(i - 2).map(|o| t.items(o)).unwrap_or_default() {
                if let Some(action) = t.ident(s) {
                    let alias = t.ident(s + 2).filter(|_| t.is(s + 1, ":") && e > s + 2);
                    aliases.insert(alias.unwrap_or(action), action);
                }
            }
        } else if let Some(var) = t.ident(i - 2) {
            match t.items(after).first() {
                // `const add = useCart((s) => s.add)`
                Some(&(_, e)) => {
                    if let Some(action) = t.ident(e - 1).filter(|_| t.is(e - 2, ".")) {
                        aliases.insert(var, action);
                    }
                }
                None => instance = Some(var),
            }
        }
        for k in close + 1..block_end {
            let Some(id) = t.ident(k) else { continue };
            if t.is(k - 1, ".") || t.is(k - 1, "?.") {
                continue;
            }
            if t.is(k + 1, "(") {
                if let Some(action) = aliases.get(id) {
                    call(k, name, action);
                }
            } else if instance == Some(id)
                && matches!(t.text(k + 1), "." | "?.")
                && t.is(k + 3, "(")
                && let Some(action) = t.ident(k + 2)
            {
                call(k + 2, name, action);
            }
        }
    }
}

/// The function called `action` inside the declaration of the store.
fn action_node(site: Site<'_>, action: &str) -> Option<NodeId> {
    let nodes = &site.file.nodes;
    let store = nodes
        .iter()
        .find(|n| n.name == site.fact.key && !is_callable(n.kind) && n.start_line <= site.fact.line)?;
    nodes
        .iter()
        .find(|n| {
            n.name == action
                && is_callable(n.kind)
                && store.start_line <= n.start_line
                && n.end_line <= store.end_line
        })
        .map(|n| n.nid)
}

pub(crate) fn link(ctx: &LinkContext<'_>, group: &Group<'_>, sink: &mut EdgeSink<'_, '_>) {
    if group.oversized || group.role(Role::Call).next().is_none() {
        return;
    }
    let defs: Vec<Site<'_>> = group.role(Role::Define).collect();
    let Some(first) = defs.first() else { return };
    if first.fact.slot == Library::Vuex as u16 {
        link_vuex(ctx, group, &defs, sink);
        return;
    }
    let several_files = defs.iter().any(|d| d.file.file_id != first.file.file_id);
    for call in group.role(Role::Call) {
        let store = ctx.variable(call, group.key).and_then(|n| ctx.node(n)).map(|n| n.file_id);
        for def in defs.iter().filter(|d| d.fact.target == call.fact.target) {
            // An alias that the import table cannot follow still names a unique store.
            let is_store = match store {
                Some(file) => file == def.file.file_id,
                None => !several_files,
            };
            if is_store && let Some(action) = action_node(*def, &def.fact.target) {
                sink.calls(
                    call,
                    action,
                    synth_name(def.fact.slot),
                    &[("store", group.key), ("via", group.key)],
                    def.file,
                );
            }
        }
    }
}

fn link_vuex(
    ctx: &LinkContext<'_>,
    group: &Group<'_>,
    defs: &[Site<'_>],
    sink: &mut EdgeSink<'_, '_>,
) {
    for call in group.role(Role::Call) {
        let namespace = call.fact.target.rsplit_once('/').map(|(ns, _)| {
            ns.rsplit('/').next().unwrap_or(ns)
        });
        let candidates: Vec<&Site<'_>> = match namespace {
            _ if defs.len() == 1 => defs.iter().collect(),
            Some(ns) => defs
                .iter()
                .filter(|d| path_container_names(&d.file.rel_path).any(|n| n == ns))
                .collect(),
            // A bare name inside a module means that module.
            None => defs.iter().filter(|d| d.file.file_id == call.file.file_id).collect(),
        };
        if let [def] = candidates[..]
            && let Some(action) = ctx.callable_at(*def, &def.fact.target)
        {
            sink.calls(
                call,
                action,
                synth_name(def.fact.slot),
                &[("action", &call.fact.target), ("via", &call.fact.target)],
                def.file,
            );
        }
    }
}
