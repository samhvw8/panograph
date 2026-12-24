//! Go struct fields of function type: `Server{Handler: myFn}` ... `s.Handler(req)`.
//!
//! Facts: `Define { key: "Server.Handler" }`, `Bind { key, receiver: "pkg.Server", target: fn }`
//! and `Call { key, receiver: "Server" }`. The struct type is part of the key, so two structs
//! with a `Handler` field never mix.

use std::collections::{BTreeMap, HashMap, HashSet};

use pano_core::NodeId;

use super::link::{EdgeSink, Group, LinkContext, Site};
use super::scan::{
    FnScope, call_receiver, callable_text, enclosing_fn, functions, local_types, type_tail,
};
use super::{Anchors, Role, SynthFact, SynthPass};
use crate::lexer::{Dialect, Tokens};

/// A field that holds more functions than this is a registry, not a call target.
const MAX_BOUND: usize = 40;

/// `(struct, field) -> (type of the field, token of the field name)`; the type is `func` for
/// function types.
fn struct_fields<'a>(t: &Tokens<'a>) -> HashMap<(&'a str, &'a str), (&'a str, usize)> {
    let func_types: HashSet<&str> = (0..t.len())
        .filter(|&i| t.text(i + 1) == "func" && t.is(i + 2, "("))
        .filter(|&i| {
            i > 0 && (t.text(i - 1) == "type" || (t.toks[i].nl_before && in_type_group(t, i)))
        })
        .filter_map(|i| t.ident(i))
        .collect();
    let mut out = HashMap::new();
    for i in 0..t.len() {
        let (Some(owner), "struct") = (t.ident(i), t.text(i + 1)) else { continue };
        let Some(close) = t.close_of(i + 2) else { continue };
        let mut j = i + 3;
        while j < close {
            let end = (j + 1..close)
                .scan(j + 1, |skip, k| {
                    if k < *skip {
                        return Some(None);
                    }
                    *skip = t.close_of(k).map_or(k + 1, |c| c + 1);
                    Some((t.toks[k].nl_before || t.is(k, ";")).then_some(k))
                })
                .flatten()
                .next()
                .unwrap_or(close);
            // `A, B func()`
            let mut names = Vec::new();
            let mut k = j;
            while let Some(name) = t.ident(k) {
                names.push((name, k));
                k += 1;
                if !t.is(k, ",") {
                    break;
                }
                k += 1;
            }
            let ty = match t.text(k) {
                "func" => Some("func"),
                name if func_types.contains(name) && k + 1 >= end => Some("func"),
                _ => type_tail(t, k, end),
            };
            if let Some(ty) = ty {
                out.extend(names.iter().map(|&(n, at)| ((owner, n), (ty, at))));
            }
            j = if t.is(end, ";") { end + 1 } else { end };
        }
    }
    out
}

fn in_type_group(t: &Tokens<'_>, i: usize) -> bool {
    t.open_of(i).is_some_and(|o| o > 0 && t.is(o, "(") && t.text(o - 1) == "type")
}

fn key(owner: &str, field: &str) -> String {
    format!("{owner}.{field}")
}

pub(crate) fn collect_definitions(t: &Tokens<'_>, out: &mut Vec<SynthFact>) {
    let mut fields: Vec<_> = struct_fields(t)
        .into_iter()
        .filter(|(_, (ty, _))| *ty == "func")
        .collect();
    fields.sort_by_key(|(_, (_, at))| *at);
    for ((owner, field), (_, at)) in fields {
        out.push(
            SynthFact::at(t, at, SynthPass::GoFuncField, Role::Define, key(owner, field))
                .receiver(owner),
        );
    }
}

/// Struct type of the value that a chain such as `a.srv` denotes.
fn chain_type<'a>(
    chain: &str,
    scope: &FnScope<'a>,
    locals: &HashMap<&'a str, Option<&'a str>>,
    fields: &HashMap<(&'a str, &'a str), (&'a str, usize)>,
) -> Option<&'a str> {
    let mut parts = chain.split('.');
    let head = parts.next()?;
    let mut ty = match locals.get(head) {
        Some(t) => (*t)?,
        None => scope.params.iter().find(|p| p.name == head)?.ty?,
    };
    for part in parts {
        ty = fields
            .iter()
            .find(|((owner, field), _)| *owner == ty && *field == part)
            .map(|(_, (t, _))| *t)?;
    }
    Some(ty)
}

pub(crate) fn collect_uses(t: &Tokens<'_>, anchors: &Anchors, out: &mut Vec<SynthFact>) {
    let is_field = |owner: &str, field: &str| {
        anchors.has(SynthPass::GoFuncField, &key(owner, field))
    };
    let bind = |i: usize, owner: &str, receiver: String, field: &str, target: String| {
        SynthFact::at(t, i, SynthPass::GoFuncField, Role::Bind, key(owner, field))
            .receiver(receiver)
            .target(target)
    };
    let fields = struct_fields(t);
    let fns = functions(t, Dialect::Go);
    let locals: Vec<_> = fns.iter().map(|f| local_types(t, Dialect::Go, f.body)).collect();
    let type_at = |i: usize, chain: &str| {
        let scope = enclosing_fn(&fns, i)?;
        let at = fns.iter().position(|f| f.body == scope.body)?;
        chain_type(chain, scope, &locals[at], &fields)
    };

    for i in 0..t.len() {
        let Some(name) = t.ident(i) else { continue };
        // `Server{Handler: myFn}`
        if t.is(i + 1, "{") {
            for (s, e) in t.items(i + 1) {
                if let Some(field) = t.ident(s)
                    && t.is(s + 1, ":")
                    && is_field(name, field)
                    && let Some(target) = callable_text(t, s + 2, e)
                {
                    let receiver = match call_receiver(t, i) {
                        pkg if pkg.is_empty() || pkg == "()" => name.to_owned(),
                        pkg => format!("{pkg}.{name}"),
                    };
                    out.push(bind(s, name, receiver, field, target));
                }
            }
            continue;
        }
        if i == 0 || !t.is(i - 1, ".") {
            continue;
        }
        let is_call = t.is(i + 1, "(");
        if !is_call && !t.is(i + 1, "=") {
            continue;
        }
        let Some(owner) = type_at(i, &call_receiver(t, i)).filter(|o| is_field(o, name)) else {
            continue;
        };
        if is_call {
            out.push(
                SynthFact::at(t, i, SynthPass::GoFuncField, Role::Call, key(owner, name))
                    .receiver(owner),
            );
        } else {
            let end = (i + 2..t.len())
                .find(|&k| t.toks[k].nl_before || matches!(t.text(k), ";" | "}"))
                .unwrap_or_else(|| t.len());
            if let Some(target) = callable_text(t, i + 2, end) {
                out.push(bind(i, owner, owner.to_owned(), name, target));
            }
        }
    }
}

pub(crate) fn link(ctx: &LinkContext<'_>, group: &Group<'_>, sink: &mut EdgeSink<'_, '_>) {
    if group.oversized || group.role(Role::Call).next().is_none() {
        return;
    }
    let field = group.key.rsplit('.').next().unwrap_or(group.key);
    let struct_of = |s: Site<'_>| ctx.type_named(s.file, &s.fact.receiver);
    let mut bound: HashMap<NodeId, BTreeMap<NodeId, Site<'_>>> = HashMap::new();
    let structs: HashSet<NodeId> = group.role(Role::Define).filter_map(struct_of).collect();
    for bind in group.role(Role::Bind) {
        if let Some(owner) = struct_of(bind).filter(|o| structs.contains(o))
            && let Some(target) = ctx.callable_value(bind, &bind.fact.target)
        {
            bound.entry(owner).or_default().entry(target).or_insert(bind);
        }
    }
    for call in group.role(Role::Call) {
        let Some(targets) = struct_of(call).and_then(|o| bound.get(&o)) else {
            continue;
        };
        let visible: Vec<_> = targets
            .iter()
            .filter(|(_, bind)| call.file.is_test_file || !bind.file.is_test_file)
            .collect();
        if visible.len() > MAX_BOUND {
            continue;
        }
        for (&target, bind) in visible {
            sink.calls(
                call,
                target,
                "go-func-field",
                &[("field", field), ("via", group.key)],
                bind.file,
            );
        }
    }
}
