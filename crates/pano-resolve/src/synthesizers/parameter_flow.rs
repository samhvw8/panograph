//! A method call on an untyped parameter, when every call site passes a known class:
//! `def process(svc): svc.run()` with `process(OrderService())` calls `OrderService.run`.
//!
//! Facts, keyed by the function name: `Define { target: method, index: parameter }` for each
//! `parameter.method()`, and one `Bind { receiver, target: class, index: argument }` per argument
//! of a call. An empty `target` is an argument of unknown class. The linker is exact or silent:
//! one call site that it cannot read, and the function gets no edge.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use pano_core::NodeId;

use super::link::{EdgeSink, Group, LinkContext, Site};
use super::scan::{
    call_receiver, callable_text, constructed_class, enclosing_fn, functions, local_types,
};
use super::{Anchors, Role, SynthFact, SynthPass, UNKNOWN_INDEX};
use crate::lexer::{Dialect, TokKind, Tokens};

/// More classes than this is polymorphism that a list of edges does not explain.
const MAX_CLASSES: usize = 3;

/// Methods of strings, lists and dicts. A parameter that gets one of these is no user type.
fn is_container_method(name: &str) -> bool {
    crate::receiver::is_common_method_name(name)
        || matches!(
            name,
            "lower" | "upper" | "strip" | "encode" | "decode" | "startswith" | "endswith" | "items"
                | "toString" | "call" | "apply" | "bind" | "then" | "catch" | "test" | "each"
                | "to_s" | "to_i" | "to_sym" | "nil?" | "empty?" | "is_a?" | "size" | "length"
                | "some" | "every" | "includes" | "indexOf" | "charCodeAt" | "match" | "sort"
        )
}

pub(crate) fn collect_definitions(dialect: Dialect, t: &Tokens<'_>, out: &mut Vec<SynthFact>) {
    for f in functions(t, dialect) {
        for (index, param) in f.params.iter().enumerate() {
            if param.name.is_empty() || param.ty.is_some() {
                continue;
            }
            let uses: Vec<usize> = (f.body.0..f.body.1.min(t.len()))
                .filter(|&i| t.ident(i) == Some(param.name))
                .filter(|&i| i == 0 || !matches!(t.text(i - 1), "." | "?."))
                .collect();
            if uses.iter().any(|&i| t.is(i + 1, "=")) {
                continue;
            }
            for i in uses {
                let Some(method) = t.ident(i + 2).filter(|_| t.is(i + 1, ".")) else {
                    continue;
                };
                let is_call = t.is(i + 3, "(") || dialect == Dialect::Ruby && !t.is(i + 3, "=");
                if is_call && !is_container_method(method) {
                    out.push(
                        SynthFact::at(t, i + 2, SynthPass::ParameterFlow, Role::Define, f.name)
                            .receiver(param.name)
                            .target(method)
                            .index(index),
                    );
                }
            }
        }
    }
}

/// Token ranges of the arguments of the call whose name is at `i`; `None` when `i` is no call.
fn call_args(dialect: Dialect, t: &Tokens<'_>, i: usize) -> Option<Vec<(usize, usize)>> {
    let prev = i.checked_sub(1).map_or("", |p| t.text(p));
    if matches!(prev, "function" | "def" | "func" | "new" | "class") {
        return None;
    }
    if t.is(i + 1, "(") {
        let close = t.close_of(i + 1)?;
        let is_method_definition = dialect == Dialect::JsTs && t.is(close + 1, "{");
        return (!is_method_definition).then(|| t.items(i + 1));
    }
    // `process OrderService.new`
    let next = t.get(i + 1)?;
    if dialect == Dialect::Ruby
        && !next.nl_before
        && next.kind == TokKind::Ident
        && !matches!(next.text, "if" | "unless" | "do" | "end" | "and" | "or" | "while" | "then")
    {
        let end = (i + 1..t.len())
            .find(|&k| t.toks[k].nl_before || matches!(t.text(k), ";" | "if" | "unless" | "do"))
            .unwrap_or_else(|| t.len());
        return Some(t.split_commas(i + 1, end));
    }
    None
}

/// `*args`, `...args`, `name=value`, `key: value`, `&block`: not bound by position.
fn is_positional(t: &Tokens<'_>, start: usize) -> bool {
    !matches!(t.text(start), "*" | "." | "&") && !(t.ident(start).is_some() && matches!(t.text(start + 1), "=" | ":"))
}

pub(crate) fn collect_uses(
    dialect: Dialect,
    t: &Tokens<'_>,
    anchors: &Anchors,
    out: &mut Vec<SynthFact>,
) {
    if !anchors.has_pass(SynthPass::ParameterFlow) {
        return;
    }
    let is_anchor = |name: &str| anchors.has(SynthPass::ParameterFlow, name);
    let bind = |i: usize, name: &str| {
        SynthFact::at(t, i, SynthPass::ParameterFlow, Role::Bind, name).index(UNKNOWN_INDEX as usize)
    };
    let fns = functions(t, dialect);
    for i in 0..t.len() {
        // `run_later(process)`: whoever calls it back passes something unknown.
        if t.is(i, "(") {
            for (s, e) in t.items(i) {
                if e == s + 1
                    && let Some(name) = t.ident(s).filter(|n| is_anchor(n))
                    && i > 0
                    && t.ident(i - 1).is_some()
                    && !fns.iter().any(|f| f.params.iter().any(|p| p.name == name))
                {
                    out.push(bind(s, name));
                }
            }
        }
        let Some(name) = t.ident(i).filter(|n| is_anchor(n)) else {
            continue;
        };
        let Some(args) = call_args(dialect, t, i) else { continue };
        let receiver = call_receiver(t, i);
        if args.is_empty() || !args.iter().all(|&(s, _)| is_positional(t, s)) {
            out.push(bind(i, name).receiver(receiver));
            continue;
        }
        let scope = enclosing_fn(&fns, i).map_or((0, t.len()), |f| f.body);
        let mut locals = None;
        for (index, &(s, e)) in args.iter().enumerate() {
            let class = constructed_class(t, dialect, s)
                .filter(|_| is_whole_expression(t, dialect, s, e))
                .or_else(|| {
                    let var = callable_text(t, s, e).filter(|v| !v.contains('.'))?;
                    let locals = locals.get_or_insert_with(|| local_types(t, dialect, scope));
                    locals.get(var.as_str()).copied().flatten()
                });
            out.push(
                bind(i, name)
                    .receiver(receiver.as_str())
                    .target(class.unwrap_or(""))
                    .index(index),
            );
        }
    }
}

/// `Foo(1)` fills the argument, `Foo(1).bar()` does not.
fn is_whole_expression(t: &Tokens<'_>, dialect: Dialect, start: usize, end: usize) -> bool {
    let open = (start..end).find(|&i| t.is(i, "("));
    match open.and_then(|o| t.close_of(o)) {
        Some(close) => close + 1 == end,
        None => dialect == Dialect::Ruby && t.text(end - 1) == "new" || dialect == Dialect::JsTs,
    }
}

pub(crate) fn link(ctx: &LinkContext<'_>, group: &Group<'_>, sink: &mut EdgeSink<'_, '_>) {
    if group.oversized || group.role(Role::Bind).next().is_none() {
        return;
    }
    let mut by_function: BTreeMap<NodeId, Vec<Site<'_>>> = BTreeMap::new();
    for def in group.role(Role::Define) {
        if let Some(f) = ctx.enclosing_fn(def)
            && ctx.node(f).is_some_and(|n| n.name == group.key)
        {
            by_function.entry(f).or_default().push(def);
        }
    }
    let binds: Vec<(Site<'_>, Option<NodeId>)> = group
        .role(Role::Bind)
        .map(|b| {
            let chain = match b.fact.receiver.as_str() {
                "" => group.key.to_owned(),
                r => format!("{r}.{}", group.key),
            };
            (b, ctx.callee(b, &chain))
        })
        .collect();
    for (function, defs) in by_function {
        let is_test = defs[0].file.is_test_file;
        let params: BTreeSet<u16> = defs.iter().map(|d| d.fact.index).collect();
        for param in params {
            let Some(classes) = classes_of(ctx, &binds, function, param, is_test) else {
                continue;
            };
            for def in defs.iter().filter(|d| d.fact.index == param) {
                for (&class, bind) in &classes {
                    if let Some(method) = ctx.method(class, &def.fact.target) {
                        sink.calls(
                            *def,
                            method,
                            "parameter-flow",
                            &[("parameter", &def.fact.receiver), ("via", group.key)],
                            bind.file,
                        );
                    }
                }
            }
        }
    }
}

/// Classes that reach a parameter, or `None` when one call site is unknown.
fn classes_of<'a>(
    ctx: &LinkContext<'_>,
    binds: &[(Site<'a>, Option<NodeId>)],
    function: NodeId,
    param: u16,
    is_test: bool,
) -> Option<BTreeMap<NodeId, Site<'a>>> {
    let mut classes = BTreeMap::new();
    let mut calls = HashSet::new();
    let mut answered = HashSet::new();
    for (bind, callee) in binds {
        // Test doubles do not say what production code passes.
        if bind.file.is_test_file && !is_test {
            continue;
        }
        if callee.is_some_and(|c| c != function) {
            continue;
        }
        let call = (bind.file.file_id, bind.fact.line, bind.fact.col);
        calls.insert(call);
        if bind.fact.index == param {
            callee.as_ref()?;
            let class = ctx.type_named(bind.file, &bind.fact.target)?;
            classes.entry(class).or_insert(*bind);
            answered.insert(call);
        }
    }
    (!classes.is_empty() && classes.len() <= MAX_CLASSES && calls.len() == answered.len())
        .then_some(classes)
}
