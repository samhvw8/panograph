//! CommonJS mixins: after `mixin(app, proto)` or `Object.assign(Foo.prototype, methods)`, a call
//! `app.init()` or `this.init()` runs the function of the module or object that was copied in.
//!
//! Only `Call { key: source, receiver: target, target: method }` facts, all from the file that
//! does the copy. The functions themselves come from the import table, so the pass needs no keys
//! in other files. `slot` is 1 when the target is a prototype and the call goes through `this`.

use pano_core::{FileId, NodeId};

use super::link::{EdgeSink, Group, LinkContext, Site, is_callable};
use super::scan::{call_receiver, callable_text};
use super::{Role, SynthFact, SynthPass};
use crate::lexer::Tokens;

fn is_copy_helper(name: &str) -> bool {
    matches!(name, "assign" | "extend" | "mixin" | "merge" | "mergeDescriptors" | "defaults")
}

/// `(target, source)` of every copy in the file.
fn copies(t: &Tokens<'_>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for i in 0..t.len() {
        if !t.ident(i).is_some_and(is_copy_helper)
            || !t.is(i + 1, "(")
            || i > 0 && t.text(i - 1) == "function"
        {
            continue;
        }
        let args = t.items(i + 1);
        let Some((&(s, e), sources)) = args.split_first() else { continue };
        let Some(target) = callable_text(t, s, e) else { continue };
        for &(s, e) in sources {
            if let Some(source) = callable_text(t, s, e)
                && !matches!(source.as_str(), "true" | "false" | "null" | "undefined")
            {
                out.push((target.clone(), source));
            }
        }
    }
    out
}

pub(crate) fn collect(t: &Tokens<'_>, out: &mut Vec<SynthFact>) {
    let copies = copies(t);
    if copies.is_empty() {
        return;
    }
    for i in 2..t.len() {
        let Some(method) = t.ident(i) else { continue };
        if !matches!(t.text(i - 1), "." | "?.") || !t.is(i + 1, "(") {
            continue;
        }
        let receiver = call_receiver(t, i);
        for (target, source) in &copies {
            let prototype = target.strip_suffix(".prototype");
            let is_call = match prototype {
                Some(_) => receiver == "this",
                None => receiver == *target,
            };
            if is_call {
                out.push(
                    SynthFact::at(t, i, SynthPass::CjsMixins, Role::Call, source.as_str())
                        .receiver(prototype.unwrap_or(target))
                        .target(method)
                        .slot(u16::from(prototype.is_some())),
                );
            }
        }
    }
}

/// The function `method` of the module or object literal that `source` names.
fn copied_function(ctx: &LinkContext<'_>, call: Site<'_>, source: &str) -> Option<NodeId> {
    let method = call.fact.target.as_str();
    let head = source.strip_suffix(".prototype").unwrap_or(source);
    let in_file = |file: FileId, span: Option<(u32, u32)>| {
        let nodes = ctx.idx.by_file_and_name.get(&(file, method.to_owned()))?;
        nodes.iter().copied().find(|&n| {
            ctx.node(n).is_some_and(|s| {
                is_callable(s.kind)
                    && span.is_none_or(|(from, to)| from <= s.start_line && s.end_line <= to)
            })
        })
    };
    let bindings = ctx.import_table.get(&call.file.file_id);
    if let Some(files) = bindings.and_then(|b| b.namespace_bindings.get(head)) {
        return files.iter().find_map(|&f| in_file(f, None));
    }
    let named = bindings.and_then(|b| b.named_bindings.get(head));
    let local = ctx.idx.by_file_and_name.get(&(call.file.file_id, head.to_owned()));
    named.or(local)?.iter().find_map(|&n| {
        if ctx.owner_is_type(n) {
            return ctx.method(n, method);
        }
        let s = ctx.node(n)?;
        in_file(s.file_id, Some((s.start_line, s.end_line)))
    })
}

pub(crate) fn link(ctx: &LinkContext<'_>, group: &Group<'_>, sink: &mut EdgeSink<'_, '_>) {
    for call in group.role(Role::Call).filter(|c| ctx.is_target(c.file.file_id)) {
        if call.fact.slot == 1 {
            let class = ctx.own_type(call).and_then(|n| ctx.node(n));
            if class.is_none_or(|c| c.name != call.fact.receiver) {
                continue;
            }
            // The class's own method hides nothing: the copy replaces it only when absent.
            if class.is_some_and(|c| ctx.method(c.nid, &call.fact.target).is_some()) {
                continue;
            }
        }
        if let Some(function) = copied_function(ctx, call, group.key) {
            let via = format!("{} <- {}", call.fact.receiver, group.key);
            sink.calls(call, function, "cjs-mixin", &[("via", &via)], call.file);
        }
    }
}
