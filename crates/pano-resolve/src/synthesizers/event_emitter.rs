//! `emitter.on("saved", onSaved)` ... `emitter.emit("saved")` for JS/TS, Python and Go.
//!
//! Facts: `Bind { key: event, receiver, target: handler }` and `Call { key: event, receiver }`.
//! Two sites join when their receivers are the same object as far as the source shows: the same
//! variable, the same declared type, `this` in one class hierarchy, or the same text in one
//! scope. `index` tells variables of the same name in one file apart.

use std::collections::BTreeMap;

use pano_core::{FileId, NodeId};

use super::link::{EdgeSink, Group, LinkContext, Site};
use super::scan::{call_receiver, callable_text};
use super::{Role, SynthFact, SynthPass};
use crate::lexer::{Dialect, Tokens};

/// More handlers than this for one `emit` say nothing about where the call goes.
const MAX_HANDLERS: usize = 6;

const GLOBALS: &[&str] = &["window", "document", "globalThis", "process"];

/// The other end of these is in another process.
const REMOTE: &[&str] = &["io", "socket", "ws", "websocket"];

fn is_register(name: &str) -> bool {
    matches!(
        name,
        "on" | "once"
            | "addListener"
            | "prependListener"
            | "addEventListener"
            | "add_listener"
            | "On"
            | "Once"
            | "AddListener"
            | "AddEventListener"
    )
}

fn is_emit(name: &str) -> bool {
    matches!(name, "emit" | "Emit" | "dispatchEvent" | "DispatchEvent")
}

/// Event name in an argument: a string, a constant such as `Events.SAVED`, or the name inside
/// `new CustomEvent("saved")`.
fn event_name(t: &Tokens<'_>, start: usize, end: usize) -> Option<String> {
    if end == start + 1
        && let Some(s) = t.string(start)
    {
        return (!s.is_empty()).then(|| s.to_owned());
    }
    let ctor = if t.text(start) == "new" { start + 1 } else { start };
    if t.ident(ctor).is_some_and(|n| n.ends_with("Event")) && t.is(ctor + 1, "(") {
        return t.string(ctor + 2).filter(|s| !s.is_empty()).map(str::to_owned);
    }
    callable_text(t, start, end).filter(|c| {
        c.contains('.') && c.starts_with(|ch: char| ch.is_ascii_uppercase())
            || c.len() > 2 && c.chars().all(|ch| ch.is_ascii_uppercase() || ch == '_')
    })
}

pub(crate) fn collect(dialect: Dialect, t: &Tokens<'_>, out: &mut Vec<SynthFact>) {
    for i in 0..t.len() {
        let Some(name) = t.ident(i) else { continue };
        let (register, emit) = (is_register(name), is_emit(name));
        if !(register || emit) || !t.is(i + 1, "(") {
            continue;
        }
        let receiver = call_receiver(t, i);
        let tail = receiver.rsplit('.').next().unwrap_or("");
        if receiver.is_empty() || REMOTE.contains(&tail) {
            continue;
        }
        let args = t.items(i + 1);
        let Some(event) = args.first().and_then(|&(s, e)| event_name(t, s, e)) else {
            continue;
        };
        let declared = declaration(t, i, &receiver);
        if emit {
            out.push(
                SynthFact::at(t, i, SynthPass::EventEmitter, Role::Call, event)
                    .receiver(receiver)
                    .index(declared),
            );
            continue;
        }
        let handler = match args.get(1) {
            Some(&(s, e)) => callable_text(t, s, e),
            // `@bus.on("saved")` above `def handler`.
            None if dialect == Dialect::Python => t.close_of(i + 1).and_then(|c| {
                let def = if t.text(c + 1) == "async" { c + 2 } else { c + 1 };
                (t.text(def) == "def").then(|| t.ident(def + 1).map(str::to_owned))?
            }),
            None => None,
        };
        if let Some(handler) = handler {
            out.push(
                SynthFact::at(t, i, SynthPass::EventEmitter, Role::Bind, event)
                    .receiver(receiver)
                    .target(handler)
                    .index(declared),
            );
        }
    }
}

/// Types that say "some emitter" and not which one.
fn is_generic_emitter(name: &str) -> bool {
    matches!(
        name,
        "EventEmitter" | "EventEmitter2" | "EventEmitter3" | "EventTarget" | "Emitter"
    )
}

/// Which declaration of the variable at the head of `receiver` is in scope at token `i`: the
/// n-th `const`, `let` or `var` of that name in the file, or 0 when none is.
fn declaration(t: &Tokens<'_>, i: usize, receiver: &str) -> usize {
    let head = receiver.split('.').next().unwrap_or(receiver);
    let mut found = 0;
    let declared = (1..i).filter(|&k| {
        t.ident(k) == Some(head) && matches!(t.text(k - 1), "const" | "let" | "var")
    });
    for (n, k) in declared.enumerate() {
        let (start, end) = t.block_around(k);
        if start <= i && i <= end {
            found = n + 1;
        }
    }
    found
}

/// What a receiver expression denotes.
struct Emitter {
    global: Option<String>,
    variable: Option<NodeId>,
    ty: Option<NodeId>,
    /// File, declaration, outermost function when there is no declaration, and text.
    text: (FileId, u16, Option<NodeId>, String),
}

fn emitter_of(ctx: &LinkContext<'_>, site: Site<'_>) -> Emitter {
    let receiver = site.fact.receiver.as_str();
    let mut out = Emitter {
        global: None,
        variable: None,
        ty: None,
        text: (
            site.file.file_id,
            site.fact.index,
            ctx.outermost_fn(site).filter(|_| site.fact.index == 0),
            receiver.to_owned(),
        ),
    };
    if GLOBALS.contains(&receiver) {
        out.global = Some(receiver.to_owned());
    } else if matches!(receiver, "this" | "self") {
        out.ty = ctx.own_type(site);
        // The text `this` means something else in every class.
        out.text.3.clear();
    } else if receiver == "()" {
        out.text.3.clear();
    } else {
        out.variable = ctx.variable(site, receiver);
        out.ty = ctx
            .declared_type(site, receiver)
            .filter(|&n| ctx.node(n).is_some_and(|s| !is_generic_emitter(&s.name)));
        if receiver.starts_with("this.") || receiver.starts_with("self.") {
            out.text.2 = ctx.own_type(site);
        }
    }
    out
}

fn is_same_emitter(ctx: &LinkContext<'_>, a: &Emitter, b: &Emitter) -> bool {
    if a.global.is_some() || b.global.is_some() {
        return a.global == b.global;
    }
    if let (Some(x), Some(y)) = (a.variable, b.variable) {
        return x == y;
    }
    if let (Some(x), Some(y)) = (a.ty, b.ty) {
        return ctx.is_same_line(x, y);
    }
    !a.text.3.is_empty() && a.text == b.text
}

pub(crate) fn link(ctx: &LinkContext<'_>, group: &Group<'_>, sink: &mut EdgeSink<'_, '_>) {
    if group.role(Role::Call).next().is_none() {
        return;
    }
    let binds: Vec<(Site<'_>, Emitter)> =
        group.role(Role::Bind).map(|s| (s, emitter_of(ctx, s))).collect();
    if binds.is_empty() {
        return;
    }
    for call in group.role(Role::Call).filter(|c| ctx.is_target(c.file.file_id)) {
        let emitter = emitter_of(ctx, call);
        let mut handlers: BTreeMap<NodeId, Site<'_>> = BTreeMap::new();
        for (bind, bound) in &binds {
            let is_visible = bind.file.file_id == call.file.file_id
                || (!group.oversized && (call.file.is_test_file || !bind.file.is_test_file));
            if is_visible
                && is_same_emitter(ctx, &emitter, bound)
                && let Some(handler) = ctx.callable_value(*bind, &bind.fact.target)
            {
                handlers.entry(handler).or_insert(*bind);
            }
        }
        if handlers.len() > MAX_HANDLERS {
            continue;
        }
        for (handler, bind) in handlers {
            sink.calls(call, handler, "event-emitter", &[("event", group.key)], bind.file);
        }
    }
}
