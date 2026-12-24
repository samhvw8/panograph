//! Swift `@objc` members called from Objective-C, and Objective-C methods called from Swift.
//!
//! Facts are keyed by `swift/<selector>` or `objc/<selector>`, after the language that declares
//! the member. `Define { receiver: owner }`; `Call { receiver: type of the receiver }`, empty
//! when the file does not show it.

use std::collections::BTreeMap;

use pano_core::NodeId;

use super::link::{EdgeSink, Group, LinkContext, Site};
use super::scan::{constructed_class, is_class_name, local_types};
use super::{Anchors, Role, SynthFact, SynthPass};
use crate::lexer::{Dialect, TokKind, Tokens};
use crate::receiver::is_common_method_name;

/// Argument labels that Swift joins to the base name without `With`.
const PREPOSITIONS: &[&str] = &[
    "after", "as", "at", "before", "by", "for", "from", "in", "into", "of", "on", "to", "using",
    "via", "with",
];

fn capitalized(s: &str) -> String {
    let mut chars = s.chars();
    chars
        .next()
        .map(|c| c.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

/// Objective-C selector that Swift generates for `base(label:label:)`.
fn swift_selector(base: &str, labels: &[&str]) -> String {
    let Some((first, rest)) = labels.split_first() else {
        return base.to_owned();
    };
    let mut out = match *first {
        "" | "_" => format!("{base}:"),
        l if starts_with_preposition(l) => format!("{base}{}:", capitalized(l)),
        l => format!("{base}With{}:", capitalized(l)),
    };
    for l in rest {
        out.push_str(if *l == "_" { "" } else { l });
        out.push(':');
    }
    out
}

fn starts_with_preposition(label: &str) -> bool {
    let word = label.find(|c: char| c.is_ascii_uppercase()).map_or(label, |i| &label[..i]);
    PREPOSITIONS.binary_search(&word).is_ok()
}

/// Selectors that a Swift call `base(label:label:)` can reach in Objective-C.
fn selectors_of_call(base: &str, labels: &[&str]) -> Vec<String> {
    let Some((first, rest)) = labels.split_first() else {
        return vec![base.to_owned()];
    };
    let tail: String = rest.iter().map(|l| format!("{l}:")).collect();
    let mut heads = vec![format!("{base}:")];
    if !first.is_empty() {
        heads = vec![
            format!("{base}{}:", capitalized(first)),
            format!("{base}With{}:", capitalized(first)),
        ];
    }
    heads.into_iter().map(|h| h + &tail).collect()
}

fn labels<'a>(t: &Tokens<'a>, open: usize) -> Vec<&'a str> {
    t.items(open).iter().map(|&(s, _)| t.ident(s).unwrap_or("")).collect()
}

pub(crate) fn collect_swift_definitions(t: &Tokens<'_>, out: &mut Vec<SynthFact>) {
    let mut exposed_until = 0;
    for i in 0..t.len() {
        if !t.is(i, "@") {
            continue;
        }
        match t.text(i + 1) {
            "objcMembers" => {
                if let Some(open) = (i + 2..(i + 40).min(t.len())).find(|&k| t.is(k, "{")) {
                    exposed_until = t.close_of(open).unwrap_or(0);
                    for k in open + 1..exposed_until {
                        if t.open_of(k) == Some(open) {
                            swift_member(t, k, None, out);
                        }
                    }
                }
            }
            "objc" | "IBAction" => {
                let mut k = i + 2;
                let mut selector = None;
                if t.is(k, "(")
                    && let Some(close) = t.close_of(k)
                {
                    selector = Some((k + 1..close).map(|j| t.text(j)).collect::<String>());
                    k = close + 1;
                }
                // Skip modifiers and further attributes up to the declaration keyword.
                while k < t.len()
                    && (t.is(k, "@")
                        || t.is(k, "(")
                        || t.ident(k).is_some_and(|m| !matches!(m, "func" | "var" | "init")))
                    && !matches!(t.text(k), "class" | "extension" | "protocol" | "enum")
                    || matches!(t.text(k), "class") && t.text(k + 1) == "func"
                {
                    k = t.close_of(k).unwrap_or(k) + 1;
                }
                if i >= exposed_until || selector.is_some() {
                    swift_member(t, k, selector, out);
                }
            }
            _ => {}
        }
    }
}

/// Record the `func`, `var` or `init` whose keyword is at `i`.
fn swift_member(t: &Tokens<'_>, i: usize, selector: Option<String>, out: &mut Vec<SynthFact>) {
    let mut define = |at: usize, selector: String| {
        let key = format!("swift/{selector}");
        out.push(SynthFact::at(t, at, SynthPass::SwiftObjcBridge, Role::Define, key));
    };
    match t.text(i) {
        "func" => {
            if let Some(name) = t.ident(i + 1)
                && let Some(open) = (i + 2..(i + 24).min(t.len())).find(|&k| t.is(k, "("))
            {
                define(i + 1, selector.unwrap_or_else(|| swift_selector(name, &labels(t, open))));
            }
        }
        "init" if t.is(i + 1, "(") => {
            define(i, selector.unwrap_or_else(|| swift_selector("init", &labels(t, i + 1))));
        }
        "var" => {
            if let Some(name) = t.ident(i + 1) {
                define(i + 1, format!("set{}:", capitalized(name)));
                define(i + 1, selector.unwrap_or_else(|| name.to_owned()));
            }
        }
        _ => {}
    }
}

pub(crate) fn collect_objc_definitions(t: &Tokens<'_>, out: &mut Vec<SynthFact>) {
    let mut owner = "";
    for i in 0..t.len() {
        if t.is(i, "@") && matches!(t.text(i + 1), "implementation" | "interface" | "protocol") {
            owner = t.ident(i + 2).unwrap_or("");
            continue;
        }
        let starts_method = matches!(t.text(i), "-" | "+")
            && t.is(i + 1, "(")
            && (t.toks[i].nl_before || matches!(t.text(i.wrapping_sub(1)), "}" | ";" | "{"));
        if owner.is_empty() || !starts_method {
            continue;
        }
        let Some(name_at) = t.close_of(i + 1).map(|c| c + 1) else { continue };
        let mut selector = String::new();
        let mut k = name_at;
        while let Some(part) = t.ident(k) {
            if t.is(k + 1, ":") {
                selector.push_str(part);
                selector.push(':');
                // `: (type) argument`
                let arg = t.close_of(k + 2).map_or(k + 2, |c| c + 1);
                k = arg + 1;
            } else {
                if selector.is_empty() {
                    selector.push_str(part);
                }
                k += 1;
                break;
            }
        }
        if !selector.is_empty() {
            let key = format!("objc/{selector}");
            out.push(
                SynthFact::at(t, name_at, SynthPass::SwiftObjcBridge, Role::Define, key)
                    .receiver(owner)
                    .slot(1 + u16::from(t.is(k, "{"))),
            );
        }
    }
}

pub(crate) fn collect_objc_uses(t: &Tokens<'_>, anchors: &Anchors, out: &mut Vec<SynthFact>) {
    let mut call = |i: usize, selector: &str, receiver: &str| {
        let key = format!("swift/{selector}");
        if anchors.has(SynthPass::SwiftObjcBridge, &key) {
            out.push(
                SynthFact::at(t, i, SynthPass::SwiftObjcBridge, Role::Call, key).receiver(receiver),
            );
        }
    };
    for i in 0..t.len() {
        if t.text(i) == "selector" && i > 0 && t.is(i - 1, "@") && t.is(i + 1, "(") {
            if let Some(close) = t.close_of(i + 1) {
                let selector: String = (i + 2..close).map(|k| t.text(k)).collect();
                call(i, &selector, "");
            }
            continue;
        }
        if !t.is(i, "[") {
            continue;
        }
        if let Some((selector, receiver)) = message_send(t, i) {
            call(i, &selector, receiver.unwrap_or(""));
        }
    }
}

/// Selector and receiver type of the message send that opens at `i`.
fn message_send<'a>(t: &Tokens<'a>, i: usize) -> Option<(String, Option<&'a str>)> {
    let is_index = i > 0
        && !t.toks[i].nl_before
        && (matches!(t.text(i - 1), "]" | ")")
            || t.ident(i - 1).is_some_and(|p| !matches!(p, "return" | "in" | "else")));
    let close = t.close_of(i)?;
    if is_index {
        return None;
    }
    let mut k = i + 1;
    while t.is(k, "(") {
        k = t.close_of(k)? + 1;
    }
    let receiver = if t.is(k, "[") {
        // `[[Player alloc] init]`
        let inner = t.ident(k + 1).filter(|n| is_class_name(n));
        k = t.close_of(k)? + 1;
        inner
    } else {
        let name = t.ident(k)?;
        k += 1;
        let is_chain = t.is(k, ".");
        while t.is(k, ".") {
            k += 2;
        }
        match name {
            _ if is_chain => None,
            n if is_class_name(n) => Some(n),
            n => {
                let mut found = None;
                let mut at = i;
                while found.is_none() {
                    let (start, _) = t.block_around(at);
                    // The method signature in front of the body declares its arguments.
                    let from = start.saturating_sub(40);
                    found = objc_variable(t, (from, i), n);
                    if start == 0 {
                        break;
                    }
                    at = start - 1;
                }
                found
            }
        }
    };
    let mut selector = t.ident(k)?.to_owned();
    if k + 1 == close {
        return Some((selector, receiver));
    }
    if !t.is(k + 1, ":") {
        return None;
    }
    selector.push(':');
    k += 2;
    while k < close {
        if t.ident(k).is_some() && t.is(k + 1, ":") && !t.is(k - 1, "?") && !t.is(k - 1, ":") {
            selector.push_str(t.text(k));
            selector.push(':');
            k += 2;
            continue;
        }
        k = t.close_of(k).unwrap_or(k) + 1;
    }
    Some((selector, receiver))
}

fn objc_variable<'a>(t: &Tokens<'a>, range: (usize, usize), var: &str) -> Option<&'a str> {
    local_types(t, Dialect::ObjC, range).get(var).copied().flatten().or_else(|| {
        // `:(Player *)p`
        (range.0..range.1).find_map(|k| {
            (t.ident(k) == Some(var) && t.is(k.checked_sub(1)?, ")"))
                .then(|| t.ident(t.open_of(k - 1)? + 1))
                .flatten()
                .filter(|n| is_class_name(n))
        })
    })
}

pub(crate) fn collect_swift_uses(t: &Tokens<'_>, anchors: &Anchors, out: &mut Vec<SynthFact>) {
    if !anchors.has_pass(SynthPass::SwiftObjcBridge) {
        return;
    }
    for i in 2..t.len() {
        let Some(base) = t.ident(i) else { continue };
        if !matches!(t.text(i - 1), "." | "?.") || !t.is(i + 1, "(") {
            continue;
        }
        let call_labels: Vec<&str> = t
            .items(i + 1)
            .iter()
            .map(|&(s, _)| t.ident(s).filter(|_| t.is(s + 1, ":")).unwrap_or(""))
            .collect();
        for selector in selectors_of_call(base, &call_labels) {
            let key = format!("objc/{selector}");
            if !anchors.has(SynthPass::SwiftObjcBridge, &key) {
                continue;
            }
            let head = t.ident(i - 2).filter(|_| !matches!(t.text(i - 3), "." | "?."));
            let receiver = match head {
                Some(h) if is_class_name(h) => Some(h),
                Some(h) => swift_variable(t, i, h),
                None => constructed_receiver(t, i),
            };
            out.push(
                SynthFact::at(t, i, SynthPass::SwiftObjcBridge, Role::Call, key)
                    .receiver(receiver.unwrap_or("")),
            );
        }
    }
}

/// `Player().play()`
fn constructed_receiver<'a>(t: &Tokens<'a>, i: usize) -> Option<&'a str> {
    let open = t.open_of(i.checked_sub(2)?).filter(|_| t.is(i - 2, ")"))?;
    constructed_class(t, Dialect::Swift, open.checked_sub(1)?)
}

fn swift_variable<'a>(t: &Tokens<'a>, i: usize, var: &str) -> Option<&'a str> {
    let mut at = i;
    loop {
        let (start, end) = t.block_around(at);
        if let Some(ty) = local_types(t, Dialect::Swift, (start, end)).get(var) {
            return *ty;
        }
        // `func f(p: Player) {`
        let from = start.saturating_sub(40);
        if let Some(k) = (from..start).find(|&k| t.ident(k) == Some(var) && t.is(k + 1, ":")) {
            return t.toks.get(k + 2).filter(|n| n.kind == TokKind::Ident).map(|n| n.text);
        }
        if start == 0 {
            return None;
        }
        at = start - 1;
    }
}

pub(crate) fn link(ctx: &LinkContext<'_>, group: &Group<'_>, sink: &mut EdgeSink<'_, '_>) {
    if group.oversized || group.role(Role::Call).next().is_none() {
        return;
    }
    // One member per owner: an `@implementation` wins over its `@interface`.
    let mut members: BTreeMap<String, (NodeId, Site<'_>)> = BTreeMap::new();
    for def in group.role(Role::Define) {
        let Some(member) = ctx.enclosing_fn(def) else { continue };
        let owner = match def.fact.receiver.as_str() {
            "" => ctx
                .own_type(def)
                .and_then(|n| ctx.node(n))
                .map(|n| n.name.clone())
                .unwrap_or_default(),
            o => o.to_owned(),
        };
        match members.get(&owner) {
            Some((_, old)) if old.fact.slot >= def.fact.slot => {}
            _ => {
                members.insert(owner, (member, def));
            }
        }
    }
    let selector = group.key.split_once('/').map_or(group.key, |(_, s)| s);
    let base = selector.split(':').next().unwrap_or(selector);
    let is_vague = is_common_method_name(base) || base.starts_with("init");
    for call in group.role(Role::Call) {
        let hit = match call.fact.receiver.as_str() {
            "" if members.len() == 1 && !is_vague => members.values().next(),
            "" => None,
            ty => members.get(ty),
        };
        if let Some(&(member, def)) = hit {
            sink.calls(
                call,
                member,
                "swift-objc-bridge",
                &[("selector", selector), ("via", selector)],
                def.file,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selectors_follow_the_swift_export_rules() {
        assert!(PREPOSITIONS.is_sorted());
        assert_eq!(swift_selector("stop", &[]), "stop");
        assert_eq!(swift_selector("play", &["_"]), "play:");
        assert_eq!(swift_selector("play", &["song", "at"]), "playWithSong:at:");
        assert_eq!(swift_selector("move", &["to", "_"]), "moveTo::");
        assert_eq!(swift_selector("play", &["withSong"]), "playWithSong:");
        assert_eq!(selectors_of_call("play", &["withSong", "at"])[0], "playWithSong:at:");
        assert_eq!(selectors_of_call("play", &["", "at"]), ["play:at:"]);
    }

    #[test]
    fn message_sends_give_selector_and_receiver_type() {
        let send = |src: &str| {
            let t = Tokens::lex(src, Dialect::ObjC);
            let i = (0..t.len()).rev().find(|&i| t.is(i, "[") && message_send(&t, i).is_some())?;
            message_send(&t, i).map(|(s, r)| (s, r.map(str::to_owned)))
        };
        assert_eq!(
            send("- (void)go { Player *p = x; [p play:a ? b : c at:3]; }"),
            Some(("play:at:".to_owned(), Some("Player".to_owned())))
        );
        assert_eq!(send("[self.p stop];"), Some(("stop".to_owned(), None)));
        assert_eq!(send("int y = a[i];"), None);
    }
}
