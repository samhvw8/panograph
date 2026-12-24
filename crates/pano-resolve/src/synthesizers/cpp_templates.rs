//! C++ calls on a template parameter: `T::make()` or `t.clear()` reach the classes that the
//! workspace passes for `T`, as `Box<Foo>`, `run<Foo>()`, `run(foo)` or a gtest type list.
//!
//! Facts, keyed by the template name:
//! - `Define { target: method, index: parameter }` for a call on a parameter, and
//!   `Define { target: "", index: parameter, slot: n }` when function argument `n - 1` has that
//!   parameter as its type;
//! - `Bind { target: class, index: parameter }` for an explicit argument, and
//!   `Bind { target: class, slot: n }` for a deduced one.

use std::collections::{BTreeMap, HashMap};

use pano_core::{FileId, NodeId};

use super::link::{EdgeSink, Group, LinkContext, Site};
use super::scan::{constructed_class, is_class_name, local_types, type_tail};
use super::{Anchors, Role, SynthFact, SynthPass};
use crate::lexer::{Dialect, Tokens};

/// Bound per template parameter. Past it the parameter is effectively "any type".
const MAX_CLASSES: usize = 40;

/// Comma-separated ranges inside `< .. >`; `end` is the index just past the `>`.
fn angle_items(t: &Tokens<'_>, open: usize, end: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let (mut start, mut i) = (open + 1, open + 1);
    while i + 1 < end {
        if let Some(e) = t.angle_end(i).filter(|&e| e < end) {
            i = e;
            continue;
        }
        if t.is(i, ",") {
            out.push((start, i));
            start = i + 1;
        }
        i = t.close_of(i).unwrap_or(i) + 1;
    }
    if end > start + 1 {
        out.push((start, end - 1));
    }
    out
}

struct Template<'a> {
    name: &'a str,
    /// Type parameters by position; `""` for a value parameter.
    params: Vec<&'a str>,
    /// `(` of a function template's parameter list.
    args_open: Option<usize>,
    /// First token of the declaration and the closing brace of the body.
    range: (usize, usize),
}

fn parse_template<'a>(t: &Tokens<'a>, i: usize) -> Option<Template<'a>> {
    let header_end = t.angle_end(i + 1)?;
    let params = angle_items(t, i + 1, header_end)
        .into_iter()
        .map(|(s, e)| {
            let is_type = matches!(t.text(s), "typename" | "class");
            let stop = (s..e).find(|&k| t.is(k, "=")).unwrap_or(e);
            is_type.then(|| t.ident(stop - 1)).flatten().unwrap_or("")
        })
        .collect();
    let mut k = header_end;
    let mut name = None;
    let mut args_open = None;
    while k < t.len() {
        match t.text(k) {
            ";" | "template" => return None,
            "{" => break,
            "class" | "struct" if name.is_none() => name = t.ident(k + 1),
            _ => {}
        }
        if let Some(id) = t.ident(k)
            && args_open.is_none()
            && t.is(k + 1, "(")
            && !matches!(id, "decltype" | "noexcept" | "requires" | "alignas" | "enable_if_t")
            && !matches!(name, Some(n) if t.ident(k) != Some(n))
        {
            args_open = Some(k + 1);
            // `void Box<T>::go(..)` belongs to `Box`.
            let owner = (header_end..k).find(|&o| {
                t.ident(o).is_some()
                    && t.angle_end(o + 1).is_some_and(|e| t.is(e, "::") && e + 1 == k)
            });
            name = owner.and_then(|o| t.ident(o)).or(Some(id));
        }
        k = t.close_of(k).unwrap_or(k) + 1;
    }
    Some(Template { name: name?, params, args_open, range: (header_end, t.close_of(k)?) })
}

/// `Define`s for the calls that `range` makes on the type parameters `params`.
fn parameter_calls(
    t: &Tokens<'_>,
    name: &str,
    params: &[&str],
    range: (usize, usize),
    out: &mut Vec<SynthFact>,
) {
    let index_of = |ty: &str| params.iter().position(|p| !p.is_empty() && *p == ty);
    let mut variables: HashMap<&str, usize> = HashMap::new();
    for i in range.0..range.1 {
        if let Some(index) = t.ident(i).and_then(index_of) {
            let mut j = i + 1;
            while matches!(t.text(j), "*" | "&" | "&&" | "const") {
                j += 1;
            }
            if let Some(var) = t.ident(j) {
                variables.insert(var, index);
            }
        }
    }
    for i in range.0..range.1 {
        let Some(head) = t.ident(i) else { continue };
        if i > 0 && matches!(t.text(i - 1), "." | "->" | "::") {
            continue;
        }
        let index = match t.text(i + 1) {
            "::" => index_of(head),
            "." | "->" => variables.get(head).copied(),
            _ => None,
        };
        if let Some(index) = index
            && let Some(method) = t.ident(i + 2)
            && t.is(i + 3, "(")
        {
            out.push(
                SynthFact::at(t, i + 2, SynthPass::CppTemplates, Role::Define, name)
                    .receiver(head)
                    .target(method)
                    .index(index),
            );
        }
    }
}

pub(crate) fn collect_definitions(t: &Tokens<'_>, out: &mut Vec<SynthFact>) {
    for i in 0..t.len() {
        match t.text(i) {
            "template" => {
                let Some(tpl) = parse_template(t, i) else { continue };
                let before = out.len();
                parameter_calls(t, tpl.name, &tpl.params, tpl.range, out);
                if out.len() == before {
                    continue;
                }
                for (n, (s, e)) in tpl.args_open.map(|o| t.items(o)).unwrap_or_default().iter().enumerate()
                {
                    // `T& t`: the last identifier is the name, the one before it the type.
                    let stop = if e - s > 1 { e - 1 } else { *e };
                    let ty = type_tail(t, *s, stop);
                    if let Some(index) =
                        ty.and_then(|ty| tpl.params.iter().position(|p| !p.is_empty() && *p == ty))
                    {
                        out.push(
                            SynthFact::at(t, *s, SynthPass::CppTemplates, Role::Define, tpl.name)
                                .index(index)
                                .slot(u16::try_from(n + 1).unwrap_or(u16::MAX)),
                        );
                    }
                }
            }
            "TYPED_TEST" | "TYPED_TEST_P" => {
                if let (Some(suite), Some(close)) = (t.ident(i + 2), t.close_of(i + 1))
                    && t.is(close + 1, "{")
                    && let Some(end) = t.close_of(close + 1)
                {
                    parameter_calls(t, suite, &["TypeParam"], (close + 1, end), out);
                }
            }
            _ => {}
        }
    }
}

pub(crate) fn collect_uses(t: &Tokens<'_>, anchors: &Anchors, out: &mut Vec<SynthFact>) {
    if !anchors.has_pass(SynthPass::CppTemplates) {
        return;
    }
    let bind = |i: usize, name: &str, class: &str| {
        SynthFact::at(t, i, SynthPass::CppTemplates, Role::Bind, name).target(class)
    };
    for i in 0..t.len() {
        let Some(name) = t.ident(i) else { continue };
        if matches!(name, "TYPED_TEST_SUITE" | "TYPED_TEST_CASE" | "INSTANTIATE_TYPED_TEST_SUITE_P")
            && t.is(i + 1, "(")
        {
            let items = t.items(i + 1);
            let skip = usize::from(name.starts_with("INSTANTIATE"));
            if let (Some(&(s, _)), Some(&(list, _))) = (items.get(skip), items.get(skip + 1))
                && let Some(suite) = t.ident(s)
                && anchors.has(SynthPass::CppTemplates, suite)
            {
                for class in type_list(t, list) {
                    out.push(bind(i, suite, class));
                }
            }
            continue;
        }
        if !anchors.has(SynthPass::CppTemplates, name) {
            continue;
        }
        if let Some(end) = t.angle_end(i + 1) {
            for (index, (s, e)) in angle_items(t, i + 1, end).into_iter().enumerate() {
                if let Some(class) = type_tail(t, s, e).filter(|c| is_class_name(c)) {
                    out.push(bind(i, name, class).index(index));
                }
            }
        } else if t.is(i + 1, "(") {
            for (n, (s, e)) in t.items(i + 1).into_iter().enumerate() {
                let class = constructed_class(t, Dialect::Cpp, s).or_else(|| {
                    (e == s + 1).then(|| variable_type(t, i, t.ident(s)?)).flatten()
                });
                if let Some(class) = class {
                    let slot = u16::try_from(n + 1).unwrap_or(u16::MAX);
                    out.push(bind(i, name, class).slot(slot));
                }
            }
        }
    }
}

/// Declared type of `var` in the blocks around token `i`, innermost first.
fn variable_type<'a>(t: &Tokens<'a>, i: usize, var: &str) -> Option<&'a str> {
    let mut at = i;
    for _ in 0..4 {
        let (start, end) = t.block_around(at);
        // Include the parameter list in front of a function body.
        let from = (start.saturating_sub(32)..start)
            .rev()
            .find(|&k| matches!(t.text(k), ";" | "}"))
            .map_or(start.saturating_sub(32), |k| k + 1);
        if let Some(ty) = local_types(t, Dialect::Cpp, (from, i.min(end))).get(var) {
            return *ty;
        }
        if start == 0 {
            return None;
        }
        at = start - 1;
    }
    None
}

/// Classes of `Types<A, B>` at `at`, directly or through a file-level alias.
fn type_list<'a>(t: &Tokens<'a>, at: usize) -> Vec<&'a str> {
    let types_at = |from: usize| {
        (from..(from + 8).min(t.len()))
            .take_while(|&k| !matches!(t.text(k), ";" | ")"))
            .find(|&k| t.text(k) == "Types" && t.is(k + 1, "<"))
    };
    let direct = types_at(at).or_else(|| {
        let alias = t.ident(at)?;
        (0..t.len()).find_map(|k| match t.text(k) {
            "using" if t.ident(k + 1) == Some(alias) => types_at(k + 3),
            "typedef" => types_at(k + 1).filter(|&l| {
                t.angle_end(l + 1).is_some_and(|e| t.ident(e) == Some(alias))
            }),
            _ => None,
        })
    });
    let Some(list) = direct else { return Vec::new() };
    let Some(end) = t.angle_end(list + 1) else { return Vec::new() };
    angle_items(t, list + 1, end)
        .into_iter()
        .filter_map(|(s, e)| type_tail(t, s, e))
        .collect()
}

pub(crate) fn link(ctx: &LinkContext<'_>, group: &Group<'_>, sink: &mut EdgeSink<'_, '_>) {
    if group.oversized || group.role(Role::Bind).next().is_none() {
        return;
    }
    let mut defining: Vec<FileId> = group.role(Role::Define).map(|d| d.file.file_id).collect();
    defining.sort_unstable();
    defining.dedup();
    for &file in &defining {
        let defs: Vec<Site<'_>> =
            group.role(Role::Define).filter(|d| d.file.file_id == file).collect();
        let slots: HashMap<u16, u16> = defs
            .iter()
            .filter(|d| d.fact.slot > 0)
            .map(|d| (d.fact.slot, d.fact.index))
            .collect();
        let mut classes: BTreeMap<u16, BTreeMap<NodeId, Site<'_>>> = BTreeMap::new();
        for bind in group.role(Role::Bind) {
            // The same template name in several files: only binds that see this one count.
            if defining.len() > 1 && bind.file.file_id != file {
                let sees = |n: Option<NodeId>| {
                    n.and_then(|n| ctx.node(n)).is_some_and(|n| n.file_id == file)
                };
                if !sees(ctx.type_named(bind.file, group.key))
                    && !sees(ctx.callee(bind, group.key))
                {
                    continue;
                }
            }
            let index = match bind.fact.slot {
                0 => bind.fact.index,
                slot => match slots.get(&slot) {
                    Some(&index) => index,
                    None => continue,
                },
            };
            if let Some(class) = ctx.type_named(bind.file, &bind.fact.target) {
                classes.entry(index).or_default().entry(class).or_insert(bind);
            }
        }
        for def in defs.iter().filter(|d| d.fact.slot == 0) {
            let Some(passed) = classes.get(&def.fact.index).filter(|c| c.len() <= MAX_CLASSES)
            else {
                continue;
            };
            for (&class, bind) in passed {
                let Some(node) = ctx.node(class) else { continue };
                if node.is_test && !def.file.is_test_file {
                    continue;
                }
                if let Some(method) = ctx.method(class, &def.fact.target) {
                    let via = format!("{}<{}>", group.key, node.name);
                    sink.calls(
                        *def,
                        method,
                        "cpp-template-argument",
                        &[("argument", &node.name), ("via", &via)],
                        bind.file,
                    );
                }
            }
        }
    }
}
