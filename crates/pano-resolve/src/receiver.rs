//! Receiver precision for method calls.
//!
//! `x.map()` says nothing about which `map` it reaches unless the type of `x` is known. For a
//! distinctive name (`render_json`) a single workspace candidate is good evidence. For a name that
//! every standard library also has, it is not: `Option::map` would become a caller of
//! `QueryEngine::map`. This module holds the name list and the evidence rules.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::lexer::{Dialect, Tokens};
use crate::synthesizers::scan::{constructed_class, functions, local_types, rust_constructor};

/// Method names that standard libraries share with user types (sorted for binary search).
const COMMON_METHOD_NAMES: &[&str] = &[
    "add", "and_then", "append", "as_bytes", "as_deref", "as_mut", "as_ref", "as_slice", "as_str",
    "build", "chars", "clear", "clone", "close", "cmp", "collect", "concat", "contains",
    "contains_key", "default", "delete", "drop", "endsWith", "ends_with", "entries", "eq", "err",
    "expect", "extend", "filter", "find", "flush", "fmt", "forEach", "format", "from", "from_str",
    "get", "get_mut", "has", "hash", "includes", "indexOf", "insert", "into", "into_iter",
    "is_empty", "is_none", "is_some", "iter", "join", "keys", "len", "lines", "map", "new", "next",
    "ok", "or_else", "parse", "pop", "push", "push_str", "read", "reduce", "remove", "set", "slice",
    "splice", "split", "startsWith", "starts_with", "toString", "to_le_bytes", "to_owned",
    "to_string", "trim", "trim_end", "trim_start", "unwrap", "update", "values", "write",
];

/// `true` when `name` alone is no evidence for a user-defined method.
#[must_use]
pub fn is_common_method_name(name: &str) -> bool {
    COMMON_METHOD_NAMES.binary_search(&name).is_ok()
}

/// `this` / `self` / `Self` / `cls`: the receiver is the enclosing type.
pub(crate) fn is_own_type_receiver(recv: &str) -> bool {
    matches!(recv, "this" | "self" | "Self" | "cls")
}

/// Last named segment of a receiver expression, or `None` when it is not a plain path.
///
/// `self.ctx.engine` -> `engine`; `app.engine()` -> `engine`; `v.iter()` and `xs[0]` -> `None`.
pub(crate) fn receiver_tail(recv: &str) -> Option<&str> {
    let (path, is_call) = match recv.strip_suffix("()") {
        Some(p) => (p, true),
        None => (recv, false),
    };
    let tail = path.rsplit(['.', ':', '>']).next()?.trim_matches(['&', '*', '?', '!', ' ']);
    let is_word = !tail.is_empty()
        && !tail.starts_with(|c: char| c.is_ascii_digit())
        && tail.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '$');
    // The result of `x.iter()` is an unrelated standard type, whatever user type is named `Iter`.
    (is_word && !(is_call && is_common_method_name(tail))).then_some(tail)
}

/// `query_engine`, `queryEngine`, `_queryEngine` and `QueryEngine` name the same thing.
pub(crate) fn same_name(a: &str, b: &str) -> bool {
    fold_name(a) == fold_name(b)
}

/// Trailing words that name a data structure rather than one particular user type. A variable
/// called `map` is far more often a `HashMap` than somebody's `SkipMap`.
const GENERIC_NOUNS: &[&str] = &[
    "acc", "array", "buf", "buffer", "builder", "bytes", "cell", "cfg", "col", "config", "ctx",
    "data", "dict", "edge", "entry", "err", "flags", "index", "item", "items", "iter", "iterator",
    "key", "keys", "line", "lines", "list", "map", "mode", "name", "node", "nodes", "option", "out",
    "path", "queue", "ref", "req", "res", "resp", "result", "row", "seq", "set", "slice", "stack",
    "state", "str", "string", "table", "tag", "text", "token", "tokens", "tree", "type", "val",
    "value", "values", "vec",
];

/// Lowercase words of a `snake_case` or `CamelCase` name.
fn words(name: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut prev_lower = false;
    for c in name.chars() {
        if c == '_' || c == '$' {
            prev_lower = false;
            out.push(String::new());
            continue;
        }
        if out.is_empty() || (c.is_uppercase() && prev_lower) {
            out.push(String::new());
        }
        if let Some(last) = out.last_mut() {
            last.extend(c.to_lowercase());
        }
        prev_lower = !c.is_uppercase();
    }
    out.retain(|w| !w.is_empty());
    out
}

/// The words of [`GENERIC_NOUNS`] that say what a value is for: `flags` can well be an `EdgeFlags`.
const ROLE_NOUNS: &[&str] = &[
    "acc", "builder", "cfg", "col", "config", "ctx", "edge", "err", "flags", "mode", "req", "res",
    "resp", "row", "state", "tag",
];

/// `true` when a variable called `var` most likely holds a `type_name`: the names are equal, or
/// one repeats the trailing words of the other (`engine` for `QueryEngine`).
pub(crate) fn names_type(var: &str, type_name: &str) -> bool {
    let (v, t) = (words(var), words(type_name));
    let is_generic = |w: &String| GENERIC_NOUNS.binary_search(&w.as_str()).is_ok();
    if same_name(var, type_name) {
        return !(v.len() == 1 && is_generic(&v[0]));
    }
    let (Some(last), false) = (v.last(), t.is_empty()) else {
        return false;
    };
    last.len() > 2 && !is_generic(last) && (v.ends_with(&t) || t.ends_with(&v))
}

/// `true` when `var` can hold a `type_name`, although its name is as good for other types. For a
/// method that standard types also have, the file must give another sign of the type.
pub(crate) fn may_name_type(var: &str, type_name: &str) -> bool {
    let (v, t) = (words(var), words(type_name));
    let is_role = v.last().is_some_and(|w| ROLE_NOUNS.binary_search(&w.as_str()).is_ok());
    same_name(var, type_name) || (is_role && !t.is_empty() && (v.ends_with(&t) || t.ends_with(&v)))
}

/// `true` when one receiver name can fit both types, as `store` does for `GraphStore` and
/// `DiskStore`.
pub(crate) fn share_last_word(a: &str, b: &str) -> bool {
    words(a).last() == words(b).last()
        || words(a).iter().map(|w| w.chars().next()).eq(words(b).iter().map(|w| w.chars().next()))
}

/// `true` when `var` is the initials of `type_name`, as in `cg` for `CodeGraph`.
#[must_use]
pub fn is_initials_of(var: &str, type_name: &str) -> bool {
    let initials: String = words(type_name).iter().filter_map(|w| w.chars().next()).collect();
    initials.len() > 1 && initials == var
}

/// Case- and underscore-insensitive form used by [`same_name`].
fn fold_name(name: &str) -> String {
    name.chars()
        .filter(|c| *c != '_')
        .flat_map(char::to_lowercase)
        .collect()
}

/// How a call is written in the source, for references that arrive without a receiver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CallShape {
    /// `run(..)`
    Bare,
    /// `this.run(..)` / `self.run(..)`
    OnSelf,
    /// `<expression>.run(..)`: the extractor gave up on the receiver.
    OnExpression,
}

/// Shapes of the calls whose reference may have lost its receiver.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallShapes {
    by_name: HashMap<String, Vec<(u32, CallShape)>>,
    /// `(method, line, type)` of `Type::new(..).method()`.
    on_new: HashSet<(String, u32, String)>,
}

impl CallShapes {
    pub(crate) fn collect(dialect: Dialect, t: &Tokens<'_>) -> Self {
        let mut out = Self::default();
        for i in 0..t.len() {
            let Some(name) = t.ident(i) else { continue };
            let is_call = t.is(i + 1, "(")
                || (t.is(i + 1, "::") && t.is(i + 2, "<"))
                || (t.is(i + 1, "<") && dialect == Dialect::JsTs);
            if !is_call {
                continue;
            }
            let on_member = i > 0 && matches!(t.text(i - 1), "." | "?.");
            let shape = if !on_member {
                CallShape::Bare
            } else if i > 1
                && is_own_type_receiver(t.text(i - 2))
                && !(i > 2 && matches!(t.text(i - 3), "." | "?."))
            {
                CallShape::OnSelf
            } else {
                CallShape::OnExpression
            };
            let line = t.toks[i].line;
            if shape == CallShape::OnExpression
                && dialect == Dialect::Rust
                && let Some(ty) = rust_chain_type(t, i)
            {
                out.on_new.insert((name.to_owned(), line, ty.to_owned()));
            }
            out.by_name.entry(name.to_owned()).or_default().push((line, shape));
        }
        out
    }

    /// The call to `name` in the expression that starts at `line` is made on a new `type_name`.
    pub(crate) fn is_on_new(&self, name: &str, line: u32, type_name: &str) -> bool {
        self.by_name.get(name).and_then(|c| c.iter().find(|(l, _)| *l >= line)).is_some_and(
            |&(at, _)| self.on_new.contains(&(name.to_owned(), at, type_name.to_owned())),
        )
    }

    /// Shape of the call to `name` in the expression that starts at `line`.
    ///
    /// A chain can break over lines, so the first call at or below `line` counts. `None` when
    /// one line holds the same name in different shapes.
    pub(crate) fn of(&self, name: &str, line: u32) -> Option<CallShape> {
        let calls = self.by_name.get(name)?;
        let &(at, shape) = calls.iter().find(|(l, _)| *l >= line)?;
        calls
            .iter()
            .filter(|(l, _)| *l == at)
            .all(|(_, s)| *s == shape)
            .then_some(shape)
    }
}

/// Type at the start of the chain that ends in the method call at token `call`, when the chain
/// still holds that type: `Type::new(..).call()`. A builder hands itself on until `build`.
fn rust_chain_type<'a>(t: &Tokens<'a>, call: usize) -> Option<&'a str> {
    let is_build = t.text(call) == "build";
    let mut dot = call.checked_sub(1)?;
    loop {
        let mut close = dot.checked_sub(1)?;
        if t.is(close, "?") {
            close = close.checked_sub(1)?;
        }
        let name = t.open_of(close).filter(|_| t.is(close, ")"))?.checked_sub(1)?;
        let before = name.checked_sub(1)?;
        if t.is(before, ".") {
            if !is_build && !matches!(t.text(name), "unwrap" | "expect") {
                return None;
            }
            dot = before;
            continue;
        }
        let mut start = name;
        while start > 1 && t.is(start - 1, "::") && t.ident(start - 2).is_some() {
            start -= 2;
        }
        return rust_constructor(t, start).map(|(ty, _)| ty);
    }
}

/// Declared types that signatures alone do not carry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclaredTypes {
    /// `(field, type)` for struct fields, which the Rust extractor does not emit as nodes.
    pub fields: Vec<(String, String)>,
    /// `(function, variable, type)` for Go method receivers and for locals that hold a freshly
    /// constructed object.
    pub scoped: Vec<(String, String, String)>,
    /// `(variable, type)` for Python module variables, such as `router = APIRouter()`.
    pub globals: Vec<(String, String)>,
}

impl DeclaredTypes {
    pub(crate) fn collect(dialect: Dialect, toks: &Tokens<'_>) -> Self {
        let mut out = Self::default();
        match dialect {
            Dialect::Rust => collect_rust_fields(toks, &mut out.fields),
            Dialect::Go => collect_go(toks, &mut out),
            Dialect::Java => collect_java_fields(toks, &mut out.fields),
            _ => {}
        }
        collect_locals(dialect, toks, &mut out.scoped);
        if dialect == Dialect::Python {
            collect_python_globals(toks, &mut out.globals);
        }
        out
    }
}

pub(crate) fn is_js_builtin(name: &str) -> bool {
    matches!(
        name,
        "AbortController" | "Array" | "ArrayBuffer" | "Blob" | "Date" | "Error" | "Event"
            | "EventTarget" | "FormData" | "Function" | "Headers" | "Map" | "Object" | "Promise"
            | "Proxy" | "RegExp" | "Request" | "Response" | "Set" | "String" | "TextDecoder"
            | "TextEncoder" | "URL" | "URLSearchParams" | "WeakMap" | "WeakSet" | "WebSocket"
            | "Worker"
    )
}

/// Locals such as `store = GraphStore(db)`. Functions of the same name share a scope here, so a
/// variable that they type differently is left out.
fn collect_locals(dialect: Dialect, t: &Tokens<'_>, out: &mut Vec<(String, String, String)>) {
    let mut found: BTreeMap<(&str, &str), Option<&str>> = BTreeMap::new();
    let bodies: Vec<(&str, (usize, usize))> = if dialect == Dialect::Rust {
        rust_bodies(t)
    } else {
        functions(t, dialect).iter().map(|f| (f.name, f.body)).collect()
    };
    for (name, body) in bodies {
        for (var, ty) in local_types(t, dialect, body) {
            found
                .entry((name, var))
                .and_modify(|old| {
                    if *old != ty {
                        *old = None;
                    }
                })
                .or_insert(ty);
        }
    }
    out.extend(found.into_iter().filter_map(|((f, var), ty)| {
        Some((f.to_owned(), var.to_owned(), ty?.to_owned()))
    }));
}

/// Name and body of every Rust function.
fn rust_bodies<'a>(t: &Tokens<'a>) -> Vec<(&'a str, (usize, usize))> {
    let mut out = Vec::new();
    for i in 0..t.len() {
        let Some(name) = t.ident(i + 1).filter(|_| t.text(i) == "fn") else { continue };
        let mut j = i + 2;
        while j < t.len() && !matches!(t.text(j), "{" | ";") {
            j = t.close_of(j).unwrap_or(j) + 1;
        }
        if t.is(j, "{")
            && let Some(end) = t.close_of(j)
        {
            out.push((name, (j + 1, end)));
        }
    }
    out
}

/// Module variables that hold a constructed object. One that gets two types is left out.
fn collect_python_globals(t: &Tokens<'_>, out: &mut Vec<(String, String)>) {
    let mut found: BTreeMap<&str, Option<&str>> = BTreeMap::new();
    for i in 0..t.len() {
        if t.toks[i].col == 0
            && t.is(i + 1, "=")
            && let Some(var) = t.ident(i)
        {
            let ty = constructed_class(t, Dialect::Python, i + 2);
            found.entry(var).and_modify(|old| *old = old.filter(|o| Some(*o) == ty)).or_insert(ty);
        }
    }
    out.extend(found.into_iter().filter_map(|(var, ty)| Some((var.to_owned(), ty?.to_owned()))));
}

/// Head type of a Rust type, seen through smart pointers that auto-deref to their target.
fn rust_core_type<'a>(t: &Tokens<'a>, mut i: usize, end: usize) -> Option<&'a str> {
    while i < end {
        match t.text(i) {
            "&" | "mut" | "dyn" | "impl" => i += 1,
            // Lifetime: quote plus name.
            "'" => i += 2,
            _ => {
                let mut name = t.ident(i)?;
                while t.is(i + 1, "::") {
                    i += 2;
                    name = t.ident(i)?;
                }
                if matches!(name, "Arc" | "Rc" | "Box") && t.is(i + 1, "<") {
                    i += 2;
                    continue;
                }
                return Some(name);
            }
        }
    }
    None
}

fn collect_rust_fields(t: &Tokens<'_>, out: &mut Vec<(String, String)>) {
    for i in 0..t.len() {
        if t.text(i) != "struct" || t.ident(i + 1).is_none() {
            continue;
        }
        let mut j = i + 2;
        while j < t.len() && !matches!(t.text(j), "{" | ";" | "(") {
            j += 1;
        }
        if !t.is(j, "{") {
            continue;
        }
        let Some(end) = t.close_of(j) else { continue };
        // Commas inside `<..>` are not bracket-nested, so a field starts at `name :` after a
        // separator, not at every comma.
        for k in j + 1..end {
            if let Some(name) = t.ident(k)
                && t.is(k + 1, ":")
                && (matches!(t.text(k - 1), "{" | "," | "]" | ")" | "pub"))
                && let Some(ty) = rust_core_type(t, k + 2, end)
            {
                out.push((name.to_owned(), ty.to_owned()));
            }
        }
    }
}

fn collect_java_fields(t: &Tokens<'_>, out: &mut Vec<(String, String)>) {
    for i in 0..t.len() {
        if !matches!(t.text(i), "class" | "record" | "struct") || t.ident(i + 1).is_none() {
            continue;
        }
        let mut j = i + 2;
        while j < t.len() && !matches!(t.text(j), "{" | ";") {
            j = t.close_of(j).unwrap_or(j) + 1;
        }
        if !t.is(j, "{") {
            continue;
        }
        let Some(end) = t.close_of(j) else { continue };
        let mut k = j + 1;
        while k < end {
            // Skip nested blocks (method bodies, inner classes, initializers).
            if t.is(k, "{") {
                k = t.close_of(k).unwrap_or(k) + 1;
                continue;
            }
            if let Some(ty) = t.ident(k)
                && crate::synthesizers::scan::is_class_name(ty)
                && !matches!(ty, "String" | "Object" | "Integer" | "Long" | "Boolean" | "Double")
            {
                let after_ty = t.angle_end(k + 1).unwrap_or(k + 1);
                // Exclude arrays (`Type[] x`).
                if !t.is(after_ty, "[")
                    && let Some(field) = t.ident(after_ty)
                    && matches!(t.text(after_ty + 1), ";" | "=" | ",")
                {
                    out.push((field.to_owned(), ty.to_owned()));
                }
            }
            k += 1;
        }
    }
}

fn collect_go(t: &Tokens<'_>, out: &mut DeclaredTypes) {
    for i in 0..t.len() {
        // `func (s *Server) Run(`
        if t.text(i) == "func" && t.is(i + 1, "(") {
            let Some(close) = t.close_of(i + 1) else { continue };
            let Some(var) = t.ident(i + 2) else { continue };
            let ty_at = if t.is(i + 3, "*") { i + 4 } else { i + 3 };
            if ty_at < close
                && let (Some(ty), Some(method)) = (t.ident(ty_at), t.ident(close + 1))
            {
                out.scoped
                    .push((method.to_owned(), var.to_owned(), ty.to_owned()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_names_are_sorted_so_lookup_works() {
        assert!(COMMON_METHOD_NAMES.is_sorted());
        for name in COMMON_METHOD_NAMES {
            assert!(is_common_method_name(name), "{name}");
        }
        assert!(!is_common_method_name("render_json"));
    }

    #[test]
    fn variable_names_point_at_types_by_their_trailing_words() {
        assert!(GENERIC_NOUNS.is_sorted());
        assert!(names_type("engine", "QueryEngine"));
        assert!(names_type("query_engine", "Engine"));
        assert!(names_type("_engine", "Engine"));
        assert!(names_type("skip_map", "SkipMap"));
        assert!(!names_type("map", "SkipMap"));
        assert!(!names_type("tokens", "Tokens"));
        assert!(names_type("edge_flags", "EdgeFlags"));
        assert!(!names_type("flags", "EdgeFlags"));
        assert!(ROLE_NOUNS.is_sorted());
        assert!(ROLE_NOUNS.iter().all(|w| GENERIC_NOUNS.binary_search(w).is_ok()));
        assert!(may_name_type("flags", "EdgeFlags"));
        assert!(!may_name_type("map", "SkipMap"));
        assert!(!may_name_type("flags", "FlagsReader"));
        assert!(!names_type("engine", "EnginePool"));
        assert!(!names_type("machine_engine", "QueryEngine"));
        assert!(!names_type("e", "E2e"));
        assert!(is_initials_of("cg", "CodeGraph"));
        assert!(!is_initials_of("c", "Code"));
        assert!(!is_initials_of("cg", "CodeGraphStore"));
    }

    #[test]
    fn receiver_tail_reads_only_plain_paths() {
        assert_eq!(receiver_tail("self.ctx.engine"), Some("engine"));
        assert_eq!(receiver_tail("app.engine()"), Some("engine"));
        assert_eq!(receiver_tail("self.items.iter()"), None);
        assert_eq!(receiver_tail("xs[0]"), None);
        assert_eq!(receiver_tail("1"), None);
    }

    #[test]
    fn rust_struct_fields_see_through_pointers_but_not_containers() {
        let t = Tokens::lex(
            "struct A<'a> { pub e: Arc<x::Engine>, pub(crate) o: Option<Engine>, r: &'a mut Engine, m: Map<K, V> }",
            Dialect::Rust,
        );
        let types = DeclaredTypes::collect(Dialect::Rust, &t);
        let got: Vec<_> = types.fields.iter().map(|(f, t)| (f.as_str(), t.as_str())).collect();
        assert_eq!(got, [("e", "Engine"), ("o", "Option"), ("r", "Engine"), ("m", "Map")]);
    }

    #[test]
    fn call_shapes_recover_a_lost_receiver() {
        let src = "find(a);\n(0..3).find(b);\nself.find(c);\nx\n  .y()\n  .find(d);\nfind(e); q[0].find(f);";
        let shapes = CallShapes::collect(Dialect::Rust, &Tokens::lex(src, Dialect::Rust));
        assert_eq!(shapes.of("find", 1), Some(CallShape::Bare));
        assert_eq!(shapes.of("find", 2), Some(CallShape::OnExpression));
        assert_eq!(shapes.of("find", 3), Some(CallShape::OnSelf));
        assert_eq!(shapes.of("find", 4), Some(CallShape::OnExpression));
        assert_eq!(shapes.of("find", 7), None);
        assert_eq!(shapes.of("other", 1), None);
    }

    #[test]
    fn go_method_receivers_are_typed() {
        let t = Tokens::lex("func (s *Server) Run() {}\nfunc plain(a int) {}", Dialect::Go);
        assert_eq!(
            DeclaredTypes::collect(Dialect::Go, &t).scoped,
            [("Run".to_owned(), "s".to_owned(), "Server".to_owned())]
        );
    }
}
