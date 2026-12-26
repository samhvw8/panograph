//! Token-level helpers shared by the synthesizers: functions, parameters, local variable types.

use std::collections::HashMap;

use crate::lexer::{Dialect, Tokens};

pub(crate) struct Param<'a> {
    pub(crate) name: &'a str,
    pub(crate) ty: Option<&'a str>,
}

/// One function definition and the token range of its body.
pub(crate) struct FnScope<'a> {
    pub(crate) name: &'a str,
    pub(crate) params: Vec<Param<'a>>,
    pub(crate) body: (usize, usize),
}

/// `OrderService`, but not `ORDER` or `order`.
pub(crate) fn is_class_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_uppercase())
        && (name.len() == 1 || name.contains(|c: char| c.is_ascii_lowercase()))
}

fn is_member_op(text: &str) -> bool {
    matches!(text, "." | "?." | "->" | "::")
}

/// Text of the receiver chain that ends just before the member operator at `op`:
/// `this.bus` for `this.bus.emit`. A call or index in the chain gives `()`.
pub(crate) fn receiver_before(t: &Tokens<'_>, op: usize) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let mut i = op;
    while let Some(prev) = i.checked_sub(1) {
        let Some(id) = t.ident(prev) else {
            return "()".to_owned();
        };
        parts.push(id);
        match prev.checked_sub(1) {
            Some(p) if is_member_op(t.text(p)) => i = p,
            _ => break,
        }
    }
    parts.reverse();
    parts.join(".")
}

/// `Some((receiver, line))` data for the call whose name is at `i`; `None` when the name is not
/// followed by a call. The receiver is empty for `run(..)`.
pub(crate) fn call_receiver(t: &Tokens<'_>, i: usize) -> String {
    match i.checked_sub(1) {
        Some(p) if is_member_op(t.text(p)) => receiver_before(t, p),
        _ => String::new(),
    }
}

/// A plain name or member chain that fills the whole range: `onSave`, `this.onSave`,
/// `this.onSave.bind(this)`.
pub(crate) fn callable_text(t: &Tokens<'_>, start: usize, end: usize) -> Option<String> {
    let mut parts = Vec::new();
    let mut i = start;
    while i < end {
        let id = t.ident(i)?;
        if id == "bind" && !parts.is_empty() && t.is(i + 1, "(") {
            break;
        }
        parts.push(id);
        if i + 1 >= end {
            break;
        }
        if !is_member_op(t.text(i + 1)) {
            return None;
        }
        i += 2;
    }
    (!parts.is_empty()).then(|| parts.join("."))
}

/// Last identifier of a type expression, without generic arguments: `Server` for
/// `*store.Server[int]`.
pub(crate) fn type_tail<'a>(t: &Tokens<'a>, start: usize, end: usize) -> Option<&'a str> {
    let mut last = None;
    for i in start..end {
        match t.text(i) {
            "<" | "[" if last.is_some() => break,
            "[" | "(" | "{" | "func" | "map" | "chan" | "|" => return None,
            "const" | "struct" | "class" | "typename" | "mut" | "ref" => {}
            _ => {
                if let Some(id) = t.ident(i) {
                    last = Some(id);
                }
            }
        }
    }
    last
}

fn parse_params<'a>(t: &Tokens<'a>, dialect: Dialect, open: usize) -> Vec<Param<'a>> {
    parse_param_items(t, dialect, &t.items(open))
}

fn parse_param_items<'a>(
    t: &Tokens<'a>,
    dialect: Dialect,
    items: &[(usize, usize)],
) -> Vec<Param<'a>> {
    let mut out: Vec<Param<'a>> = Vec::with_capacity(items.len());
    for &(start, end) in items {
        if matches!(dialect, Dialect::Cpp | Dialect::Java) {
            let stop = (start..end).find(|&i| t.is(i, "=")).unwrap_or(end);
            let name = stop.checked_sub(1).filter(|&i| i > start).and_then(|i| t.ident(i));
            out.push(Param {
                name: name.unwrap_or(""),
                ty: name.and_then(|_| type_tail(t, start, stop - 1)),
            });
            continue;
        }
        // Decorated, spread and destructured parameters keep their position without a name.
        let Some(name) = t.ident(start) else {
            out.push(Param { name: "", ty: None });
            continue;
        };
        let ty = match dialect {
            Dialect::Go => type_tail(t, start + 1, end),
            _ if t.is(start + 1, ":") => {
                let stop = (start + 2..end).find(|&i| t.is(i, "=")).unwrap_or(end);
                Some(type_tail(t, start + 2, stop).unwrap_or(""))
            }
            _ if t.is(start + 1, "?") => Some(""),
            _ => None,
        };
        out.push(Param { name, ty });
    }
    if dialect == Dialect::Go {
        // `a, b *Server` declares both with the type of the last one.
        let mut ty = None;
        for p in out.iter_mut().rev() {
            if p.ty.is_none() {
                p.ty = ty;
            } else {
                ty = p.ty;
            }
        }
    }
    out
}

/// Token index where the indented block that starts after `from` ends (Python).
fn indented_end(t: &Tokens<'_>, from: usize, def_col: u16) -> usize {
    (from..t.len())
        .find(|&i| t.toks[i].nl_before && t.toks[i].col <= def_col && !t.is(i, ")"))
        .unwrap_or_else(|| t.len())
}

/// Every function definition that the token stream shows clearly.
pub(crate) fn functions<'a>(t: &Tokens<'a>, dialect: Dialect) -> Vec<FnScope<'a>> {
    let mut out = Vec::new();
    for i in 0..t.len() {
        match dialect {
            Dialect::Python if t.text(i) == "def" => {
                let (Some(name), Some(close)) = (t.ident(i + 1), t.close_of(i + 2)) else {
                    continue;
                };
                let mut params = parse_params(t, dialect, i + 2);
                if params.first().is_some_and(|p| matches!(p.name, "self" | "cls")) {
                    params.remove(0);
                }
                let col = if i > 0 && t.text(i - 1) == "async" {
                    t.toks[i - 1].col
                } else {
                    t.toks[i].col
                };
                out.push(FnScope { name, params, body: (close + 1, indented_end(t, close + 1, col)) });
            }
            Dialect::Ruby if t.text(i) == "def" => {
                let at = if t.is(i + 2, ".") { i + 3 } else { i + 1 };
                let Some(name) = t.ident(at) else { continue };
                let (params, start) = if t.is(at + 1, "(") && !t.toks[at + 1].nl_before {
                    let Some(close) = t.close_of(at + 1) else { continue };
                    (parse_params(t, dialect, at + 1), close + 1)
                } else {
                    let end = (at + 1..t.len())
                        .find(|&j| t.toks[j].nl_before || t.is(j, ";"))
                        .unwrap_or_else(|| t.len());
                    (parse_param_items(t, dialect, &t.split_commas(at + 1, end)), end)
                };
                let col = t.toks[i].col;
                let end = (start..t.len())
                    .find(|&j| t.text(j) == "end" && t.toks[j].nl_before && t.toks[j].col <= col)
                    .unwrap_or_else(|| t.len());
                out.push(FnScope { name, params, body: (start, end) });
            }
            Dialect::Go if t.text(i) == "func" => {
                let at = if t.is(i + 1, "(") {
                    match t.close_of(i + 1) {
                        Some(c) if t.ident(c + 1).is_some() => c + 1,
                        _ => continue,
                    }
                } else {
                    i + 1
                };
                let Some(name) = t.ident(at) else { continue };
                let open = if t.is(at + 1, "[") {
                    match t.close_of(at + 1) {
                        Some(c) => c + 1,
                        None => continue,
                    }
                } else {
                    at + 1
                };
                let Some(close) = t.close_of(open) else { continue };
                let Some(body) = body_after(t, close + 1) else { continue };
                let mut params = parse_params(t, dialect, open);
                if at > i + 1 {
                    params.extend(parse_params(t, dialect, i + 1));
                }
                out.push(FnScope { name, params, body });
            }
            Dialect::JsTs => {
                if let Some(f) = js_function(t, i) {
                    out.push(f);
                }
            }
            Dialect::Java | Dialect::Cpp => {
                if let Some(name) = t.ident(i)
                    && t.is(i + 1, "(")
                    && !matches!(
                        name,
                        "if" | "for"
                            | "while"
                            | "switch"
                            | "catch"
                            | "synchronized"
                            | "return"
                            | "new"
                            | "super"
                            | "this"
                            | "assert"
                            | "throw"
                            | "sizeof"
                    )
                    && i > 0
                    && !matches!(t.text(i - 1), "." | "?." | "->" | "::" | "new" | "=")
                    && let Some(close) = t.close_of(i + 1)
                    && let Some(body) = body_after(t, close + 1)
                {
                    out.push(FnScope {
                        name,
                        params: parse_params(t, dialect, i + 1),
                        body,
                    });
                }
            }
            Dialect::Swift if t.text(i) == "func" => {
                let (Some(name), Some(close)) = (t.ident(i + 1), t.close_of(i + 2)) else {
                    continue;
                };
                let Some(body) = body_after(t, close + 1) else { continue };
                out.push(FnScope { name, params: Vec::new(), body });
            }
            _ => {}
        }
    }
    out
}

/// The brace block that follows a parameter list, past a return type.
fn body_after(t: &Tokens<'_>, from: usize) -> Option<(usize, usize)> {
    let mut i = from;
    while i < t.len() && i < from + 48 {
        if t.is(i, "{") {
            // `func f() struct{ .. } {` and `interface{}` return types.
            let is_type = matches!(t.text(i.wrapping_sub(1)), "struct" | "interface");
            let close = t.close_of(i)?;
            if !is_type {
                return Some((i + 1, close));
            }
            i = close + 1;
            continue;
        }
        if t.toks[i].nl_before && i > from && !matches!(t.text(i), "->" | "throws" | "async" | "where") {
            return None;
        }
        i = t.close_of(i).unwrap_or(i) + 1;
    }
    None
}

fn js_function<'a>(t: &Tokens<'a>, i: usize) -> Option<FnScope<'a>> {
    let name = t.ident(i)?;
    if matches!(
        name,
        "if" | "for" | "while" | "switch" | "catch" | "function" | "return" | "with" | "await"
    ) {
        return None;
    }
    let prev = i.checked_sub(1).map_or("", |p| t.text(p));
    // `function name(..) {` and the method form `name(..) {`.
    if t.is(i + 1, "(") && !matches!(prev, "." | "?." | "new") {
        let close = t.close_of(i + 1)?;
        let body = body_after(t, close + 1)?;
        let is_method = t.is(close + 1, "{") || t.is(close + 1, ":");
        if prev == "function" || is_method {
            return Some(FnScope { name, params: parse_params(t, Dialect::JsTs, i + 1), body });
        }
        return None;
    }
    // `name = (..) => {`, `name: async (..) => {`, `name = function (..) {`.
    if !(t.is(i + 1, "=") || t.is(i + 1, ":")) {
        return None;
    }
    let mut j = i + 2;
    if t.text(j) == "async" {
        j += 1;
    }
    let is_function = t.text(j) == "function";
    if is_function {
        j += 1;
        if t.ident(j).is_some() {
            j += 1;
        }
    }
    let close = t.close_of(j).filter(|_| t.is(j, "("))?;
    let params = parse_params(t, Dialect::JsTs, j);
    if is_function {
        return Some(FnScope { name, params, body: body_after(t, close + 1)? });
    }
    let arrow = (close + 1..(close + 24).min(t.len())).find(|&k| t.is(k, "=>"))?;
    if arrow != close + 1 && !t.is(close + 1, ":") {
        return None;
    }
    if t.is(arrow + 1, "{") {
        return Some(FnScope { name, params, body: (arrow + 2, t.close_of(arrow + 1)?) });
    }
    // An expression body runs to the end of the statement.
    let mut k = arrow + 1;
    while k < t.len() && !matches!(t.text(k), "," | ";" | ")" | "}" | "]") {
        if k > arrow + 1 && t.toks[k].nl_before && t.ident(k).is_some() {
            break;
        }
        k = t.close_of(k).unwrap_or(k) + 1;
    }
    Some(FnScope { name, params, body: (arrow + 1, k.min(t.len())) })
}

/// Class that the expression at `start` constructs.
pub(crate) fn constructed_class<'a>(
    t: &Tokens<'a>,
    dialect: Dialect,
    start: usize,
) -> Option<&'a str> {
    if dialect == Dialect::Rust {
        return rust_constructed_type(t, start);
    }
    let mut i = start;
    if dialect == Dialect::Go && t.is(i, "&") {
        i += 1;
    }
    let has_new =
        matches!(dialect, Dialect::JsTs | Dialect::Cpp | Dialect::Java) && t.text(i) == "new";
    if has_new {
        i += 1;
    }
    let mut name = t.ident(i)?;
    while is_member_op(t.text(i + 1))
        && let Some(next) = t.ident(i + 2)
    {
        if dialect == Dialect::Ruby && next == "new" {
            return is_class_name(name).then_some(name);
        }
        name = next;
        i += 2;
    }
    let open = t.text(i + 1);
    match dialect {
        Dialect::JsTs => has_new.then_some(name),
        Dialect::Ruby => None,
        // Unexported Go types start with a lowercase letter.
        Dialect::Go if open == "{" => {
            (!matches!(name, "struct" | "interface" | "switch" | "select")).then_some(name)
        }
        Dialect::Go if open == "(" => name.strip_prefix("New").filter(|n| is_class_name(n)),
        Dialect::Python | Dialect::Swift if open == "(" => is_class_name(name).then_some(name),
        Dialect::Cpp if has_new || matches!(open, "(" | "{") => is_class_name(name).then_some(name),
        Dialect::Java if has_new && matches!(open, "(" | "<") => is_class_name(name).then_some(name),
        _ => None,
    }
}

/// Type that `path::Type::new(..)` makes, when the whole expression has that type.
fn rust_constructed_type<'a>(t: &Tokens<'a>, start: usize) -> Option<&'a str> {
    let (owner, mut end) = rust_constructor(t, start)?;
    if t.is(end, "?") {
        end += 1;
    } else if t.is(end, ".") && matches!(t.text(end + 1), "unwrap" | "expect") {
        end = t.close_of(end + 2)? + 1;
    }
    // The next call of a chain can return anything.
    (!t.is(end, ".")).then_some(owner)
}

/// Type in `path::Type::new(..)` and the token after the call. Only the names that by convention
/// return `Self` count, and the ones that return a `Result` of it only when the value is taken out
/// on the spot.
pub(crate) fn rust_constructor<'a>(t: &Tokens<'a>, start: usize) -> Option<(&'a str, usize)> {
    let (mut i, mut owner) = (start, None);
    let mut name = t.ident(i)?;
    while t.is(i + 1, "::") {
        i += 2;
        if t.is(i, "<") {
            // `Type::<T>::new()`
            i = t.angle_end(i)?;
            if !t.is(i, "::") {
                return None;
            }
            i += 1;
        }
        owner = Some(name);
        name = t.ident(i)?;
    }
    let owner = owner.filter(|o| is_class_name(o) && !is_rust_container(o))?;
    let end = t.close_of(i + 1).filter(|_| t.is(i + 1, "("))? + 1;
    let is_unwrapped =
        t.is(end, "?") || (t.is(end, ".") && matches!(t.text(end + 1), "unwrap" | "expect"));
    let starts = |prefixes: &[&str]| prefixes.iter().any(|p| name.starts_with(p));
    let makes_self = matches!(name, "new" | "default" | "zeroed") || starts(&["new_", "with_"]);
    let makes_result = name == "open" || starts(&["open_", "from_", "read_", "try_"]);
    (makes_self || (makes_result && is_unwrapped)).then_some((owner, end))
}

/// Standard types whose methods are the ones of the content, or that every crate uses.
fn is_rust_container(name: &str) -> bool {
    matches!(
        name,
        "Arc" | "BTreeMap" | "BTreeSet" | "Box" | "Err" | "HashMap" | "HashSet" | "Ok" | "Option"
            | "Rc" | "Result" | "Some" | "String" | "Vec"
    )
}

/// Types of the local variables in a token range. A variable that gets two different types is
/// left out.
pub(crate) fn local_types<'a>(
    t: &Tokens<'a>,
    dialect: Dialect,
    range: (usize, usize),
) -> HashMap<&'a str, Option<&'a str>> {
    let mut out: HashMap<&'a str, Option<&'a str>> = HashMap::new();
    let mut set = |name: &'a str, ty: Option<&'a str>| {
        out.entry(name)
            .and_modify(|old| {
                if *old != ty {
                    *old = None;
                }
            })
            .or_insert(ty);
    };
    for i in range.0..range.1.min(t.len()) {
        let Some(name) = t.ident(i) else { continue };
        if i > 0 && is_member_op(t.text(i - 1)) {
            continue;
        }
        match dialect {
            Dialect::Cpp | Dialect::ObjC | Dialect::Java => {
                // `var d = new D();` (Java 10+ / C# `var`)
                if dialect == Dialect::Java
                    && name == "var"
                    && let Some(var) = t.ident(i + 1)
                    && t.is(i + 2, "=")
                {
                    set(var, constructed_class(t, dialect, i + 3));
                    continue;
                }
                // `Foo v;`, `Foo &v = ..`, `Player *p = ..`, `D d = new D();`
                if !is_class_name(name) {
                    continue;
                }
                let mut j = t.angle_end(i + 1).unwrap_or(i + 1);
                while matches!(t.text(j), "*" | "&" | "&&" | "const") {
                    j += 1;
                }
                if let Some(var) = t.ident(j)
                    && matches!(t.text(j + 1), ";" | "=" | "(" | "{" | "," | ")" | ":")
                {
                    set(var, Some(name));
                }
            }
            _ if t.is(i + 1, "=") || t.is(i + 1, ":=") => {
                set(name, constructed_class(t, dialect, i + 2));
            }
            // `let v: Type = ..` is a variable of its own, whatever else is called `v`.
            Dialect::Rust if t.is(i + 1, ":") && i > 0 && matches!(t.text(i - 1), "let" | "mut") => {
                set(name, None);
            }
            // `with GraphStore(db) as store:`
            Dialect::Python if name == "as" && i > 0 && t.is(i - 1, ")") => {
                if let (Some(var), Some(open)) = (t.ident(i + 1), t.open_of(i - 1)) {
                    let class = open.checked_sub(1).and_then(|c| constructed_class(t, dialect, c));
                    set(var, class);
                }
            }
            Dialect::Go if name == "var" => {
                if let Some(var) = t.ident(i + 1) {
                    let end = (i + 2..t.len())
                        .find(|&j| t.toks[j].nl_before || t.is(j, "="))
                        .unwrap_or_else(|| t.len());
                    set(var, type_tail(t, i + 2, end));
                }
            }
            Dialect::Swift | Dialect::JsTs if matches!(name, "let" | "var" | "const") => {
                if let Some(var) = t.ident(i + 1)
                    && t.is(i + 2, ":")
                    && let Some(ty) = t.ident(i + 3).filter(|n| is_class_name(n))
                {
                    set(var, Some(ty));
                }
            }
            _ => {}
        }
    }
    out
}

/// Innermost function whose body holds token `i`.
pub(crate) fn enclosing_fn<'f, 'a>(fns: &'f [FnScope<'a>], i: usize) -> Option<&'f FnScope<'a>> {
    fns.iter()
        .filter(|f| f.body.0 <= i && i < f.body.1)
        .min_by_key(|f| f.body.1 - f.body.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    type FnText = (String, Vec<(String, Option<String>)>, String);

    fn fns(src: &str, dialect: Dialect) -> Vec<FnText> {
        let t = Tokens::lex(src, dialect);
        functions(&t, dialect)
            .iter()
            .map(|f| {
                (
                    f.name.to_owned(),
                    f.params
                        .iter()
                        .map(|p| (p.name.to_owned(), p.ty.map(str::to_owned)))
                        .collect(),
                    (f.body.0..f.body.1).map(|i| t.text(i)).collect::<Vec<_>>().join(" "),
                )
            })
            .collect()
    }

    fn one(
        name: &str,
        params: &[(&str, Option<&str>)],
        body: &str,
    ) -> (String, Vec<(String, Option<String>)>, String) {
        (
            name.to_owned(),
            params
                .iter()
                .map(|(n, t)| ((*n).to_owned(), t.map(str::to_owned)))
                .collect(),
            body.to_owned(),
        )
    }

    #[test]
    fn functions_are_found_in_each_dialect() {
        assert_eq!(
            fns("class A:\n  def run(self, svc):\n    svc.go()\n  x = 1\n", Dialect::Python),
            [one("run", &[("svc", None)], ": svc . go ( )")]
        );
        assert_eq!(
            fns("def run(svc)\n  svc.go\nend\ndef b svc\n  1\nend\n", Dialect::Ruby),
            [one("run", &[("svc", None)], "svc . go"), one("b", &[("svc", None)], "1")]
        );
        assert_eq!(
            fns("func (s *Server) Run(a, b *pkg.T) error { s.H() }", Dialect::Go),
            [one(
                "Run",
                &[("a", Some("T")), ("b", Some("T")), ("s", Some("Server"))],
                "s . H ( )"
            )]
        );
        assert_eq!(
            fns(
                "function f(a, b: T) { a() }\nconst g = (x) => x.y();\nclass C { m(p) { p() } }\nif (a) { b }\nh(1);",
                Dialect::JsTs
            ),
            [
                one("f", &[("a", None), ("b", Some("T"))], "a ( )"),
                one("g", &[("x", None)], "x . y ( )"),
                one("m", &[("p", None)], "p ( )"),
            ]
        );
    }

    #[test]
    fn local_types_drop_conflicting_assignments() {
        let src = "a = Foo()\nb = Foo()\nb = Bar()\nc = make()\n";
        let t = Tokens::lex(src, Dialect::Python);
        let types = local_types(&t, Dialect::Python, (0, t.len()));
        assert_eq!(types["a"], Some("Foo"));
        assert_eq!(types["b"], None);
        assert_eq!(types["c"], None);
    }

    #[test]
    fn callable_text_accepts_names_only() {
        let t = Tokens::lex("this.onSave.bind(this), () => x, save", Dialect::JsTs);
        let items = t.split_commas(0, t.len());
        let texts: Vec<_> = items.iter().map(|&(s, e)| callable_text(&t, s, e)).collect();
        assert_eq!(texts, [Some("this.onSave".to_owned()), None, Some("save".to_owned())]);
    }
}
