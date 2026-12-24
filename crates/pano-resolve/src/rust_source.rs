//! Facts about Rust files that the symbol graph does not carry: module declarations, trait
//! items, `self` calls (also inside macro arguments) and functions that serde names in a string.
//!
//! The dead-code and orphan-file checks read them from the sources, so an index of any age works.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use rayon::prelude::*;

use crate::lexer::{Dialect, Tokens};
use crate::passes::{normalize_posix_join, parent_posix_dir, rust_module_dir};

/// What one Rust file says about code that has no edge in the graph.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RustFileFacts {
    /// Paths each `mod name;` can mean, best first.
    pub modules: Vec<Vec<String>>,
    /// `(name, line)` of every function in a `trait` or `impl Trait for Type` block.
    pub trait_fns: BTreeSet<(String, u32)>,
    /// `(type, method)` for each `self.method` and `Self::method` outside that method itself.
    pub self_calls: BTreeSet<(String, String)>,
    /// Function paths in `#[serde(default = "path")]` and the like.
    pub serde_fns: BTreeSet<String>,
    /// Names of all functions the file defines.
    pub fns: BTreeSet<String>,
}

/// Facts of the files under `root`, by path. A file that cannot be read has none.
#[must_use]
pub fn scan_rust_files(root: &Path, rel_paths: &[&str]) -> BTreeMap<String, RustFileFacts> {
    rel_paths
        .par_iter()
        .filter_map(|rel| {
            let source = std::fs::read_to_string(root.join(rel)).ok()?;
            Some(((*rel).to_owned(), scan_rust_file(rel, &source)))
        })
        .collect()
}

/// `true` when the module of `rel_path` is the module of `ancestor` or lies inside it. Only such
/// a file can use a private item of `ancestor`.
#[must_use]
pub fn is_in_module_of(rel_path: &str, ancestor: &str) -> bool {
    rel_path == ancestor
        || rel_path
            .strip_prefix(rust_module_dir(ancestor))
            .is_some_and(|rest| rest.starts_with('/') || rust_module_dir(ancestor).is_empty())
}

#[must_use]
pub fn scan_rust_file(rel_path: &str, source: &str) -> RustFileFacts {
    let t = Tokens::lex(source, Dialect::Rust);
    let mut out = RustFileFacts::default();
    // Opening brace of each impl or trait body, with the type it is for.
    let mut bodies: BTreeMap<usize, Body<'_>> = BTreeMap::new();
    // Opening brace of each function body, with the name of the function.
    let mut fn_bodies: BTreeMap<usize, &str> = BTreeMap::new();
    for i in 0..t.len() {
        match t.ident(i) {
            Some("mod") if t.is(i + 2, ";") => {
                if let Some(name) = t.ident(i + 1) {
                    out.modules.push(module_paths(&t, i, name, rel_path));
                }
            }
            Some("impl") if starts_item(&t, i) => bodies.extend(impl_body(&t, i)),
            Some("trait") => {
                if let (Some(name), Some(open)) = (t.ident(i + 1), body_open(&t, i + 2)) {
                    bodies.insert(open, Body { type_name: name, of_trait: true });
                }
            }
            Some("fn") => {
                let Some(name) = t.ident(i + 1) else { continue };
                out.fns.insert(name.to_owned());
                if let Some(open) = body_open(&t, i + 2) {
                    fn_bodies.insert(open, name);
                }
                if t.open_of(i).and_then(|o| bodies.get(&o)).is_some_and(|b| b.of_trait) {
                    out.trait_fns.insert((name.to_owned(), t.toks[i + 1].line));
                }
            }
            Some("serde") if t.is(i + 1, "(") && is_in_attribute(&t, i) => {
                out.serde_fns.extend(serde_fns(&t, i + 1));
            }
            Some("self") if t.is(i + 1, ".") && is_call(&t, i + 3) => {
                out.self_calls.extend(self_call(&t, i, &bodies, &fn_bodies));
            }
            Some("Self") if t.is(i + 1, "::") => {
                out.self_calls.extend(self_call(&t, i, &bodies, &fn_bodies));
            }
            _ => {}
        }
    }
    out
}

struct Body<'a> {
    type_name: &'a str,
    of_trait: bool,
}

/// `impl` as an item, not as a type (`-> impl Trait`).
fn starts_item(t: &Tokens<'_>, i: usize) -> bool {
    i.checked_sub(1)
        .is_none_or(|p| matches!(t.text(p), "}" | ";" | "{" | "]" | "unsafe" | "default"))
}

/// The `{` that opens the body of the item whose header goes on at `i`.
fn body_open(t: &Tokens<'_>, mut i: usize) -> Option<usize> {
    let mut angles = 0usize;
    while i < t.len() {
        match t.text(i) {
            "{" if angles == 0 => return Some(i),
            ";" | "}" | ")" | "]" => return None,
            "<" => angles += 1,
            ">" => angles = angles.saturating_sub(1),
            "(" | "[" | "{" => i = t.close_of(i)?,
            _ => {}
        }
        i += 1;
    }
    None
}

fn impl_body<'a>(t: &Tokens<'a>, at: usize) -> Option<(usize, Body<'a>)> {
    let open = body_open(t, at + 1)?;
    let mut angles = 0usize;
    // Start of the type: after the generics of the `impl`, or after `for`.
    let mut type_at = at + 1;
    let mut of_trait = false;
    let mut i = at + 1;
    while i < open {
        match t.text(i) {
            "<" => angles += 1,
            ">" => {
                angles = angles.saturating_sub(1);
                if angles == 0 && t.is(at + 1, "<") && type_at == at + 1 {
                    type_at = i + 1;
                }
            }
            "(" | "[" | "{" => i = t.close_of(i)?,
            "where" if angles == 0 => break,
            // `for<'a>` binds a lifetime.
            "for" if angles == 0 && !t.is(i + 1, "<") => {
                type_at = i + 1;
                of_trait = true;
            }
            _ => {}
        }
        i += 1;
    }
    while t.is(type_at, "&") || t.is(type_at, "'") || matches!(t.text(type_at), "mut" | "dyn") {
        type_at += if t.is(type_at, "'") { 2 } else { 1 };
    }
    while t.is(type_at + 1, "::") {
        type_at += 2;
    }
    // A slice, tuple or function type has no name; its trait methods still count.
    let type_name = t.ident(type_at).unwrap_or("");
    Some((open, Body { type_name, of_trait }))
}

/// The name before token `i` is called: `(` or `::<` follows.
fn is_call(t: &Tokens<'_>, i: usize) -> bool {
    t.is(i, "(") || (t.is(i, "::") && t.is(i + 1, "<"))
}

fn self_call(
    t: &Tokens<'_>,
    at: usize,
    bodies: &BTreeMap<usize, Body<'_>>,
    fn_bodies: &BTreeMap<usize, &str>,
) -> Option<(String, String)> {
    let method = t.ident(at + 2)?;
    let mut inside = t.open_of(at);
    while let Some(open) = inside {
        if fn_bodies.get(&open) == Some(&method) {
            return None;
        }
        if let Some(body) = bodies.get(&open) {
            return Some((body.type_name.to_owned(), method.to_owned()));
        }
        inside = t.open_of(open);
    }
    None
}

fn is_in_attribute(t: &Tokens<'_>, i: usize) -> bool {
    let mut inside = t.open_of(i);
    while let Some(open) = inside {
        if t.is(open, "[") {
            return open.checked_sub(1).is_some_and(|p| {
                t.is(p, "#") || (t.is(p, "!") && p.checked_sub(1).is_some_and(|q| t.is(q, "#")))
            });
        }
        inside = t.open_of(open);
    }
    false
}

/// Functions named by the arguments of `serde(..)` that opens at `open`.
fn serde_fns(t: &Tokens<'_>, open: usize) -> Vec<String> {
    let mut out = Vec::new();
    let Some(end) = t.close_of(open) else { return out };
    for i in open + 1..end {
        let (Some(key), true, Some(path)) = (t.ident(i), t.is(i + 1, "="), t.string(i + 2)) else {
            continue;
        };
        match key {
            "default" | "serialize_with" | "deserialize_with" | "skip_serializing_if"
            | "getter" => out.push(path.to_owned()),
            "with" => {
                out.push(format!("{path}::serialize"));
                out.push(format!("{path}::deserialize"));
            }
            _ => {}
        }
    }
    out
}

/// Paths that `mod name;` at token `at` can mean.
fn module_paths(t: &Tokens<'_>, at: usize, name: &str, rel_path: &str) -> Vec<String> {
    // `mod a { mod b; }` looks for `b` in the directory `a`.
    let mut inline: Vec<&str> = Vec::new();
    let mut inside = t.open_of(at);
    while let Some(open) = inside {
        if open >= 2 && t.is(open, "{") && t.text(open - 2) == "mod" {
            inline.extend(t.ident(open - 1));
        }
        inside = t.open_of(open);
    }
    inline.reverse();
    let file_dir = parent_posix_dir(rel_path);
    let module_dir = rust_module_dir(rel_path);
    let within = |dir: &str| {
        let mut dir = dir.to_owned();
        for part in &inline {
            dir = format!("{dir}/{part}");
        }
        dir
    };
    if let Some(path) = path_attribute(t, at) {
        let base = if inline.is_empty() { file_dir.to_owned() } else { within(module_dir) };
        return normalize_posix_join(&base, path).into_iter().collect();
    }
    // A crate root with its own name (`src/bin/tool.rs`, `tests/api.rs`) looks next to itself.
    [module_dir, file_dir]
        .into_iter()
        .flat_map(|dir| {
            let dir = within(dir);
            [format!("{dir}/{name}.rs"), format!("{dir}/{name}/mod.rs")]
        })
        .filter_map(|p| normalize_posix_join("", &p))
        .collect()
}

/// `"x.rs"` from `#[path = "x.rs"]` (also inside `cfg_attr`) in front of the `mod` at `at`.
fn path_attribute<'a>(t: &Tokens<'a>, at: usize) -> Option<&'a str> {
    let mut i = at.checked_sub(1)?;
    loop {
        if t.is(i, "]") {
            let open = t.open_of(i)?;
            if let Some(p) = (open..i).find(|&k| t.text(k) == "path" && t.is(k + 1, "=")) {
                return t.string(p + 2);
            }
            // Step over `#[`.
            i = open.checked_sub(2)?;
        } else if t.is(i, ")") {
            // `pub(crate)`
            i = t.open_of(i)?.checked_sub(1)?;
        } else if t.text(i) == "pub" {
            i = i.checked_sub(1)?;
        } else {
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn module_declarations_name_their_files() {
        let modules = |path: &str, src: &str| scan_rust_file(path, src).modules;
        assert_eq!(modules("src/lib.rs", "pub mod lua;")[0][..2], ["src/lua.rs", "src/lua/mod.rs"]);
        assert_eq!(
            modules("src/a.rs", "#[cfg(test)]\npub(crate) mod b;")[0],
            ["src/a/b.rs", "src/a/b/mod.rs", "src/b.rs", "src/b/mod.rs"]
        );
        assert_eq!(modules("src/a/mod.rs", "mod x { mod y; }")[0][0], "src/a/x/y.rs");
        assert_eq!(modules("lib.rs", "mod x;")[0][0], "x.rs");
        assert_eq!(
            modules("src/lib.rs", "#[path = \"../gen/odd.rs\"]\n#[allow(dead_code)]\npub mod nix;"),
            [["gen/odd.rs"]]
        );
        // The attribute belongs to the first module only.
        assert_eq!(modules("src/lib.rs", "#[path = \"q.rs\"] mod a; mod b;")[1][0], "src/b.rs");
        assert!(modules("src/lib.rs", "// mod a;\nconst S: &str = \"mod b;\"; mod c {}").is_empty());
    }

    #[test]
    fn only_functions_that_a_trait_asks_for_are_trait_functions() {
        let f = scan_rust_file(
            "src/a.rs",
            "impl<T: Fn(u8) -> u8> std::ops::BitOr for Flags<T> where T: for<'a> X<'a> {
                fn bitor(self) { fn inner() {} }
            }
            impl Flags { fn plain(&self) -> impl Iterator<Item = u8> { x } }
            impl Seq for [u8] { fn at(&self) {} }
            trait Seq { fn at(&self); fn more(&self) {} }",
        );
        let names: BTreeSet<String> = f.trait_fns.iter().map(|(n, _)| n.clone()).collect();
        assert_eq!(names, set(&["at", "bitor", "more"]));
    }

    #[test]
    fn self_calls_carry_the_type_and_skip_recursion() {
        let f = scan_rust_file(
            "src/a.rs",
            "impl<'t> a::Walker<'t> {
                fn run(&self) { wrap!(self, self.step(1)); Self::make(); self.run(); self.field; }
                fn key(&self) { list.sort_by_key(Self::rank); self.cast::<u8>(); }
            }
            fn free(x: &Other) { x.step(); }",
        );
        let calls: BTreeSet<String> =
            f.self_calls.iter().map(|(t, m)| format!("{t}::{m}")).collect();
        assert_eq!(
            calls,
            set(&["Walker::cast", "Walker::make", "Walker::rank", "Walker::step"])
        );
    }

    #[test]
    fn serde_strings_name_functions() {
        let f = scan_rust_file(
            "src/a.rs",
            "struct C {
                #[serde(default = \"yes\", rename = \"no\")] a: bool,
                #[cfg_attr(feature = \"x\", serde(with = \"ts\", serialize_with = \"m::put\"))] b: u8,
            }
            fn f() { serde(default = \"not_an_attribute\"); }",
        );
        assert_eq!(f.serde_fns, set(&["m::put", "ts::deserialize", "ts::serialize", "yes"]));
    }

    #[test]
    fn private_items_are_visible_in_their_own_module_tree() {
        assert!(is_in_module_of("src/a/b.rs", "src/a/mod.rs"));
        assert!(is_in_module_of("src/a/b/c.rs", "src/a.rs"));
        assert!(is_in_module_of("src/a.rs", "src/lib.rs"));
        assert!(!is_in_module_of("src/ab.rs", "src/a.rs"));
        assert!(!is_in_module_of("src/a.rs", "src/a/b.rs"));
    }

    proptest! {
        /// Any mix of the constructs above, also a broken one, scans without a panic.
        #[test]
        fn any_token_soup_scans(parts in proptest::collection::vec(
            prop::sample::select(vec![
                "mod", "a", ";", "{", "}", "(", ")", "[", "]", "#", "<", ">", "impl", "for",
                "trait", "fn", "self", "Self", ".", "::", "serde", "path", "=", "\"x\"", "pub",
                "'", "&", "where", "default",
            ]), 0..40)) {
            let _ = scan_rust_file("src/a.rs", &parts.join(" "));
        }

        /// A module declaration is found whatever stands in front of it.
        #[test]
        fn a_module_is_found_behind_any_prefix(
            attrs in proptest::collection::vec(prop::sample::select(vec![
                "#[cfg(test)] ", "/// doc\n", "#[allow(dead_code)]\n", "/* mod z; */ ",
            ]), 0..4),
            vis in prop::sample::select(vec!["", "pub ", "pub(crate) ", "pub(in crate::x) "]),
            name in "[a-z][a-z0-9_]{1,8}x",
        ) {
            let src = format!("use a::b;\n{}{vis}mod {name};\nfn f() {{}}", attrs.concat());
            let modules = scan_rust_file("src/lib.rs", &src).modules;
            prop_assert_eq!(modules.len(), 1);
            prop_assert_eq!(&modules[0][0], &format!("src/{name}.rs"));
        }
    }
}
