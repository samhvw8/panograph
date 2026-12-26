//! Which code reads a module-level variable?
//!
//! A walker records calls and a few constant names. `logger.info()`, `count += 1` and
//! `return limit` name a variable that way or not at all, so the variable looks unused. This module
//! walks the syntax tree of Python, TypeScript/JavaScript and Go once more with real scopes, and
//! reports every use of a name that no parameter or local declaration hides.

use std::collections::HashSet;

use pano_contracts::ValueRead;
use pano_core::NodeKind;
use tree_sitter::Node;

use crate::ExtractedNode;

/// Nesting at which the walk stops. Generated code nests deeper than any scope that matters.
const MAX_DEPTH: usize = 400;

/// Names that Go predeclares and that are used as values.
const GO_PREDECLARED: &[&str] = &["_", "append", "cap", "false", "iota", "len", "nil", "true"];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lang {
    Python,
    Js,
    Go,
}

/// One use of a name, before the symbol that holds it is known.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Read {
    name: String,
    receiver: Option<String>,
    line: u32,
    col: u16,
}

/// Text and position of the nodes of one parsed tree.
pub(crate) struct Source<'s, 't> {
    pub(crate) root: Node<'t>,
    pub(crate) text: &'s dyn Fn(Node<'t>) -> &'s str,
    pub(crate) line: &'s dyn Fn(Node<'t>) -> u32,
    pub(crate) col: &'s dyn Fn(Node<'t>) -> usize,
}

struct Scope<'s> {
    names: HashSet<&'s str>,
    /// Function-local Python imports (`from mod import x`): hide module-level variables of the
    /// same name without marking `x` as a non-import local shadow.
    local_imports: HashSet<&'s str>,
    /// Python: a class body hides nothing from the methods inside it.
    is_class: bool,
    is_function: bool,
}

struct Walk<'s, 't, 'o> {
    src: &'o Source<'s, 't>,
    lang: Lang,
    /// Variables that the file declares at module level.
    module: HashSet<&'s str>,
    /// Go functions and types of the file: a free name that is one of them is no variable.
    other: HashSet<&'s str>,
    imported: HashSet<&'s str>,
    /// `from cfg import *`: any free name can come from there.
    has_wildcard: bool,
    scopes: Vec<Scope<'s>>,
    depth: usize,
    out: &'o mut Vec<Read>,
    shadowed: &'o mut Vec<(u32, u16, String)>,
}

/// Append the variable uses of one tree to `out`, and lexically shadowed identifier uses to
/// `shadowed`.
pub(crate) fn collect(
    src: &Source<'_, '_>,
    language: &str,
    out: &mut Vec<Read>,
    shadowed: &mut Vec<(u32, u16, String)>,
) {
    let lang = match language {
        "python" => Lang::Python,
        "typescript" | "tsx" | "javascript" | "jsx" => Lang::Js,
        "go" => Lang::Go,
        _ => return,
    };
    let mut walk = Walk {
        src,
        lang,
        module: HashSet::new(),
        other: HashSet::new(),
        imported: HashSet::new(),
        has_wildcard: false,
        scopes: Vec::new(),
        depth: 0,
        out,
        shadowed,
    };
    walk.declare_module();
    if lang == Lang::Python
        && walk.module.is_empty()
        && walk.imported.is_empty()
        && !walk.has_wildcard
    {
        return;
    }
    walk.children(src.root);
}

/// Give each read to the function that holds it, or to the file for module-level code.
pub(crate) fn attribute(reads: Vec<Read>, nodes: &[ExtractedNode]) -> Vec<ValueRead> {
    let mut seen: HashSet<(String, Option<String>, String, u32)> = HashSet::new();
    let mut out = Vec::new();
    let holders: Vec<&ExtractedNode> = nodes
        .iter()
        .filter(|n| !matches!(n.kind, NodeKind::Import | NodeKind::Export | NodeKind::Route))
        .collect();
    for read in reads {
        let at = (read.line, read.col);
        let holder = holders
            .iter()
            .filter(|n| {
                n.kind == NodeKind::File
                    || ((n.span.start_line, n.span.start_col) <= at
                        && at < (n.span.end_line, n.span.end_col))
            })
            .max_by_key(|n| {
                let rank = match n.kind {
                    NodeKind::File => 0,
                    NodeKind::Function | NodeKind::Method | NodeKind::Component => 2,
                    _ => 1,
                };
                (rank, n.span.start_line, n.span.start_col)
            });
        let Some(holder) = holder else { continue };
        let key =
            (holder.local_key.clone(), read.receiver.clone(), read.name.clone(), read.line);
        if seen.insert(key) {
            out.push(ValueRead {
                from_key: holder.local_key.clone(),
                name: read.name,
                receiver: read.receiver,
                line: read.line,
                col: read.col,
            });
        }
    }
    out.sort_by(|a, b| {
        (a.line, a.col, &a.receiver, &a.name).cmp(&(b.line, b.col, &b.receiver, &b.name))
    });
    out
}

fn named<'t>(node: Node<'t>) -> Vec<Node<'t>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).collect()
}

fn fields<'t>(node: Node<'t>, field: &str) -> Vec<Node<'t>> {
    let mut cursor = node.walk();
    node.children_by_field_name(field, &mut cursor).filter(|n| n.is_named()).collect()
}

fn has_token(node: Node<'_>, token: &str) -> bool {
    let mut cursor = node.walk();
    node.children(&mut cursor).any(|c| c.kind() == token)
}

fn is_field(parent: Node<'_>, field: &str, node: Node<'_>) -> bool {
    parent.child_by_field_name(field).is_some_and(|n| n.id() == node.id())
}

fn is_js_function(kind: &str) -> bool {
    matches!(
        kind,
        "function_declaration"
            | "function_expression"
            | "function"
            | "arrow_function"
            | "generator_function"
            | "generator_function_declaration"
            | "method_definition"
    )
}

fn is_py_comprehension(kind: &str) -> bool {
    matches!(
        kind,
        "list_comprehension" | "dictionary_comprehension" | "set_comprehension" | "generator_expression"
    )
}

impl<'s, 't> Walk<'s, 't, '_> {
    fn text(&self, node: Node<'t>) -> &'s str {
        (self.src.text)(node)
    }

    // ------------------------------------------------------------------
    // Module level
    // ------------------------------------------------------------------

    fn declare_module(&mut self) {
        let mut names = HashSet::new();
        match self.lang {
            Lang::Python => self.py_bindings(
                self.src.root,
                &mut names,
                &mut HashSet::new(),
                &mut HashSet::new(),
                true,
            ),
            Lang::Js => {
                for child in named(self.src.root) {
                    let decl = if child.kind() == "export_statement" {
                        child.child_by_field_name("declaration").unwrap_or(child)
                    } else {
                        child
                    };
                    match decl.kind() {
                        "lexical_declaration" | "variable_declaration" => {
                            self.js_declarators(decl, &mut names);
                        }
                        "enum_declaration" | "class_declaration" => {
                            if let Some(id) = decl.child_by_field_name("name") {
                                names.insert(self.text(id));
                            }
                        }
                        "import_statement" => self.js_imports(decl),
                        _ => {}
                    }
                }
                self.js_vars(self.src.root, &mut names);
            }
            Lang::Go => self.go_module(&mut names),
        }
        self.module = names;
    }

    fn js_imports(&mut self, node: Node<'t>) {
        for child in named(node) {
            match child.kind() {
                "import_clause" | "named_imports" => self.js_imports(child),
                "identifier" => {
                    self.imported.insert(self.text(child));
                }
                "namespace_import" => {
                    let id = named(child)
                        .into_iter()
                        .find(|n| n.kind() == "identifier")
                        .or_else(|| named(child).into_iter().next());
                    self.imported.extend(id.map(|n| (self.src.text)(n)));
                }
                "import_specifier" => {
                    let local = child
                        .child_by_field_name("alias")
                        .or_else(|| child.child_by_field_name("name"));
                    self.imported.extend(local.map(|n| (self.src.text)(n)));
                }
                _ => {}
            }
        }
    }

    fn go_module(&mut self, names: &mut HashSet<&'s str>) {
        let mut pending = named(self.src.root);
        while let Some(node) = pending.pop() {
            match node.kind() {
                "var_declaration" | "const_declaration" | "import_declaration"
                | "type_declaration" | "var_spec_list" | "import_spec_list" => {
                    pending.extend(named(node));
                }
                "var_spec" | "const_spec" => {
                    names.extend(fields(node, "name").into_iter().map(|n| self.text(n)));
                }
                "function_declaration" | "type_spec" | "type_alias" => {
                    self.other
                        .extend(node.child_by_field_name("name").map(|n| (self.src.text)(n)));
                }
                "import_spec" => {
                    let name = node.child_by_field_name("name").map(|n| self.text(n));
                    if name == Some(".") {
                        continue;
                    }
                    let tail = node.child_by_field_name("path").and_then(|p| {
                        self.text(p).trim_matches(['"', '`']).rsplit('/').next()
                    });
                    self.imported.extend(name.or(tail));
                }
                _ => {}
            }
        }
    }

    // ------------------------------------------------------------------
    // Scopes
    // ------------------------------------------------------------------

    fn is_hidden(&self, name: &str) -> bool {
        self.scopes.iter().rev().enumerate().any(|(i, s)| {
            (i == 0 || !s.is_class)
                && (s.names.contains(name) || s.local_imports.contains(name))
        })
    }

    fn is_shadowed_non_import(&self, name: &str) -> bool {
        for (i, s) in self.scopes.iter().rev().enumerate() {
            if i != 0 && s.is_class {
                continue;
            }
            if s.names.contains(name) {
                return true;
            }
            if s.local_imports.contains(name) {
                return false;
            }
        }
        false
    }

    fn in_function(&self) -> bool {
        self.scopes.iter().any(|s| s.is_function)
    }

    fn declare(&mut self, names: impl IntoIterator<Item = &'s str>) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.names.extend(names);
        }
    }

    fn scoped(&mut self, scope: Scope<'s>, body: impl FnOnce(&mut Self)) {
        self.scopes.push(scope);
        body(self);
        self.scopes.pop();
    }

    fn block(&mut self, names: HashSet<&'s str>, body: impl FnOnce(&mut Self)) {
        self.scoped(
            Scope {
                names,
                local_imports: HashSet::new(),
                is_class: false,
                is_function: false,
            },
            body,
        );
    }

    fn function(&mut self, names: HashSet<&'s str>, body: impl FnOnce(&mut Self)) {
        self.scoped(
            Scope {
                names,
                local_imports: HashSet::new(),
                is_class: false,
                is_function: true,
            },
            body,
        );
    }

    // ------------------------------------------------------------------
    // Uses
    // ------------------------------------------------------------------

    fn use_name(&mut self, node: Node<'t>) {
        let name = self.text(node);
        if self.is_hidden(name) {
            if self.is_shadowed_non_import(name) {
                self.shadowed.push((
                    (self.src.line)(node),
                    u16::try_from((self.src.col)(node)).unwrap_or(u16::MAX),
                    name.to_owned(),
                ));
            }
            return;
        }
        let is_known = self.module.contains(name)
            || self.imported.contains(name)
            || self.has_wildcard
            // A Go file sees the variables of every file in its directory.
            || (self.lang == Lang::Go
                && !self.other.contains(name)
                && !GO_PREDECLARED.contains(&name));
        // `run()` is a call, which the walker records.
        let is_callee = node.parent().is_some_and(|p| {
            matches!(p.kind(), "call" | "call_expression" | "new_expression")
                && (is_field(p, "function", node) || is_field(p, "constructor", node))
        });
        if is_known && !is_callee {
            self.push(name, None, node);
        }
    }

    /// `cfg.LIMIT` on an imported module, namespace, or typed object.
    fn use_member(&mut self, node: Node<'t>, object: &str, member: &str) {
        let (Some(object), Some(member)) =
            (node.child_by_field_name(object), node.child_by_field_name(member))
        else {
            return;
        };
        self.use_member_nodes(node, object, member, false);
    }

    fn use_member_nodes(
        &mut self,
        node: Node<'t>,
        object: Node<'t>,
        member: Node<'t>,
        allow_callee: bool,
    ) {
        let receiver = self.text(object);
        let head = receiver.split('.').next().unwrap_or(receiver);
        let is_path = !receiver.is_empty()
            && receiver
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '_' | '$' | '.'));
        let is_callee = !allow_callee
            && node.parent().is_some_and(|p| {
                matches!(p.kind(), "call" | "call_expression") && is_field(p, "function", node)
            });
        if !is_path || is_callee {
            return;
        }
        let allowed = if self.lang == Lang::Js {
            !matches!(
                head,
                "console"
                    | "Math"
                    | "JSON"
                    | "Object"
                    | "Array"
                    | "Promise"
                    | "Number"
                    | "String"
                    | "Boolean"
                    | "Date"
                    | "RegExp"
                    | "Reflect"
                    | "Intl"
                    | "Symbol"
                    | "BigInt"
                    | "Error"
                    | "process"
                    | "window"
                    | "globalThis"
                    | "document"
            )
        } else {
            (self.imported.contains(head) || self.module.contains(head)) && !self.is_hidden(head)
        };
        if allowed {
            self.push(self.text(member), Some(receiver.to_owned()), member);
        }
    }

    fn push(&mut self, name: &str, receiver: Option<String>, at: Node<'t>) {
        self.out.push(Read {
            name: name.to_owned(),
            receiver,
            line: (self.src.line)(at),
            col: u16::try_from((self.src.col)(at)).unwrap_or(u16::MAX),
        });
    }

    fn children(&mut self, node: Node<'t>) {
        for child in named(node) {
            self.visit(child);
        }
    }

    fn field(&mut self, node: Node<'t>, field: &str) {
        for child in fields(node, field) {
            self.visit(child);
        }
    }

    fn visit(&mut self, node: Node<'t>) {
        if self.depth >= MAX_DEPTH {
            return;
        }
        self.depth += 1;
        match self.lang {
            Lang::Python => self.visit_py(node),
            Lang::Js => self.visit_js(node),
            Lang::Go => self.visit_go(node),
        }
        self.depth -= 1;
    }

    // ------------------------------------------------------------------
    // Python
    // ------------------------------------------------------------------

    fn visit_py(&mut self, node: Node<'t>) {
        match node.kind() {
            "identifier" => self.use_name(node),
            "attribute" => {
                self.use_member(node, "object", "attribute");
                self.field(node, "object");
            }
            "keyword_argument" => self.field(node, "value"),
            "import_statement" | "import_from_statement" | "future_import_statement"
            | "global_statement" | "nonlocal_statement" | "case_pattern" => {}
            "assignment" | "augmented_assignment" => {
                if let Some(left) = node.child_by_field_name("left") {
                    let is_update = node.kind() == "augmented_assignment";
                    self.py_target(left, is_update);
                }
                self.field(node, "type");
                self.field(node, "right");
            }
            "for_statement" => {
                self.field(node, "right");
                self.field(node, "body");
                self.field(node, "alternative");
            }
            "named_expression" => self.field(node, "value"),
            "as_pattern" => {
                for child in named(node) {
                    if child.kind() != "as_pattern_target" {
                        self.visit(child);
                    }
                }
            }
            "class_definition" => {
                self.field(node, "superclasses");
                let mut names = HashSet::new();
                let mut local_imports = HashSet::new();
                if let Some(body) = node.child_by_field_name("body") {
                    self.py_bindings(
                        body,
                        &mut names,
                        &mut local_imports,
                        &mut HashSet::new(),
                        false,
                    );
                }
                self.scoped(
                    Scope {
                        names,
                        local_imports,
                        is_class: true,
                        is_function: false,
                    },
                    |w| {
                        w.field(node, "body");
                    },
                );
            }
            "function_definition" | "lambda" => {
                let mut names = HashSet::new();
                let mut local_imports = HashSet::new();
                let mut globals = HashSet::new();
                if let Some(params) = node.child_by_field_name("parameters") {
                    self.py_params(params, &mut names);
                }
                self.field(node, "return_type");
                if let Some(body) = node.child_by_field_name("body") {
                    self.py_bindings(body, &mut names, &mut local_imports, &mut globals, false);
                }
                names.retain(|n| !globals.contains(n));
                local_imports.retain(|n| !globals.contains(n));
                self.scoped(
                    Scope {
                        names,
                        local_imports,
                        is_class: false,
                        is_function: true,
                    },
                    |w| w.field(node, "body"),
                );
            }
            kind if is_py_comprehension(kind) => {
                let mut names = HashSet::new();
                for clause in named(node).into_iter().filter(|c| c.kind() == "for_in_clause") {
                    for left in fields(clause, "left") {
                        self.py_target_names(left, &mut names);
                    }
                }
                self.block(names, |w| w.children(node));
            }
            "for_in_clause" => self.field(node, "right"),
            _ => self.children(node),
        }
    }

    /// The left side of an assignment. A plain name is a use only where the name is not local:
    /// after `global count`.
    fn py_target(&mut self, node: Node<'t>, is_update: bool) {
        match node.kind() {
            "identifier" => {
                if is_update || self.in_function() {
                    self.use_name(node);
                }
            }
            "pattern_list" | "tuple_pattern" | "list_pattern" | "list_splat_pattern" => {
                for child in named(node) {
                    self.py_target(child, is_update);
                }
            }
            _ => self.visit(node),
        }
    }

    fn py_params(&mut self, params: Node<'t>, names: &mut HashSet<&'s str>) {
        for p in named(params) {
            match p.kind() {
                "identifier" => {
                    names.insert(self.text(p));
                }
                "default_parameter" | "typed_default_parameter" => {
                    names.extend(p.child_by_field_name("name").map(|n| self.text(n)));
                    self.field(p, "type");
                    self.field(p, "value");
                }
                "typed_parameter" => {
                    if let Some(first) = named(p).first() {
                        self.py_target_names(*first, names);
                    }
                    self.field(p, "type");
                }
                _ => self.py_target_names(p, names),
            }
        }
    }

    fn py_target_names(&self, node: Node<'t>, names: &mut HashSet<&'s str>) {
        match node.kind() {
            "identifier" => {
                names.insert(self.text(node));
            }
            "attribute" | "subscript" => {}
            _ => {
                for child in named(node) {
                    self.py_target_names(child, names);
                }
            }
        }
    }

    /// Names that a body binds, without the bodies of the functions and classes in it.
    /// With `is_module` the imported names go to `self.imported`.
    fn py_bindings(
        &mut self,
        body: Node<'t>,
        names: &mut HashSet<&'s str>,
        local_imports: &mut HashSet<&'s str>,
        globals: &mut HashSet<&'s str>,
        is_module: bool,
    ) {
        let mut pending = named(body);
        while let Some(node) = pending.pop() {
            match node.kind() {
                "function_definition" => {
                    if !is_module {
                        names.extend(node.child_by_field_name("name").map(|n| self.text(n)));
                    }
                    continue;
                }
                "class_definition" => {
                    names.extend(node.child_by_field_name("name").map(|n| self.text(n)));
                    continue;
                }
                "lambda" => continue,
                "global_statement" => {
                    globals.extend(named(node).into_iter().map(|n| self.text(n)));
                    continue;
                }
                // The enclosing function has the name already.
                "nonlocal_statement" => continue,
                "import_statement" | "import_from_statement" => {
                    let mut found = HashSet::new();
                    self.py_import_names(node, is_module, &mut found);
                    if is_module {
                        self.imported.extend(found);
                    } else {
                        local_imports.extend(found);
                    }
                    continue;
                }
                "assignment" | "augmented_assignment" | "for_statement" => {
                    if let Some(left) = node.child_by_field_name("left") {
                        self.py_target_names(left, names);
                    }
                }
                "named_expression" => {
                    names.extend(node.child_by_field_name("name").map(|n| self.text(n)));
                }
                "as_pattern_target" | "case_pattern" => {
                    self.py_target_names(node, names);
                    continue;
                }
                _ => {}
            }
            pending.extend(named(node));
        }
    }

    fn py_import_names(&mut self, node: Node<'t>, is_module: bool, found: &mut HashSet<&'s str>) {
        self.has_wildcard |=
            is_module && named(node).iter().any(|c| c.kind() == "wildcard_import");
        for name in fields(node, "name") {
            let local = if name.kind() == "aliased_import" {
                name.child_by_field_name("alias").map(|n| self.text(n))
            } else {
                self.text(name).split('.').next()
            };
            found.extend(local);
        }
    }

    // ------------------------------------------------------------------
    // TypeScript and JavaScript
    // ------------------------------------------------------------------

    fn visit_js(&mut self, node: Node<'t>) {
        match node.kind() {
            "identifier" | "shorthand_property_identifier" => {
                // `<div>` is an element, whatever variable has that name.
                let is_element = node.parent().is_some_and(|p| {
                    p.kind().starts_with("jsx_") && p.kind().ends_with("_element")
                }) && self.text(node).starts_with(|c: char| c.is_ascii_lowercase());
                if !is_element {
                    self.use_name(node);
                }
            }
            // `({ store } = next)`; declarations are handled where they are made.
            "shorthand_property_identifier_pattern" => self.use_name(node),
            "member_expression" | "nested_identifier" => {
                if let (Some(obj), Some(prop)) = (
                    node.child_by_field_name("object").or_else(|| node.named_child(0)),
                    node.child_by_field_name("property").or_else(|| node.named_child(1)),
                ) {
                    self.use_member_nodes(node, obj, prop, false);
                }
                self.children(node);
            }
            "subscript_expression" => {
                if let (Some(obj), Some(idx)) = (
                    node.child_by_field_name("object").or_else(|| node.named_child(0)),
                    node.child_by_field_name("index").or_else(|| node.named_child(1)),
                ) && matches!(idx.kind(), "string" | "template_string")
                {
                    let raw = self.text(idx).trim();
                    let unquoted = raw.trim_matches(['"', '\'', '`']);
                    if !unquoted.is_empty()
                        && !unquoted.contains('$')
                        && unquoted
                            .chars()
                            .all(|c| c.is_alphanumeric() || c == '_' || c == '$')
                    {
                        let receiver = self.text(obj);
                        let is_path = !receiver.is_empty()
                            && receiver
                                .chars()
                                .all(|c| c.is_alphanumeric() || matches!(c, '_' | '$' | '.'));
                        if is_path {
                            self.push(unquoted, Some(receiver.to_owned()), idx);
                        }
                    }
                }
                self.children(node);
            }
            "import_statement" | "export_clause" | "break_statement" | "continue_statement" => {}
            "export_statement" => {
                // `export default store` publishes the variable; it does not read it.
                for child in named(node) {
                    if child.kind() != "identifier" {
                        self.visit(child);
                    }
                }
            }
            "variable_declarator" => {
                if let (Some(name), Some(val)) = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("value"),
                ) && name.kind() == "object_pattern"
                {
                    self.emit_js_destructured_reads(name, val);
                }
                if let Some(name) = node.child_by_field_name("name") {
                    self.js_pattern(name, &mut HashSet::new(), true);
                }
                self.field(node, "type");
                self.field(node, "value");
            }
            "assignment_expression" => {
                if let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) && left.kind() == "object_pattern"
                {
                    self.emit_js_destructured_reads(left, right);
                }
                self.children(node);
            }
            "class_declaration" | "class" | "enum_declaration" | "internal_module" | "module" => {
                for child in named(node) {
                    if !is_field(node, "name", child) {
                        self.visit(child);
                    }
                }
            }
            "function_signature" | "method_signature" | "abstract_method_signature"
            | "function_type" | "constructor_type" | "call_signature" | "construct_signature"
            | "index_signature" => {}
            "statement_block" | "switch_body" | "class_static_block" => {
                let mut names = HashSet::new();
                self.js_block(node, &mut names);
                self.block(names, |w| w.children(node));
            }
            "for_statement" => {
                let mut names = HashSet::new();
                self.js_block(node, &mut names);
                self.block(names, |w| w.children(node));
            }
            "for_in_statement" => {
                let mut names = HashSet::new();
                let is_declared = node.child_by_field_name("kind").is_some();
                if let Some(left) = node.child_by_field_name("left") {
                    if is_declared {
                        self.js_pattern(left, &mut names, false);
                    } else {
                        self.visit(left);
                    }
                }
                self.field(node, "right");
                self.block(names, |w| w.field(node, "body"));
            }
            "catch_clause" => {
                let mut names = HashSet::new();
                if let Some(p) = node.child_by_field_name("parameter") {
                    self.js_pattern(p, &mut names, false);
                }
                self.block(names, |w| w.field(node, "body"));
            }
            kind if is_js_function(kind) => {
                let mut names = HashSet::new();
                if kind != "method_definition" {
                    names.extend(node.child_by_field_name("name").map(|n| self.text(n)));
                } else if let Some(name) = node.child_by_field_name("name")
                    && name.kind() == "computed_property_name"
                {
                    self.visit(name);
                }
                let params = node
                    .child_by_field_name("parameters")
                    .or_else(|| node.child_by_field_name("parameter"));
                if let Some(p) = params {
                    self.js_pattern(p, &mut names, false);
                }
                let body = node.child_by_field_name("body");
                if let Some(body) = body {
                    self.js_vars(body, &mut names);
                }
                self.function(names, |w| {
                    if let Some(p) = params {
                        w.js_pattern(p, &mut HashSet::new(), true);
                    }
                    if let Some(body) = body {
                        w.visit(body);
                    }
                });
            }
            _ => self.children(node),
        }
    }

    fn emit_js_destructured_reads(&mut self, pattern: Node<'t>, rhs: Node<'t>) {
        let rhs_text = self.text(rhs).trim();
        let is_path = !rhs_text.is_empty()
            && rhs_text
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '_' | '$' | '.'));
        if !is_path {
            return;
        }
        let head = rhs_text.split('.').next().unwrap_or(rhs_text);
        if matches!(
            head,
            "console" | "Math" | "JSON" | "Object" | "Array" | "Promise" | "process" | "window"
        ) {
            return;
        }
        self.emit_js_destructured_reads_with_recv(pattern, rhs_text);
    }

    fn emit_js_destructured_reads_with_recv(&mut self, pattern: Node<'t>, receiver: &str) {
        for child in named(pattern) {
            let (prop_name, at_node) = match child.kind() {
                "shorthand_property_identifier_pattern" => (self.text(child).trim(), child),
                "object_assignment_pattern" => {
                    if let Some(left) = child.child_by_field_name("left")
                        && left.kind() == "shorthand_property_identifier_pattern"
                    {
                        (self.text(left).trim(), left)
                    } else {
                        continue;
                    }
                }
                "pair_pattern" => {
                    if let Some(key) = child.child_by_field_name("key")
                        && matches!(
                            key.kind(),
                            "property_identifier" | "identifier" | "string"
                        )
                    {
                        (self.text(key).trim().trim_matches(['"', '\'']), key)
                    } else {
                        continue;
                    }
                }
                _ => continue,
            };
            if !prop_name.is_empty() {
                self.push(prop_name, Some(receiver.to_owned()), at_node);
            }
        }
    }

    /// Collect the names that a binding pattern declares. With `visit_values`, also visit the
    /// default values, type annotations and computed keys in it.
    fn js_pattern(&mut self, node: Node<'t>, names: &mut HashSet<&'s str>, visit_values: bool) {
        match node.kind() {
            "identifier" | "shorthand_property_identifier_pattern" => {
                names.insert(self.text(node));
            }
            "assignment_pattern" | "object_assignment_pattern" => {
                if let Some(left) = node.child_by_field_name("left") {
                    self.js_pattern(left, names, visit_values);
                }
                if visit_values {
                    self.field(node, "right");
                }
            }
            "pair_pattern" => {
                if visit_values
                    && let Some(key) = node.child_by_field_name("key")
                    && key.kind() == "computed_property_name"
                {
                    self.visit(key);
                }
                if let Some(value) = node.child_by_field_name("value") {
                    self.js_pattern(value, names, visit_values);
                }
            }
            "required_parameter" | "optional_parameter" => {
                if let Some(p) = node.child_by_field_name("pattern") {
                    if visit_values
                        && p.kind() == "object_pattern"
                        && let Some(ty_n) = node.child_by_field_name("type")
                    {
                        let raw = self.text(ty_n).trim().trim_start_matches(':').trim();
                        let head = raw
                            .split(['<', '|', '&', '[', '=', ',', ')', ';', ' ', '\t', '\n'])
                            .next()
                            .unwrap_or("")
                            .trim();
                        let leaf = head.rsplit('.').next().unwrap_or(head).trim();
                        if !leaf.is_empty()
                            && leaf.starts_with(|c: char| c.is_ascii_uppercase())
                            && leaf.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
                        {
                            self.emit_js_destructured_reads_with_recv(p, &format!("__type:{leaf}"));
                        }
                    }
                    self.js_pattern(p, names, visit_values);
                }
                if visit_values {
                    self.field(node, "type");
                    self.field(node, "value");
                }
            }
            "formal_parameters" | "object_pattern" | "array_pattern" | "rest_pattern" => {
                for child in named(node) {
                    self.js_pattern(child, names, visit_values);
                }
            }
            _ => {}
        }
    }

    fn js_declarators(&mut self, decl: Node<'t>, names: &mut HashSet<&'s str>) {
        for d in named(decl).into_iter().filter(|d| d.kind() == "variable_declarator") {
            if let Some(name) = d.child_by_field_name("name") {
                self.js_pattern(name, names, false);
            }
        }
    }

    /// Names that the statements of a block declare for the whole block.
    fn js_block(&mut self, block: Node<'t>, names: &mut HashSet<&'s str>) {
        for child in named(block) {
            match child.kind() {
                "lexical_declaration" | "variable_declaration" => self.js_declarators(child, names),
                "function_declaration" | "generator_function_declaration" | "class_declaration"
                | "enum_declaration" => {
                    names.extend(child.child_by_field_name("name").map(|n| self.text(n)));
                }
                "switch_case" | "switch_default" => self.js_block(child, names),
                "export_statement" => self.js_block(child, names),
                _ => {}
            }
        }
    }

    /// `var` belongs to the whole function, whatever block it is in.
    fn js_vars(&mut self, body: Node<'t>, names: &mut HashSet<&'s str>) {
        let mut pending = named(body);
        while let Some(node) = pending.pop() {
            if is_js_function(node.kind()) || node.kind() == "class_body" {
                continue;
            }
            if node.kind() == "variable_declaration" {
                self.js_declarators(node, names);
            }
            if node.kind() == "for_in_statement"
                && node.child_by_field_name("kind").is_some_and(|k| k.kind() == "var")
                && let Some(left) = node.child_by_field_name("left")
            {
                self.js_pattern(left, names, false);
            }
            pending.extend(named(node));
        }
    }

    // ------------------------------------------------------------------
    // Go
    // ------------------------------------------------------------------

    /// Go declares a name from its statement on, so a block is walked in order:
    /// `limit := limit + 1` reads the outer one.
    fn visit_go(&mut self, node: Node<'t>) {
        match node.kind() {
            "identifier" => self.use_name(node),
            "selector_expression" => {
                self.use_member(node, "operand", "field");
                self.field(node, "operand");
            }
            "package_clause" | "import_declaration" | "type_declaration" | "parameter_list"
            | "labeled_statement_label" => {}
            "function_declaration" | "method_declaration" | "func_literal" => {
                let mut names = HashSet::new();
                for list in ["receiver", "type_parameters", "parameters", "result"] {
                    if let Some(params) = node.child_by_field_name(list) {
                        self.go_params(params, &mut names);
                    }
                }
                self.function(names, |w| w.field(node, "body"));
            }
            "block" | "if_statement" | "for_statement" | "expression_switch_statement"
            | "select_statement" | "expression_case" | "default_case" | "type_case"
            | "communication_case" => self.block(HashSet::new(), |w| w.children(node)),
            "type_switch_statement" => self.block(HashSet::new(), |w| {
                let alias = node.child_by_field_name("alias");
                let names: Vec<&'s str> = alias
                    .map(|a| named(a).into_iter().map(|n| w.text(n)).collect())
                    .unwrap_or_default();
                for child in named(node) {
                    if alias.is_none_or(|a| a.id() != child.id()) {
                        if child.kind().ends_with("_case") {
                            w.declare(names.iter().copied());
                        }
                        w.visit(child);
                    }
                }
            }),
            "short_var_declaration" => {
                self.field(node, "right");
                self.go_declare_left(node);
            }
            "range_clause" | "receive_statement" => {
                self.field(node, "right");
                if has_token(node, ":=") {
                    self.go_declare_left(node);
                } else {
                    self.field(node, "left");
                }
            }
            "var_spec" | "const_spec" => {
                self.field(node, "value");
                let names: Vec<&'s str> =
                    fields(node, "name").into_iter().map(|n| self.text(n)).collect();
                self.declare(names);
            }
            "composite_literal" => {
                let is_struct = node.child_by_field_name("type").is_none_or(|t| {
                    !matches!(
                        t.kind(),
                        "map_type" | "slice_type" | "array_type" | "implicit_length_array_type"
                    )
                });
                self.field(node, "type");
                if let Some(body) = node.child_by_field_name("body") {
                    self.go_literal(body, is_struct);
                }
            }
            _ => self.children(node),
        }
    }

    fn go_params(&self, list: Node<'t>, names: &mut HashSet<&'s str>) {
        for p in named(list) {
            names.extend(fields(p, "name").into_iter().map(|n| self.text(n)));
        }
    }

    fn go_declare_left(&mut self, node: Node<'t>) {
        let names: Vec<&'s str> = fields(node, "left")
            .into_iter()
            .flat_map(|l| if l.kind() == "expression_list" { named(l) } else { vec![l] })
            .filter(|n| n.kind() == "identifier")
            .map(|n| self.text(n))
            .collect();
        self.declare(names);
    }

    /// `Config{limit: 5}` names a field; `map[string]int{limit: 5}` reads a variable.
    fn go_literal(&mut self, body: Node<'t>, is_struct: bool) {
        for element in named(body) {
            if element.kind() != "keyed_element" {
                self.visit(element);
                continue;
            }
            for (i, part) in named(element).into_iter().enumerate() {
                let is_field_name = i == 0
                    && is_struct
                    && (part.kind() == "identifier"
                        || named(part).first().is_some_and(|n| n.kind() == "identifier"));
                if !is_field_name {
                    self.visit(part);
                }
            }
        }
    }
}
