//! Exact byte-range lexical [`ScopeTree`] built directly from a live Tree-sitter CST.
//!
//! Every scope node carries its exact UTF-8 `byte_range: Range<usize>` plus 1-based inclusive
//! `(start_line, start_col, end_line, end_col)` coordinates (`Utf16Map`-aware when a tree was
//! parsed as UTF-16). Bindings (parameters, local variables, `catch`/`except` variables,
//! destructured properties, generic type parameters, block-scoped dynamic imports/`require()`,
//! and function-local Python imports) attach to their exact CST scope node, enabling O(depth)
//! lexical containment and shadowing lookups without regexes or brace counters.

use std::collections::HashMap;
use std::ops::Range;

use tree_sitter::Node;

use crate::tree::Utf16Map;

/// 1-based `((start_line, end_line), (start_line, start_col, end_line, end_col))` lexical scope window.
pub(crate) type ScopeWindowTuple = ((u32, u32), (u32, u16, u32, u16));

/// Dense identifier for a node in a [`ScopeTree`]. `ScopeId(0)` is always the module/file root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct ScopeId(pub(crate) u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScopeKind {
    Module,
    Function,
    ClassBody,
    Block,
    Loop,
    Catch,
    Comprehension,
    Callback,
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BindingKind {
    LocalVar,
    Param,
    CatchVar,
    TypeParam,
    DestructuredProp {
        source_ident: String,
        prop: String,
    },
    DynamicImport {
        module_path: String,
        exported: Option<String>,
    },
    LocalPyImport {
        module_path: String,
        exported: Option<String>,
    },
    FunctionDecl,
    ClassDecl,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub(crate) struct ScopeBinding {
    pub(crate) kind: BindingKind,
    pub(crate) decl_byte: usize,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub(crate) struct ScopeNode {
    pub(crate) id: ScopeId,
    pub(crate) parent: Option<ScopeId>,
    pub(crate) kind: ScopeKind,
    /// Exact UTF-8 byte interval `[start, end)` in the parsed source buffer.
    pub(crate) byte_range: Range<usize>,
    /// 1-based `(start_line, start_col, end_line, end_col)` (with document line offset applied).
    pub(crate) span: (u32, u16, u32, u16),
    /// Python class bodies do not hide module-level bindings from methods nested inside them.
    pub(crate) is_py_class_body: bool,
    pub(crate) children: Vec<ScopeId>,
    pub(crate) bindings: HashMap<String, ScopeBinding>,
}

/// Nested lexical scope tree for one parsed syntax tree.
#[derive(Debug, Clone)]
pub(crate) struct ScopeTree {
    pub(crate) nodes: Vec<ScopeNode>,
    pub(crate) is_python: bool,
    pub(crate) is_js: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct CstPos<'a> {
    pub(crate) source: &'a str,
    pub(crate) map: Option<&'a Utf16Map>,
    pub(crate) line_offset: u32,
}

impl<'a> CstPos<'a> {
    #[inline]
    pub(crate) fn byte_range(&self, node: Node<'_>) -> Range<usize> {
        match self.map {
            None => node.start_byte()..node.end_byte(),
            Some(m) => m.to8(node.start_byte())..m.to8(node.end_byte()),
        }
    }

    #[inline]
    pub(crate) fn text(&self, node: Node<'_>) -> &'a str {
        let r = self.byte_range(node);
        self.source.get(r).unwrap_or("")
    }

    #[inline]
    pub(crate) fn start_line(&self, node: Node<'_>) -> u32 {
        node.start_position().row as u32 + 1 + self.line_offset
    }

    #[inline]
    pub(crate) fn end_line(&self, node: Node<'_>) -> u32 {
        node.end_position().row as u32 + 1 + self.line_offset
    }

    #[inline]
    pub(crate) fn start_col(&self, node: Node<'_>) -> u16 {
        let raw = node.start_position().column / if self.map.is_some() { 2 } else { 1 };
        u16::try_from(raw).unwrap_or(u16::MAX)
    }

    #[inline]
    pub(crate) fn end_col(&self, node: Node<'_>) -> u16 {
        let raw = node.end_position().column / if self.map.is_some() { 2 } else { 1 };
        u16::try_from(raw).unwrap_or(u16::MAX)
    }

    #[inline]
    pub(crate) fn span(&self, node: Node<'_>) -> (u32, u16, u32, u16) {
        (
            self.start_line(node),
            self.start_col(node),
            self.end_line(node),
            self.end_col(node),
        )
    }
}

impl ScopeTree {
    /// Build a [`ScopeTree`] from `root` in a single bounded top-down CST pass.
    pub(crate) fn build(root: Node<'_>, pos: CstPos<'_>, language: &str) -> Self {
        let is_python = language == "python";
        let is_js = matches!(
            language,
            "typescript" | "tsx" | "javascript" | "jsx" | "arkts"
        );
        let root_node = ScopeNode {
            id: ScopeId(0),
            parent: None,
            kind: ScopeKind::Module,
            byte_range: pos.byte_range(root),
            span: pos.span(root),
            is_py_class_body: false,
            children: Vec::new(),
            bindings: HashMap::new(),
        };
        let mut tree = Self {
            nodes: vec![root_node],
            is_python,
            is_js,
        };
        tree.walk_node(root, ScopeId(0), pos, 0);
        let starts: Vec<usize> = tree.nodes.iter().map(|n| n.byte_range.start).collect();
        for scope in &mut tree.nodes {
            scope
                .children
                .sort_by_key(|cid| starts[cid.0 as usize]);
        }
        tree
    }

    fn alloc_scope(
        &mut self,
        parent: ScopeId,
        kind: ScopeKind,
        node: Node<'_>,
        pos: CstPos<'_>,
    ) -> ScopeId {
        let id = ScopeId(self.nodes.len() as u32);
        let is_py_class_body = self.is_python && kind == ScopeKind::ClassBody;
        self.nodes.push(ScopeNode {
            id,
            parent: Some(parent),
            kind,
            byte_range: pos.byte_range(node),
            span: pos.span(node),
            is_py_class_body,
            children: Vec::new(),
            bindings: HashMap::new(),
        });
        self.nodes[parent.0 as usize].children.push(id);
        id
    }

    pub(crate) fn insert_binding(
        &mut self,
        scope: ScopeId,
        name: String,
        kind: BindingKind,
        decl_byte: usize,
    ) {
        if name.is_empty() || name == "_" {
            return;
        }
        self.nodes[scope.0 as usize]
            .bindings
            .entry(name)
            .or_insert(ScopeBinding { kind, decl_byte });
    }

    /// Nearest enclosing function or module scope (for JS `var` hoisting and Python function locals).
    pub(crate) fn enclosing_function_or_module(&self, mut scope: ScopeId) -> ScopeId {
        loop {
            let s = &self.nodes[scope.0 as usize];
            if matches!(
                s.kind,
                ScopeKind::Module | ScopeKind::Function | ScopeKind::Callback
            ) {
                return scope;
            }
            match s.parent {
                Some(p) => scope = p,
                None => return ScopeId(0),
            }
        }
    }

    /// O(depth) binary-searched lookup of the innermost scope covering `byte_offset`.
    pub(crate) fn scope_at_byte(&self, byte_offset: usize) -> ScopeId {
        let mut cur = ScopeId(0);
        loop {
            let children = &self.nodes[cur.0 as usize].children;
            if children.is_empty() {
                return cur;
            }
            // Find the rightmost child whose `byte_range.start <= byte_offset`.
            let idx = children.partition_point(|cid| {
                self.nodes[cid.0 as usize].byte_range.start <= byte_offset
            });
            if idx == 0 {
                return cur;
            }
            let cand = children[idx - 1];
            let r = &self.nodes[cand.0 as usize].byte_range;
            if r.start <= byte_offset && byte_offset < r.end {
                cur = cand;
            } else {
                // Handle rare overlapping sibling spans (e.g. error-recovered CST) via linear scan.
                let mut found = None;
                for &cid in children[..idx].iter().rev() {
                    let cr = &self.nodes[cid.0 as usize].byte_range;
                    if cr.start <= byte_offset && byte_offset < cr.end {
                        found = Some(cid);
                        break;
                    }
                }
                match found {
                    Some(next) => cur = next,
                    None => return cur,
                }
            }
        }
    }

    /// Return the 1-based `((start_line, end_line), (start_line, start_col, end_line, end_col))`
    /// of the innermost non-module scope covering `byte_offset`, or `None` at module top level.
    pub(crate) fn non_module_scope_window(&self, byte_offset: usize) -> Option<ScopeWindowTuple> {
        let sid = self.scope_at_byte(byte_offset);
        if sid == ScopeId(0) {
            return None;
        }
        let s = &self.nodes[sid.0 as usize];
        Some(((s.span.0, s.span.2), s.span))
    }

    /// Return the 1-based `((start_line, end_line), span)` of the enclosing function/callback scope
    /// covering `byte_offset`, or `None` if at module top level.
    pub(crate) fn enclosing_function_window(&self, byte_offset: usize) -> Option<ScopeWindowTuple> {
        let sid = self.enclosing_function_or_module(self.scope_at_byte(byte_offset));
        if sid == ScopeId(0) {
            return None;
        }
        let s = &self.nodes[sid.0 as usize];
        Some(((s.span.0, s.span.2), s.span))
    }

    /// Resolve `ident` lexically from `scope` upward (excluding module root `ScopeId(0)`).
    /// Respects Python's rule that class body bindings do not shadow module variables inside methods.
    #[allow(dead_code)]
    pub(crate) fn resolve_non_module_binding(
        &self,
        scope: ScopeId,
        ident: &str,
    ) -> Option<&ScopeBinding> {
        let mut cur = scope;
        let mut crossed_function = false;
        while cur != ScopeId(0) {
            let s = &self.nodes[cur.0 as usize];
            if !(s.is_py_class_body && crossed_function)
                && let Some(b) = s.bindings.get(ident)
            {
                return Some(b);
            }
            if matches!(s.kind, ScopeKind::Function | ScopeKind::Callback) {
                crossed_function = true;
            }
            match s.parent {
                Some(p) => cur = p,
                None => break,
            }
        }
        None
    }

    fn walk_node(&mut self, node: Node<'_>, cur: ScopeId, pos: CstPos<'_>, depth: usize) {
        if depth > 400 {
            return;
        }
        let next_scope = match self.classify_scope_node(node) {
            Some(sk) if cur != ScopeId(0) || pos.byte_range(node) != self.nodes[0].byte_range => {
                self.alloc_scope(cur, sk, node, pos)
            }
            _ => cur,
        };

        self.collect_node_bindings(node, cur, next_scope, pos);

        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.walk_node(child, next_scope, pos, depth + 1);
        }
    }

    fn classify_scope_node(&self, node: Node<'_>) -> Option<ScopeKind> {
        match node.kind() {
            "function_declaration"
            | "function_expression"
            | "arrow_function"
            | "generator_function"
            | "generator_function_declaration"
            | "method_definition"
            | "function_definition"
            | "lambda"
            | "function_item"
            | "closure_expression"
            | "func_literal"
            | "method_declaration"
            | "constructor_declaration"
            | "lambda_expression" => {
                if node.parent().is_some_and(|p| p.kind() == "arguments") {
                    Some(ScopeKind::Callback)
                } else {
                    Some(ScopeKind::Function)
                }
            }
            "class_body" | "declaration_list" => Some(ScopeKind::ClassBody),
            "statement_block" | "block" | "switch_body" | "match_arm" => {
                // In Python, `block` directly under `function_definition` or `class_definition`
                // shares the function/class scope; keep standalone blocks scoped in JS/Go/Rust/Java.
                if self.is_python
                    && node.parent().is_some_and(|p| {
                        matches!(
                            p.kind(),
                            "function_definition"
                                | "class_definition"
                                | "if_statement"
                                | "else_clause"
                                | "elif_clause"
                                | "for_statement"
                                | "while_statement"
                                | "try_statement"
                                | "except_clause"
                                | "finally_clause"
                                | "with_statement"
                        )
                    })
                {
                    None
                } else {
                    Some(ScopeKind::Block)
                }
            }
            "for_statement" | "for_in_statement" | "while_statement" => {
                if self.is_python {
                    None
                } else {
                    Some(ScopeKind::Loop)
                }
            }
            "catch_clause" | "except_clause" => Some(ScopeKind::Catch),
            "list_comprehension"
            | "dictionary_comprehension"
            | "set_comprehension"
            | "generator_expression" => Some(ScopeKind::Comprehension),
            _ => None,
        }
    }

    fn collect_node_bindings(
        &mut self,
        node: Node<'_>,
        parent_scope: ScopeId,
        own_scope: ScopeId,
        pos: CstPos<'_>,
    ) {
        let decl_byte = pos.byte_range(node).start;
        match node.kind() {
            // Function / method declarations bind their own name in parent scope, params in own_scope.
            "function_declaration"
            | "generator_function_declaration"
            | "function_definition"
            | "function_item"
            | "method_declaration" => {
                if let Some(name_n) = node.child_by_field_name("name") {
                    let name = pos.text(name_n).trim().to_owned();
                    self.insert_binding(parent_scope, name, BindingKind::FunctionDecl, decl_byte);
                }
                if let Some(params) = node.child_by_field_name("parameters") {
                    self.bind_pattern_names(params, own_scope, BindingKind::Param, pos);
                }
                if let Some(tp) = node.child_by_field_name("type_parameters") {
                    self.bind_type_params(tp, own_scope, pos);
                }
            }
            "arrow_function" | "function_expression" | "method_definition" | "lambda"
            | "closure_expression" | "func_literal" | "constructor_declaration"
            | "lambda_expression" => {
                if let Some(param) = node.child_by_field_name("parameter") {
                    self.bind_pattern_names(param, own_scope, BindingKind::Param, pos);
                }
                if let Some(params) = node.child_by_field_name("parameters") {
                    self.bind_pattern_names(params, own_scope, BindingKind::Param, pos);
                }
                if let Some(tp) = node.child_by_field_name("type_parameters") {
                    self.bind_type_params(tp, own_scope, pos);
                }
            }
            "class_declaration" | "class_definition" => {
                if let Some(name_n) = node.child_by_field_name("name") {
                    let name = pos.text(name_n).trim().to_owned();
                    self.insert_binding(parent_scope, name, BindingKind::ClassDecl, decl_byte);
                }
                if let Some(tp) = node.child_by_field_name("type_parameters") {
                    self.bind_type_params(tp, own_scope, pos);
                }
            }
            // JS/TS `const` / `let` / `var`
            "lexical_declaration" | "variable_declaration" => {
                let target_scope = if self.is_js && node.kind() == "variable_declaration" {
                    self.enclosing_function_or_module(own_scope)
                } else {
                    own_scope
                };
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if child.kind() == "variable_declarator"
                        && let Some(lhs) = child.child_by_field_name("name")
                    {
                        let rhs_ident = child
                            .child_by_field_name("value")
                            .filter(|v| v.kind() == "identifier")
                            .map(|v| pos.text(v).trim().to_owned());
                        if lhs.kind() == "object_pattern"
                            && let Some(src_ident) = rhs_ident
                        {
                            self.bind_destructured_object(lhs, &src_ident, target_scope, pos);
                        } else {
                            self.bind_pattern_names(lhs, target_scope, BindingKind::LocalVar, pos);
                        }
                    }
                }
            }
            // Catch / except clauses
            "catch_clause" => {
                if let Some(param) = node.child_by_field_name("parameter") {
                    self.bind_pattern_names(param, own_scope, BindingKind::CatchVar, pos);
                }
            }
            "except_clause" => {
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if child.kind() == "as_pattern"
                        && let Some(alias) = child.child_by_field_name("alias")
                    {
                        self.bind_pattern_names(alias, own_scope, BindingKind::CatchVar, pos);
                    }
                }
            }
            // Python local assignments (inside functions/comprehensions)
            "assignment" if self.is_python && own_scope != ScopeId(0) => {
                let fn_scope = self.enclosing_function_or_module(own_scope);
                if let Some(lhs) = node.child_by_field_name("left") {
                    self.bind_pattern_names(lhs, fn_scope, BindingKind::LocalVar, pos);
                }
            }
            // Go `:=` short var decl
            "short_var_declaration" => {
                if let Some(lhs) = node.child_by_field_name("left") {
                    self.bind_pattern_names(lhs, own_scope, BindingKind::LocalVar, pos);
                }
            }
            // Rust `let x = ...`
            "let_declaration" => {
                if let Some(pat) = node.child_by_field_name("pattern") {
                    self.bind_pattern_names(pat, own_scope, BindingKind::LocalVar, pos);
                }
            }
            _ => {}
        }
    }

    fn bind_destructured_object(
        &mut self,
        pattern: Node<'_>,
        source_ident: &str,
        scope: ScopeId,
        pos: CstPos<'_>,
    ) {
        let mut cursor = pattern.walk();
        for child in pattern.named_children(&mut cursor) {
            let decl_byte = pos.byte_range(child).start;
            match child.kind() {
                "shorthand_property_identifier_pattern" => {
                    let name = pos.text(child).trim().to_owned();
                    self.insert_binding(
                        scope,
                        name.clone(),
                        BindingKind::DestructuredProp {
                            source_ident: source_ident.to_owned(),
                            prop: name,
                        },
                        decl_byte,
                    );
                }
                "pair_pattern" => {
                    if let (Some(key), Some(val)) = (
                        child.child_by_field_name("key"),
                        child.child_by_field_name("value"),
                    ) {
                        let prop = pos.text(key).trim().trim_matches(['\'', '"']).to_owned();
                        if val.kind() == "identifier" {
                            let local = pos.text(val).trim().to_owned();
                            self.insert_binding(
                                scope,
                                local,
                                BindingKind::DestructuredProp {
                                    source_ident: source_ident.to_owned(),
                                    prop,
                                },
                                decl_byte,
                            );
                        } else {
                            self.bind_pattern_names(val, scope, BindingKind::LocalVar, pos);
                        }
                    }
                }
                _ => self.bind_pattern_names(child, scope, BindingKind::LocalVar, pos),
            }
        }
    }

    fn bind_pattern_names(
        &mut self,
        node: Node<'_>,
        scope: ScopeId,
        kind: BindingKind,
        pos: CstPos<'_>,
    ) {
        let decl_byte = pos.byte_range(node).start;
        match node.kind() {
            "identifier" | "shorthand_property_identifier_pattern" => {
                let name = pos.text(node).trim().to_owned();
                self.insert_binding(scope, name, kind, decl_byte);
            }
            "required_parameter" | "optional_parameter" | "parameter" => {
                if let Some(pat) = node
                    .child_by_field_name("pattern")
                    .or_else(|| node.child_by_field_name("name"))
                {
                    self.bind_pattern_names(pat, scope, kind, pos);
                }
            }
            "assignment_pattern" | "default_parameter" | "typed_default_parameter" => {
                if let Some(lhs) = node
                    .child_by_field_name("left")
                    .or_else(|| node.child_by_field_name("name"))
                {
                    self.bind_pattern_names(lhs, scope, kind, pos);
                }
            }
            "typed_parameter" => {
                if let Some(first) = node.named_child(0) {
                    self.bind_pattern_names(first, scope, kind, pos);
                }
            }
            "pair_pattern" => {
                if let Some(val) = node.child_by_field_name("value") {
                    self.bind_pattern_names(val, scope, kind, pos);
                }
            }
            "attribute" | "member_expression" | "subscript" | "subscript_expression" => {
                // `self.x = 1` or `obj.prop = 1` does not declare a local variable.
            }
            _ => {
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if !matches!(
                        child.kind(),
                        "type_annotation" | "type" | "comment" | "decorator"
                    ) {
                        self.bind_pattern_names(child, scope, kind.clone(), pos);
                    }
                }
            }
        }
    }

    fn bind_type_params(&mut self, tp_node: Node<'_>, scope: ScopeId, pos: CstPos<'_>) {
        let mut cursor = tp_node.walk();
        for child in tp_node.named_children(&mut cursor) {
            if let Some(name_n) = child.child_by_field_name("name") {
                let name = pos.text(name_n).trim().to_owned();
                self.insert_binding(
                    scope,
                    name,
                    BindingKind::TypeParam,
                    pos.byte_range(child).start,
                );
            } else if matches!(child.kind(), "type_identifier" | "identifier") {
                let name = pos.text(child).trim().to_owned();
                self.insert_binding(
                    scope,
                    name,
                    BindingKind::TypeParam,
                    pos.byte_range(child).start,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pano_grammars::{LanguageId, language_for};
    use tree_sitter::Parser;

    #[test]
    fn same_line_sibling_blocks_have_distinct_exact_byte_ranges() {
        let src = "export function u() { { const f = () => 3; f(); } return f(); }\n";
        let mut parser = Parser::new();
        parser.set_language(&language_for(LanguageId::TypeScript)).unwrap();
        let tree = parser.parse(src, None).unwrap();
        let pos = CstPos {
            source: src,
            map: None,
            line_offset: 0,
        };
        let st = ScopeTree::build(tree.root_node(), pos, "typescript");

        let first_f = src.find("f(); }").unwrap();
        let second_f = src.find("return f()").unwrap() + "return ".len();

        let s1 = st.scope_at_byte(first_f);
        let s2 = st.scope_at_byte(second_f);
        assert_ne!(s1, s2, "same-line inner block must have distinct ScopeId");
        assert!(
            st.resolve_non_module_binding(s1, "f").is_some(),
            "first f() must resolve to inner block const f"
        );
        assert!(
            st.resolve_non_module_binding(s2, "f").is_none(),
            "second f() outside inner block must not be shadowed"
        );
        let (_, span1) = st.non_module_scope_window(first_f).unwrap();
        assert!(span1.1 < span1.3, "inner block column span must be exact: {span1:?}");
    }

    #[test]
    fn python_class_body_does_not_shadow_module_names_inside_methods() {
        let src = "LIMIT = 10\nclass S:\n    LIMIT = 20\n    def f(self):\n        return LIMIT\n";
        let mut parser = Parser::new();
        parser.set_language(&language_for(LanguageId::Python)).unwrap();
        let tree = parser.parse(src, None).unwrap();
        let pos = CstPos {
            source: src,
            map: None,
            line_offset: 0,
        };
        let st = ScopeTree::build(tree.root_node(), pos, "python");
        let use_byte = src.rfind("LIMIT").unwrap();
        let sid = st.scope_at_byte(use_byte);
        assert!(
            st.resolve_non_module_binding(sid, "LIMIT").is_none(),
            "Python method must not see class body LIMIT as lexical shadow"
        );
    }
}
