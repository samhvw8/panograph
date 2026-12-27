//! Deep Tree-sitter 0.25 CST fact extraction.
//!
//! Runs directly on the single live `tree_sitter::Tree` inside `ts_query::observe` (`0` extra
//! parses per file) alongside [`crate::scope_tree::ScopeTree`], replacing regex and brace-counting
//! AST parsing across JS/TS/JSX/TSX, Python, Rust, Go, Java, Kotlin, C#, Ruby, PHP, and all other
//! Tree-sitter code languages.

use std::collections::{HashMap, HashSet};

use pano_contracts::{
    AttrFact, CallFact, EnvAccessRole, EnvKeyOnly, FileFacts, ImportBinding, ImportFact,
    JsxOrTemplateTagFact, LiteralFact, LiteralKind, ReexportFact, SchemaFact,
};
use pano_core::FileId;
use tree_sitter::Node;

use crate::facts_extract::{
    is_control_flow_keyword, is_sql_statement_or_subquery, looks_like_route_path,
    migration_seq_from_path, scan_sql_text_into, strip_quotes,
};
use crate::scope_tree::{CstPos, ScopeTree, ScopeWindowTuple};

/// Per-function return-path input/auth validation summary computed in a single CST pass (`W1.4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ValidatorSummary {
    pub(crate) name: Option<String>,
    pub(crate) start_line: u32,
    pub(crate) end_line: u32,
    pub(crate) validated_must: bool,
    pub(crate) validated_may: bool,
}

/// Facts collected directly from one parsed Tree-sitter CST (merged into [`FileFacts`] during
/// extraction with zero re-parsing).
#[derive(Debug, Default)]
pub(crate) struct CstCollected {
    pub(crate) has_cst: bool,
    pub(crate) imports: Vec<ImportFact>,
    pub(crate) import_bindings: Vec<ImportBinding>,
    pub(crate) default_export: Option<String>,
    pub(crate) reexports: Vec<ReexportFact>,
    pub(crate) py_all: Option<Vec<String>>,
    pub(crate) attrs: Vec<AttrFact>,
    pub(crate) calls: Vec<(CallFact, u32)>,
    pub(crate) tags: Vec<JsxOrTemplateTagFact>,
    pub(crate) literals: Vec<LiteralFact>,
    pub(crate) schemas: Vec<SchemaFact>,
    pub(crate) validator_summaries: Vec<ValidatorSummary>,
}

impl CstCollected {
    #[allow(dead_code)]
    pub(crate) fn merge_from(&mut self, mut other: CstCollected) {
        self.has_cst |= other.has_cst;
        self.imports.append(&mut other.imports);
        self.import_bindings.append(&mut other.import_bindings);
        if self.default_export.is_none() {
            self.default_export = other.default_export;
        }
        self.reexports.append(&mut other.reexports);
        if self.py_all.is_none() {
            self.py_all = other.py_all;
        }
        self.attrs.append(&mut other.attrs);
        self.calls.append(&mut other.calls);
        self.tags.append(&mut other.tags);
        self.literals.append(&mut other.literals);
        self.schemas.append(&mut other.schemas);
        self.validator_summaries.append(&mut other.validator_summaries);
    }

    pub(crate) fn apply_to(self, facts: &mut FileFacts) {
        let mut seen_imports: HashSet<(u32, String)> = facts
            .imports
            .iter()
            .map(|i| (i.line, i.module_path.clone()))
            .collect();
        for imp in self.imports {
            if seen_imports.insert((imp.line, imp.module_path.clone())) {
                facts.imports.push(imp);
            }
        }
        for b in self.import_bindings {
            if !facts.import_bindings.contains(&b) {
                facts.import_bindings.push(b);
            }
        }
        if facts.default_export.is_none() {
            facts.default_export = self.default_export;
        }
        for rx in self.reexports {
            if !facts.reexports.contains(&rx) {
                facts.reexports.push(rx);
            }
        }
        if facts.py_all.is_none() {
            facts.py_all = self.py_all;
        }
        let mut seen_attrs: HashSet<(u32, String)> = facts
            .attrs
            .iter()
            .map(|a| (a.line, a.name.clone()))
            .collect();
        for attr in self.attrs {
            if seen_attrs.insert((attr.line, attr.name.clone())) {
                facts.attrs.push(attr);
            }
        }
        for (call, lit_mask) in self.calls {
            facts.push_call(call, lit_mask);
        }
        facts.tags.extend(self.tags);
        let mut seen_lits: HashSet<(u32, LiteralKind, String)> = facts
            .literals
            .iter()
            .map(|l| (l.line, l.kind, l.value.clone()))
            .collect();
        for lit in self.literals {
            if seen_lits.insert((lit.line, lit.kind, lit.value.clone())) {
                facts.literals.push(lit);
            }
        }
        let mut seen_schemas: HashSet<(u32, pano_contracts::SchemaFactKind, String)> = facts
            .schemas
            .iter()
            .map(|s| (s.line, s.kind, s.name.clone()))
            .collect();
        for schema in self.schemas {
            if seen_schemas.insert((schema.line, schema.kind, schema.name.clone())) {
                facts.schemas.push(schema);
            }
        }
    }
}

/// Extract all CST-backed facts for one live parsed tree.
pub(crate) fn collect(
    root: Node<'_>,
    pos: CstPos<'_>,
    scopes: &ScopeTree,
    rel_path: &str,
    language: &str,
    out: &mut CstCollected,
) {
    out.has_cst = true;
    let mut ctx = CstCtx {
        root,
        pos,
        scopes,
        language,
        seq_order: migration_seq_from_path(rel_path),
        out,
        seen_imports: HashSet::new(),
        seen_attrs: HashSet::new(),
        seen_literals: HashSet::new(),
        string_consts: HashMap::new(),
        object_consts: HashMap::new(),
        js_dyn_loaders: HashMap::new(),
        js_dyn_promises: HashMap::new(),
    };
    ctx.precollect_constants();
    ctx.walk_all();
    if language == "python" {
        ctx.extract_python_module_all();
        ctx.extract_python_top_aliases();
        ctx.extract_python_pytestmark();
    }
}

struct CstCtx<'a, 't, 'o> {
    root: Node<'t>,
    pos: CstPos<'a>,
    scopes: &'a ScopeTree,
    language: &'a str,
    seq_order: Option<u32>,
    out: &'o mut CstCollected,
    seen_imports: HashSet<(u32, String)>,
    seen_attrs: HashSet<(u32, String)>,
    seen_literals: HashSet<(u32, LiteralKind, String)>,
    /// Top-level sole-initializer string constants (`const TOPIC = 'orders.created'`).
    string_consts: HashMap<String, String>,
    /// Top-level sole-initializer JS object constants (`const opts = { method: 'PUT' }`).
    object_consts: HashMap<String, String>,
    /// JS/TS loader helpers (`const load = () => import('./m')` -> `"./m"`).
    js_dyn_loaders: HashMap<String, String>,
    /// JS/TS saved dynamic import promises (`const p = import('./m')` -> `"./m"`).
    js_dyn_promises: HashMap<String, String>,
}

impl<'a, 't, 'o> CstCtx<'a, 't, 'o> {
    fn is_js_like(&self) -> bool {
        matches!(
            self.language,
            "typescript" | "tsx" | "javascript" | "jsx" | "arkts"
        )
    }

    fn text(&self, n: Node<'t>) -> &'a str {
        self.pos.text(n)
    }

    fn line(&self, n: Node<'t>) -> u32 {
        self.pos.start_line(n)
    }

    fn push_import(
        &mut self,
        module_path: String,
        imported_names: Vec<String>,
        alias: Option<String>,
        is_default: bool,
        line: u32,
    ) {
        if module_path.is_empty() {
            return;
        }
        if self.seen_imports.insert((line, module_path.clone())) {
            self.out.imports.push(ImportFact {
                module_path,
                imported_names,
                alias,
                is_default,
                line,
            });
        }
    }

    fn push_binding(
        &mut self,
        local: String,
        module: String,
        exported: Option<String>,
        scope_window: Option<ScopeWindowTuple>,
    ) {
        if local.is_empty() || module.is_empty() {
            return;
        }
        let (scope_lines, scope_span) = match scope_window {
            Some((lines, span)) => (Some(lines), Some(span)),
            None => (None, None),
        };
        self.out.import_bindings.push(ImportBinding {
            local,
            module,
            exported,
            scope_lines,
            scope_span,
        });
    }

    fn push_literal(
        &mut self,
        kind: LiteralKind,
        value: String,
        enclosing_symbol: Option<String>,
        line: u32,
    ) {
        if self.seen_literals.insert((line, kind, value.clone())) {
            self.out.literals.push(LiteralFact {
                kind,
                value,
                enclosing_symbol,
                line,
            });
        }
    }

    fn push_env(&mut self, raw_key: &str, line: u32, enclosing: Option<String>) {
        if let Ok(sanitized) =
            EnvKeyOnly::strict_key(raw_key, EnvAccessRole::Read, FileId::INVALID, line)
        {
            let key = sanitized.key().to_owned();
            if self
                .seen_literals
                .insert((line, LiteralKind::EnvKey(EnvAccessRole::Read), key))
            {
                self.out
                    .literals
                    .push(LiteralFact::from_env_key(&sanitized, enclosing));
            }
        }
    }

    fn push_attr(
        &mut self,
        name: String,
        args: Vec<String>,
        named_args: Vec<(String, String)>,
        target_symbol: Option<String>,
        enclosing_symbol: Option<String>,
        line: u32,
    ) {
        if !name.is_empty() && self.seen_attrs.insert((line, name.clone())) {
            self.out.attrs.push(AttrFact {
                name,
                args,
                named_args,
                target_symbol,
                enclosing_symbol,
                line,
            });
        }
    }

    /// Nearest enclosing function/method/class name from CST ancestors.
    fn enclosing_symbol(&self, node: Node<'t>) -> Option<String> {
        let mut cur = node.parent();
        while let Some(n) = cur {
            match n.kind() {
                "function_declaration"
                | "generator_function_declaration"
                | "method_definition"
                | "function_definition"
                | "function_item"
                | "method_declaration"
                | "constructor_declaration"
                | "class_declaration"
                | "class_definition"
                | "struct_item"
                | "impl_item"
                | "method" => {
                    if let Some(name_n) = n.child_by_field_name("name") {
                        let name = self.text(name_n).trim();
                        if !name.is_empty() {
                            return Some(name.to_owned());
                        }
                    }
                }
                "variable_declarator" => {
                    if let (Some(name_n), Some(val)) = (
                        n.child_by_field_name("name"),
                        n.child_by_field_name("value"),
                    ) && matches!(val.kind(), "arrow_function" | "function_expression")
                        && name_n.kind() == "identifier"
                    {
                        let name = self.text(name_n).trim();
                        if !name.is_empty() {
                            return Some(name.to_owned());
                        }
                    }
                }
                _ => {}
            }
            cur = n.parent();
        }
        None
    }

    /// Pre-scan top-level string constants, JS object constants (for `fetch(url, opts)`),
    /// and JS dynamic-import loaders / saved promises.
    fn precollect_constants(&mut self) {
        let mut cursor = self.root.walk();
        let mut top_nodes: Vec<Node<'t>> = Vec::new();
        for c in self.root.named_children(&mut cursor) {
            top_nodes.push(c);
            if c.kind() == "export_statement" {
                let mut ec = c.walk();
                for inner in c.named_children(&mut ec) {
                    top_nodes.push(inner);
                }
            }
        }
        let mut str_seen: HashMap<String, Option<String>> = HashMap::new();
        let mut obj_seen: HashMap<String, Option<(usize, String)>> = HashMap::new();

        for node in top_nodes {
            match node.kind() {
                "lexical_declaration" | "variable_declaration" => {
                    let is_const = node.kind() == "lexical_declaration"
                        && self.text(node).trim_start().starts_with("const");
                    let mut dc = node.walk();
                    for decl in node.named_children(&mut dc) {
                        if decl.kind() == "variable_declarator"
                            && let (Some(name_n), Some(val)) = (
                                decl.child_by_field_name("name"),
                                decl.child_by_field_name("value"),
                            )
                            && name_n.kind() == "identifier"
                        {
                            let name = self.text(name_n).trim().to_owned();
                            let val = unwrap_expr(val);
                            if let Some(s) = self.string_literal_value(val) {
                                str_seen
                                    .entry(name)
                                    .and_modify(|slot| *slot = None)
                                    .or_insert(Some(s));
                            } else if is_const && val.kind() == "object" {
                                obj_seen
                                    .entry(name)
                                    .and_modify(|slot| *slot = None)
                                    .or_insert(Some((
                                        name_n.id(),
                                        self.text(val).trim().to_owned(),
                                    )));
                            }
                        }
                    }
                }
                "expression_statement" if self.language == "python" => {
                    if let Some(assign) = node.named_child(0)
                        && assign.kind() == "assignment"
                        && let (Some(l), Some(r)) = (
                            assign.child_by_field_name("left"),
                            assign.child_by_field_name("right"),
                        )
                        && l.kind() == "identifier"
                        && let Some(s) = self.string_literal_value(r)
                    {
                        str_seen
                            .entry(self.text(l).trim().to_owned())
                            .and_modify(|slot| *slot = None)
                            .or_insert(Some(s));
                    }
                }
                "const_item" | "static_item" | "const_declaration" | "var_declaration" => {
                    let mut sc = node.walk();
                    for child in node.named_children(&mut sc) {
                        if matches!(child.kind(), "const_spec" | "var_spec")
                            && let (Some(l), Some(r)) = (
                                child.child_by_field_name("name"),
                                child.child_by_field_name("value"),
                            )
                        {
                            let val_n = if r.kind() == "expression_list" {
                                r.named_child(0).unwrap_or(r)
                            } else {
                                r
                            };
                            if let Some(s) = self.string_literal_value(val_n) {
                                str_seen
                                    .entry(self.text(l).trim().to_owned())
                                    .and_modify(|slot| *slot = None)
                                    .or_insert(Some(s));
                            }
                        }
                    }
                    if let (Some(l), Some(r)) = (
                        node.child_by_field_name("name"),
                        node.child_by_field_name("value"),
                    ) && let Some(s) = self.string_literal_value(r)
                    {
                        str_seen
                            .entry(self.text(l).trim().to_owned())
                            .and_modify(|slot| *slot = None)
                            .or_insert(Some(s));
                    }
                }
                _ => {}
            }
        }
        for (k, v) in str_seen {
            if let Some(s) = v {
                self.string_consts.insert(k, s);
            }
        }
        let mut obj_cands: HashMap<String, (usize, String)> = obj_seen
            .into_iter()
            .filter_map(|(k, v)| Some((k, v?)))
            .collect();
        if !obj_cands.is_empty() {
            // Invalidate any object constant whose identifier is mutated, shadowed, or used
            // anywhere other than its own declarator `name` or a direct `arguments` child.
            let mut stack = vec![self.root];
            while let Some(n) = stack.pop() {
                if matches!(
                    n.kind(),
                    "identifier" | "shorthand_property_identifier_pattern" | "shorthand_property_identifier"
                ) {
                    let nm = self.text(n).trim();
                    if let Some(&(decl_id, _)) = obj_cands.get(nm)
                        && n.id() != decl_id
                    {
                        let is_direct_call_arg = n
                            .parent()
                            .is_some_and(|p| p.kind() == "arguments");
                        if !is_direct_call_arg {
                            obj_cands.remove(nm);
                        }
                    }
                }
                let mut c = n.walk();
                for ch in n.named_children(&mut c) {
                    stack.push(ch);
                }
            }
            for (k, (_, s)) in obj_cands {
                self.object_consts.insert(k, s);
            }
        }

        if self.is_js_like() {
            self.collect_js_dynamic_loaders_and_promises();
        }
    }

    fn collect_js_dynamic_loaders_and_promises(&mut self) {
        let mut stack = vec![self.root];
        while let Some(node) = stack.pop() {
            match node.kind() {
                "variable_declarator" => {
                    if let (Some(name_n), Some(val)) = (
                        node.child_by_field_name("name"),
                        node.child_by_field_name("value"),
                    ) && name_n.kind() == "identifier"
                    {
                        let name = self.text(name_n).trim().to_owned();
                        let val = unwrap_expr(val);
                        if let Some(spec) = self.dynamic_import_specifier(val) {
                            self.js_dyn_promises.insert(name, spec);
                        } else if matches!(val.kind(), "arrow_function" | "function_expression")
                            && let Some(body) = val.child_by_field_name("body")
                            && let Some(spec) = self.body_returned_dynamic_import(body)
                        {
                            self.js_dyn_loaders.insert(name, spec);
                        }
                    }
                }
                "function_declaration" => {
                    if let (Some(name_n), Some(body)) = (
                        node.child_by_field_name("name"),
                        node.child_by_field_name("body"),
                    ) && let Some(spec) = self.body_returned_dynamic_import(body)
                    {
                        self.js_dyn_loaders
                            .insert(self.text(name_n).trim().to_owned(), spec);
                    }
                }
                _ => {}
            }
            let mut cursor = node.walk();
            for c in node.named_children(&mut cursor) {
                stack.push(c);
            }
        }
    }

    fn body_returned_dynamic_import(&self, body: Node<'t>) -> Option<String> {
        let u = unwrap_expr(body);
        if let Some(spec) = self.dynamic_import_specifier(u) {
            return Some(spec);
        }
        if u.kind() == "statement_block" {
            let mut cursor = u.walk();
            for stmt in u.named_children(&mut cursor) {
                if stmt.kind() == "return_statement"
                    && let Some(expr) = stmt.named_child(0)
                    && let Some(spec) = self.dynamic_import_specifier(unwrap_expr(expr))
                {
                    return Some(spec);
                }
            }
        }
        None
    }

    fn dynamic_import_specifier(&self, node: Node<'t>) -> Option<String> {
        if node.kind() != "call_expression" {
            return None;
        }
        let func = node.child_by_field_name("function")?;
        if func.kind() != "import" && self.text(func).trim() != "import" {
            return None;
        }
        let args = node.child_by_field_name("arguments")?;
        let arg0 = args.named_child(0)?;
        self.string_literal_value(arg0)
    }

    fn require_specifier(&self, node: Node<'t>) -> Option<String> {
        if node.kind() != "call_expression" {
            return None;
        }
        let func = node.child_by_field_name("function")?;
        if self.text(func).trim() != "require" {
            return None;
        }
        let args = node.child_by_field_name("arguments")?;
        let arg0 = args.named_child(0)?;
        self.string_literal_value(arg0)
    }

    /// Resolve a JS expression that evaluates to a module promise (`import('./m')`, saved
    /// promise identifier `p`, or saved loader call `load()`).
    fn resolve_js_module_promise(&self, node: Node<'t>) -> Option<String> {
        let u = unwrap_expr(node);
        if let Some(spec) = self.dynamic_import_specifier(u) {
            return Some(spec);
        }
        if u.kind() == "identifier" {
            return self.js_dyn_promises.get(self.text(u).trim()).cloned();
        }
        if u.kind() == "call_expression"
            && let Some(func) = u.child_by_field_name("function")
            && func.kind() == "identifier"
        {
            return self.js_dyn_loaders.get(self.text(func).trim()).cloned();
        }
        None
    }

    fn walk_all(&mut self) {
        let mut stack = vec![self.root];
        while let Some(node) = stack.pop() {
            let kind = node.kind();
            if kind == "comment" || kind == "line_comment" || kind == "block_comment" {
                continue;
            }

            if self.is_js_like() {
                self.visit_js_node(node);
            } else if self.language == "python" {
                self.visit_python_node(node);
            } else if self.language == "rust" {
                self.visit_rust_node(node);
            } else if self.language == "go" {
                self.visit_go_node(node);
            } else if matches!(self.language, "java" | "kotlin" | "csharp") {
                self.visit_jvm_dotnet_node(node);
            } else if self.language == "ruby" {
                self.visit_ruby_node(node);
            }

            // Universal CST env-var reads, generic calls (non-JS/Py/Go/Ruby handled too),
            // and string-literal-only SQL / URL / route / error extraction.
            self.visit_universal_env_and_strings(node);

            // Single-pass return-path dominating-predicate validation summary for functions.
            if is_validator_function_kind(kind) {
                self.collect_validator_summary(node);
            }

            let mut cursor = node.walk();
            let children: Vec<Node<'t>> = node.named_children(&mut cursor).collect();
            for c in children.into_iter().rev() {
                stack.push(c);
            }
        }
    }

    // ------------------------------------------------------------------------
    // JS / TS / JSX / TSX
    // ------------------------------------------------------------------------

    fn visit_js_node(&mut self, node: Node<'t>) {
        match node.kind() {
            "import_statement" => self.extract_js_import_statement(node),
            "export_statement" => self.extract_js_export_statement(node),
            "assignment_expression" | "augmented_assignment_expression" => {
                self.extract_js_cjs_assignment(node);
                self.extract_js_assign_dynamic_import(node);
            }
            "variable_declarator" => self.extract_js_var_dynamic_import(node),
            "call_expression" => {
                self.extract_js_dynamic_call_or_then(node);
                self.extract_generic_call(node);
            }
            "jsx_opening_element" | "jsx_self_closing_element" => {
                self.extract_jsx_tag(node);
            }
            "decorator" => self.extract_ts_decorator(node),
            "member_expression" => {
                // `(await import('./m')).fn` or `(await p).fn`
                if let (Some(obj), Some(prop)) = (
                    node.child_by_field_name("object"),
                    node.child_by_field_name("property"),
                ) {
                    let inner = unwrap_expr(obj);
                    if inner.kind() == "await_expression"
                        && let Some(awaited) = inner.named_child(0)
                        && let Some(spec) = self.resolve_js_module_promise(awaited)
                    {
                        let prop_name = self.text(prop).trim().to_owned();
                        let line = self.line(node);
                        self.push_import(spec.clone(), vec![prop_name.clone()], None, false, line);
                        let call_span = self.pos.span(node);
                        let call_win = Some(((call_span.0, call_span.2), call_span));
                        self.push_binding(
                            prop_name.clone(),
                            spec.clone(),
                            Some(prop_name),
                            call_win,
                        );
                        self.push_binding(
                            format!("__import({spec})"),
                            spec,
                            Some("*".to_owned()),
                            call_win,
                        );
                    }
                }
            }
            _ => {}
        }
    }

    fn extract_js_import_statement(&mut self, node: Node<'t>) {
        let Some(src_node) = node.child_by_field_name("source") else {
            return;
        };
        let Some(module_path) = self.string_literal_value(src_node) else {
            return;
        };
        let line = self.line(node);
        let mut imported_names = Vec::new();
        let mut alias: Option<String> = None;
        let mut is_default = false;

        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if child.kind() != "import_clause" {
                continue;
            }
            let mut ic = child.walk();
            for clause_part in child.named_children(&mut ic) {
                match clause_part.kind() {
                    "identifier" => {
                        let local = self.text(clause_part).trim().to_owned();
                        is_default = true;
                        alias = Some(local.clone());
                        self.push_binding(local, module_path.clone(), None, None);
                    }
                    "namespace_import" => {
                        if let Some(id) = find_first_ident(clause_part) {
                            let local = self.text(id).trim().to_owned();
                            alias = Some(local.clone());
                            self.push_binding(
                                local,
                                module_path.clone(),
                                Some("*".to_owned()),
                                None,
                            );
                        }
                    }
                    "named_imports" => {
                        let mut nc = clause_part.walk();
                        for spec in clause_part.named_children(&mut nc) {
                            if spec.kind() != "import_specifier" {
                                continue;
                            }
                            let Some(orig_n) = spec.child_by_field_name("name") else {
                                continue;
                            };
                            let orig = unquote_ident(self.text(orig_n));
                            let local = spec
                                .child_by_field_name("alias")
                                .map(|a| unquote_ident(self.text(a)))
                                .unwrap_or_else(|| orig.clone());
                            if !orig.is_empty() {
                                imported_names.push(orig.clone());
                                self.push_binding(
                                    local,
                                    module_path.clone(),
                                    Some(orig),
                                    None,
                                );
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        self.push_import(module_path, imported_names, alias, is_default, line);
    }

    fn extract_js_export_statement(&mut self, node: Node<'t>) {
        let line = self.line(node);
        let source_mod = node
            .child_by_field_name("source")
            .and_then(|s| self.string_literal_value(s));

        // Detect `export default ...`
        let is_default_export = {
            let mut has_def = false;
            let mut c = node.walk();
            for ch in node.children(&mut c) {
                if !ch.is_named() && self.text(ch).trim() == "default" {
                    has_def = true;
                    break;
                }
            }
            has_def
        };
        if is_default_export && source_mod.is_none() {
            if let Some(decl) = node
                .child_by_field_name("declaration")
                .or_else(|| node.child_by_field_name("value"))
            {
                let u = unwrap_expr(decl);
                let name = if u.kind() == "identifier" {
                    Some(self.text(u).trim().to_owned())
                } else {
                    u.child_by_field_name("name")
                        .map(|n| self.text(n).trim().to_owned())
                };
                if let Some(n) = name
                    && !n.is_empty()
                    && self.out.default_export.is_none()
                {
                    self.out.default_export = Some(n);
                }
            }
            return;
        }

        // Check `export * from './m'` or `export * as ns from './m'`
        if let Some(ref mod_path) = source_mod {
            let mut has_star = false;
            let mut ns_alias: Option<String> = None;
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if !child.is_named() && self.text(child).trim() == "*" {
                    has_star = true;
                } else if child.kind() == "namespace_export" {
                    has_star = true;
                    if let Some(id) = find_first_ident(child) {
                        ns_alias = Some(self.text(id).trim().to_owned());
                    }
                }
            }
            if has_star {
                if let Some(ns) = ns_alias {
                    self.out.reexports.push(ReexportFact {
                        module: Some(mod_path.clone()),
                        imported: "*".to_owned(),
                        exported: ns.clone(),
                        line,
                    });
                    self.push_import(mod_path.clone(), vec!["*".to_owned()], Some(ns), false, line);
                } else {
                    self.out.reexports.push(ReexportFact {
                        module: Some(mod_path.clone()),
                        imported: "*".to_owned(),
                        exported: "*".to_owned(),
                        line,
                    });
                    self.push_import(mod_path.clone(), vec!["*".to_owned()], None, false, line);
                }
                return;
            }
        }

        // `export { a, b as c } [from './m']`
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if child.kind() != "export_clause" {
                continue;
            }
            let mut names = Vec::new();
            let mut ec = child.walk();
            for spec in child.named_children(&mut ec) {
                if spec.kind() != "export_specifier" {
                    continue;
                }
                let Some(orig_n) = spec.child_by_field_name("name") else {
                    continue;
                };
                let orig = unquote_ident(self.text(orig_n));
                let exported = spec
                    .child_by_field_name("alias")
                    .map(|a| unquote_ident(self.text(a)))
                    .unwrap_or_else(|| orig.clone());
                if orig.is_empty() || exported.is_empty() {
                    continue;
                }
                if exported == "default" && source_mod.is_none() && self.out.default_export.is_none()
                {
                    self.out.default_export = Some(orig.clone());
                }
                names.push(orig.clone());
                self.out.reexports.push(ReexportFact {
                    module: source_mod.clone(),
                    imported: orig,
                    exported,
                    line,
                });
            }
            if let Some(ref mod_path) = source_mod {
                self.push_import(mod_path.clone(), names, None, false, line);
            }
        }
    }

    fn extract_js_cjs_assignment(&mut self, node: Node<'t>) {
        let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) else {
            return;
        };
        let lhs = self.text(left).trim();
        let rhs = unwrap_expr(right);
        let line = self.line(node);

        if lhs == "module.exports" {
            match rhs.kind() {
                "identifier" => {
                    let name = self.text(rhs).trim().to_owned();
                    if !name.is_empty() && self.out.default_export.is_none() {
                        self.out.default_export = Some(name);
                    }
                }
                "function_expression" | "class" => {
                    if let Some(n) = rhs.child_by_field_name("name") {
                        let name = self.text(n).trim().to_owned();
                        if !name.is_empty() && self.out.default_export.is_none() {
                            self.out.default_export = Some(name);
                        }
                    }
                }
                "object" => {
                    let mut c = rhs.walk();
                    for prop in rhs.named_children(&mut c) {
                        match prop.kind() {
                            "shorthand_property_identifier" => {
                                let nm = self.text(prop).trim().to_owned();
                                if !nm.is_empty() {
                                    self.out.reexports.push(ReexportFact {
                                        module: None,
                                        imported: nm.clone(),
                                        exported: nm,
                                        line,
                                    });
                                }
                            }
                            "pair" => {
                                if let (Some(k), Some(v)) = (
                                    prop.child_by_field_name("key"),
                                    prop.child_by_field_name("value"),
                                ) {
                                    let exp = unquote_ident(self.text(k));
                                    let vu = unwrap_expr(v);
                                    let imp = if vu.kind() == "identifier" {
                                        Some(self.text(vu).trim().to_owned())
                                    } else {
                                        vu.child_by_field_name("name")
                                            .map(|n| self.text(n).trim().to_owned())
                                    };
                                    if !exp.is_empty()
                                        && let Some(imp) = imp
                                        && !imp.is_empty()
                                    {
                                        self.out.reexports.push(ReexportFact {
                                            module: None,
                                            imported: imp,
                                            exported: exp,
                                            line,
                                        });
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        } else if let Some(prop_name) = lhs
            .strip_prefix("module.exports.")
            .or_else(|| lhs.strip_prefix("exports."))
            && !prop_name.contains('.')
            && is_plain_ident(prop_name)
        {
            let imp = if rhs.kind() == "identifier" {
                Some(self.text(rhs).trim().to_owned())
            } else {
                rhs.child_by_field_name("name")
                    .map(|n| self.text(n).trim().to_owned())
            };
            if let Some(imp) = imp
                && !imp.is_empty()
            {
                self.out.reexports.push(ReexportFact {
                    module: None,
                    imported: imp,
                    exported: prop_name.to_owned(),
                    line,
                });
            }
        }
    }

    fn extract_js_assign_dynamic_import(&mut self, node: Node<'t>) {
        let (Some(lhs), Some(val)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) else {
            return;
        };
        let line = self.line(node);
        let scope_win = self
            .scopes
            .non_module_scope_window(self.pos.byte_range(node).start);
        let rhs = unwrap_expr(val);
        if let Some(spec) = self.require_specifier(rhs) {
            self.bind_js_pattern_to_module(lhs, &spec, line, scope_win, false);
        } else if rhs.kind() == "await_expression"
            && let Some(inner) = rhs.named_child(0)
        {
            let inner = unwrap_expr(inner);
            if let Some(spec) = self.resolve_js_module_promise(inner) {
                self.bind_js_pattern_to_module(lhs, &spec, line, scope_win, true);
            } else if let Some(specs) = self.promise_all_module_specs(inner)
                && lhs.kind() == "array_pattern"
            {
                self.bind_js_array_pattern_to_modules(lhs, &specs, line, scope_win);
            }
        }
    }

    fn extract_js_var_dynamic_import(&mut self, node: Node<'t>) {
        let (Some(lhs), Some(val)) = (
            node.child_by_field_name("name"),
            node.child_by_field_name("value"),
        ) else {
            return;
        };
        let line = self.line(node);
        let scope_win = self
            .scopes
            .non_module_scope_window(self.pos.byte_range(node).start);
        let rhs = unwrap_expr(val);

        // 1. `const x = require('./m')` or `const { a, b: c } = require('./m')`
        if let Some(spec) = self.require_specifier(rhs) {
            self.bind_js_pattern_to_module(lhs, &spec, line, scope_win, false);
            return;
        }
        // `const x = require('./m').foo`
        if rhs.kind() == "member_expression"
            && let (Some(obj), Some(prop)) = (
                rhs.child_by_field_name("object"),
                rhs.child_by_field_name("property"),
            )
            && let Some(spec) = self.require_specifier(unwrap_expr(obj))
            && lhs.kind() == "identifier"
        {
            let local = self.text(lhs).trim().to_owned();
            let orig = self.text(prop).trim().to_owned();
            self.push_import(spec.clone(), vec![orig.clone()], None, false, line);
            self.push_binding(local, spec, Some(orig), scope_win);
            return;
        }

        // 2. `const m = await import('./m')` / `const { a } = await p` / `const [a, b] = await Promise.all([...])`
        if rhs.kind() == "await_expression"
            && let Some(inner) = rhs.named_child(0)
        {
            let inner = unwrap_expr(inner);
            if let Some(spec) = self.resolve_js_module_promise(inner) {
                self.bind_js_pattern_to_module(lhs, &spec, line, scope_win, true);
                return;
            }
            if let Some(specs) = self.promise_all_module_specs(inner)
                && lhs.kind() == "array_pattern"
            {
                self.bind_js_array_pattern_to_modules(lhs, &specs, line, scope_win);
                return;
            }
        }

        // 3. `const fn = (await import('./m')).fn`
        if rhs.kind() == "member_expression"
            && let (Some(obj), Some(prop)) = (
                rhs.child_by_field_name("object"),
                rhs.child_by_field_name("property"),
            )
        {
            let inner = unwrap_expr(obj);
            if inner.kind() == "await_expression"
                && let Some(awaited) = inner.named_child(0)
                && let Some(spec) = self.resolve_js_module_promise(awaited)
                && lhs.kind() == "identifier"
            {
                let local = self.text(lhs).trim().to_owned();
                let orig = self.text(prop).trim().to_owned();
                self.push_import(spec.clone(), vec![orig.clone()], None, false, line);
                self.push_binding(local, spec, Some(orig), scope_win);
            }
        }
    }

    fn extract_js_dynamic_call_or_then(&mut self, node: Node<'t>) {
        let line = self.line(node);
        // Bare `import('./m')` or `require('./m')` -> always record ImportFact so file-level
        // import edges and framework dependency gating activate cleanly (e.g. `require('express')()`).
        if let Some(spec) = self.dynamic_import_specifier(node) {
            self.push_import(spec, Vec::new(), None, false, line);
            return;
        }
        if let Some(spec) = self.require_specifier(node) {
            self.push_import(spec, Vec::new(), None, false, line);
            return;
        }
        // `React.lazy(() => import('./Comp'))` or `defineAsyncComponent(() => import('./Comp'))`
        if let (Some(func), Some(args)) = (
            node.child_by_field_name("function"),
            node.child_by_field_name("arguments"),
        ) {
            let ftxt = self.text(func).trim();
            if (ftxt == "lazy" || ftxt.ends_with(".lazy") || ftxt == "defineAsyncComponent")
                && let Some(cb) = args.named_child(0)
                && matches!(cb.kind(), "arrow_function" | "function_expression")
                && let Some(body) = cb.child_by_field_name("body")
                && let Some(spec) = self.body_returned_dynamic_import(body)
            {
                self.push_import(spec.clone(), Vec::new(), None, true, line);
                if let Some(parent) = node.parent()
                    && parent.kind() == "variable_declarator"
                    && let Some(lhs) = parent.child_by_field_name("name")
                    && lhs.kind() == "identifier"
                {
                    let local = self.text(lhs).trim().to_owned();
                    let win = self
                        .scopes
                        .non_module_scope_window(self.pos.byte_range(parent).start);
                    self.push_binding(local, spec, None, win);
                }
                return;
            }

            // `.then(cb)` on dynamic import / saved promise / loader() / Promise.all([...])
            if func.kind() == "member_expression"
                && let (Some(obj), Some(prop)) = (
                    func.child_by_field_name("object"),
                    func.child_by_field_name("property"),
                )
                && self.text(prop).trim() == "then"
                && let Some(cb) = args.named_child(0)
                && matches!(cb.kind(), "arrow_function" | "function_expression")
            {
                let cb_span = self.pos.span(cb);
                let cb_win = Some(((cb_span.0, cb_span.2), cb_span));
                let first_param = cb
                    .child_by_field_name("parameter")
                    .or_else(|| cb.child_by_field_name("parameters").and_then(|p| p.named_child(0)));
                let Some(param) = first_param else { return };
                let param = unwrap_param_pattern(param);
                if let Some(spec) = self.resolve_js_module_promise(obj) {
                    self.bind_js_pattern_to_module(param, &spec, line, cb_win, true);
                } else if let Some(specs) = self.promise_all_module_specs(unwrap_expr(obj))
                    && param.kind() == "array_pattern"
                {
                    self.bind_js_array_pattern_to_modules(param, &specs, line, cb_win);
                }
            }
        }
    }

    fn promise_all_module_specs(&self, node: Node<'t>) -> Option<Vec<Option<String>>> {
        if node.kind() != "call_expression" {
            return None;
        }
        let func = node.child_by_field_name("function")?;
        let ftxt = self.text(func).trim();
        if ftxt != "Promise.all" && ftxt != "Promise.allSettled" {
            return None;
        }
        let args = node.child_by_field_name("arguments")?;
        let arr = args.named_child(0)?;
        if arr.kind() != "array" {
            return None;
        }
        let mut specs = Vec::new();
        let mut any = false;
        let mut c = arr.walk();
        for elem in arr.named_children(&mut c) {
            let s = self.resolve_js_module_promise(elem);
            if s.is_some() {
                any = true;
            }
            specs.push(s);
        }
        any.then_some(specs)
    }

    fn bind_js_array_pattern_to_modules(
        &mut self,
        arr_pat: Node<'t>,
        specs: &[Option<String>],
        line: u32,
        scope_win: Option<ScopeWindowTuple>,
    ) {
        let mut c = arr_pat.walk();
        for (idx, elem) in arr_pat.named_children(&mut c).enumerate() {
            if let Some(Some(spec)) = specs.get(idx) {
                self.bind_js_pattern_to_module(elem, spec, line, scope_win, true);
            }
        }
    }

    fn bind_js_pattern_to_module(
        &mut self,
        pat: Node<'t>,
        spec: &str,
        line: u32,
        scope_win: Option<ScopeWindowTuple>,
        is_namespace_ident: bool,
    ) {
        match pat.kind() {
            "identifier" => {
                let local = self.text(pat).trim().to_owned();
                if is_namespace_ident {
                    self.push_import(spec.to_owned(), Vec::new(), Some(local.clone()), false, line);
                    self.push_binding(local, spec.to_owned(), Some("*".to_owned()), scope_win);
                } else {
                    self.push_import(spec.to_owned(), Vec::new(), Some(local.clone()), true, line);
                    self.push_binding(local, spec.to_owned(), None, scope_win);
                }
            }
            "object_pattern" => {
                let mut names = Vec::new();
                let mut c = pat.walk();
                for prop in pat.named_children(&mut c) {
                    match prop.kind() {
                        "shorthand_property_identifier_pattern" => {
                            let nm = self.text(prop).trim().to_owned();
                            if !nm.is_empty() {
                                names.push(nm.clone());
                                self.push_binding(nm.clone(), spec.to_owned(), Some(nm), scope_win);
                            }
                        }
                        "pair_pattern" => {
                            if let (Some(k), Some(v)) = (
                                prop.child_by_field_name("key"),
                                prop.child_by_field_name("value"),
                            ) {
                                let orig = unquote_ident(self.text(k));
                                let local_node = unwrap_param_pattern(v);
                                if local_node.kind() == "identifier" && !orig.is_empty() {
                                    let local = self.text(local_node).trim().to_owned();
                                    names.push(orig.clone());
                                    self.push_binding(local, spec.to_owned(), Some(orig), scope_win);
                                }
                            }
                        }
                        "assignment_pattern" => {
                            if let Some(left) = prop.child_by_field_name("left")
                                && left.kind() == "shorthand_property_identifier_pattern"
                            {
                                let nm = self.text(left).trim().to_owned();
                                if !nm.is_empty() {
                                    names.push(nm.clone());
                                    self.push_binding(nm.clone(), spec.to_owned(), Some(nm), scope_win);
                                }
                            }
                        }
                        _ => {}
                    }
                }
                self.push_import(spec.to_owned(), names, None, false, line);
            }
            _ => {
                self.push_import(spec.to_owned(), Vec::new(), None, false, line);
            }
        }
    }

    fn extract_jsx_tag(&mut self, node: Node<'t>) {
        let Some(name_n) = node.child_by_field_name("name") else {
            return;
        };
        let tag_name = self.text(name_n).trim().to_owned();
        if tag_name.is_empty() {
            return;
        }
        let mut attrs = Vec::new();
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if child.kind() != "jsx_attribute" {
                continue;
            }
            let Some(attr_name_n) = child.named_child(0) else {
                continue;
            };
            let key = self.text(attr_name_n).trim().to_owned();
            let val = match child.named_child(1) {
                Some(v) if v.kind() == "string" => {
                    self.string_literal_value(v).unwrap_or_default()
                }
                Some(v) if v.kind() == "jsx_expression" => v
                    .named_child(0)
                    .map(|inner| {
                        self.string_literal_value(inner)
                            .unwrap_or_else(|| self.text(inner).trim().to_owned())
                    })
                    .unwrap_or_default(),
                Some(v) => self.text(v).trim().to_owned(),
                None => "true".to_owned(),
            };
            if !key.is_empty() {
                attrs.push((key, val));
            }
        }
        if !attrs.is_empty() {
            let line = self.line(node);
            let enc = self.enclosing_symbol(node);
            self.out.tags.push(JsxOrTemplateTagFact {
                tag_name,
                attrs,
                enclosing_symbol: enc,
                line,
            });
        }
    }

    fn extract_ts_decorator(&mut self, node: Node<'t>) {
        let Some(expr) = node.named_child(0) else {
            return;
        };
        let line = self.line(node);
        let (name, args, named_args) = self.parse_decorator_expr(expr);
        let target = self.next_sibling_decl_name(node);
        let enc = self.enclosing_symbol(node);
        self.push_attr(name, args, named_args, target, enc, line);
    }

    // ------------------------------------------------------------------------
    // Python
    // ------------------------------------------------------------------------

    fn visit_python_node(&mut self, node: Node<'t>) {
        match node.kind() {
            "import_statement" => self.extract_py_import_statement(node),
            "import_from_statement" => self.extract_py_import_from_statement(node),
            "decorated_definition" => self.extract_py_decorated_definition(node),
            "call" => self.extract_generic_call(node),
            _ => {}
        }
    }

    fn extract_py_import_statement(&mut self, node: Node<'t>) {
        let line = self.line(node);
        let scope_win = self
            .scopes
            .enclosing_function_window(self.pos.byte_range(node).start);
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            match child.kind() {
                "dotted_name" => {
                    let mod_path = self.text(child).trim().to_owned();
                    let head = mod_path.split('.').next().unwrap_or(&mod_path).to_owned();
                    self.push_import(mod_path.clone(), Vec::new(), None, scope_win.is_none(), line);
                    self.push_binding(head, mod_path.clone(), None, scope_win);
                    if mod_path.contains('.') {
                        self.push_binding(mod_path.clone(), mod_path, None, scope_win);
                    }
                }
                "aliased_import" => {
                    if let (Some(name_n), Some(alias_n)) = (
                        child.child_by_field_name("name"),
                        child.child_by_field_name("alias"),
                    ) {
                        let mod_path = self.text(name_n).trim().to_owned();
                        let alias = self.text(alias_n).trim().to_owned();
                        self.push_import(
                            mod_path.clone(),
                            Vec::new(),
                            scope_win.is_none().then(|| alias.clone()),
                            scope_win.is_none(),
                            line,
                        );
                        self.push_binding(alias, mod_path, None, scope_win);
                    }
                }
                _ => {}
            }
        }
    }

    fn extract_py_import_from_statement(&mut self, node: Node<'t>) {
        let line = self.line(node);
        let Some(mod_node) = node.child_by_field_name("module_name") else {
            return;
        };
        let module_path = self.text(mod_node).trim().to_owned();
        if module_path.is_empty() {
            return;
        }
        let scope_win = self
            .scopes
            .enclosing_function_window(self.pos.byte_range(node).start);
        let mut imported_names = Vec::new();
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if child.id() == mod_node.id() {
                continue;
            }
            match child.kind() {
                "wildcard_import" => {
                    imported_names.push("*".to_owned());
                    self.push_binding(
                        "*".to_owned(),
                        module_path.clone(),
                        Some("*".to_owned()),
                        scope_win,
                    );
                }
                "dotted_name" => {
                    let orig = self.text(child).trim().to_owned();
                    if !orig.is_empty() {
                        imported_names.push(orig.clone());
                        self.push_binding(orig.clone(), module_path.clone(), Some(orig), scope_win);
                    }
                }
                "aliased_import" => {
                    if let (Some(name_n), Some(alias_n)) = (
                        child.child_by_field_name("name"),
                        child.child_by_field_name("alias"),
                    ) {
                        let orig = self.text(name_n).trim().to_owned();
                        let local = self.text(alias_n).trim().to_owned();
                        if !orig.is_empty() && !local.is_empty() {
                            imported_names.push(orig.clone());
                            self.push_binding(local, module_path.clone(), Some(orig), scope_win);
                        }
                    }
                }
                _ => {}
            }
        }
        let top_imported = if scope_win.is_some() {
            Vec::new()
        } else {
            imported_names
        };
        self.push_import(module_path, top_imported, None, false, line);
    }

    fn extract_py_decorated_definition(&mut self, node: Node<'t>) {
        let def = node.child_by_field_name("definition");
        let target_symbol = def
            .and_then(|d| d.child_by_field_name("name"))
            .map(|n| self.text(n).trim().to_owned());
        let enc = self.enclosing_symbol(node);

        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if child.kind() != "decorator" {
                continue;
            }
            let Some(expr) = child.named_child(0) else {
                continue;
            };
            let line = self.line(child);
            let (name, args, named_args) = self.parse_decorator_expr(expr);
            // If a class has `@pytest.mark.usefixtures('fx')`, record it on the class target too.
            self.push_attr(name, args, named_args, target_symbol.clone(), enc.clone(), line);
        }
    }

    fn extract_python_module_all(&mut self) {
        let mut list_vars: HashMap<String, Vec<String>> = HashMap::new();
        let mut items: Option<Vec<String>> = None;
        self.eval_py_all_block(self.root, &mut list_vars, &mut items, 0);
        if let Some(mut v) = items {
            let mut deduped = Vec::new();
            let mut seen = HashSet::new();
            for s in v.drain(..) {
                if seen.insert(s.clone()) {
                    deduped.push(s);
                }
            }
            self.out.py_all = Some(deduped);
        }
    }

    fn eval_py_all_block(
        &self,
        block: Node<'t>,
        list_vars: &mut HashMap<String, Vec<String>>,
        items: &mut Option<Vec<String>>,
        depth: usize,
    ) {
        if depth > 6 {
            return;
        }
        let mut cursor = block.walk();
        for stmt in block.named_children(&mut cursor) {
            match stmt.kind() {
                "expression_statement" => {
                    let Some(inner) = stmt.named_child(0) else {
                        continue;
                    };
                    match inner.kind() {
                        "assignment" => {
                            let (Some(left), Some(right)) = (
                                inner.child_by_field_name("left"),
                                inner.child_by_field_name("right"),
                            ) else {
                                continue;
                            };
                            let ltxt = self.text(left).trim();
                            if ltxt == "__all__" {
                                *items = Some(self.eval_py_str_list_node(right, list_vars));
                            } else if left.kind() == "subscript"
                                && left
                                    .child_by_field_name("value")
                                    .is_some_and(|v| self.text(v).trim() == "__all__")
                            {
                                let vals = self.eval_py_str_list_node(right, list_vars);
                                let target = items.get_or_insert_with(Vec::new);
                                target.extend(vals);
                            } else if left.kind() == "identifier" {
                                let vals = self.eval_py_str_list_node(right, list_vars);
                                if !vals.is_empty() {
                                    list_vars.insert(ltxt.to_owned(), vals);
                                }
                            }
                        }
                        "augmented_assignment" => {
                            if let (Some(left), Some(right)) = (
                                inner.child_by_field_name("left"),
                                inner.child_by_field_name("right"),
                            ) {
                                let ltxt = self.text(left).trim();
                                let vals = self.eval_py_str_list_node(right, list_vars);
                                if ltxt == "__all__" {
                                    items.get_or_insert_with(Vec::new).extend(vals);
                                } else if left.kind() == "identifier" && !vals.is_empty() {
                                    list_vars.entry(ltxt.to_owned()).or_default().extend(vals);
                                }
                            }
                        }
                        "call" => {
                            if let (Some(func), Some(args)) = (
                                inner.child_by_field_name("function"),
                                inner.child_by_field_name("arguments"),
                            ) && func.kind() == "attribute"
                                && let (Some(obj), Some(attr)) = (
                                    func.child_by_field_name("object"),
                                    func.child_by_field_name("attribute"),
                                )
                                && self.text(obj).trim() == "__all__"
                            {
                                match self.text(attr).trim() {
                                    "append" => {
                                        if let Some(a0) = args.named_child(0)
                                            && let Some(s) = self.string_literal_value(a0)
                                        {
                                            items.get_or_insert_with(Vec::new).push(s);
                                        }
                                    }
                                    "extend" => {
                                        if let Some(a0) = args.named_child(0) {
                                            let vals = self.eval_py_str_list_node(a0, list_vars);
                                            items.get_or_insert_with(Vec::new).extend(vals);
                                        }
                                    }
                                    "insert" => {
                                        if let Some(a1) = args.named_child(1)
                                            && let Some(s) = self.string_literal_value(a1)
                                        {
                                            items.get_or_insert_with(Vec::new).push(s);
                                        }
                                    }
                                    "remove" if depth == 0 => {
                                        if let Some(a0) = args.named_child(0)
                                            && let Some(s) = self.string_literal_value(a0)
                                            && let Some(list) = items.as_mut()
                                        {
                                            list.retain(|x| x != &s);
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        _ => {}
                    }
                }
                "if_statement" | "elif_clause" | "else_clause" | "try_statement"
                | "except_clause" | "finally_clause" => {
                    let mut sc = stmt.walk();
                    for ch in stmt.named_children(&mut sc) {
                        if matches!(
                            ch.kind(),
                            "block" | "elif_clause" | "else_clause" | "except_clause" | "finally_clause"
                        ) {
                            self.eval_py_all_block(ch, list_vars, items, depth + 1);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn eval_py_str_list_node(
        &self,
        node: Node<'t>,
        list_vars: &HashMap<String, Vec<String>>,
    ) -> Vec<String> {
        let u = unwrap_expr(node);
        match u.kind() {
            "list" | "tuple" | "set" => {
                let mut out = Vec::new();
                let mut c = u.walk();
                for elem in u.named_children(&mut c) {
                    if let Some(s) = self.string_literal_value(elem) {
                        out.push(s);
                    } else if elem.kind() == "list_splat"
                        && let Some(inner) = elem.named_child(0)
                    {
                        out.extend(self.eval_py_str_list_node(inner, list_vars));
                    } else if elem.kind() == "identifier"
                        && let Some(s) = self.string_consts.get(self.text(elem).trim())
                    {
                        out.push(s.clone());
                    }
                }
                out
            }
            "binary_operator" => {
                let mut out = Vec::new();
                if let Some(l) = u.child_by_field_name("left") {
                    out.extend(self.eval_py_str_list_node(l, list_vars));
                }
                if let Some(r) = u.child_by_field_name("right") {
                    out.extend(self.eval_py_str_list_node(r, list_vars));
                }
                out
            }
            "identifier" => list_vars
                .get(self.text(u).trim())
                .cloned()
                .unwrap_or_default(),
            "call" => {
                // `list(_x)` or `tuple(_x)`
                if let (Some(f), Some(args)) = (
                    u.child_by_field_name("function"),
                    u.child_by_field_name("arguments"),
                ) && matches!(self.text(f).trim(), "list" | "tuple")
                    && let Some(a0) = args.named_child(0)
                {
                    return self.eval_py_str_list_node(a0, list_vars);
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn extract_python_top_aliases(&mut self) {
        let mut cursor = self.root.walk();
        for stmt in self.root.named_children(&mut cursor) {
            if stmt.kind() != "expression_statement" {
                continue;
            }
            let Some(assign) = stmt.named_child(0) else {
                continue;
            };
            if assign.kind() != "assignment" {
                continue;
            }
            let (Some(left), Some(right)) = (
                assign.child_by_field_name("left"),
                assign.child_by_field_name("right"),
            ) else {
                continue;
            };
            if left.kind() == "identifier" && right.kind() == "identifier" {
                let lhs = self.text(left).trim();
                let rhs = self.text(right).trim();
                if lhs != rhs
                    && lhs != "__all__"
                    && lhs != "pytestmark"
                    && !matches!(rhs, "None" | "True" | "False")
                {
                    self.out.reexports.push(ReexportFact {
                        module: None,
                        imported: rhs.to_owned(),
                        exported: lhs.to_owned(),
                        line: self.line(assign),
                    });
                }
            }
        }
    }

    fn extract_python_pytestmark(&mut self) {
        self.scan_python_pytestmark_block(self.root, None);
    }

    fn scan_python_pytestmark_block(&mut self, container: Node<'t>, class_target: Option<&str>) {
        let mut cursor = container.walk();
        for stmt in container.named_children(&mut cursor) {
            if stmt.kind() == "class_definition"
                && let (Some(name_n), Some(body)) = (
                    stmt.child_by_field_name("name"),
                    stmt.child_by_field_name("body"),
                )
            {
                let cname = self.text(name_n).trim().to_owned();
                self.scan_python_pytestmark_block(body, Some(&cname));
                continue;
            }
            if stmt.kind() != "expression_statement" {
                continue;
            }
            let Some(assign) = stmt.named_child(0) else {
                continue;
            };
            if assign.kind() != "assignment" {
                continue;
            }
            let (Some(left), Some(right)) = (
                assign.child_by_field_name("left"),
                assign.child_by_field_name("right"),
            ) else {
                continue;
            };
            if self.text(left).trim() != "pytestmark" {
                continue;
            }
            let mut stack = vec![right];
            while let Some(n) = stack.pop() {
                if n.kind() == "call"
                    && let (Some(f), Some(args)) = (
                        n.child_by_field_name("function"),
                        n.child_by_field_name("arguments"),
                    )
                    && self.text(f).trim().ends_with("usefixtures")
                {
                    let (pos_args, named_args) = self.extract_call_arg_strings(args);
                    self.push_attr(
                        "pytest.mark.usefixtures".to_owned(),
                        pos_args,
                        named_args,
                        class_target.map(str::to_owned),
                        None,
                        self.line(n),
                    );
                } else {
                    let mut c = n.walk();
                    for ch in n.named_children(&mut c) {
                        stack.push(ch);
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------------------
    // Rust
    // ------------------------------------------------------------------------

    fn visit_rust_node(&mut self, node: Node<'t>) {
        match node.kind() {
            "use_declaration" => {
                if let Some(arg) = node.child_by_field_name("argument") {
                    let line = self.line(node);
                    let raw = self.text(arg).trim().to_owned();
                    self.push_import(raw, Vec::new(), None, false, line);
                    self.walk_rust_use_tree(arg, "", line);
                }
            }
            "attribute_item" | "inner_attribute_item" => {
                if let Some(attr) = node.named_child(0)
                    && attr.kind() == "attribute"
                {
                    let line = self.line(node);
                    let name = attr
                        .named_child(0)
                        .map(|n| self.text(n).trim().to_owned())
                        .unwrap_or_default();
                    let (args, named_args) = attr
                        .child_by_field_name("arguments")
                        .map(|a| self.parse_token_tree_attr_args(a))
                        .unwrap_or_default();
                    let target = self.next_sibling_decl_name(node);
                    let enc = self.enclosing_symbol(node);
                    self.push_attr(name, args, named_args, target, enc, line);
                }
            }
            "call_expression" => self.extract_generic_call(node),
            _ => {}
        }
    }

    fn walk_rust_use_tree(&mut self, node: Node<'t>, prefix: &str, _line: u32) {
        match node.kind() {
            "identifier" => {
                let nm = self.text(node).trim();
                if nm == "self" {
                    if let Some(tail) = prefix.rsplit("::").next().filter(|s| !s.is_empty()) {
                        self.push_binding(tail.to_owned(), prefix.to_owned(), None, None);
                    }
                } else if !prefix.is_empty() {
                    self.push_binding(nm.to_owned(), prefix.to_owned(), Some(nm.to_owned()), None);
                }
            }
            "scoped_identifier" => {
                let full = self.text(node).trim();
                let joined = if prefix.is_empty() {
                    full.to_owned()
                } else {
                    format!("{prefix}::{full}")
                };
                if let Some((mod_path, orig)) = joined.rsplit_once("::") {
                    self.push_binding(
                        orig.to_owned(),
                        mod_path.to_owned(),
                        Some(orig.to_owned()),
                        None,
                    );
                }
            }
            "use_as_clause" => {
                if let (Some(path_n), Some(alias_n)) = (
                    node.child_by_field_name("path"),
                    node.child_by_field_name("alias"),
                ) {
                    let alias = self.text(alias_n).trim().to_owned();
                    let ptxt = self.text(path_n).trim();
                    let joined = if prefix.is_empty() {
                        ptxt.to_owned()
                    } else if ptxt == "self" {
                        prefix.to_owned()
                    } else {
                        format!("{prefix}::{ptxt}")
                    };
                    if let Some((mod_path, orig)) = joined.rsplit_once("::") {
                        self.push_binding(alias, mod_path.to_owned(), Some(orig.to_owned()), None);
                    } else {
                        self.push_binding(alias, joined, None, None);
                    }
                }
            }
            "scoped_use_list" => {
                let new_prefix = match node.child_by_field_name("path") {
                    Some(p) => {
                        let ptxt = self.text(p).trim();
                        if prefix.is_empty() {
                            ptxt.to_owned()
                        } else {
                            format!("{prefix}::{ptxt}")
                        }
                    }
                    None => prefix.to_owned(),
                };
                if let Some(list) = node.child_by_field_name("list") {
                    self.walk_rust_use_tree(list, &new_prefix, _line);
                }
            }
            "use_list" => {
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    self.walk_rust_use_tree(ch, prefix, _line);
                }
            }
            "use_wildcard" => {
                let target = node
                    .named_child(0)
                    .map(|p| {
                        let pt = self.text(p).trim();
                        if prefix.is_empty() {
                            pt.to_owned()
                        } else {
                            format!("{prefix}::{pt}")
                        }
                    })
                    .unwrap_or_else(|| prefix.to_owned());
                if !target.is_empty() {
                    self.push_binding("*".to_owned(), target, Some("*".to_owned()), None);
                }
            }
            _ => {}
        }
    }

    // ------------------------------------------------------------------------
    // Go
    // ------------------------------------------------------------------------

    fn visit_go_node(&mut self, node: Node<'t>) {
        match node.kind() {
            "import_spec" => {
                if let Some(path_n) = node.child_by_field_name("path")
                    && let Some(mod_path) = self.string_literal_value(path_n)
                {
                    let alias = node
                        .child_by_field_name("name")
                        .map(|n| self.text(n).trim().to_owned());
                    let line = self.line(node);
                    self.push_import(mod_path.clone(), Vec::new(), alias.clone(), true, line);
                    match alias.as_deref() {
                        Some(".") => {
                            self.push_binding("*".to_owned(), mod_path, Some("*".to_owned()), None);
                        }
                        Some("_") => {}
                        Some(a) => {
                            self.push_binding(a.to_owned(), mod_path, None, None);
                        }
                        None => {
                            if let Some(tail) = mod_path.rsplit('/').next() {
                                self.push_binding(tail.to_owned(), mod_path, None, None);
                            }
                        }
                    }
                }
            }
            "call_expression" => self.extract_generic_call(node),
            _ => {}
        }
    }

    // ------------------------------------------------------------------------
    // Java / Kotlin / C#
    // ------------------------------------------------------------------------

    fn visit_jvm_dotnet_node(&mut self, node: Node<'t>) {
        match node.kind() {
            "import_declaration" | "import_header" => {
                let raw = self.text(node).trim();
                let line = self.line(node);
                let body = raw
                    .strip_prefix("import")
                    .unwrap_or(raw)
                    .trim()
                    .trim_end_matches(';')
                    .trim();
                let (is_static, spec) = match body.strip_prefix("static ") {
                    Some(rest) => (true, rest.trim()),
                    None => (false, body),
                };
                if !spec.is_empty() {
                    self.push_import(spec.to_owned(), Vec::new(), None, !is_static, line);
                    if let Some((pkg, tail)) = spec.rsplit_once('.') {
                        if tail == "*" {
                            self.push_binding(
                                "*".to_owned(),
                                pkg.to_owned(),
                                Some("*".to_owned()),
                                None,
                            );
                        } else {
                            self.push_binding(
                                tail.to_owned(),
                                pkg.to_owned(),
                                Some(tail.to_owned()),
                                None,
                            );
                        }
                    }
                }
            }
            "using_directive" => {
                let raw = self.text(node).trim();
                let line = self.line(node);
                let spec = raw
                    .strip_prefix("global ")
                    .unwrap_or(raw)
                    .strip_prefix("using ")
                    .unwrap_or(raw)
                    .trim()
                    .strip_prefix("static ")
                    .unwrap_or(raw.strip_prefix("using ").unwrap_or(raw).trim())
                    .trim_end_matches(';')
                    .trim();
                if !spec.is_empty() {
                    if let Some((alias, target)) = spec.split_once('=') {
                        let a = alias.trim().to_owned();
                        let t = target.trim().to_owned();
                        self.push_import(t.clone(), Vec::new(), Some(a.clone()), false, line);
                        self.push_binding(a, t, None, None);
                    } else {
                        self.push_import(spec.to_owned(), Vec::new(), None, true, line);
                    }
                }
            }
            "annotation" | "marker_annotation" => {
                let line = self.line(node);
                let name = node
                    .child_by_field_name("name")
                    .or_else(|| node.named_child(0))
                    .map(|n| self.text(n).trim().trim_start_matches('@').to_owned())
                    .unwrap_or_default();
                let (args, named_args) = node
                    .child_by_field_name("arguments")
                    .map(|a| self.extract_call_arg_strings(a))
                    .unwrap_or_default();
                let target = self.enclosing_or_next_annotated_decl(node);
                let enc = self.enclosing_symbol(node);
                self.push_attr(name, args, named_args, target, enc, line);
            }
            "attribute" if self.language == "csharp" => {
                let line = self.line(node);
                let name = node
                    .child_by_field_name("name")
                    .or_else(|| node.named_child(0))
                    .map(|n| self.text(n).trim().to_owned())
                    .unwrap_or_default();
                let (args, named_args) = node
                    .named_child(1)
                    .map(|a| self.extract_call_arg_strings(a))
                    .unwrap_or_default();
                let target = self.enclosing_or_next_annotated_decl(node);
                let enc = self.enclosing_symbol(node);
                self.push_attr(name, args, named_args, target, enc, line);
            }
            "method_invocation" | "invocation_expression" | "call_expression" => {
                self.extract_generic_call(node);
            }
            _ => {}
        }
    }

    // ------------------------------------------------------------------------
    // Ruby
    // ------------------------------------------------------------------------

    fn visit_ruby_node(&mut self, node: Node<'t>) {
        if node.kind() == "call" {
            self.extract_generic_call(node);
        }
    }

    // ------------------------------------------------------------------------
    // Generic CallFact extraction
    // ------------------------------------------------------------------------

    fn extract_generic_call(&mut self, node: Node<'t>) {
        let line = self.line(node);
        let (receiver, callee, args_node) = match node.kind() {
            "call_expression" | "call" => {
                let func = node
                    .child_by_field_name("function")
                    .or_else(|| node.child_by_field_name("method"));
                let args = node.child_by_field_name("arguments");
                let Some(f) = func else { return };
                let f = unwrap_expr(f);
                let (recv, name) = if node.kind() == "call" && self.language == "ruby" {
                    let r = node
                        .child_by_field_name("receiver")
                        .map(|n| self.text(n).trim().to_owned());
                    (r, self.text(f).trim().to_owned())
                } else {
                    self.split_callee(f)
                };
                (recv, name, args)
            }
            "method_invocation" => {
                let recv = node
                    .child_by_field_name("object")
                    .map(|n| self.text(n).trim().to_owned());
                let Some(name_n) = node.child_by_field_name("name") else {
                    return;
                };
                let args = node.child_by_field_name("arguments");
                (recv, self.text(name_n).trim().to_owned(), args)
            }
            "invocation_expression" => {
                let Some(f) = node.child_by_field_name("function") else {
                    return;
                };
                let (recv, name) = self.split_callee(unwrap_expr(f));
                let args = node.child_by_field_name("arguments");
                (recv, name, args)
            }
            _ => return,
        };

        if callee.is_empty() || is_control_flow_keyword(&callee) {
            return;
        }
        let lower_callee = callee.to_ascii_lowercase();
        let is_topic_call = matches!(
            lower_callee.as_str(),
            "publish" | "subscribe" | "produce" | "consume" | "enqueue" | "send_to_queue"
        );
        let is_event_call = matches!(lower_callee.as_str(), "emit" | "broadcast");

        let mut args_out = Vec::new();
        let mut literal_mask: u32 = 0;
        if let Some(an) = args_node {
            let mut c = an.walk();
            for (idx, ch) in an.named_children(&mut c).enumerate() {
                let arg_expr = if matches!(ch.kind(), "argument" | "keyword_argument") {
                    ch.child_by_field_name("value")
                        .or_else(|| ch.named_child(0))
                        .unwrap_or(ch)
                } else {
                    ch
                };
                let u = unwrap_expr(arg_expr);
                if let Some(s) = self.string_literal_value(u) {
                    if idx < 32 {
                        literal_mask |= 1u32 << idx;
                    }
                    args_out.push(s);
                } else {
                    let raw = self.text(u).trim().to_owned();
                    if (is_topic_call || is_event_call)
                        && idx < 2
                        && u.kind() == "identifier"
                        && let Some(val) = self.string_consts.get(&raw)
                    {
                        literal_mask |= 1u32 << idx;
                        args_out.push(val.clone());
                    } else if callee == "fetch"
                        && idx == 1
                        && u.kind() == "identifier"
                        && self
                            .scopes
                            .resolve_non_module_binding(
                                self.scopes.scope_at_byte(self.pos.byte_range(u).start),
                                &raw,
                            )
                            .is_none()
                        && let Some(obj_txt) = self.object_consts.get(&raw)
                    {
                        args_out.push(obj_txt.clone());
                    } else {
                        args_out.push(raw);
                    }
                }
            }
        }

        // Emit topic / WebSocket high-signal literals on matching calls.
        let enclosing = self.enclosing_symbol(node);
        let name_at = usize::from(args_out.first().is_some_and(|a| {
            let a = a.trim();
            literal_mask & 1 == 0
                && (a.starts_with("context.")
                    || a.ends_with(".Context()")
                    || a.to_ascii_lowercase().ends_with("ctx"))
        }));
        if let Some(first_arg) = args_out
            .get(name_at)
            .filter(|_| literal_mask & (1 << name_at) != 0)
            .cloned()
        {
            if is_topic_call && !first_arg.is_empty() {
                self.push_literal(LiteralKind::TopicName, first_arg, enclosing.clone(), line);
            } else if is_event_call && !first_arg.is_empty() {
                self.push_literal(
                    LiteralKind::WebSocketEvent,
                    first_arg,
                    enclosing.clone(),
                    line,
                );
            }
        }

        // Emit error-message literal for `Error("...")` / `ValueError("...")` / `fmt.Errorf("...")`
        if matches!(
            callee.as_str(),
            "Error"
                | "TypeError"
                | "ValueError"
                | "RuntimeError"
                | "Exception"
                | "HTTPError"
                | "HTTPException"
                | "Errorf"
                | "New"
                | "panic"
                | "bail"
                | "anyhow"
        ) && let Some(msg) = args_out.first().filter(|_| literal_mask & 1 != 0)
            && (3..=200).contains(&msg.len())
        {
            self.push_literal(LiteralKind::Generic, msg.clone(), enclosing.clone(), line);
        }

        let assigned_to = self.call_assigned_target(node);
        self.out.calls.push((
            CallFact {
                receiver,
                callee,
                args: args_out,
                enclosing_symbol: enclosing,
                assigned_to,
                line,
            },
            literal_mask,
        ));
    }

    fn split_callee(&self, node: Node<'t>) -> (Option<String>, String) {
        match node.kind() {
            "member_expression" | "attribute" | "selector_expression" | "field_expression"
            | "member_access_expression" | "navigation_expression" => {
                let obj = node
                    .child_by_field_name("object")
                    .or_else(|| node.child_by_field_name("operand"))
                    .or_else(|| node.child_by_field_name("value"))
                    .or_else(|| node.child_by_field_name("expression"))
                    .or_else(|| node.named_child(0));
                let prop = node
                    .child_by_field_name("property")
                    .or_else(|| node.child_by_field_name("attribute"))
                    .or_else(|| node.child_by_field_name("field"))
                    .or_else(|| node.child_by_field_name("name"))
                    .or_else(|| node.named_child(1));
                let recv = obj.map(|o| self.text(o).trim().to_owned());
                let name = prop
                    .map(|p| self.text(p).trim().to_owned())
                    .unwrap_or_default();
                (recv, name)
            }
            "scoped_identifier" => {
                let recv = node
                    .child_by_field_name("path")
                    .map(|p| self.text(p).trim().to_owned());
                let name = node
                    .child_by_field_name("name")
                    .map(|n| self.text(n).trim().to_owned())
                    .unwrap_or_default();
                (recv, name)
            }
            "generic_function" => {
                if let Some(f) = node.child_by_field_name("function") {
                    self.split_callee(f)
                } else {
                    (None, self.text(node).trim().to_owned())
                }
            }
            _ => (None, self.text(node).trim().to_owned()),
        }
    }

    fn call_assigned_target(&self, call_node: Node<'t>) -> Option<String> {
        let mut p = call_node.parent()?;
        if p.kind() == "await_expression" || p.kind() == "parenthesized_expression" {
            p = p.parent()?;
        }
        match p.kind() {
            "variable_declarator" => p
                .child_by_field_name("name")
                .filter(|n| n.kind() == "identifier")
                .map(|n| self.text(n).trim().to_owned()),
            "assignment" | "assignment_expression" => p
                .child_by_field_name("left")
                .filter(|n| n.kind() == "identifier")
                .map(|n| self.text(n).trim().to_owned()),
            "short_var_declaration" => p
                .child_by_field_name("left")
                .and_then(|l| {
                    if l.kind() == "expression_list" {
                        l.named_child(0)
                    } else {
                        Some(l)
                    }
                })
                .filter(|n| n.kind() == "identifier")
                .map(|n| self.text(n).trim().to_owned()),
            "let_declaration" => p
                .child_by_field_name("pattern")
                .filter(|n| n.kind() == "identifier")
                .map(|n| self.text(n).trim().to_owned()),
            _ => None,
        }
    }

    // ------------------------------------------------------------------------
    // Universal CST Env Reads + String-Span SQL / URL / Route Extraction (1D)
    // ------------------------------------------------------------------------

    fn visit_universal_env_and_strings(&mut self, node: Node<'t>) {
        let kind = node.kind();
        let line = self.line(node);

        // 1. Fallback env var reads for languages not yet covered by built-in `env-overlays.toml`.
        //    JS/TS/Python/Rust/Go/Java/C#/Ruby/PHP/Terraform are handled declaratively via `.scm`.
        let handled_by_env_overlay = matches!(
            self.language,
            "typescript"
                | "tsx"
                | "javascript"
                | "jsx"
                | "python"
                | "rust"
                | "go"
                | "java"
                | "csharp"
                | "ruby"
                | "php"
                | "terraform"
        );
        if !handled_by_env_overlay {
        match kind {
            "member_expression" | "attribute" => {
                if let (Some(obj), Some(prop)) = (
                    node.child_by_field_name("object"),
                    node.child_by_field_name("property")
                        .or_else(|| node.child_by_field_name("attribute")),
                ) {
                    let obj_txt = self.text(obj).trim();
                    if obj_txt == "process.env" || obj_txt == "import.meta.env" {
                        let key = self.text(prop).trim();
                        if !key.is_empty() {
                            let enc = self.enclosing_symbol(node);
                            self.push_env(key, line, enc);
                        }
                    }
                }
            }
            "subscript_expression" | "subscript" | "element_reference" => {
                let obj = node
                    .child_by_field_name("object")
                    .or_else(|| node.child_by_field_name("value"))
                    .or_else(|| node.named_child(0));
                let idx = node
                    .child_by_field_name("index")
                    .or_else(|| node.child_by_field_name("subscript"))
                    .or_else(|| node.named_child(1));
                if let (Some(obj), Some(idx)) = (obj, idx) {
                    let ot = self.text(obj).trim();
                    if matches!(
                        ot,
                        "process.env"
                            | "import.meta.env"
                            | "os.environ"
                            | "environ"
                            | "ENV"
                            | "$_ENV"
                            | "$_SERVER"
                    ) || ot.ends_with(".environ")
                    {
                        if let Some(key) = self.string_literal_value(idx) {
                            let enc = self.enclosing_symbol(node);
                            self.push_env(&key, line, enc);
                        }
                    }
                }
            }
            "call_expression" | "call" | "method_invocation" | "invocation_expression" => {
                let fn_node = node
                    .child_by_field_name("function")
                    .or_else(|| node.child_by_field_name("name"));
                let args = node.child_by_field_name("arguments");
                if let (Some(fn_n), Some(args)) = (fn_node, args) {
                    let ft = self.text(fn_n).trim();
                    let is_env_call = matches!(
                        ft,
                        "os.getenv"
                            | "os.environ.get"
                            | "environ.get"
                            | "getenv"
                            | "os.Getenv"
                            | "os.LookupEnv"
                            | "env::var"
                            | "std::env::var"
                            | "env::var_os"
                            | "std::env::var_os"
                            | "option_env!"
                            | "env!"
                            | "Deno.env.get"
                            | "Bun.env.get"
                            | "ENV.fetch"
                            | "System.getenv"
                            | "Environment.GetEnvironmentVariable"
                    ) || ft.ends_with(".getenv")
                        || ft.ends_with(".Getenv")
                        || ft.ends_with("env::var");
                    if is_env_call
                        && let Some(a0) = args.named_child(0)
                        && let Some(key) = self.string_literal_value(a0)
                    {
                        let enc = self.enclosing_symbol(node);
                        self.push_env(&key, line, enc);
                    }
                }
            }
            _ => {}
        }
        }

        // 2. String-literal-only SQL / URL / route extraction (NEVER inside comments!).
        if self.is_string_node_kind(kind)
            && let Some(val) = self.string_literal_value(node)
        {
            let trimmed = val.trim();
            if !(2..=4096).contains(&trimmed.len()) {
                return;
            }
            let enc = self.enclosing_symbol(node);
            if trimmed.starts_with("http://")
                || trimmed.starts_with("https://")
                || trimmed.starts_with("ws://")
                || trimmed.starts_with("wss://")
            {
                if trimmed.len() <= 240 {
                    self.push_literal(LiteralKind::HttpUrl, trimmed.to_owned(), enc, line);
                }
            } else if trimmed.len() <= 160 && looks_like_route_path(trimmed) {
                self.push_literal(LiteralKind::RoutePath, trimmed.to_owned(), enc, line);
            } else if is_sql_statement_or_subquery(trimmed) {
                scan_sql_text_into(
                    &val,
                    self.seq_order,
                    line.saturating_sub(1),
                    enc.as_deref(),
                    &mut self.out.schemas,
                    &mut self.out.literals,
                );
            }
        }
    }

    fn is_string_node_kind(&self, kind: &str) -> bool {
        matches!(
            kind,
            "string"
                | "string_literal"
                | "template_string"
                | "interpreted_string_literal"
                | "raw_string_literal"
                | "verbatim_string_literal"
                | "concatenated_string"
                | "encapsed_string"
        )
    }

    fn string_literal_value(&self, node: Node<'t>) -> Option<String> {
        let u = unwrap_expr(node);
        match u.kind() {
            "string"
            | "string_literal"
            | "interpreted_string_literal"
            | "raw_string_literal"
            | "verbatim_string_literal"
            | "template_string" => {
                let raw = self.text(u).trim();
                if u.kind() == "template_string" && raw.contains("${") {
                    // For SQL templates with interpolations, still strip backticks when scanning SQL,
                    // otherwise skip non-constant templates for imports/constants.
                    if let Some(inner) = raw.strip_prefix('`').and_then(|s| s.strip_suffix('`'))
                        && is_sql_statement_or_subquery(inner.trim())
                    {
                        return Some(inner.to_owned());
                    }
                    return None;
                }
                if let Some(unquoted) = unquote_any_string(raw) {
                    return Some(unquoted);
                }
                None
            }
            _ => None,
        }
    }

    fn parse_decorator_expr(
        &self,
        expr: Node<'t>,
    ) -> (String, Vec<String>, Vec<(String, String)>) {
        let u = unwrap_expr(expr);
        match u.kind() {
            "call" | "call_expression" => {
                let name = u
                    .child_by_field_name("function")
                    .map(|f| self.text(f).trim().to_owned())
                    .unwrap_or_default();
                let (args, named_args) = u
                    .child_by_field_name("arguments")
                    .map(|a| self.extract_call_arg_strings(a))
                    .unwrap_or_default();
                (name, args, named_args)
            }
            _ => (self.text(u).trim().to_owned(), Vec::new(), Vec::new()),
        }
    }

    fn extract_call_arg_strings(&self, args: Node<'t>) -> (Vec<String>, Vec<(String, String)>) {
        let mut pos = Vec::new();
        let mut named = Vec::new();
        let mut cursor = args.walk();
        for ch in args.named_children(&mut cursor) {
            match ch.kind() {
                "keyword_argument" | "element_value_pair" => {
                    if let (Some(k), Some(v)) = (
                        ch.child_by_field_name("name").or_else(|| ch.child_by_field_name("key")),
                        ch.child_by_field_name("value"),
                    ) {
                        let key = self.text(k).trim().to_owned();
                        let val = self
                            .string_literal_value(v)
                            .unwrap_or_else(|| self.text(v).trim().to_owned());
                        named.push((key, val));
                    }
                }
                "attribute_argument" => {
                    if let Some(name_eq) = ch.child_by_field_name("name") {
                        let key = self.text(name_eq).trim().to_owned();
                        let val = ch
                            .named_child(1)
                            .map(|v| {
                                self.string_literal_value(v)
                                    .unwrap_or_else(|| self.text(v).trim().to_owned())
                            })
                            .unwrap_or_default();
                        named.push((key, val));
                    } else if let Some(v) = ch.named_child(0) {
                        let val = self
                            .string_literal_value(v)
                            .unwrap_or_else(|| self.text(v).trim().to_owned());
                        pos.push(val);
                    }
                }
                _ => {
                    let val = self
                        .string_literal_value(ch)
                        .unwrap_or_else(|| self.text(ch).trim().to_owned());
                    if !val.is_empty() {
                        pos.push(val);
                    }
                }
            }
        }
        (pos, named)
    }

    fn parse_token_tree_attr_args(&self, tt: Node<'t>) -> (Vec<String>, Vec<(String, String)>) {
        let raw = self.text(tt).trim();
        let inner = raw
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
            .unwrap_or(raw);
        let mut pos = Vec::new();
        let mut named = Vec::new();
        for part in inner.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            if let Some((k, v)) = p.split_once('=') {
                named.push((k.trim().to_owned(), strip_quotes(v.trim()).to_owned()));
            } else {
                pos.push(strip_quotes(p).to_owned());
            }
        }
        (pos, named)
    }

    fn next_sibling_decl_name(&self, attr_node: Node<'t>) -> Option<String> {
        let mut cur = attr_node.next_named_sibling();
        while let Some(sib) = cur {
            if matches!(
                sib.kind(),
                "attribute_item" | "inner_attribute_item" | "decorator" | "comment" | "line_comment"
            ) {
                cur = sib.next_named_sibling();
                continue;
            }
            if let Some(n) = sib.child_by_field_name("name") {
                return Some(self.text(n).trim().to_owned());
            }
            if sib.kind() == "export_statement"
                && let Some(d) = sib.child_by_field_name("declaration")
                && let Some(n) = d.child_by_field_name("name")
            {
                return Some(self.text(n).trim().to_owned());
            }
            break;
        }
        None
    }

    fn enclosing_or_next_annotated_decl(&self, node: Node<'t>) -> Option<String> {
        let mut cur = node.parent();
        while let Some(p) = cur {
            if matches!(
                p.kind(),
                "class_declaration"
                    | "interface_declaration"
                    | "method_declaration"
                    | "constructor_declaration"
                    | "field_declaration"
                    | "property_declaration"
                    | "record_declaration"
                    | "enum_declaration"
                    | "function_declaration"
            ) {
                if let Some(n) = p.child_by_field_name("name") {
                    return Some(self.text(n).trim().to_owned());
                }
            }
            cur = p.parent();
        }
        self.next_sibling_decl_name(node)
    }
}

fn unwrap_expr(mut n: Node<'_>) -> Node<'_> {
    while matches!(
        n.kind(),
        "parenthesized_expression"
            | "as_expression"
            | "satisfies_expression"
            | "non_null_expression"
            | "type_assertion"
            | "instantiation_expression"
    ) {
        let Some(inner) = n.named_child(0) else {
            break;
        };
        n = inner;
    }
    n
}

fn unwrap_param_pattern(mut n: Node<'_>) -> Node<'_> {
    loop {
        match n.kind() {
            "required_parameter" | "optional_parameter" => {
                if let Some(p) = n.child_by_field_name("pattern") {
                    n = p;
                    continue;
                }
                break;
            }
            "assignment_pattern" => {
                if let Some(l) = n.child_by_field_name("left") {
                    n = l;
                    continue;
                }
                break;
            }
            _ => break,
        }
    }
    n
}

fn find_first_ident(node: Node<'_>) -> Option<Node<'_>> {
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        if matches!(ch.kind(), "identifier" | "type_identifier") {
            return Some(ch);
        }
    }
    None
}

fn unquote_ident(raw: &str) -> String {
    raw.trim().trim_matches(['\'', '"', '`']).to_owned()
}

fn is_plain_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_' || first == '$')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn unquote_any_string(raw: &str) -> Option<String> {
    let s = raw.trim();
    // Python prefixes: r"...", b"...", u"...", f"...", fr"..."
    let stripped = s.trim_start_matches(['r', 'R', 'b', 'B', 'u', 'U']);
    // Rust raw string `r#"..."#`
    if let Some(rest) = s.strip_prefix("r#") {
        let hashes = rest.bytes().take_while(|&b| b == b'#').count() + 1;
        let open = format!("r{}\"", "#".repeat(hashes));
        let close = format!("\"{}", "#".repeat(hashes));
        if let Some(body) = s.strip_prefix(&open).and_then(|x| x.strip_suffix(&close)) {
            return Some(body.to_owned());
        }
    }
    for delim in ["\"\"\"", "'''", "\"", "'", "`"] {
        if let Some(body) = stripped
            .strip_prefix(delim)
            .and_then(|x| x.strip_suffix(delim))
        {
            return Some(body.to_owned());
        }
    }
    // C# verbatim `@"..."`
    if let Some(body) = s.strip_prefix("@\"").and_then(|x| x.strip_suffix('"')) {
        return Some(body.replace("\"\"", "\""));
    }
    None
}

// ============================================================================
// Return-path dominating-predicate validator summaries (W1.4)
// ============================================================================

fn is_validator_function_kind(kind: &str) -> bool {
    matches!(
        kind,
        "function_declaration"
            | "generator_function_declaration"
            | "function_expression"
            | "arrow_function"
            | "method_definition"
            | "function_definition"
            | "function_item"
            | "method_declaration"
            | "constructor_declaration"
            | "local_function_statement"
            | "method"
            | "singleton_method"
    )
}

fn is_nested_fn_boundary(kind: &str) -> bool {
    is_validator_function_kind(kind) || matches!(kind, "lambda" | "closure_expression" | "lambda_expression")
}

fn is_validator_call_name(raw: &str) -> bool {
    let tail = raw
        .trim()
        .rsplit(['.', ':', '>', '?'])
        .next()
        .unwrap_or("")
        .trim_end_matches('!');
    if tail.is_empty() {
        return false;
    }
    let lower = tail.to_ascii_lowercase();
    if lower.starts_with("validate")
        || lower.starts_with("ensure")
        || lower.starts_with("verify")
        || lower.starts_with("authorize")
        || lower.starts_with("authenticate")
        || lower.starts_with("sanitize")
        || lower.starts_with("require")
        || lower.starts_with("assert")
        || lower.starts_with("check_")
    {
        return true;
    }
    if let Some(rest) = tail.strip_prefix("check")
        && rest.chars().next().is_some_and(|c| c.is_ascii_uppercase())
    {
        return true;
    }
    matches!(
        lower.as_str(),
        "is_valid" | "isvalid" | "is_authorized" | "isauthorized" | "is_authenticated"
            | "isauthenticated" | "has_permission" | "haspermission" | "guard"
    )
}

fn is_abort_macro_name(raw: &str) -> bool {
    let tail = raw
        .trim()
        .rsplit([':', '.'])
        .next()
        .unwrap_or("")
        .trim_end_matches('!');
    matches!(tail, "panic" | "bail" | "unreachable" | "todo" | "unimplemented")
}

fn is_validation_macro_name(raw: &str) -> bool {
    let tail = raw
        .trim()
        .rsplit([':', '.'])
        .next()
        .unwrap_or("")
        .trim_end_matches('!');
    matches!(
        tail,
        "assert" | "assert_eq" | "assert_ne" | "debug_assert" | "debug_assert_eq"
            | "debug_assert_ne" | "ensure"
    ) || is_validator_call_name(tail)
}

fn looks_like_validation_predicate(cond_text: &str) -> bool {
    let lower = cond_text.to_ascii_lowercase();
    // Negation or explicit error/null/auth/validity checks.
    lower.contains("valid")
        || lower.contains("auth")
        || lower.contains("perm")
        || lower.contains("allow")
        || lower.contains("forbid")
        || lower.contains("deny")
        || lower.contains("token")
        || lower.contains("role")
        || lower.contains("admin")
        || lower.contains("guard")
        || lower.contains("sanitiz")
        || lower.contains("verif")
        || lower.contains("check")
        || lower.contains("schema")
        || lower.contains("input")
        || lower.contains("is_empty")
        || lower.contains("isempty")
        || lower.contains("!= nil")
        || lower.contains("== nil")
        || lower.contains("== null")
        || lower.contains("=== null")
        || lower.contains("== undefined")
        || lower.contains("=== undefined")
        || lower.contains("is none")
        || lower.contains("is_none")
        || lower.contains("is_err")
        || lower.contains("err != ")
        || lower.contains("error")
        || lower.trim_start().starts_with('!')
        || lower.trim_start().starts_with("(!")
        || lower.trim_start().starts_with("not ")
        || lower.contains(" not ")
}

fn looks_like_error_or_reject_return(ret_text: &str) -> bool {
    let trimmed = ret_text.trim();
    let body = trimmed
        .strip_prefix("return")
        .unwrap_or(trimmed)
        .trim()
        .trim_end_matches(';');
    if body.is_empty() {
        return true;
    }
    let lower = body.to_ascii_lowercase();
    matches!(lower.as_str(), "null" | "none" | "nil" | "false" | "undefined" | "-1" | "err")
        || lower.starts_with("err(")
        || lower.starts_with("error(")
        || lower.starts_with("errors.")
        || lower.starts_with("fmt.errorf")
        || lower.contains("status(400")
        || lower.contains("status(401")
        || lower.contains("status(403")
        || lower.contains("status=400")
        || lower.contains("status=401")
        || lower.contains("status=403")
        || lower.contains("unauthorized")
        || lower.contains("forbidden")
        || lower.contains("badrequest")
        || lower.contains("bad_request")
}

impl<'a, 't, 'o> CstCtx<'a, 't, 'o> {
    fn collect_validator_summary(&mut self, fn_node: Node<'t>) {
        let Some(body) = fn_node.child_by_field_name("body").or_else(|| {
            let mut c = fn_node.walk();
            fn_node
                .named_children(&mut c)
                .filter(|ch| {
                    matches!(
                        ch.kind(),
                        "block"
                            | "statement_block"
                            | "compound_statement"
                            | "body_statement"
                            | "function_body"
                    )
                })
                .last()
        }) else {
            return;
        };

        let (validated_must, validated_may) = self.analyze_body_validation(body, 0);
        if !validated_must && !validated_may {
            return;
        }
        let span = self.pos.span(fn_node);
        let name = self.validator_fn_name(fn_node);
        self.out.validator_summaries.push(ValidatorSummary {
            name,
            start_line: span.0,
            end_line: span.2,
            validated_must,
            validated_may,
        });
    }

    fn validator_fn_name(&self, fn_node: Node<'t>) -> Option<String> {
        if let Some(n) = fn_node.child_by_field_name("name") {
            let t = self.text(n).trim();
            if !t.is_empty() {
                return Some(t.to_owned());
            }
        }
        if let Some(decl) = fn_node.child_by_field_name("declarator") {
            let mut cur = decl;
            for _ in 0..4 {
                if let Some(inner) = cur.child_by_field_name("declarator") {
                    cur = inner;
                } else {
                    break;
                }
            }
            let t = self.text(cur).trim();
            if !t.is_empty() && is_plain_ident(t) {
                return Some(t.to_owned());
            }
        }
        if let Some(parent) = fn_node.parent()
            && matches!(parent.kind(), "variable_declarator" | "pair" | "assignment_expression")
            && let Some(lhs) = parent
                .child_by_field_name("name")
                .or_else(|| parent.child_by_field_name("key"))
                .or_else(|| parent.child_by_field_name("left"))
        {
            let t = self.text(lhs).trim();
            if !t.is_empty() && is_plain_ident(t) {
                return Some(t.to_owned());
            }
        }
        None
    }

    fn analyze_body_validation(&self, body: Node<'t>, depth: u8) -> (bool, bool) {
        if depth > 4 {
            return (false, self.subtree_has_validation(body));
        }
        let is_block = matches!(
            body.kind(),
            "block"
                | "statement_block"
                | "compound_statement"
                | "body_statement"
                | "function_body"
        );
        if !is_block {
            // Single-expression arrow/closure body.
            return if self.expr_unconditionally_validates(body) {
                (true, false)
            } else if self.subtree_has_validation(body) {
                (false, true)
            } else {
                (false, false)
            };
        }

        let mut seen_normal_return = false;
        let mut must_validated = false;
        let mut may_validated = false;

        let mut cursor = body.walk();
        for stmt in body.named_children(&mut cursor) {
            let skind = stmt.kind();
            if matches!(
                skind,
                "comment" | "line_comment" | "block_comment" | "empty_statement"
            ) || is_nested_fn_boundary(skind)
            {
                continue;
            }

            if !seen_normal_return {
                if self.stmt_unconditionally_validates(stmt) {
                    must_validated = true;
                    continue;
                }
                if matches!(skind, "if_statement" | "if_expression" | "unless_statement") {
                    match self.classify_if_guard(stmt, depth) {
                        IfGuardOutcome::DominatingGuard => {
                            must_validated = true;
                        }
                        IfGuardOutcome::ConditionalValidation { has_normal_return } => {
                            may_validated = true;
                            if has_normal_return {
                                seen_normal_return = true;
                            }
                        }
                        IfGuardOutcome::NormalReturnOnly => {
                            seen_normal_return = true;
                        }
                        IfGuardOutcome::Neutral => {}
                    }
                    continue;
                }
                if matches!(skind, "return_statement" | "return_expression") {
                    if self.expr_unconditionally_validates(stmt) {
                        must_validated = true;
                    } else if self.subtree_has_validation(stmt) {
                        may_validated = true;
                    }
                    seen_normal_return = true;
                    continue;
                }
                if matches!(skind, "try_statement") {
                    if let Some(try_body) = stmt.child_by_field_name("body") {
                        let (t_must, t_may) = self.analyze_body_validation(try_body, depth + 1);
                        if t_must {
                            let catch_exits = self.try_handlers_abort(stmt);
                            if catch_exits {
                                must_validated = true;
                            } else {
                                may_validated = true;
                            }
                        } else if t_may || self.subtree_has_validation(stmt) {
                            may_validated = true;
                        }
                        if self.subtree_has_return(stmt) {
                            seen_normal_return = true;
                        }
                    }
                    continue;
                }
                if self.subtree_has_validation(stmt) {
                    may_validated = true;
                }
                if self.subtree_has_return(stmt) {
                    seen_normal_return = true;
                }
            } else if self.subtree_has_validation(stmt) {
                may_validated = true;
            }
        }

        if must_validated {
            (true, false)
        } else if may_validated {
            (false, true)
        } else {
            (false, false)
        }
    }

    fn stmt_unconditionally_validates(&self, stmt: Node<'t>) -> bool {
        match stmt.kind() {
            "assert_statement" => true,
            "expression_statement" | "lexical_declaration" | "variable_declaration"
            | "let_declaration" | "short_var_declaration" | "local_variable_declaration" => {
                self.expr_unconditionally_validates(stmt)
            }
            "macro_invocation" => stmt
                .child_by_field_name("macro")
                .is_some_and(|m| is_validation_macro_name(self.text(m))),
            _ => false,
        }
    }

    fn expr_unconditionally_validates(&self, node: Node<'t>) -> bool {
        let mut stack = vec![node];
        let mut visited = 0usize;
        while let Some(cur) = stack.pop() {
            visited += 1;
            if visited > 256 {
                break;
            }
            let kind = cur.kind();
            if is_nested_fn_boundary(kind)
                || matches!(
                    kind,
                    "if_statement"
                        | "if_expression"
                        | "ternary_expression"
                        | "conditional_expression"
                        | "match_expression"
                        | "switch_statement"
                        | "for_statement"
                        | "while_statement"
                )
            {
                continue;
            }
            // Short-circuit binary operators (`a && validate(b)` / `a || validate(b)`): only
            // the LHS executes unconditionally; the RHS is conditional!
            if matches!(kind, "binary_expression" | "boolean_operator") {
                let txt = self.text(cur);
                if txt.contains("&&") || txt.contains("||") || txt.contains(" and ") || txt.contains(" or ") {
                    if let Some(lhs) = cur.child_by_field_name("left").or_else(|| cur.named_child(0)) {
                        stack.push(lhs);
                    }
                    continue;
                }
            }
            match kind {
                "assert_statement" => return true,
                "macro_invocation" => {
                    if cur
                        .child_by_field_name("macro")
                        .is_some_and(|m| is_validation_macro_name(self.text(m)))
                    {
                        return true;
                    }
                }
                "call_expression" | "call" | "method_invocation" | "invocation_expression" => {
                    if let Some(callee) = cur
                        .child_by_field_name("function")
                        .or_else(|| cur.child_by_field_name("name"))
                        .or_else(|| cur.named_child(0))
                    {
                        if is_validator_call_name(self.text(callee)) {
                            return true;
                        }
                    }
                }
                _ => {}
            }
            let mut c = cur.walk();
            for ch in cur.named_children(&mut c) {
                stack.push(ch);
            }
        }
        false
    }

    fn classify_if_guard(&self, if_node: Node<'t>, depth: u8) -> IfGuardOutcome {
        let cond = if_node.child_by_field_name("condition");
        let cons = if_node.child_by_field_name("consequence");
        let alt = if_node.child_by_field_name("alternative");

        let cond_text = cond.map(|c| self.text(c)).unwrap_or("");
        let cond_has_validation_call = cond.is_some_and(|c| self.subtree_has_validation(c));
        let cond_is_guard = cond_has_validation_call || looks_like_validation_predicate(cond_text);

        let cons_abort = cons.is_some_and(|c| self.branch_unconditionally_aborts(c));
        let cons_error_return = cons.is_some_and(|c| self.branch_unconditionally_rejects(c));
        let cons_any_return = cons.is_some_and(|c| self.subtree_has_return(c));
        let cons_has_val = cons.is_some_and(|c| self.subtree_has_validation(c));

        if alt.is_none() {
            if cons_abort || (cons_error_return && cond_is_guard) {
                return IfGuardOutcome::DominatingGuard;
            }
            if cond_has_validation_call || cons_has_val {
                return IfGuardOutcome::ConditionalValidation {
                    has_normal_return: cons_any_return && !cons_abort,
                };
            }
            if cons_any_return {
                return IfGuardOutcome::NormalReturnOnly;
            }
            return IfGuardOutcome::Neutral;
        }

        let alt_node = alt.unwrap();
        let alt_body = alt_node.child_by_field_name("body").unwrap_or(alt_node);
        let alt_abort = self.branch_unconditionally_aborts(alt_body);
        let alt_reject = self.branch_unconditionally_rejects(alt_body);
        let alt_has_val = self.subtree_has_validation(alt_body);
        let alt_any_return = self.subtree_has_return(alt_body);

        // `if (isValid(x)) { ... } else { throw/return err }` -> dominating guard!
        if (alt_abort || (alt_reject && cond_is_guard)) && (cond_is_guard || cons_has_val) {
            return IfGuardOutcome::DominatingGuard;
        }
        // `if (!isValid(x)) { throw/return err } else { ... }` -> dominating guard!
        if cons_abort || (cons_error_return && cond_is_guard) {
            return IfGuardOutcome::DominatingGuard;
        }
        // Both branches unconditionally validate -> dominating!
        let cons_must =
            depth < 4 && cons.is_some_and(|c| self.analyze_body_validation(c, depth + 1).0);
        let alt_must = depth < 4 && self.analyze_body_validation(alt_body, depth + 1).0;
        if cons_must && alt_must {
            return IfGuardOutcome::DominatingGuard;
        }
        if cond_has_validation_call || cons_has_val || alt_has_val {
            return IfGuardOutcome::ConditionalValidation {
                has_normal_return: (cons_any_return && !cons_abort)
                    || (alt_any_return && !alt_abort),
            };
        }
        if cons_any_return || alt_any_return {
            return IfGuardOutcome::NormalReturnOnly;
        }
        IfGuardOutcome::Neutral
    }

    /// True when a branch unconditionally exits via `throw`, `raise`, `panic!`, or `bail!`.
    fn branch_unconditionally_aborts(&self, branch: Node<'t>) -> bool {
        let mut stmts = Vec::new();
        if matches!(
            branch.kind(),
            "block" | "statement_block" | "compound_statement" | "body_statement" | "else_clause"
        ) {
            let mut c = branch.walk();
            for ch in branch.named_children(&mut c) {
                if !matches!(ch.kind(), "comment" | "line_comment" | "block_comment") {
                    stmts.push(ch);
                }
            }
        } else {
            stmts.push(branch);
        }
        stmts.iter().any(|s| match s.kind() {
            "throw_statement" | "raise_statement" | "throw_expression" => true,
            "expression_statement" => s.named_child(0).is_some_and(|inner| {
                inner.kind() == "macro_invocation"
                    && inner
                        .child_by_field_name("macro")
                        .is_some_and(|m| is_abort_macro_name(self.text(m)))
            }),
            "macro_invocation" => s
                .child_by_field_name("macro")
                .is_some_and(|m| is_abort_macro_name(self.text(m))),
            "block" | "statement_block" | "compound_statement" => {
                self.branch_unconditionally_aborts(*s)
            }
            _ => false,
        })
    }

    /// True when a branch unconditionally exits via an early `return` (empty or rejection/error).
    fn branch_unconditionally_rejects(&self, branch: Node<'t>) -> bool {
        let mut stmts = Vec::new();
        if matches!(
            branch.kind(),
            "block" | "statement_block" | "compound_statement" | "body_statement" | "else_clause"
        ) {
            let mut c = branch.walk();
            for ch in branch.named_children(&mut c) {
                if !matches!(ch.kind(), "comment" | "line_comment" | "block_comment") {
                    stmts.push(ch);
                }
            }
        } else {
            stmts.push(branch);
        }
        stmts.iter().any(|s| match s.kind() {
            "return_statement" | "return_expression" => {
                looks_like_error_or_reject_return(self.text(*s))
            }
            "block" | "statement_block" | "compound_statement" => {
                self.branch_unconditionally_rejects(*s)
            }
            _ => false,
        })
    }

    fn try_handlers_abort(&self, try_node: Node<'t>) -> bool {
        let mut c = try_node.walk();
        let mut saw_handler = false;
        for ch in try_node.named_children(&mut c) {
            if matches!(ch.kind(), "catch_clause" | "except_clause" | "rescue") {
                saw_handler = true;
                let hbody = ch.child_by_field_name("body").unwrap_or(ch);
                if !self.branch_unconditionally_aborts(hbody)
                    && !self.branch_unconditionally_rejects(hbody)
                {
                    return false;
                }
            }
        }
        saw_handler
    }

    fn subtree_has_validation(&self, node: Node<'t>) -> bool {
        let mut stack = vec![node];
        let mut visited = 0usize;
        while let Some(cur) = stack.pop() {
            visited += 1;
            if visited > 512 {
                break;
            }
            let kind = cur.kind();
            if cur.id() != node.id() && is_nested_fn_boundary(kind) {
                continue;
            }
            match kind {
                "assert_statement" => return true,
                "macro_invocation" => {
                    if cur
                        .child_by_field_name("macro")
                        .is_some_and(|m| is_validation_macro_name(self.text(m)))
                    {
                        return true;
                    }
                }
                "call_expression" | "call" | "method_invocation" | "invocation_expression" => {
                    if let Some(callee) = cur
                        .child_by_field_name("function")
                        .or_else(|| cur.child_by_field_name("name"))
                        .or_else(|| cur.named_child(0))
                        && is_validator_call_name(self.text(callee))
                    {
                        return true;
                    }
                }
                "throw_statement" | "raise_statement" => return true,
                _ => {}
            }
            let mut c = cur.walk();
            for ch in cur.named_children(&mut c) {
                stack.push(ch);
            }
        }
        false
    }

    fn subtree_has_return(&self, node: Node<'t>) -> bool {
        let mut stack = vec![node];
        let mut visited = 0usize;
        while let Some(cur) = stack.pop() {
            visited += 1;
            if visited > 512 {
                break;
            }
            let kind = cur.kind();
            if cur.id() != node.id() && is_nested_fn_boundary(kind) {
                continue;
            }
            if matches!(kind, "return_statement" | "return_expression") {
                return true;
            }
            let mut c = cur.walk();
            for ch in cur.named_children(&mut c) {
                stack.push(ch);
            }
        }
        false
    }
}

enum IfGuardOutcome {
    DominatingGuard,
    ConditionalValidation { has_normal_return: bool },
    NormalReturnOnly,
    Neutral,
}
