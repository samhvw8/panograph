//! Unified CST parameter/field-to-sink HTTP wrapper flow summary (`WrapperFlowSummary`).
//!
//! Replaces ad-hoc syntactic wrapper pattern matchers with a single algebraic `FlowExpr` +
//! `MethodFlow` dataflow summary over Tree-sitter CSTs for JS/TS and Python, tracking positional
//! parameters, destructured object properties (with defaults), class/instance fields
//! (`this.baseUrl`, `this.http`, `self.session`), and HTTP client constructors
//! (`axios.create`, `requests.Session`, `httpx.Client`, `aiohttp.ClientSession`, `TestClient`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;

use pano_contracts::{HttpClientCall, RouterMount, join_route_path};
use tree_sitter::Node;

use crate::scope_tree::CstPos;

/// Algebraic representation of how a URL expression is built from constants, parameters, and fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FlowExpr {
    Const(String),
    SymPrefix {
        prefix: String,
        sym: String,
    },
    Param {
        idx: usize,
        default: Option<Box<FlowExpr>>,
    },
    ParamProp {
        idx: usize,
        prop: String,
        default: Option<Box<FlowExpr>>,
    },
    Field(String),
    Concat(Vec<FlowExpr>),
    Unknown,
}

impl FlowExpr {
    /// True if this expression depends on any function parameter (`Param` or `ParamProp`).
    pub(crate) fn mentions_param(&self) -> bool {
        match self {
            Self::Param { .. } | Self::ParamProp { .. } => true,
            Self::Concat(parts) => parts.iter().any(Self::mentions_param),
            _ => false,
        }
    }

    /// Extract the static `(fixed_prefix, prefix_symbol)` that precedes the first parameter hole.
    pub(crate) fn static_prefix_and_param(
        &self,
    ) -> Option<(String, Option<String>, usize, Option<String>)> {
        match self {
            Self::Param { idx, .. } => Some((String::new(), None, *idx, None)),
            Self::ParamProp { idx, prop, .. } => {
                Some((String::new(), None, *idx, Some(prop.clone())))
            }
            Self::Concat(parts) => {
                let mut prefix = String::new();
                let mut sym: Option<String> = None;
                for part in parts {
                    match part {
                        Self::Const(s) => prefix.push_str(s),
                        Self::SymPrefix { prefix: p, sym: s } => {
                            prefix.push_str(p);
                            if sym.is_none() {
                                sym = Some(s.clone());
                            }
                        }
                        Self::Param { idx, .. } => {
                            return Some((prefix, sym, *idx, None));
                        }
                        Self::ParamProp { idx, prop, .. } => {
                            return Some((prefix, sym, *idx, Some(prop.clone())));
                        }
                        Self::Concat(_) => {
                            if let Some((sub_p, sub_s, idx, prop)) = part.static_prefix_and_param()
                            {
                                prefix.push_str(&sub_p);
                                if sym.is_none() {
                                    sym = sub_s;
                                }
                                return Some((prefix, sym, idx, prop));
                            }
                        }
                        Self::Field(_) | Self::Unknown => return None,
                    }
                }
                None
            }
            _ => None,
        }
    }

    /// Evaluate this flow expression at a call site given concrete argument expressions.
    pub(crate) fn eval(&self, arg_values: &[ArgValue]) -> Option<(String, Option<String>)> {
        match self {
            Self::Const(s) => Some((s.clone(), None)),
            Self::SymPrefix { prefix, sym } => Some((prefix.clone(), Some(sym.clone()))),
            Self::Param { idx, default } => {
                if let Some(val) = arg_values.get(*idx)
                    && let Some(res) = val.as_url()
                {
                    return Some(res);
                }
                default.as_deref().and_then(|d| d.eval(arg_values))
            }
            Self::ParamProp { idx, prop, default } => {
                if let Some(val) = arg_values.get(*idx)
                    && let Some(res) = val.prop_url(prop)
                {
                    return Some(res);
                }
                default.as_deref().and_then(|d| d.eval(arg_values))
            }
            Self::Concat(parts) => {
                let mut out = String::new();
                let mut sym: Option<String> = None;
                for p in parts {
                    let (seg, seg_sym) = p.eval(arg_values)?;
                    if out.is_empty()
                        || seg.starts_with("http://")
                        || seg.starts_with("https://")
                    {
                        out = seg;
                    } else if out.ends_with('/') || seg.starts_with('/') {
                        out = join_route_path(&out, &seg);
                    } else {
                        out.push_str(&seg);
                    }
                    if sym.is_none() {
                        sym = seg_sym;
                    }
                }
                Some((out, sym))
            }
            Self::Field(_) | Self::Unknown => None,
        }
    }
}

/// How a wrapper function determines the HTTP verb of its sink call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MethodFlow {
    /// Fixed verb baked into the sink (`axios.post`, `requests.delete`).
    Fixed(String),
    /// Verb taken from a parameter (`def call(method, path)` or `req({ url, method = 'GET' })`).
    FromParam {
        idx: usize,
        prop: Option<String>,
        default: Option<String>,
    },
    /// Options object parameter (`fetch(url, init)`).
    FromOptionsParam(usize),
    /// Implicit `GET` when no verb is specified.
    DefaultGet,
}

impl MethodFlow {
    pub(crate) fn default_method_str(&self) -> String {
        match self {
            Self::Fixed(m) => m.clone(),
            Self::FromParam { default: Some(d), .. } => d.clone(),
            Self::FromParam { default: None, .. } | Self::FromOptionsParam(_) => "GET".to_owned(),
            Self::DefaultGet => "GET".to_owned(),
        }
    }

    pub(crate) fn eval(&self, arg_values: &[ArgValue]) -> String {
        match self {
            Self::Fixed(m) => m.clone(),
            Self::FromParam { idx, prop, default } => {
                if let Some(arg) = arg_values.get(*idx) {
                    let v = match prop {
                        Some(p) => arg.prop_method(p),
                        None => arg.as_method(),
                    };
                    if let Some(m) = v {
                        return m;
                    }
                }
                default.clone().unwrap_or_else(|| "GET".to_owned())
            }
            Self::FromOptionsParam(idx) => {
                if let Some(arg) = arg_values.get(*idx) {
                    if let Some(m) = arg.prop_method("method") {
                        return m;
                    }
                    if arg.is_dynamic_options() {
                        return "ANY".to_owned();
                    }
                }
                "GET".to_owned()
            }
            Self::DefaultGet => "GET".to_owned(),
        }
    }
}

/// Concrete argument shape passed at a wrapper call site.
#[derive(Debug, Clone)]
pub(crate) enum ArgValue {
    Str {
        value: String,
        sym: Option<String>,
    },
    Obj(HashMap<String, (String, Option<String>)>),
    DynamicIdent,
    Other,
}

impl ArgValue {
    fn as_url(&self) -> Option<(String, Option<String>)> {
        match self {
            Self::Str { value, sym } => Some((value.clone(), sym.clone())),
            _ => None,
        }
    }

    fn prop_url(&self, prop: &str) -> Option<(String, Option<String>)> {
        match self {
            Self::Obj(map) => map.get(prop).cloned(),
            _ => None,
        }
    }

    fn as_method(&self) -> Option<String> {
        match self {
            Self::Str { value, .. } => normalize_verb(value),
            Self::DynamicIdent => Some("ANY".to_owned()),
            _ => None,
        }
    }

    fn prop_method(&self, prop: &str) -> Option<String> {
        match self {
            Self::Obj(map) => map.get(prop).and_then(|(v, _)| normalize_verb(v)),
            _ => None,
        }
    }

    fn is_dynamic_options(&self) -> bool {
        matches!(self, Self::DynamicIdent)
    }
}

/// Intra-file & 1-hop parameter/field-to-sink summary for one HTTP wrapper function or method.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub(crate) struct WrapperFlowSummary {
    pub(crate) owner: Option<String>,
    pub(crate) name: String,
    pub(crate) url_flow: FlowExpr,
    pub(crate) method_flow: MethodFlow,
    pub(crate) is_top_level: bool,
    pub(crate) line: u32,
    pub(crate) inner_ranges: Vec<Range<usize>>,
    pub(crate) inner_lines: Vec<u32>,
}

/// Parameter descriptor parsed from a function/method signature.
#[derive(Debug, Clone)]
struct ParamSpec {
    idx: usize,
    name: Option<String>,
    destructured: HashMap<String, (String, Option<String>)>, // local -> (prop, default_str)
    default_str: Option<String>,
}

/// Output produced by running [`summarize_and_expand`] on a CST.
#[derive(Debug, Default)]
pub(crate) struct WrapperFlowOutput {
    pub(crate) summaries: Vec<WrapperFlowSummary>,
    pub(crate) mounts: Vec<RouterMount>,
    pub(crate) client_calls: Vec<HttpClientCall>,
    pub(crate) suppressed_lines: HashSet<u32>,
}

/// Analyze a live CST to summarize HTTP wrapper functions/methods (including `this.baseUrl` /
/// `self.base_url` fields, destructured `{ url, method = 'GET' }`, and 1-hop wrapper chains)
/// and emit normalized `HttpClientCall`s and `RouterMount`s.
pub(crate) fn summarize_and_expand(
    root: Node<'_>,
    pos: CstPos<'_>,
    language: &str,
    url_defs: &BTreeMap<String, String>,
) -> WrapperFlowOutput {
    let is_js = matches!(
        language,
        "typescript" | "tsx" | "javascript" | "jsx" | "arkts"
    );
    let is_py = language == "python";
    if !is_js && !is_py {
        return WrapperFlowOutput::default();
    }

    let mut out = WrapperFlowOutput::default();
    let class_fields = collect_class_base_fields(root, pos, is_py, url_defs);

    // Collect candidate functions & class methods with their parameter specs.
    struct FnCand<'t> {
        owner: Option<String>,
        name: String,
        params: Vec<ParamSpec>,
        body: Node<'t>,
        is_top: bool,
        line: u32,
    }
    let mut cands: Vec<FnCand<'_>> = Vec::new();
    let mut stack = vec![(root, true)];
    while let Some((node, top)) = stack.pop() {
        match node.kind() {
            "function_declaration" | "function_definition" => {
                if let (Some(name_n), Some(body)) = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("body"),
                ) {
                    let owner = enclosing_class_name(node, pos);
                    let params = parse_params(node, pos, owner.is_some() && is_py);
                    if !params.is_empty() {
                        cands.push(FnCand {
                            owner,
                            name: pos.text(name_n).trim().to_owned(),
                            params,
                            body,
                            is_top: top,
                            line: pos.start_line(node),
                        });
                    }
                }
            }
            "method_definition" => {
                if let (Some(name_n), Some(body)) = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("body"),
                ) {
                    let owner = enclosing_class_name(node, pos);
                    let params = parse_params(node, pos, false);
                    if !params.is_empty() {
                        cands.push(FnCand {
                            owner,
                            name: pos.text(name_n).trim().to_owned(),
                            params,
                            body,
                            is_top: top,
                            line: pos.start_line(node),
                        });
                    }
                }
            }
            "variable_declarator" if is_js => {
                if let (Some(name_n), Some(val)) = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("value"),
                ) && name_n.kind() == "identifier"
                    && matches!(val.kind(), "arrow_function" | "function_expression")
                    && let Some(body) = val.child_by_field_name("body")
                {
                    let params = parse_params(val, pos, false);
                    if !params.is_empty() {
                        cands.push(FnCand {
                            owner: None,
                            name: pos.text(name_n).trim().to_owned(),
                            params,
                            body,
                            is_top: top,
                            line: pos.start_line(node),
                        });
                    }
                }
            }
            _ => {}
        }
        let next_top = top
            && matches!(
                node.kind(),
                "program" | "module" | "export_statement" | "lexical_declaration"
            );
        let mut c = node.walk();
        for ch in node.named_children(&mut c) {
            stack.push((ch, next_top));
        }
    }

    // 3-iteration intra-file fixpoint so 1-hop/2-hop wrappers inherit prefix & method flow.
    let mut by_key: HashMap<(Option<String>, String), WrapperFlowSummary> = HashMap::new();
    for _ in 0..3 {
        let mut progressed = false;
        for cand in &cands {
            let key = (cand.owner.clone(), cand.name.clone());
            if by_key.contains_key(&key) {
                continue;
            }
            let fields = cand
                .owner
                .as_deref()
                .and_then(|o| class_fields.get(o));
            if let Some(summary) = analyze_body(
                cand.body,
                &cand.owner,
                &cand.name,
                &cand.params,
                cand.is_top,
                cand.line,
                pos,
                is_py,
                url_defs,
                fields,
                &by_key,
            ) {
                out.suppressed_lines.extend(summary.inner_lines.iter().copied());
                if summary.is_top_level
                    && summary.owner.is_none()
                    && let Some((prefix, sym, _, _)) = summary.url_flow.static_prefix_and_param()
                {
                    out.mounts.push(RouterMount {
                        pack_id: "http-clients".to_owned(),
                        rule_id: "wrapper-flow".to_owned(),
                        owner: None,
                        owner_scope: None,
                        target: summary.name.clone(),
                        target_is_module: false,
                        prefix,
                        prefix_symbol: sym,
                        default_method: Some(summary.method_flow.default_method_str()),
                        line: summary.line,
                    });
                }
                by_key.insert(key, summary);
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }

    // Propagate top-level alias assignments (`pubp = yp` in Python; `const pub = yp`,
    // `module.exports = { pub: yp }`, `module.exports.pub = yp`, `exports.pub = yp` in JS/TS)
    // so cross-file callers of the alias inherit the wrapper's exact prefix and HTTP verb.
    if !by_key.is_empty() {
        let mut alias_pairs: Vec<(String, String, u32)> = Vec::new();
        let mut c = root.walk();
        for top in root.named_children(&mut c) {
            let stmt = if top.kind() == "expression_statement" {
                top.named_child(0).unwrap_or(top)
            } else {
                top
            };
            if is_py && stmt.kind() == "assignment" {
                if let (Some(lhs), Some(rhs)) = (
                    stmt.child_by_field_name("left"),
                    stmt.child_by_field_name("right"),
                ) && lhs.kind() == "identifier"
                    && rhs.kind() == "identifier"
                {
                    let l = pos.text(lhs).trim().to_owned();
                    let r = pos.text(rhs).trim().to_owned();
                    if l != r && !l.is_empty() {
                        alias_pairs.push((l, r, pos.start_line(stmt)));
                    }
                }
            } else if is_js {
                let inner = if stmt.kind() == "export_statement" {
                    stmt.child_by_field_name("declaration")
                        .or_else(|| stmt.named_child(0))
                        .unwrap_or(stmt)
                } else {
                    stmt
                };
                if matches!(inner.kind(), "lexical_declaration" | "variable_declaration") {
                    let mut dc = inner.walk();
                    for ch in inner.named_children(&mut dc) {
                        if ch.kind() == "variable_declarator"
                            && let (Some(lhs), Some(rhs)) = (
                                ch.child_by_field_name("name"),
                                ch.child_by_field_name("value"),
                            )
                            && lhs.kind() == "identifier"
                            && rhs.kind() == "identifier"
                        {
                            let l = pos.text(lhs).trim().to_owned();
                            let r = pos.text(rhs).trim().to_owned();
                            if l != r && !l.is_empty() {
                                alias_pairs.push((l, r, pos.start_line(ch)));
                            }
                        }
                    }
                } else if inner.kind() == "assignment_expression"
                    && let (Some(lhs), Some(rhs)) = (
                        inner.child_by_field_name("left"),
                        inner.child_by_field_name("right"),
                    )
                {
                    let ltxt = pos.text(lhs).trim();
                    if ltxt == "module.exports" && rhs.kind() == "object" {
                        let mut oc = rhs.walk();
                        for pair in rhs.named_children(&mut oc) {
                            if pair.kind() == "pair"
                                && let (Some(k), Some(v)) = (
                                    pair.child_by_field_name("key"),
                                    pair.child_by_field_name("value"),
                                )
                                && v.kind() == "identifier"
                            {
                                let l = pos.text(k).trim().trim_matches(['\'', '"']).to_owned();
                                let r = pos.text(v).trim().to_owned();
                                if l != r && !l.is_empty() {
                                    alias_pairs.push((l, r, pos.start_line(pair)));
                                }
                            }
                        }
                    } else if let Some(prop) = ltxt
                        .strip_prefix("module.exports.")
                        .or_else(|| ltxt.strip_prefix("exports."))
                        && rhs.kind() == "identifier"
                    {
                        let l = prop.trim().to_owned();
                        let r = pos.text(rhs).trim().to_owned();
                        if l != r && !l.is_empty() {
                            alias_pairs.push((l, r, pos.start_line(inner)));
                        }
                    }
                }
            }
        }
        for (alias_name, target_name, alias_line) in alias_pairs {
            if by_key.contains_key(&(None, alias_name.clone())) {
                continue;
            }
            if let Some(orig) = by_key.get(&(None, target_name)).cloned() {
                let mut aliased = orig;
                aliased.name = alias_name.clone();
                aliased.line = alias_line;
                if let Some((prefix, sym, _, _)) = aliased.url_flow.static_prefix_and_param() {
                    out.mounts.push(RouterMount {
                        pack_id: "http-clients".to_owned(),
                        rule_id: "wrapper-flow".to_owned(),
                        owner: None,
                        owner_scope: None,
                        target: alias_name.clone(),
                        target_is_module: false,
                        prefix,
                        prefix_symbol: sym,
                        default_method: Some(aliased.method_flow.default_method_str()),
                        line: alias_line,
                    });
                }
                by_key.insert((None, alias_name), aliased);
            }
        }
    }

    // Evaluate all intra-file call sites to summarized wrappers with `this.baseUrl` / `self.base_url`.
    if !by_key.is_empty() {
        let mut call_stack = vec![root];
        while let Some(node) = call_stack.pop() {
            if (node.kind() == "call_expression" || node.kind() == "call")
                && let (Some(func), Some(args)) = (
                    node.child_by_field_name("function"),
                    node.child_by_field_name("arguments"),
                )
            {
                let (owner_opt, callee) = match func.kind() {
                    "identifier" => (None, pos.text(func).trim().to_owned()),
                    "member_expression" | "attribute" => {
                        let obj = func
                            .child_by_field_name("object")
                            .map(|o| pos.text(o).trim());
                        let prop = func
                            .child_by_field_name("property")
                            .or_else(|| func.child_by_field_name("attribute"))
                            .map(|p| pos.text(p).trim().to_owned())
                            .unwrap_or_default();
                        if matches!(obj, Some("this" | "self" | "cls" | "super")) {
                            (enclosing_class_name(node, pos), prop)
                        } else {
                            (None, String::new())
                        }
                    }
                    _ => (None, String::new()),
                };
                if !callee.is_empty()
                    && let Some(summary) = by_key.get(&(owner_opt, callee))
                {
                    let arg_vals = eval_call_args(args, pos, url_defs);
                    if let Some((url, sym)) = summary.url_flow.eval(&arg_vals)
                        && (url.starts_with('/') || url.starts_with("http://") || url.starts_with("https://") || sym.is_some())
                    {
                        let method = summary.method_flow.eval(&arg_vals);
                        out.client_calls.push(HttpClientCall {
                            pack_id: "http-clients".to_owned(),
                            rule_id: "wrapper-flow".to_owned(),
                            method,
                            url,
                            prefix_symbol: sym,
                            receiver: None,
                            confirmed: true,
                            enclosing_symbol: enclosing_fn_name(node, pos),
                            line: pos.start_line(node),
                        });
                    }
                }
            }
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                call_stack.push(ch);
            }
        }
    }

    out.summaries = by_key.into_values().collect();
    out
}

#[allow(clippy::too_many_arguments)]
fn analyze_body<'t>(
    body: Node<'t>,
    owner: &Option<String>,
    name: &str,
    params: &[ParamSpec],
    is_top: bool,
    line: u32,
    pos: CstPos<'_>,
    is_py: bool,
    url_defs: &BTreeMap<String, String>,
    class_fields: Option<&HashMap<String, String>>,
    known: &HashMap<(Option<String>, String), WrapperFlowSummary>,
) -> Option<WrapperFlowSummary> {
    let mut stack = vec![body];
    while let Some(node) = stack.pop() {
        if node.id() != body.id()
            && matches!(
                node.kind(),
                "function_declaration" | "function_definition" | "method_definition"
            )
        {
            continue;
        }
        if (node.kind() == "call_expression" || node.kind() == "call")
            && let (Some(func), Some(args)) = (
                node.child_by_field_name("function"),
                node.child_by_field_name("arguments"),
            )
            && let Some((url_flow, method_flow)) =
                match_sink_call(func, args, owner, params, pos, is_py, url_defs, class_fields, known)
            && url_flow.mentions_param()
        {
            let start_ln = pos.start_line(node);
            let end_ln = pos.end_line(node).max(start_ln);
            let inner_lines: Vec<u32> = (start_ln..=end_ln).collect();
            return Some(WrapperFlowSummary {
                owner: owner.clone(),
                name: name.to_owned(),
                url_flow,
                method_flow,
                is_top_level: is_top,
                line,
                inner_ranges: vec![pos.byte_range(node)],
                inner_lines,
            });
        }
        let mut c = node.walk();
        for ch in node.named_children(&mut c) {
            stack.push(ch);
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn match_sink_call<'t>(
    func: Node<'t>,
    args: Node<'t>,
    owner: &Option<String>,
    params: &[ParamSpec],
    pos: CstPos<'_>,
    is_py: bool,
    url_defs: &BTreeMap<String, String>,
    class_fields: Option<&HashMap<String, String>>,
    known: &HashMap<(Option<String>, String), WrapperFlowSummary>,
) -> Option<(FlowExpr, MethodFlow)> {
    let ftxt = pos.text(func).trim();

    // 1. Direct built-in HTTP sinks (`fetch`, `axios.<verb>`, `axios({ url, method })`,
    //    `requests.<verb>`, `requests.request`, `httpx.<verb>`, `session.<verb>`).
    if !is_py && (ftxt == "fetch" || ftxt == "$fetch" || ftxt == "window.fetch" || ftxt == "globalThis.fetch") {
        let a0 = args.named_child(0)?;
        let url_flow = build_flow_expr(a0, params, pos, url_defs, class_fields);
        let method_flow = args
            .named_child(1)
            .map(|a1| extract_method_flow(a1, params, pos))
            .unwrap_or(MethodFlow::DefaultGet);
        return Some((url_flow, method_flow));
    }
    if !is_py && (ftxt == "axios" || ftxt == "axios.request") {
        let a0 = args.named_child(0)?;
        if a0.kind() == "object" {
            let url_n = obj_prop_value(a0, "url", pos)?;
            let url_flow = build_flow_expr(url_n, params, pos, url_defs, class_fields);
            let method_flow = obj_prop_value(a0, "method", pos)
                .map(|m| extract_method_flow(m, params, pos))
                .unwrap_or(MethodFlow::DefaultGet);
            return Some((url_flow, method_flow));
        }
    }
    if func.kind() == "member_expression" || func.kind() == "attribute" {
        let obj = func.child_by_field_name("object")?;
        let prop = func
            .child_by_field_name("property")
            .or_else(|| func.child_by_field_name("attribute"))?;
        let obj_txt = pos.text(obj).trim();
        let prop_txt = pos.text(prop).trim();

        // Chained wrapper on `this`/`self`
        if matches!(obj_txt, "this" | "self" | "cls" | "super")
            && let Some(prev) = known.get(&(owner.clone(), prop_txt.to_owned()))
        {
            return compose_wrapper_call(prev, args, params, pos, url_defs, class_fields);
        }

        let tail = obj_txt.rsplit('.').next().unwrap_or(obj_txt);
        let is_http_obj = if is_py {
            matches!(tail, "requests" | "httpx" | "session" | "client" | "aiohttp" | "http")
        } else {
            matches!(tail, "axios" | "ky" | "got" | "superagent" | "http" | "client" | "api")
        };
        if is_http_obj {
            if prop_txt == "request" && is_py {
                let m_node = py_kwarg(args, "method", pos).or_else(|| args.named_child(0))?;
                let u_node = py_kwarg(args, "url", pos).or_else(|| args.named_child(1))?;
                let url_flow = build_flow_expr(u_node, params, pos, url_defs, class_fields);
                let method_flow = extract_method_flow(m_node, params, pos);
                return Some((url_flow, method_flow));
            }
            if let Some(verb) = normalize_verb(prop_txt) {
                let u_node = if is_py {
                    py_kwarg(args, "url", pos).or_else(|| args.named_child(0))?
                } else {
                    args.named_child(0)?
                };
                let url_flow = build_flow_expr(u_node, params, pos, url_defs, class_fields);
                return Some((url_flow, MethodFlow::Fixed(verb)));
            }
        }
    }

    // 2. Chained call to a previously summarized intra-file wrapper (`w2(p) { return w1('/v2' + p); }`).
    if func.kind() == "identifier"
        && let Some(prev) = known.get(&(None, ftxt.to_owned()))
    {
        return compose_wrapper_call(prev, args, params, pos, url_defs, class_fields);
    }
    None
}

fn compose_wrapper_call<'t>(
    prev: &WrapperFlowSummary,
    args: Node<'t>,
    params: &[ParamSpec],
    pos: CstPos<'_>,
    url_defs: &BTreeMap<String, String>,
    class_fields: Option<&HashMap<String, String>>,
) -> Option<(FlowExpr, MethodFlow)> {
    let mut arg_exprs: Vec<FlowExpr> = Vec::new();
    let mut c = args.walk();
    for a in args.named_children(&mut c) {
        arg_exprs.push(build_flow_expr(a, params, pos, url_defs, class_fields));
    }
    let composed_url = substitute_flow(&prev.url_flow, &arg_exprs);
    let composed_method = match &prev.method_flow {
        MethodFlow::Fixed(m) => MethodFlow::Fixed(m.clone()),
        MethodFlow::FromParam { idx, prop, default } => {
            if let Some(a) = args.named_child(*idx) {
                if let Some(p) = prop {
                    if let Some(pv) = obj_prop_value(a, p, pos) {
                        extract_method_flow(pv, params, pos)
                    } else {
                        MethodFlow::DefaultGet
                    }
                } else {
                    extract_method_flow(a, params, pos)
                }
            } else if let Some(d) = default {
                MethodFlow::Fixed(d.clone())
            } else {
                MethodFlow::DefaultGet
            }
        }
        MethodFlow::FromOptionsParam(idx) => args
            .named_child(*idx)
            .map(|a| extract_method_flow(a, params, pos))
            .unwrap_or(MethodFlow::DefaultGet),
        MethodFlow::DefaultGet => MethodFlow::DefaultGet,
    };
    Some((composed_url, composed_method))
}

fn substitute_flow(expr: &FlowExpr, arg_exprs: &[FlowExpr]) -> FlowExpr {
    match expr {
        FlowExpr::Param { idx, default } => arg_exprs
            .get(*idx)
            .cloned()
            .or_else(|| default.as_deref().cloned())
            .unwrap_or(FlowExpr::Unknown),
        FlowExpr::Concat(parts) => FlowExpr::Concat(
            parts
                .iter()
                .map(|p| substitute_flow(p, arg_exprs))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn build_flow_expr<'t>(
    node: Node<'t>,
    params: &[ParamSpec],
    pos: CstPos<'_>,
    url_defs: &BTreeMap<String, String>,
    class_fields: Option<&HashMap<String, String>>,
) -> FlowExpr {
    let raw = pos.text(node).trim();
    match node.kind() {
        "string" | "string_literal" => {
            if let Some(s) = unquote_simple(raw) {
                return FlowExpr::Const(s);
            }
            // Python f-string `f"{BASE}{path}"`
            let mut parts = Vec::new();
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                match ch.kind() {
                    "string_content" => parts.push(FlowExpr::Const(pos.text(ch).to_owned())),
                    "interpolation" => {
                        if let Some(inner) = ch.named_child(0) {
                            parts.push(build_flow_expr(inner, params, pos, url_defs, class_fields));
                        }
                    }
                    _ => {}
                }
            }
            if !parts.is_empty() {
                return FlowExpr::Concat(parts);
            }
            FlowExpr::Unknown
        }
        "template_string" => {
            let mut parts = Vec::new();
            let mut c = node.walk();
            for ch in node.named_children(&mut c) {
                match ch.kind() {
                    "string_fragment" => parts.push(FlowExpr::Const(pos.text(ch).to_owned())),
                    "template_substitution" => {
                        if let Some(inner) = ch.named_child(0) {
                            parts.push(build_flow_expr(inner, params, pos, url_defs, class_fields));
                        }
                    }
                    _ => {}
                }
            }
            if parts.is_empty()
                && let Some(s) = unquote_simple(raw)
            {
                return FlowExpr::Const(s);
            }
            FlowExpr::Concat(parts)
        }
        "identifier" => {
            for p in params {
                if p.name.as_deref() == Some(raw) {
                    return FlowExpr::Param {
                        idx: p.idx,
                        default: p.default_str.clone().map(|d| Box::new(FlowExpr::Const(d))),
                    };
                }
                if let Some((prop, def)) = p.destructured.get(raw) {
                    return FlowExpr::ParamProp {
                        idx: p.idx,
                        prop: prop.clone(),
                        default: def.clone().map(|d| Box::new(FlowExpr::Const(d))),
                    };
                }
            }
            if let Some(val) = url_defs.get(raw) {
                return FlowExpr::SymPrefix {
                    prefix: val.clone(),
                    sym: raw.to_owned(),
                };
            }
            FlowExpr::Unknown
        }
        "member_expression" | "attribute" => {
            if let (Some(obj), Some(prop)) = (
                node.child_by_field_name("object"),
                node.child_by_field_name("property")
                    .or_else(|| node.child_by_field_name("attribute")),
            ) {
                let ot = pos.text(obj).trim();
                let pt = pos.text(prop).trim();
                if matches!(ot, "this" | "self" | "cls") {
                    if let Some(val) = class_fields.and_then(|m| m.get(pt)) {
                        return FlowExpr::Const(val.clone());
                    }
                    return FlowExpr::Field(pt.to_owned());
                }
                for p in params {
                    if p.name.as_deref() == Some(ot) {
                        return FlowExpr::ParamProp {
                            idx: p.idx,
                            prop: pt.to_owned(),
                            default: None,
                        };
                    }
                }
            }
            FlowExpr::Unknown
        }
        "binary_expression" | "binary_operator" => {
            if let (Some(l), Some(r)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                let lf = build_flow_expr(l, params, pos, url_defs, class_fields);
                let rf = build_flow_expr(r, params, pos, url_defs, class_fields);
                return FlowExpr::Concat(vec![lf, rf]);
            }
            FlowExpr::Unknown
        }
        "new_expression" => {
            if let (Some(ctor), Some(args)) = (
                node.child_by_field_name("constructor"),
                node.child_by_field_name("arguments"),
            ) && pos.text(ctor).trim() == "URL"
                && let (Some(rel), Some(base)) = (args.named_child(0), args.named_child(1))
            {
                let bf = build_flow_expr(base, params, pos, url_defs, class_fields);
                let rf = build_flow_expr(rel, params, pos, url_defs, class_fields);
                return FlowExpr::Concat(vec![bf, rf]);
            }
            FlowExpr::Unknown
        }
        _ => FlowExpr::Unknown,
    }
}

fn extract_method_flow<'t>(node: Node<'t>, params: &[ParamSpec], pos: CstPos<'_>) -> MethodFlow {
    let raw = pos.text(node).trim();
    if let Some(s) = unquote_simple(raw)
        && let Some(v) = normalize_verb(&s)
    {
        return MethodFlow::Fixed(v);
    }
    if node.kind() == "object" {
        if let Some(mval) = obj_prop_value(node, "method", pos) {
            return extract_method_flow(mval, params, pos);
        }
        return MethodFlow::DefaultGet;
    }
    if matches!(node.kind(), "identifier" | "shorthand_property_identifier") {
        for p in params {
            if p.name.as_deref() == Some(raw) {
                return if p.destructured.is_empty() {
                    MethodFlow::FromParam {
                        idx: p.idx,
                        prop: None,
                        default: p.default_str.as_deref().and_then(normalize_verb),
                    }
                } else {
                    MethodFlow::FromOptionsParam(p.idx)
                };
            }
            if let Some((prop, def)) = p.destructured.get(raw) {
                return MethodFlow::FromParam {
                    idx: p.idx,
                    prop: Some(prop.clone()),
                    default: def.as_deref().and_then(normalize_verb),
                };
            }
        }
    }
    if (node.kind() == "member_expression" || node.kind() == "attribute")
        && let (Some(obj), Some(prop)) = (
            node.child_by_field_name("object"),
            node.child_by_field_name("property")
                .or_else(|| node.child_by_field_name("attribute")),
        )
    {
        let ot = pos.text(obj).trim();
        let pt = pos.text(prop).trim();
        for p in params {
            if p.name.as_deref() == Some(ot) {
                return MethodFlow::FromParam {
                    idx: p.idx,
                    prop: Some(pt.to_owned()),
                    default: None,
                };
            }
        }
    }
    MethodFlow::DefaultGet
}

fn parse_params(fn_node: Node<'_>, pos: CstPos<'_>, skip_py_self: bool) -> Vec<ParamSpec> {
    let mut raw_nodes = Vec::new();
    if let Some(single) = fn_node.child_by_field_name("parameter") {
        raw_nodes.push(single);
    } else if let Some(list) = fn_node.child_by_field_name("parameters") {
        let mut c = list.walk();
        for ch in list.named_children(&mut c) {
            raw_nodes.push(ch);
        }
    }
    let mut out = Vec::new();
    let mut logical_idx = 0usize;
    for (i, mut p) in raw_nodes.into_iter().enumerate() {
        let ptxt = pos.text(p).trim();
        if i == 0 && skip_py_self && (ptxt == "self" || ptxt == "cls") {
            continue;
        }
        let mut default_str: Option<String> = None;
        if matches!(p.kind(), "required_parameter" | "optional_parameter") {
            if let Some(v) = p.child_by_field_name("value") {
                default_str = unquote_simple(pos.text(v).trim());
            }
            if let Some(pat) = p.child_by_field_name("pattern") {
                p = pat;
            }
        } else if matches!(
            p.kind(),
            "assignment_pattern" | "default_parameter" | "typed_default_parameter"
        ) {
            if let Some(v) = p
                .child_by_field_name("right")
                .or_else(|| p.child_by_field_name("value"))
            {
                default_str = unquote_simple(pos.text(v).trim());
            }
            if let Some(l) = p
                .child_by_field_name("left")
                .or_else(|| p.child_by_field_name("name"))
            {
                p = l;
            }
        } else if p.kind() == "typed_parameter"
            && let Some(first) = p.named_child(0)
        {
            p = first;
        }

        let mut spec = ParamSpec {
            idx: logical_idx,
            name: None,
            destructured: HashMap::new(),
            default_str,
        };
        if p.kind() == "identifier" {
            spec.name = Some(pos.text(p).trim().to_owned());
        } else if p.kind() == "object_pattern" {
            let mut oc = p.walk();
            for prop in p.named_children(&mut oc) {
                match prop.kind() {
                    "shorthand_property_identifier_pattern" => {
                        let nm = pos.text(prop).trim().to_owned();
                        spec.destructured.insert(nm.clone(), (nm, None));
                    }
                    "assignment_pattern" | "object_assignment_pattern" => {
                        if let (Some(l), Some(r)) = (
                            prop.child_by_field_name("left"),
                            prop.child_by_field_name("right"),
                        ) {
                            let nm = pos.text(l).trim().to_owned();
                            let def = unquote_simple(pos.text(r).trim());
                            spec.destructured.insert(nm.clone(), (nm, def));
                        }
                    }
                    "pair_pattern" => {
                        if let (Some(k), Some(v)) = (
                            prop.child_by_field_name("key"),
                            prop.child_by_field_name("value"),
                        ) {
                            let prop_name = pos.text(k).trim().trim_matches(['\'', '"']).to_owned();
                            if v.kind() == "identifier" {
                                spec.destructured
                                    .insert(pos.text(v).trim().to_owned(), (prop_name, None));
                            } else if v.kind() == "assignment_pattern"
                                && let (Some(vl), Some(vr)) = (
                                    v.child_by_field_name("left"),
                                    v.child_by_field_name("right"),
                                )
                            {
                                spec.destructured.insert(
                                    pos.text(vl).trim().to_owned(),
                                    (prop_name, unquote_simple(pos.text(vr).trim())),
                                );
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        out.push(spec);
        logical_idx += 1;
    }
    out
}

fn collect_class_base_fields(
    root: Node<'_>,
    pos: CstPos<'_>,
    is_py: bool,
    url_defs: &BTreeMap<String, String>,
) -> HashMap<String, HashMap<String, String>> {
    let mut out: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "public_field_definition"
            && let (Some(name_n), Some(val)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("value"),
            )
            && let Some(owner) = enclosing_class_name(node, pos)
            && let Some(s) = eval_const_str(val, pos, url_defs)
        {
            out.entry(owner)
                .or_default()
                .insert(pos.text(name_n).trim().to_owned(), s);
        } else if (node.kind() == "assignment_expression" || node.kind() == "assignment")
            && let (Some(l), Some(r)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            )
            && (l.kind() == "member_expression" || l.kind() == "attribute")
            && let (Some(obj), Some(prop)) = (
                l.child_by_field_name("object"),
                l.child_by_field_name("property")
                    .or_else(|| l.child_by_field_name("attribute")),
            )
        {
            let ot = pos.text(obj).trim();
            if ((is_py && (ot == "self" || ot == "cls")) || (!is_py && ot == "this"))
                && let Some(owner) = enclosing_class_name(node, pos)
                && let Some(s) = eval_const_str(r, pos, url_defs)
            {
                out.entry(owner)
                    .or_default()
                    .insert(pos.text(prop).trim().to_owned(), s);
            }
        }
        let mut c = node.walk();
        for ch in node.named_children(&mut c) {
            stack.push(ch);
        }
    }
    out
}

fn eval_const_str(
    node: Node<'_>,
    pos: CstPos<'_>,
    url_defs: &BTreeMap<String, String>,
) -> Option<String> {
    let raw = pos.text(node).trim();
    if let Some(s) = unquote_simple(raw) {
        return Some(s);
    }
    if matches!(node.kind(), "identifier" | "shorthand_property_identifier") {
        return url_defs.get(raw).cloned();
    }
    None
}

fn eval_call_args(args: Node<'_>, pos: CstPos<'_>, url_defs: &BTreeMap<String, String>) -> Vec<ArgValue> {
    let mut out = Vec::new();
    let mut c = args.walk();
    for ch in args.named_children(&mut c) {
        let raw = pos.text(ch).trim();
        if let Some(s) = unquote_simple(raw) {
            out.push(ArgValue::Str { value: s, sym: None });
        } else if ch.kind() == "identifier" {
            if let Some(v) = url_defs.get(raw) {
                out.push(ArgValue::Str {
                    value: v.clone(),
                    sym: Some(raw.to_owned()),
                });
            } else {
                out.push(ArgValue::DynamicIdent);
            }
        } else if ch.kind() == "object" {
            let mut map = HashMap::new();
            let mut oc = ch.walk();
            for pair in ch.named_children(&mut oc) {
                if pair.kind() == "pair"
                    && let (Some(k), Some(v)) = (
                        pair.child_by_field_name("key"),
                        pair.child_by_field_name("value"),
                    )
                {
                    let key = pos.text(k).trim().trim_matches(['\'', '"']).to_owned();
                    let vr = pos.text(v).trim();
                    if let Some(s) = unquote_simple(vr) {
                        map.insert(key, (s, None));
                    } else if v.kind() == "identifier"
                        && let Some(val) = url_defs.get(vr)
                    {
                        map.insert(key, (val.clone(), Some(vr.to_owned())));
                    }
                }
            }
            out.push(ArgValue::Obj(map));
        } else {
            out.push(ArgValue::Other);
        }
    }
    out
}

fn obj_prop_value<'t>(obj: Node<'t>, key: &str, pos: CstPos<'_>) -> Option<Node<'t>> {
    let mut c = obj.walk();
    for ch in obj.named_children(&mut c) {
        match ch.kind() {
            "pair" => {
                if let (Some(k), Some(v)) = (
                    ch.child_by_field_name("key"),
                    ch.child_by_field_name("value"),
                ) && pos.text(k).trim().trim_matches(['\'', '"']) == key
                {
                    return Some(v);
                }
            }
            "shorthand_property_identifier" if pos.text(ch).trim() == key => {
                return Some(ch);
            }
            _ => {}
        }
    }
    None
}

fn py_kwarg<'t>(args: Node<'t>, name: &str, pos: CstPos<'_>) -> Option<Node<'t>> {
    let mut c = args.walk();
    for ch in args.named_children(&mut c) {
        if ch.kind() == "keyword_argument"
            && let (Some(k), Some(v)) = (
                ch.child_by_field_name("name"),
                ch.child_by_field_name("value"),
            )
            && pos.text(k).trim() == name
        {
            return Some(v);
        }
    }
    None
}

fn enclosing_class_name(node: Node<'_>, pos: CstPos<'_>) -> Option<String> {
    let mut cur = node.parent();
    while let Some(p) = cur {
        if matches!(p.kind(), "class_declaration" | "class_definition" | "class")
            && let Some(n) = p.child_by_field_name("name")
        {
            return Some(pos.text(n).trim().to_owned());
        }
        cur = p.parent();
    }
    None
}

fn enclosing_fn_name(node: Node<'_>, pos: CstPos<'_>) -> Option<String> {
    let mut cur = node.parent();
    while let Some(p) = cur {
        if matches!(
            p.kind(),
            "function_declaration" | "function_definition" | "method_definition"
        ) && let Some(n) = p.child_by_field_name("name")
        {
            return Some(pos.text(n).trim().to_owned());
        }
        cur = p.parent();
    }
    None
}

fn normalize_verb(s: &str) -> Option<String> {
    match s.trim().to_ascii_uppercase().as_str() {
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS" => {
            Some(s.trim().to_ascii_uppercase())
        }
        _ => None,
    }
}

fn unquote_simple(s: &str) -> Option<String> {
    let s = s.trim();
    for q in ["\"", "'", "`"] {
        if let Some(inner) = s.strip_prefix(q).and_then(|x| x.strip_suffix(q)) {
            if q == "`" && inner.contains("${") {
                return None;
            }
            return Some(inner.to_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use pano_grammars::{LanguageId, language_for};
    use tree_sitter::Parser;

    #[test]
    fn summarizes_class_field_base_url_and_destructured_method_default() {
        let src = r#"
class Api {
  baseUrl = "/api/v2";
  req({ url, method = "POST" }) {
    return fetch(this.baseUrl + url, { method });
  }
  create() {
    return this.req({ url: "/orders" });
  }
}
"#;
        let mut parser = Parser::new();
        parser.set_language(&language_for(LanguageId::TypeScript)).unwrap();
        let tree = parser.parse(src, None).unwrap();
        let pos = CstPos {
            source: src,
            map: None,
            line_offset: 0,
        };
        let res = summarize_and_expand(tree.root_node(), pos, "typescript", &BTreeMap::new());
        assert_eq!(res.summaries.len(), 1);
        assert!(
            res.client_calls
                .iter()
                .any(|c| c.url == "/api/v2/orders" && c.method == "POST"),
            "expected /api/v2/orders POST, got {:?}",
            res.client_calls
        );
    }

    #[test]
    fn summarizes_python_multi_param_wrapper() {
        let src = r#"
import requests
def call(method, path):
    return requests.request(method, "http://h" + path)
def run():
    return call("PUT", "/api/items")
"#;
        let mut parser = Parser::new();
        parser.set_language(&language_for(LanguageId::Python)).unwrap();
        let tree = parser.parse(src, None).unwrap();
        let pos = CstPos {
            source: src,
            map: None,
            line_offset: 0,
        };
        let res = summarize_and_expand(tree.root_node(), pos, "python", &BTreeMap::new());
        assert_eq!(res.summaries.len(), 1);
        assert!(
            res.client_calls
                .iter()
                .any(|c| c.url == "/api/items" && c.method == "PUT"),
            "expected /api/items PUT, got {:?}",
            res.client_calls
        );
    }
}
