//! Formal 14-predicate EBNF Selector Algebra parser (`pano-query::selector`).
//!
//! Deterministic recursive-descent parser with zero backtracking, `<0.1 ms` parse
//! latency, shell-safe unquoted aliases, bare-token auto-classification, and
//! rustc-style span diagnostics (`E101`–`E107`).

use std::fmt;

use pano_core::{ContractKind, NodeKind};
use serde::{Deserialize, Serialize};

/// Maximum traversal hop depth allowed by `<-N`, `->N`, `<->N`, and `*`.
pub const MAX_TRAVERSAL_DEPTH: u8 = 10;

/// Valid predicate names supported by the Selector Algebra.
pub const VALID_PREDICATES: &[&str] = &[
    "sym", "pkg", "repo", "file", "kind", "diff", "dead", "orphans", "contract", "test",
    "observed", "cycles", "impl", "lit", "literal", "gen", "in", "out",
];

/// Source byte span `[start, end)` within the selector input string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ByteSpan {
    pub start: usize,
    pub end: usize,
}

impl ByteSpan {
    #[must_use]
    pub const fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }
}

/// Actionable rustc-style diagnostic error returned by [`parse_selector`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectorError {
    /// Stable diagnostic code (`E101`–`E107`).
    pub code: String,
    /// Original raw selector string.
    pub input: String,
    /// Byte span `(start, end)` inside `input`.
    pub span: (usize, usize),
    /// Primary error message.
    pub message: String,
    /// Actionable fix or usage hint.
    pub hint: String,
}

impl SelectorError {
    /// Render a rustc-style multi-line caret diagnostic.
    #[must_use]
    pub fn format_rustc(&self) -> String {
        let len = self.input.len();
        let start = self.span.0.min(len);
        let end = self.span.1.min(len).max(start);
        let col = self.input[..start].chars().count() + 1;
        let caret_offset = self.input[..start].chars().count();
        let caret_len = self.input[start..end].chars().count().max(1);
        let carets = "^".repeat(caret_len);
        let pad = " ".repeat(caret_offset);

        let mut out = String::new();
        out.push_str(&format!("error[{}]: {}\n", self.code, self.message));
        out.push_str(&format!("  --> selector:1:{col}\n"));
        out.push_str("   |\n");
        out.push_str(&format!(" 1 | {}\n", self.input));
        out.push_str(&format!("   | {pad}{carets}\n"));
        if !self.hint.is_empty() {
            out.push_str("   |\n");
            out.push_str(&format!("   = hint: {}\n", self.hint));
        }
        out
    }
}

impl fmt::Display for SelectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_rustc())
    }
}

impl std::error::Error for SelectorError {}

/// Dead-code scope selector for `dead:[mode]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeadMode {
    #[default]
    Private,
    Exported,
    All,
}

/// Unreachable orphan-file scope selector for `orphans:[mode]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrphanMode {
    #[default]
    Src,
    All,
}

/// Runtime/test observation source filter for `observed:[src]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservedSourceFilter {
    #[default]
    All,
    Coverage,
    Trace,
    Test,
}

/// Contract health status token accepted by `contract:`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContractStatusFilter {
    Matched,
    Orphan,
    Drift,
    Undef,
}

/// Individual token inside `contract:<t1,t2,...>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContractFilterToken {
    Kind(ContractKind),
    Status(ContractStatusFilter),
}

/// Traversal direction for postfix `<-N`, `->N`, `<->N`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraversalDir {
    /// Incoming edges / callers (`<-N`).
    Callers,
    /// Outgoing edges / callees (`->N`).
    Callees,
    /// Bidirectional neighborhood (`<->N`).
    Both,
}

/// Atomic predicate leaf in the Selector Algebra AST.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "pred", rename_all = "snake_case")]
pub enum Predicate {
    /// `sym:<name>` or bare symbol token (`bare = true` enables ranked symbol-bag semantics in `find`).
    Sym { name: String, bare: bool },
    /// `pkg:[name]` (`None` resolves to the active package for `cwd`).
    Pkg(Option<String>),
    /// `repo:[name|glob|.|*|all|a,b]` (`None` or `.` resolves to the active nested repo for `cwd`).
    Repo(Option<String>),
    /// `file:<path_or_glob>`
    File(String),
    /// `kind:<k1,k2,...>`
    Kind(Vec<NodeKind>),
    /// `diff:[rev_range]` (`None` = uncommitted working tree + staged).
    Diff(Option<String>),
    /// `dead:[private|exported|all]`
    Dead(DeadMode),
    /// `orphans:[src|all]`
    Orphans(OrphanMode),
    /// `contract:[types_and_or_statuses]` (empty = all persisted contracts).
    Contract(Vec<ContractFilterToken>),
    /// `test:[optional_glob]`
    Test(Option<String>),
    /// `observed:[all|coverage|trace|test]`
    Observed(ObservedSourceFilter),
    /// `cycles:`
    Cycles,
    /// `impl:<TypeName>`
    Impl(String),
    /// `lit:<text>` or quoted string literal.
    Lit(String),
    /// `gen:` (generated/vendored files).
    Gen,
}

/// Compiled Selector Algebra AST node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum SelectorExpr {
    /// Atomic predicate or bare token.
    Predicate(Predicate),
    /// Set negation (`~expr` or `not expr`).
    Not(Box<SelectorExpr>),
    /// Postfix graph traversal (`expr <-N`, `expr ->N`, `expr <->N`).
    Traverse {
        expr: Box<SelectorExpr>,
        dir: TraversalDir,
        depth: u8,
    },
    /// Shortest guarded flow path (`from ~> to`, `from ~>N to`, or `from flow: to`).
    /// Chained flows (`A ~> B ~> C`) associate left as nested `Flow` nodes and can be
    /// unrolled into ordered waypoint legs via [`Self::flatten_flow_chain`].
    Flow {
        from: Box<SelectorExpr>,
        to: Box<SelectorExpr>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_hops: Option<u8>,
    },
    /// Set intersection (`A & B`, `A and B`, or implicit whitespace juxtaposition).
    And {
        lhs: Box<SelectorExpr>,
        rhs: Box<SelectorExpr>,
        /// True when formed by whitespace juxtaposition (used by `find` to recognize
        /// multi-token symbol bags like `DataRequest task`).
        implicit: bool,
    },
    /// Set difference (`A - B` or `A \ B`).
    Diff {
        lhs: Box<SelectorExpr>,
        rhs: Box<SelectorExpr>,
    },
    /// Set union (`A | B`, `A + B`, `A or B`).
    Or {
        lhs: Box<SelectorExpr>,
        rhs: Box<SelectorExpr>,
    },
}

impl SelectorExpr {
    /// If the entire expression is a sequence of whitespace-juxtaposed bare symbol
    /// tokens (e.g. `DataRequest task` or `AuthService.login issueJwt`), return all
    /// tokens in source order.
    #[must_use]
    pub fn as_bare_symbol_bag(&self) -> Option<Vec<&str>> {
        let mut out = Vec::new();
        if self.collect_bare_bag(&mut out) && !out.is_empty() {
            Some(out)
        } else {
            None
        }
    }

    fn collect_bare_bag<'a>(&'a self, out: &mut Vec<&'a str>) -> bool {
        match self {
            Self::Predicate(Predicate::Sym { name, bare: true }) => {
                out.push(name.as_str());
                true
            }
            Self::And {
                lhs,
                rhs,
                implicit: true,
            } => lhs.collect_bare_bag(out) && rhs.collect_bare_bag(out),
            _ => false,
        }
    }

    /// If the expression is a conjunction of *scope* predicates (`file:`, `pkg:`, `kind:`,
    /// `test:`, `gen:`, and `~`/`|`/`&` combinations of them) with a bare symbol bag, return
    /// the scope expression and the bag tokens. `find` ranks the bag and keeps only matches
    /// inside the scope, instead of intersecting every bag token as a hard filter.
    #[must_use]
    pub fn as_scoped_bag(&self) -> Option<(&Self, Vec<&str>)> {
        let Self::And { lhs, rhs, .. } = self else {
            return None;
        };
        for (scope, bag) in [(lhs, rhs), (rhs, lhs)] {
            if scope.is_scope_only() {
                if let Some(tokens) = bag.as_bare_symbol_bag() {
                    return Some((scope.as_ref(), tokens));
                }
            }
        }
        None
    }

    /// Unroll a flow expression (`A ~> B`, `A ~>4 B`, or chained `A ~> B ~> C`) into its
    /// ordered waypoint legs `[A, B, ...]` and per-leg optional hop caps `[max_hops_0, ...]`.
    #[must_use]
    pub fn flatten_flow_chain(&self) -> Option<(Vec<&Self>, Vec<Option<u8>>)> {
        if !matches!(self, Self::Flow { .. }) {
            return None;
        }
        let mut rev_legs: Vec<&Self> = Vec::new();
        let mut rev_hops: Vec<Option<u8>> = Vec::new();
        let mut cur = self;
        while let Self::Flow { from, to, max_hops } = cur {
            rev_legs.push(to.as_ref());
            rev_hops.push(*max_hops);
            cur = from.as_ref();
        }
        rev_legs.push(cur);
        rev_legs.reverse();
        rev_hops.reverse();
        Some((rev_legs, rev_hops))
    }

    /// If the expression is a bare flow / waypoint chain (`A ~> B`, `A ~> B ~> C`) or a
    /// conjunction of scope predicates (`~test:`, `file:...`, `pkg:...`, etc.) with a flow
    /// (`scope & (A ~> B ~> C)`), return `(optional_scope, ordered_legs, per_leg_max_hops)`.
    #[allow(clippy::type_complexity)]
    #[must_use]
    pub fn as_scoped_flow_chain(&self) -> Option<(Option<&Self>, Vec<&Self>, Vec<Option<u8>>)> {
        if let Some((legs, hops)) = self.flatten_flow_chain() {
            return Some((None, legs, hops));
        }
        if let Self::And { lhs, rhs, .. } = self {
            if lhs.is_scope_only()
                && let Some((legs, hops)) = rhs.flatten_flow_chain()
            {
                return Some((Some(lhs.as_ref()), legs, hops));
            }
            if rhs.is_scope_only()
                && let Some((legs, hops)) = lhs.flatten_flow_chain()
            {
                return Some((Some(rhs.as_ref()), legs, hops));
            }
        }
        None
    }

    /// If the expression is a bare 2-leg flow (`A ~> B`) or a scoped 2-leg flow
    /// (`scope & (A ~> B)`), return `(optional_scope, from, to)`.
    #[must_use]
    pub fn as_scoped_flow(&self) -> Option<(Option<&Self>, &Self, &Self)> {
        match self {
            Self::Flow { from, to, .. } => Some((None, from.as_ref(), to.as_ref())),
            Self::And { lhs, rhs, .. } => {
                if lhs.is_scope_only()
                    && let Self::Flow { from, to, .. } = rhs.as_ref()
                {
                    return Some((Some(lhs.as_ref()), from.as_ref(), to.as_ref()));
                }
                if rhs.is_scope_only()
                    && let Self::Flow { from, to, .. } = lhs.as_ref()
                {
                    return Some((Some(rhs.as_ref()), from.as_ref(), to.as_ref()));
                }
                None
            }
            _ => None,
        }
    }

    fn is_scope_only(&self) -> bool {
        match self {
            Self::Predicate(
                Predicate::File(_)
                | Predicate::Pkg(_)
                | Predicate::Repo(_)
                | Predicate::Kind(_)
                | Predicate::Test(_)
                | Predicate::Gen,
            ) => true,
            Self::Not(inner) => inner.is_scope_only(),
            Self::And { lhs, rhs, .. } | Self::Or { lhs, rhs } | Self::Diff { lhs, rhs } => {
                lhs.is_scope_only() && rhs.is_scope_only()
            }
            _ => false,
        }
    }

    /// Return `true` if a flow (`A ~> B`) appears anywhere in this expression.
    #[must_use]
    pub fn mentions_flow(&self) -> bool {
        match self {
            Self::Flow { .. } => true,
            Self::Predicate(_) => false,
            Self::Not(inner) | Self::Traverse { expr: inner, .. } => inner.mentions_flow(),
            Self::And { lhs, rhs, .. } | Self::Or { lhs, rhs } | Self::Diff { lhs, rhs } => {
                lhs.mentions_flow() || rhs.mentions_flow()
            }
        }
    }

    /// Collect the symbol names this expression asks for. Skips negated operands: a name in
    /// `~foo` or `A - foo` is excluded from the result, so its absence is not a miss.
    pub fn requested_symbols<'a>(&'a self, out: &mut Vec<&'a str>) {
        match self {
            Self::Predicate(Predicate::Sym { name, .. }) => {
                if !out.contains(&name.as_str()) {
                    out.push(name);
                }
            }
            Self::Predicate(_) | Self::Not(_) => {}
            Self::Traverse { expr, .. } | Self::Diff { lhs: expr, .. } => {
                expr.requested_symbols(out);
            }
            Self::Flow { from: a, to: b, .. }
            | Self::And { lhs: a, rhs: b, .. }
            | Self::Or { lhs: a, rhs: b } => {
                a.requested_symbols(out);
                b.requested_symbols(out);
            }
        }
    }

    /// The positive `file:` patterns, when every match has to come from one of them or from its
    /// graph neighbors. `None` when a part of the query can match anywhere.
    #[must_use]
    pub fn file_scope(&self) -> Option<Vec<&str>> {
        match self {
            Self::Predicate(Predicate::File(pattern)) => Some(vec![pattern]),
            Self::Predicate(_) | Self::Not(_) => None,
            Self::Traverse { expr, .. } | Self::Diff { lhs: expr, .. } => expr.file_scope(),
            Self::And { lhs, rhs, .. } => match (lhs.file_scope(), rhs.file_scope()) {
                (Some(a), Some(b)) => Some([a, b].concat()),
                (a, b) => a.or(b),
            },
            Self::Or { lhs: a, rhs: b } | Self::Flow { from: a, to: b, .. } => {
                Some([a.file_scope()?, b.file_scope()?].concat())
            }
        }
    }

    /// True when the expression asks for a state of the repository (`diff:`, `dead:`), for which
    /// "nothing" is a valid answer.
    #[must_use]
    pub fn mentions_state(&self) -> bool {
        match self {
            Self::Predicate(p) => matches!(
                p,
                Predicate::Diff(_)
                    | Predicate::Dead(_)
                    | Predicate::Orphans(_)
                    | Predicate::Observed(_)
                    | Predicate::Cycles
            ),
            Self::Not(inner) | Self::Traverse { expr: inner, .. } => inner.mentions_state(),
            Self::Flow { from: a, to: b, .. }
            | Self::And { lhs: a, rhs: b, .. }
            | Self::Diff { lhs: a, rhs: b }
            | Self::Or { lhs: a, rhs: b } => a.mentions_state() || b.mentions_state(),
        }
    }

    /// Return `true` if `test:` appears explicitly anywhere in this expression.
    #[must_use]
    pub fn mentions_test(&self) -> bool {
        match self {
            Self::Predicate(Predicate::Test(_)) => true,
            Self::Predicate(_) => false,
            Self::Not(inner) | Self::Traverse { expr: inner, .. } => inner.mentions_test(),
            Self::Flow { from: a, to: b, .. }
            | Self::And { lhs: a, rhs: b, .. }
            | Self::Diff { lhs: a, rhs: b }
            | Self::Or { lhs: a, rhs: b } => a.mentions_test() || b.mentions_test(),
        }
    }

    /// Return `true` if `test:` appears in a **positive** (non-negated) position.
    ///
    /// A negated exclusion like `~test: & (query)` returns `false` so prod-scoped
    /// searches never accidentally enable `include_tests`.
    #[must_use]
    pub fn mentions_positive_test(&self) -> bool {
        self.mentions_test_with_polarity(true)
    }

    fn mentions_test_with_polarity(&self, positive: bool) -> bool {
        match self {
            Self::Predicate(Predicate::Test(_)) => positive,
            Self::Predicate(_) => false,
            Self::Not(inner) => inner.mentions_test_with_polarity(!positive),
            Self::Traverse { expr: inner, .. } => inner.mentions_test_with_polarity(positive),
            Self::Diff { lhs: a, rhs: b } => {
                a.mentions_test_with_polarity(positive)
                    || b.mentions_test_with_polarity(!positive)
            }
            Self::Flow { from: a, to: b, .. }
            | Self::And { lhs: a, rhs: b, .. }
            | Self::Or { lhs: a, rhs: b } => {
                a.mentions_test_with_polarity(positive)
                    || b.mentions_test_with_polarity(positive)
            }
        }
    }

    /// Return `true` if `gen:` appears explicitly anywhere in this expression.
    #[must_use]
    pub fn mentions_gen(&self) -> bool {
        match self {
            Self::Predicate(Predicate::Gen) => true,
            Self::Predicate(_) => false,
            Self::Not(inner) | Self::Traverse { expr: inner, .. } => inner.mentions_gen(),
            Self::Flow { from: a, to: b, .. }
            | Self::And { lhs: a, rhs: b, .. }
            | Self::Diff { lhs: a, rhs: b }
            | Self::Or { lhs: a, rhs: b } => a.mentions_gen() || b.mentions_gen(),
        }
    }

    /// Return `true` if `gen:` appears in a **positive** (non-negated) position.
    #[must_use]
    pub fn mentions_positive_gen(&self) -> bool {
        self.mentions_gen_with_polarity(true)
    }

    fn mentions_gen_with_polarity(&self, positive: bool) -> bool {
        match self {
            Self::Predicate(Predicate::Gen) => positive,
            Self::Predicate(_) => false,
            Self::Not(inner) => inner.mentions_gen_with_polarity(!positive),
            Self::Traverse { expr: inner, .. } => inner.mentions_gen_with_polarity(positive),
            Self::Diff { lhs: a, rhs: b } => {
                a.mentions_gen_with_polarity(positive)
                    || b.mentions_gen_with_polarity(!positive)
            }
            Self::Flow { from: a, to: b, .. }
            | Self::And { lhs: a, rhs: b, .. }
            | Self::Or { lhs: a, rhs: b } => {
                a.mentions_gen_with_polarity(positive) || b.mentions_gen_with_polarity(positive)
            }
        }
    }

    /// Compose shell-safe CLI flags (`--in`, `--out`, `--hops`, `--to`, `--and`)
    /// onto an already-parsed base selector, producing the exact same AST as
    /// symbolic operators.
    pub fn apply_cli_modifiers(
        mut self,
        in_depth: Option<u8>,
        out_depth: Option<u8>,
        hops_depth: Option<u8>,
        to_expr: Option<&str>,
        and_exprs: &[String],
    ) -> Result<Self, SelectorError> {
        if let Some(d) = in_depth {
            validate_depth_u8(d, "--in")?;
            self = Self::Traverse {
                expr: Box::new(self),
                dir: TraversalDir::Callers,
                depth: d,
            };
        }
        if let Some(d) = out_depth {
            validate_depth_u8(d, "--out")?;
            self = Self::Traverse {
                expr: Box::new(self),
                dir: TraversalDir::Callees,
                depth: d,
            };
        }
        if let Some(d) = hops_depth {
            validate_depth_u8(d, "--hops")?;
            self = Self::Traverse {
                expr: Box::new(self),
                dir: TraversalDir::Both,
                depth: d,
            };
        }
        if let Some(target) = to_expr {
            let rhs = parse_selector(target)?;
            self = Self::Flow {
                from: Box::new(self),
                to: Box::new(rhs),
                max_hops: None,
            };
        }
        for extra in and_exprs {
            let rhs = parse_selector(extra)?;
            self = Self::And {
                lhs: Box::new(self),
                rhs: Box::new(rhs),
                implicit: false,
            };
        }
        Ok(self)
    }
}

fn validate_depth_u8(depth: u8, flag: &str) -> Result<(), SelectorError> {
    if depth == 0 || depth > MAX_TRAVERSAL_DEPTH {
        return Err(SelectorError {
            code: "E104".to_string(),
            input: format!("{flag} {depth}"),
            span: (0, flag.len() + 1 + depth.to_string().len()),
            message: format!(
                "traversal depth `{depth}` exceeds safety cap (allowed 1..={MAX_TRAVERSAL_DEPTH})"
            ),
            hint: format!("use a depth in 1..={MAX_TRAVERSAL_DEPTH}"),
        });
    }
    Ok(())
}

// ============================================================================
// Lexer
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
    LParen,
    RParen,
    Pipe,
    Plus,
    Amp,
    Backslash,
    MinusOp, // whitespace-delimited ` - `
    Tilde,
    FlowArrow(Option<u8>),    // `~>` or `~>N` (optional hop depth 1..=MAX_TRAVERSAL_DEPTH)
    TravOp(TraversalDir, u8), // `<-N`, `->N`, `<->N` (depth parsed inline)
    Quoted(String),
    Predicate {
        name: String,
        arg: Option<String>,
        arg_quoted: bool,
    },
    Word(String),
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    span: ByteSpan,
}

struct Lexer<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Lexer<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn err(
        &self,
        code: &str,
        start: usize,
        end: usize,
        message: impl Into<String>,
        hint: impl Into<String>,
    ) -> SelectorError {
        SelectorError {
            code: code.to_string(),
            input: self.input.to_string(),
            span: (start, end),
            message: message.into(),
            hint: hint.into(),
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn tokenize(mut self) -> Result<Vec<Token>, SelectorError> {
        let mut tokens = Vec::new();
        while self.pos < self.bytes.len() {
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                break;
            }
            let start = self.pos;
            let b = self.bytes[self.pos];

            match b {
                b'(' => {
                    self.pos += 1;
                    tokens.push(Token {
                        kind: TokenKind::LParen,
                        span: ByteSpan::new(start, self.pos),
                    });
                }
                b')' => {
                    self.pos += 1;
                    tokens.push(Token {
                        kind: TokenKind::RParen,
                        span: ByteSpan::new(start, self.pos),
                    });
                }
                b'|' => {
                    self.pos += 1;
                    tokens.push(Token {
                        kind: TokenKind::Pipe,
                        span: ByteSpan::new(start, self.pos),
                    });
                }
                b'+' => {
                    self.pos += 1;
                    tokens.push(Token {
                        kind: TokenKind::Plus,
                        span: ByteSpan::new(start, self.pos),
                    });
                }
                b'&' => {
                    self.pos += 1;
                    tokens.push(Token {
                        kind: TokenKind::Amp,
                        span: ByteSpan::new(start, self.pos),
                    });
                }
                b'\\' => {
                    self.pos += 1;
                    tokens.push(Token {
                        kind: TokenKind::Backslash,
                        span: ByteSpan::new(start, self.pos),
                    });
                }
                b'~' => {
                    if self.peek_at(1) == Some(b'>') {
                        self.pos += 2;
                        let max_hops = self.lex_optional_flow_depth(start)?;
                        tokens.push(Token {
                            kind: TokenKind::FlowArrow(max_hops),
                            span: ByteSpan::new(start, self.pos),
                        });
                    } else {
                        self.pos += 1;
                        tokens.push(Token {
                            kind: TokenKind::Tilde,
                            span: ByteSpan::new(start, self.pos),
                        });
                    }
                }
                b'<' => {
                    if self.peek_at(1) == Some(b'-') && self.peek_at(2) == Some(b'>') {
                        self.pos += 3;
                        let depth = self.lex_optional_depth(start)?;
                        tokens.push(Token {
                            kind: TokenKind::TravOp(TraversalDir::Both, depth),
                            span: ByteSpan::new(start, self.pos),
                        });
                    } else if self.peek_at(1) == Some(b'-') {
                        self.pos += 2;
                        let depth = self.lex_optional_depth(start)?;
                        tokens.push(Token {
                            kind: TokenKind::TravOp(TraversalDir::Callers, depth),
                            span: ByteSpan::new(start, self.pos),
                        });
                    } else {
                        return Err(self.err(
                            "E107",
                            start,
                            start + 1,
                            "unexpected `<` (expected `<-N` or `<->N` traversal operator)",
                            "quote symbolic operators: pano blast 'AuthService <-2' or use --in 2",
                        ));
                    }
                }
                b'-' => {
                    if self.peek_at(1) == Some(b'>') {
                        self.pos += 2;
                        let depth = self.lex_optional_depth(start)?;
                        tokens.push(Token {
                            kind: TokenKind::TravOp(TraversalDir::Callees, depth),
                            span: ByteSpan::new(start, self.pos),
                        });
                    } else {
                        // Whitespace-delimited ` - ` is set difference; otherwise part of a bare token.
                        let prev_is_ws = start > 0 && self.bytes[start - 1].is_ascii_whitespace();
                        let next_is_ws = self
                            .peek_at(1)
                            .is_some_and(|c| c.is_ascii_whitespace());
                        if prev_is_ws && next_is_ws {
                            self.pos += 1;
                            tokens.push(Token {
                                kind: TokenKind::MinusOp,
                                span: ByteSpan::new(start, self.pos),
                            });
                        } else if prev_is_ws && self.peek_at(1).is_none() {
                            return Err(self.err(
                                "E106",
                                start,
                                start + 1,
                                "missing right-hand operand after set difference `-`",
                                "provide an expression after `-`, e.g. `pkg:api - test:`",
                            ));
                        } else {
                            let tok = self.lex_word_or_predicate()?;
                            tokens.push(tok);
                        }
                    }
                }
                b'>' => {
                    return Err(self.err(
                        "E107",
                        start,
                        start + 1,
                        "unexpected `>` (did your shell consume `<` or `-` as redirection?)",
                        "quote symbolic operators: pano blast 'AuthService ->2' or use --out 2",
                    ));
                }
                b'"' | b'\'' => {
                    let lit = self.lex_quoted()?;
                    tokens.push(Token {
                        kind: TokenKind::Quoted(lit),
                        span: ByteSpan::new(start, self.pos),
                    });
                }
                _ => {
                    let tok = self.lex_word_or_predicate()?;
                    tokens.push(tok);
                }
            }
        }
        Ok(tokens)
    }

    fn lex_optional_depth(&mut self, op_start: usize) -> Result<u8, SelectorError> {
        if self.peek() == Some(b'*') {
            self.pos += 1;
            return Ok(MAX_TRAVERSAL_DEPTH);
        }
        let num_start = self.pos;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.pos += 1;
        }
        if self.pos == num_start {
            // Check for e.g. `<-` followed immediately by non-separator invalid suffix like `<-abc`?
            // No, if whitespace or delimiter follows, default depth is 1.
            return Ok(1);
        }
        let raw = &self.input[num_start..self.pos];
        let parsed = raw.parse::<u32>().unwrap_or(u32::MAX);
        if parsed == 0 || parsed > u32::from(MAX_TRAVERSAL_DEPTH) {
            return Err(self.err(
                "E104",
                op_start,
                self.pos,
                format!("traversal depth `{raw}` exceeds safety cap (max {MAX_TRAVERSAL_DEPTH})"),
                format!(
                    "use `<-1`..`<-{MAX_TRAVERSAL_DEPTH}` or `<-*` (capped transitive closure at depth {MAX_TRAVERSAL_DEPTH})"
                ),
            ));
        }
        Ok(parsed as u8)
    }

    /// Parse optional hop-depth modifier immediately after `~>` (`~>4`, `~>10`, `~>*`).
    /// Returns `None` when omitted (default 8 hops); clamps depths above
    /// `MAX_TRAVERSAL_DEPTH` to `MAX_TRAVERSAL_DEPTH` and rejects `0` with `E104`.
    fn lex_optional_flow_depth(&mut self, op_start: usize) -> Result<Option<u8>, SelectorError> {
        if self.peek() == Some(b'*') {
            self.pos += 1;
            return Ok(Some(MAX_TRAVERSAL_DEPTH));
        }
        if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
            return Ok(None);
        }
        let num_start = self.pos;
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            self.pos += 1;
        }
        let raw = &self.input[num_start..self.pos];
        let parsed = raw.parse::<u32>().unwrap_or(u32::MAX);
        if parsed == 0 {
            return Err(self.err(
                "E104",
                op_start,
                self.pos,
                format!("flow hop depth `{raw}` must be at least 1 (allowed 1..={MAX_TRAVERSAL_DEPTH})"),
                format!("use `~>1`..`~>{MAX_TRAVERSAL_DEPTH}` or bare `~>` (default 8 hops)"),
            ));
        }
        Ok(Some(parsed.min(u32::from(MAX_TRAVERSAL_DEPTH)) as u8))
    }

    fn lex_quoted(&mut self) -> Result<String, SelectorError> {
        let start = self.pos;
        let quote = self.bytes[self.pos];
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if quote == b'"' && b == b'\\' {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return Err(self.err(
                        "E105",
                        start,
                        self.pos,
                        "unterminated escape sequence in quoted string",
                        "close the double-quoted string with `\"`",
                    ));
                }
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b't' => out.push('\t'),
                    b'r' => out.push('\r'),
                    _ => {
                        // An unknown escape keeps its backslash. The escaped character can be
                        // multi-byte, so step over all of it.
                        out.push('\\');
                        let ch = self.input[self.pos - 1..].chars().next().unwrap();
                        out.push(ch);
                        self.pos += ch.len_utf8() - 1;
                    }
                }
                continue;
            }
            if b == quote {
                self.pos += 1;
                return Ok(out);
            }
            let ch = self.input[self.pos..].chars().next().unwrap();
            out.push(ch);
            self.pos += ch.len_utf8();
        }
        Err(self.err(
            "E105",
            start,
            self.pos,
            "unclosed quoted string literal",
            format!("add a closing `{}` quote", quote as char),
        ))
    }

    fn lex_word_or_predicate(&mut self) -> Result<Token, SelectorError> {
        let start = self.pos;
        // Scan until whitespace, operator delimiter, or single `:` (allowing Rust `::` inside symbols!).
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if is_hard_delim(b) {
                break;
            }
            // Stop before `->` when attached directly to a symbol like `foo->2`.
            if b == b'-' && self.peek_at(1) == Some(b'>') {
                break;
            }
            if b == b':' {
                // `::` belongs to Rust/C++ qualified symbol paths (e.g. `std::io::Error`),
                // NOT a predicate separator!
                if self.peek_at(1) == Some(b':') {
                    self.pos += 2;
                    continue;
                }
                // Check whether the prefix before `:` is an identifier (predicate candidate).
                let prefix = &self.input[start..self.pos];
                if !prefix.is_empty()
                    && prefix
                        .bytes()
                        .all(|c| c.is_ascii_alphabetic() || c == b'_')
                {
                    // Consume ':'
                    self.pos += 1;
                    // Optional argument right after ':'
                    let (arg, arg_quoted) = match self.peek() {
                        None => (None, false),
                        Some(c) if c.is_ascii_whitespace() || is_arg_stop(c) => (None, false),
                        Some(b'"' | b'\'') => (Some(self.lex_quoted()?), true),
                        Some(_) => {
                            let arg_start = self.pos;
                            while self.pos < self.bytes.len() {
                                let c = self.bytes[self.pos];
                                if c.is_ascii_whitespace() || is_arg_stop(c) {
                                    break;
                                }
                                if c == b'-' && self.peek_at(1) == Some(b'>') {
                                    break;
                                }
                                self.pos += 1;
                            }
                            let raw = self.input[arg_start..self.pos].to_string();
                            (if raw.is_empty() { None } else { Some(raw) }, false)
                        }
                    };
                    return Ok(Token {
                        kind: TokenKind::Predicate {
                            name: prefix.to_ascii_lowercase(),
                            arg,
                            arg_quoted,
                        },
                        span: ByteSpan::new(start, self.pos),
                    });
                }
                // Otherwise `:` is part of a bare token (e.g. `file.rs:42` or `http://...`).
                self.pos += 1;
                continue;
            }
            let ch = self.input[self.pos..].chars().next().unwrap();
            self.pos += ch.len_utf8();
        }

        let word = self.input[start..self.pos].to_string();
        Ok(Token {
            kind: TokenKind::Word(word),
            span: ByteSpan::new(start, self.pos),
        })
    }
}

const fn is_hard_delim(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t'
            | b'\r'
            | b'\n'
            | b'('
            | b')'
            | b'&'
            | b'|'
            | b'+'
            | b'\\'
            | b'~'
            | b'<'
            | b'>'
            | b'"'
            | b'\''
    )
}

const fn is_arg_stop(b: u8) -> bool {
    matches!(b, b'(' | b')' | b'&' | b'|' | b'+' | b'\\' | b'~' | b'<' | b'>')
}

// ============================================================================
// Recursive-Descent Parser
// ============================================================================

struct Parser<'a> {
    input: &'a str,
    tokens: Vec<Token>,
    idx: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str, tokens: Vec<Token>) -> Self {
        Self {
            input,
            tokens,
            idx: 0,
        }
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.idx)
    }

    fn advance(&mut self) -> Option<Token> {
        if self.idx < self.tokens.len() {
            let tok = self.tokens[self.idx].clone();
            self.idx += 1;
            Some(tok)
        } else {
            None
        }
    }

    fn err(
        &self,
        code: &str,
        span: ByteSpan,
        message: impl Into<String>,
        hint: impl Into<String>,
    ) -> SelectorError {
        SelectorError {
            code: code.to_string(),
            input: self.input.to_string(),
            span: (span.start, span.end),
            message: message.into(),
            hint: hint.into(),
        }
    }

    fn parse_union(&mut self) -> Result<SelectorExpr, SelectorError> {
        let mut lhs = self.parse_diff()?;
        while let Some(tok) = self.peek() {
            let is_or = matches!(tok.kind, TokenKind::Pipe | TokenKind::Plus)
                || matches!(&tok.kind, TokenKind::Word(w) if w.eq_ignore_ascii_case("or"));
            if !is_or {
                break;
            }
            let op_span = self.advance().unwrap().span;
            if self.peek().is_none() {
                return Err(self.err(
                    "E106",
                    op_span,
                    "missing right-hand operand after union operator",
                    "provide an expression after `|`, `+`, or `or`",
                ));
            }
            let rhs = self.parse_diff()?;
            lhs = SelectorExpr::Or {
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_diff(&mut self) -> Result<SelectorExpr, SelectorError> {
        let mut lhs = self.parse_inter()?;
        while let Some(tok) = self.peek() {
            let is_diff = matches!(tok.kind, TokenKind::MinusOp | TokenKind::Backslash);
            if !is_diff {
                break;
            }
            let op_span = self.advance().unwrap().span;
            if self.peek().is_none() {
                return Err(self.err(
                    "E106",
                    op_span,
                    "missing right-hand operand after set difference operator",
                    "provide an expression after ` - ` or `\\`",
                ));
            }
            let rhs = self.parse_inter()?;
            lhs = SelectorExpr::Diff {
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_inter(&mut self) -> Result<SelectorExpr, SelectorError> {
        let mut lhs = self.parse_flow()?;
        while let Some(tok) = self.peek() {
            let explicit_and = matches!(tok.kind, TokenKind::Amp)
                || matches!(&tok.kind, TokenKind::Word(w) if w.eq_ignore_ascii_case("and"));
            if explicit_and {
                let op_span = self.advance().unwrap().span;
                if self.peek().is_none() {
                    return Err(self.err(
                        "E106",
                        op_span,
                        "missing right-hand operand after intersection operator",
                        "provide an expression after `&` or `and`",
                    ));
                }
                let rhs = self.parse_flow()?;
                lhs = SelectorExpr::And {
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                    implicit: false,
                };
            } else if self.starts_primary_or_unary(tok) {
                let rhs = self.parse_flow()?;
                lhs = SelectorExpr::And {
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                    implicit: true,
                };
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn starts_primary_or_unary(&self, tok: &Token) -> bool {
        match &tok.kind {
            TokenKind::LParen | TokenKind::Tilde | TokenKind::Quoted(_) => true,
            TokenKind::Predicate { name, .. } => name != "flow" && name != "in" && name != "out",
            TokenKind::Word(w) => {
                !w.eq_ignore_ascii_case("or") && !w.eq_ignore_ascii_case("and")
            }
            _ => false,
        }
    }

    fn parse_flow(&mut self) -> Result<SelectorExpr, SelectorError> {
        let mut lhs = self.parse_trav()?;
        while let Some(tok) = self.peek() {
            let is_flow_arrow = matches!(tok.kind, TokenKind::FlowArrow(_));
            let is_flow_pred = matches!(
                &tok.kind,
                TokenKind::Predicate { name, .. } if name == "flow"
            );
            if !is_flow_arrow && !is_flow_pred {
                break;
            }
            let op_tok = self.advance().unwrap();
            let (max_hops, rhs) = match op_tok.kind {
                TokenKind::FlowArrow(max_hops) => {
                    if self.peek().is_none() {
                        return Err(self.err(
                            "E106",
                            op_tok.span,
                            "missing target expression after `~>` flow operator",
                            "provide both source and target: `AuthService.login ~> issueJwt`",
                        ));
                    }
                    (max_hops, self.parse_trav()?)
                }
                TokenKind::Predicate {
                    arg: Some(target),
                    arg_quoted,
                    ..
                } => {
                    let expr = if arg_quoted {
                        SelectorExpr::Predicate(Predicate::Lit(target))
                    } else {
                        classify_bare_token(&target)
                    };
                    (None, expr)
                }
                _ => {
                    if self.peek().is_none() {
                        return Err(self.err(
                            "E106",
                            op_tok.span,
                            "missing target expression after `~>` flow operator",
                            "provide both source and target: `AuthService.login ~> issueJwt`",
                        ));
                    }
                    (None, self.parse_trav()?)
                }
            };
            lhs = SelectorExpr::Flow {
                from: Box::new(lhs),
                to: Box::new(rhs),
                max_hops,
            };
        }
        Ok(lhs)
    }

    fn parse_trav(&mut self) -> Result<SelectorExpr, SelectorError> {
        let mut expr = self.parse_unary()?;
        while let Some(tok) = self.peek() {
            match &tok.kind {
                TokenKind::TravOp(dir, depth) => {
                    let dir = *dir;
                    let depth = *depth;
                    self.advance();
                    expr = SelectorExpr::Traverse {
                        expr: Box::new(expr),
                        dir,
                        depth,
                    };
                }
                TokenKind::Predicate { name, arg, .. } if name == "in" || name == "out" => {
                    let dir = if name == "in" {
                        TraversalDir::Callers
                    } else {
                        TraversalDir::Callees
                    };
                    let arg_clone = arg.clone();
                    let span = tok.span;
                    self.advance();
                    let depth = self.parse_predicate_depth(arg_clone.as_deref(), span)?;
                    expr = SelectorExpr::Traverse {
                        expr: Box::new(expr),
                        dir,
                        depth,
                    };
                }
                _ => break,
            }
        }
        Ok(expr)
    }

    fn parse_predicate_depth(
        &self,
        arg: Option<&str>,
        span: ByteSpan,
    ) -> Result<u8, SelectorError> {
        let Some(raw) = arg else {
            return Ok(1);
        };
        if raw == "*" {
            return Ok(MAX_TRAVERSAL_DEPTH);
        }
        let parsed = raw.parse::<u32>().map_err(|_| {
            self.err(
                "E104",
                span,
                format!("invalid traversal depth `{raw}`"),
                format!("use a depth in 1..={MAX_TRAVERSAL_DEPTH} or `*`"),
            )
        })?;
        if parsed == 0 || parsed > u32::from(MAX_TRAVERSAL_DEPTH) {
            return Err(self.err(
                "E104",
                span,
                format!("traversal depth `{raw}` exceeds safety cap (max {MAX_TRAVERSAL_DEPTH})"),
                format!("use `1`..`{MAX_TRAVERSAL_DEPTH}` or `*`"),
            ));
        }
        Ok(parsed as u8)
    }

    fn parse_unary(&mut self) -> Result<SelectorExpr, SelectorError> {
        if let Some(tok) = self.peek() {
            let is_not = matches!(tok.kind, TokenKind::Tilde)
                || matches!(&tok.kind, TokenKind::Word(w) if w.eq_ignore_ascii_case("not"));
            if is_not {
                let op_span = self.advance().unwrap().span;
                if self.peek().is_none() {
                    return Err(self.err(
                        "E106",
                        op_span,
                        "missing expression after negation operator",
                        "follow `~` or `not` with a predicate, e.g. `~test:`",
                    ));
                }
                let inner = self.parse_unary()?;
                return Ok(SelectorExpr::Not(Box::new(inner)));
            }
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<SelectorExpr, SelectorError> {
        let Some(tok) = self.advance() else {
            let end = self.input.len();
            return Err(self.err(
                "E106",
                ByteSpan::new(end, end),
                "unexpected end of selector expression",
                "provide a symbol, predicate (e.g. `diff:`), or parenthesized expression",
            ));
        };

        match tok.kind {
            TokenKind::LParen => {
                let open_span = tok.span;
                let inner = self.parse_union()?;
                match self.peek() {
                    Some(t) if matches!(t.kind, TokenKind::RParen) => {
                        self.advance();
                        Ok(inner)
                    }
                    _ => Err(self.err(
                        "E105",
                        open_span,
                        "unclosed `(` in selector expression",
                        "add a matching closing `)`",
                    )),
                }
            }
            TokenKind::Quoted(lit) => Ok(SelectorExpr::Predicate(Predicate::Lit(lit))),
            TokenKind::Word(word) => Ok(classify_bare_token(&word)),
            TokenKind::Predicate {
                name,
                arg,
                arg_quoted: _,
            } => self.build_predicate(&name, arg.as_deref(), tok.span),
            TokenKind::TravOp(dir, _) => {
                let sym = match dir {
                    TraversalDir::Callers => "<-",
                    TraversalDir::Callees => "->",
                    TraversalDir::Both => "<->",
                };
                Err(self.err(
                    "E107",
                    tok.span,
                    format!(
                        "missing left-hand operand before `{sym}` (did your shell consume part of the expression?)"
                    ),
                    "quote symbolic operators: pano blast 'AuthService <-2' or use --in 2",
                ))
            }
            _ => Err(self.err(
                "E106",
                tok.span,
                "unexpected operator where a predicate or symbol was expected",
                "check operator placement or wrap sub-expressions in parentheses",
            )),
        }
    }

    fn build_predicate(
        &self,
        name: &str,
        arg: Option<&str>,
        span: ByteSpan,
    ) -> Result<SelectorExpr, SelectorError> {
        let pred = match name {
            "sym" => {
                let val = require_arg(self, "sym", arg, span, "sym:AuthService")?;
                Predicate::Sym {
                    name: val.to_string(),
                    bare: false,
                }
            }
            "pkg" => Predicate::Pkg(arg.map(str::to_string)),
            "repo" => Predicate::Repo(arg.map(str::to_string)),
            "file" => {
                let val = require_arg(self, "file", arg, span, "file:src/auth/**")?;
                Predicate::File(val.to_string())
            }
            "kind" => {
                let val = require_arg(self, "kind", arg, span, "kind:fn,method")?;
                let mut kinds = Vec::new();
                for part in val.split(',').filter(|s| !s.is_empty()) {
                    let k = parse_node_kind_alias(part).ok_or_else(|| {
                        self.err(
                            "E103",
                            span,
                            match closest(part, VALID_KINDS) {
                                Some(best) => format!(
                                    "unknown node kind `{part}` in `kind:` (did you mean `{best}`?)"
                                ),
                                None => format!("unknown node kind `{part}` in `kind:`"),
                            },
                            format!("valid kinds: {}", VALID_KINDS.join(", ")),
                        )
                    })?;
                    if !kinds.contains(&k) {
                        kinds.push(k);
                    }
                }
                if kinds.is_empty() {
                    return Err(self.err(
                        "E102",
                        span,
                        "empty kind list in `kind:` predicate",
                        "example: `kind:fn,method`",
                    ));
                }
                Predicate::Kind(kinds)
            }
            "diff" => Predicate::Diff(arg.map(str::to_string)),
            "dead" => {
                let mode = match arg {
                    None | Some("private") => DeadMode::Private,
                    Some("exported") => DeadMode::Exported,
                    Some("all") => DeadMode::All,
                    Some(other) => {
                        return Err(self.err(
                            "E103",
                            span,
                            format!("invalid `dead:` mode `{other}`"),
                            "valid modes: `dead:`, `dead:private`, `dead:exported`, `dead:all`",
                        ));
                    }
                };
                Predicate::Dead(mode)
            }
            "orphans" => {
                let mode = match arg {
                    None | Some("src") => OrphanMode::Src,
                    Some("all") => OrphanMode::All,
                    Some(other) => {
                        return Err(self.err(
                            "E103",
                            span,
                            format!("invalid `orphans:` mode `{other}`"),
                            "valid modes: `orphans:`, `orphans:src`, `orphans:all`",
                        ));
                    }
                };
                Predicate::Orphans(mode)
            }
            "contract" => {
                let mut tokens = Vec::new();
                if let Some(val) = arg {
                    for part in val.split(',').filter(|s| !s.is_empty()) {
                        let tok = parse_contract_token(part).ok_or_else(|| {
                            self.err(
                                "E103",
                                span,
                                format!("unknown `contract:` filter `{part}`"),
                                "valid types: http, grpc, sql, migration, queue, ws, topic, env, openapi, graphql, temporal; valid statuses: matched, orphan, drift, undef",
                            )
                        })?;
                        if !tokens.contains(&tok) {
                            tokens.push(tok);
                        }
                    }
                }
                Predicate::Contract(tokens)
            }
            "test" => Predicate::Test(arg.map(str::to_string)),
            "observed" => {
                let src = match arg {
                    None | Some("all") => ObservedSourceFilter::All,
                    Some("coverage") => ObservedSourceFilter::Coverage,
                    Some("trace") => ObservedSourceFilter::Trace,
                    Some("test") => ObservedSourceFilter::Test,
                    Some(other) => {
                        return Err(self.err(
                            "E103",
                            span,
                            format!("invalid `observed:` source `{other}`"),
                            "valid values: `observed:`, `observed:all`, `observed:coverage`, `observed:trace`, `observed:test`",
                        ));
                    }
                };
                Predicate::Observed(src)
            }
            "cycles" => {
                if let Some(other) = arg {
                    return Err(self.err(
                        "E103",
                        span,
                        format!("`cycles:` does not accept argument `{other}`"),
                        "intersect with a package instead: `cycles: & pkg:core`",
                    ));
                }
                Predicate::Cycles
            }
            "impl" => {
                let val = require_arg(self, "impl", arg, span, "impl:StorageEngine")?;
                Predicate::Impl(val.to_string())
            }
            "lit" | "literal" => {
                let val = require_arg(self, name, arg, span, "literal:\"RATE_LIMIT_EXCEEDED\"")?;
                Predicate::Lit(val.to_string())
            }
            "gen" => {
                if let Some(other) = arg {
                    return Err(self.err(
                        "E103",
                        span,
                        format!("`gen:` does not accept argument `{other}`"),
                        "use `gen:` or `~gen:`",
                    ));
                }
                Predicate::Gen
            }
            "in" | "out" => {
                return Err(self.err(
                    "E107",
                    span,
                    format!("`{name}:` traversal requires a left-hand target expression"),
                    format!("example: `diff: {name}:2`"),
                ));
            }
            other => {
                let suggestion = closest(other, VALID_PREDICATES);
                let msg = match suggestion {
                    Some(best) => {
                        format!("unknown selector predicate `{other}:` (did you mean `{best}:`?)")
                    }
                    None => format!("unknown selector predicate `{other}:`"),
                };
                return Err(self.err(
                    "E101",
                    span,
                    msg,
                    "valid predicates: sym, pkg, file, kind, diff, dead, orphans, contract, test, observed, cycles, impl, lit, gen",
                ));
            }
        };
        Ok(SelectorExpr::Predicate(pred))
    }
}

fn require_arg<'a>(
    parser: &Parser<'_>,
    name: &str,
    arg: Option<&'a str>,
    span: ByteSpan,
    example: &str,
) -> Result<&'a str, SelectorError> {
    match arg {
        Some(v) if !v.is_empty() => Ok(v),
        _ => Err(parser.err(
            "E102",
            span,
            format!("predicate `{name}:` requires an argument"),
            format!("example: `{example}`"),
        )),
    }
}

/// Parse a Selector Algebra expression into a [`SelectorExpr`] AST.
pub fn parse_selector(input: &str) -> Result<SelectorExpr, SelectorError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(SelectorError {
            code: "E106".to_string(),
            input: input.to_string(),
            span: (0, 0),
            message: "selector expression cannot be empty".to_string(),
            hint: "pass a symbol (`AuthService`), predicate (`diff:`, `dead:`, `cycles:`), or flow (`A ~> B`)".to_string(),
        });
    }

    let tokens = Lexer::new(input).tokenize()?;
    if tokens.is_empty() {
        return Err(SelectorError {
            code: "E106".to_string(),
            input: input.to_string(),
            span: (0, 0),
            message: "selector expression cannot be empty".to_string(),
            hint: "pass a symbol, predicate, or flow expression".to_string(),
        });
    }

    let mut parser = Parser::new(input, tokens);
    let expr = parser.parse_union()?;
    if let Some(leftover) = parser.peek() {
        let msg = if matches!(leftover.kind, TokenKind::RParen) {
            "unexpected closing `)` with no matching `(`"
        } else {
            "unexpected trailing token in selector expression"
        };
        return Err(parser.err(
            "E105",
            leftover.span,
            msg,
            "combine expressions with `&`, `|`, ` - `, or check parentheses",
        ));
    }
    Ok(expr)
}

/// Natural-language English stopwords dropped during lenient fallback when other
/// content tokens exist.
const NL_STOPWORDS: &[&str] = &[
    "how", "does", "do", "what", "where", "when", "why", "which", "who", "is", "are", "was",
    "were", "the", "a", "an", "in", "on", "at", "to", "for", "of", "with", "from", "by", "as",
    "and", "or", "not", "it", "its", "this", "that", "these", "those", "be", "can", "will",
    "into", "about", "work", "works", "used", "use",
];

/// Lenient Selector Algebra parser used by default in [`crate::QueryEngine::find`] and
/// `pano find` (unless `--strict-selector` is requested).
///
/// - If strict [`parse_selector`] succeeds **and** the query uses explicit Selector Algebra
///   syntax (known predicates like `pkg:`, `lit:`, `kind:`, `diff:`, or symbolic operators
///   like `->`, `<-`, `~>`, `&`, `|`, `~`), the structured AST is returned unchanged.
/// - Otherwise (including natural-language questions with `?`, `:`, `()`, `,`, `'`, `"` or
///   multi-token symbol+filename bags like `watch.go runWatch`), falls back cleanly to a
///   sanitized bare symbol-bag [`SelectorExpr`] without emitting `E101`–`E107`.
pub fn parse_selector_lenient(input: &str) -> Result<SelectorExpr, SelectorError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(SelectorError {
            code: "E106".to_string(),
            input: input.to_string(),
            span: (0, 0),
            message: "selector expression cannot be empty".to_string(),
            hint: "pass a symbol (`AuthService`), predicate (`diff:`, `dead:`, `cycles:`), or flow (`A ~> B`)".to_string(),
        });
    }

    // `file:pkg/* & (free text question)`: rank the free text inside the scope even if the
    // free text contains English words like `not`, `and`, or `or`. Genuine selector algebra
    // expressions (containing `&`, `|`, `~`, `->`, `<-`, `~>`, or predicates in the body)
    // return `None` here and go straight to strict `parse_selector`.
    if let Some((scope, rest)) = split_scope_predicates(trimmed) {
        return Ok(SelectorExpr::And {
            lhs: Box::new(scope),
            rhs: Box::new(sanitize_nl_to_bare_bag(&rest)),
            implicit: false,
        });
    }

    if let Ok(expr) = parse_selector(trimmed)
        && is_explicit_selector_query(trimmed, &expr)
    {
        return Ok(expr);
    }

    Ok(sanitize_nl_to_bare_bag(trimmed))
}

/// Explain why [`parse_selector_lenient`] treated selector-looking input as plain words.
///
/// Returns the strict parse error only when the input reads as Selector Algebra: unbalanced
/// parentheses, a graph or set operator, or a `word:value` token (`kind:banana`, `foo:bar`).
/// Questions and prose (`How does Gin's Context...`, `bell component: Unread`) return `None`.
#[must_use]
pub fn lenient_syntax_warning(input: &str) -> Option<SelectorError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    let err = parse_selector(trimmed).err()?;

    let tokens = extract_sanitized_tokens(trimmed);
    let first_token = &tokens[..tokens.len().min(1)];
    let is_question = crate::rank_signals::is_natural_language_query(trimmed, first_token);
    let is_prose = crate::rank_signals::is_natural_language_query(trimmed, &tokens)
        && !has_explicit_symbolic_op(trimmed)
        && !has_known_predicate_prefix(trimmed);
    if is_question || is_prose {
        return None;
    }

    let unquoted = blank_double_quoted(trimmed);
    let looks_like_selector = has_unbalanced_parens(&unquoted)
        || ["->", "<-", "&", "|", "~"].iter().any(|op| unquoted.contains(op))
        || unquoted.split_whitespace().any(is_predicate_shaped);
    looks_like_selector.then_some(err)
}

/// Replace the content of `"..."` spans with spaces.
fn blank_double_quoted(input: &str) -> String {
    let mut in_quotes = false;
    input
        .chars()
        .map(|c| {
            if c == '"' {
                in_quotes = !in_quotes;
                return c;
            }
            if in_quotes { ' ' } else { c }
        })
        .collect()
}

fn has_unbalanced_parens(input: &str) -> bool {
    let mut depth = 0i32;
    for c in input.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        if depth < 0 {
            return true;
        }
    }
    depth != 0
}

/// True for `name:value` with no space after the colon. Excludes paths, URLs, `a::b` and
/// `host:port` / `file:line` numbers unless `name` is a real predicate.
fn is_predicate_shaped(word: &str) -> bool {
    let word = word.trim_start_matches(['(', '~']);
    let Some((name, value)) = word.split_once(':') else {
        return false;
    };
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_') {
        return false;
    }
    let Some(next) = value.chars().next() else {
        return false;
    };
    let known = VALID_PREDICATES.contains(&name.to_ascii_lowercase().as_str());
    next != ':' && (known || !(next == '/' || next.is_ascii_digit()))
}

/// Split leading/trailing scope predicates (`file:`, `pkg:`, `kind:`, `test:`, `gen:`) off a
/// query whose remaining text uses no explicit Selector Algebra syntax. Returns the combined
/// scope expression and the remaining free text.
fn split_scope_predicates(input: &str) -> Option<(SelectorExpr, String)> {
    const SCOPE_PREFIXES: &[&str] = &["file:", "pkg:", "repo:", "kind:", "test:", "gen:"];
    let mut scopes: Vec<SelectorExpr> = Vec::new();
    let mut rest_words: Vec<&str> = Vec::new();
    for word in input.split_whitespace() {
        let lower = word.to_ascii_lowercase();
        if SCOPE_PREFIXES.iter().any(|p| lower.starts_with(p)) {
            if let Ok(e) = parse_selector(word) {
                if e.is_scope_only() {
                    scopes.push(e);
                    continue;
                }
            }
        }
        rest_words.push(word);
    }
    if scopes.is_empty() {
        return None;
    }
    let is_connector = |w: &str| w == "&" || w.eq_ignore_ascii_case("and");
    while rest_words.first().is_some_and(|w| is_connector(w)) {
        rest_words.remove(0);
    }
    while rest_words.last().is_some_and(|w| is_connector(w)) {
        rest_words.pop();
    }
    let mut rest = rest_words.join(" ");
    if rest.starts_with('(') && rest.ends_with(')') && rest.len() >= 2 {
        rest = rest[1..rest.len() - 1].trim().to_string();
    }
    if rest.is_empty() || has_explicit_symbolic_op(&rest) || has_known_predicate_prefix(&rest) {
        return None;
    }
    let scope = scopes
        .into_iter()
        .reduce(|lhs, rhs| SelectorExpr::And {
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
            implicit: false,
        })?;
    Some((scope, rest))
}

fn is_explicit_selector_query(input: &str, expr: &SelectorExpr) -> bool {
    // Natural-language questions ending in `?` should always fall back to the sanitized bag
    // unless they explicitly use a known predicate.
    let has_known_pred = has_known_predicate_prefix(input);
    if has_known_pred {
        return true;
    }
    if input.ends_with('?') {
        return false;
    }
    if has_explicit_symbolic_op(input) {
        return true;
    }
    matches!(expr, SelectorExpr::Predicate(Predicate::Diff(_)))
}

fn has_known_predicate_prefix(input: &str) -> bool {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        // Skip quoted strings so `"component: foo"` doesn't trigger.
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            i += 1;
            while i < bytes.len() && bytes[i] != q {
                if q == b'"' && bytes[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            let prev_is_ident_or_path = start > 0
                && (bytes[start - 1].is_ascii_alphanumeric()
                    || matches!(bytes[start - 1], b'_' | b'/' | b'.' | b':'));
            while i < bytes.len() && (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
                i += 1;
            }
            if !prev_is_ident_or_path
                && i < bytes.len()
                && bytes[i] == b':'
                && bytes.get(i + 1) != Some(&b':')
            {
                let name = input[start..i].to_ascii_lowercase();
                if name == "flow" || VALID_PREDICATES.contains(&name.as_str()) {
                    return true;
                }
            }
        } else {
            i += 1;
        }
    }
    false
}

fn has_explicit_symbolic_op(input: &str) -> bool {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' | b'\'' => {
                let q = bytes[i];
                i += 1;
                while i < bytes.len() && bytes[i] != q {
                    if q == b'"' && bytes[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
            }
            b'&' | b'|' | b'+' | b'\\' | b'~' => return true,
            b'<' if bytes.get(i + 1) == Some(&b'-') => return true,
            b'-' if bytes.get(i + 1) == Some(&b'>') => return true,
            _ => {}
        }
        i += 1;
    }
    false
}

/// Sanitize a natural-language question or bare symbol/filename bag into a bare
/// whitespace-juxtaposed `SelectorExpr` so `as_bare_symbol_bag()` returns clean tokens.
#[must_use]
pub fn sanitize_nl_to_bare_bag(input: &str) -> SelectorExpr {
    let raw_tokens = extract_sanitized_tokens(input);
    let nl_mode = crate::rank_signals::is_natural_language_query(input, &raw_tokens);
    let content_tokens: Vec<String> = raw_tokens
        .iter()
        .filter(|t| !is_nl_stopword(t) && !(nl_mode && is_nl_framing_word(t)))
        .cloned()
        .collect();
    let chosen = if content_tokens.is_empty() {
        raw_tokens
    } else {
        content_tokens
    };

    if chosen.is_empty() {
        return SelectorExpr::Predicate(Predicate::Sym {
            name: input.trim().to_string(),
            bare: true,
        });
    }

    let mut iter = chosen.into_iter().map(|name| {
        SelectorExpr::Predicate(Predicate::Sym { name, bare: true })
    });
    let first = iter.next().expect("non-empty sanitized token list");
    iter.fold(first, |lhs, rhs| SelectorExpr::And {
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        implicit: true,
    })
}

/// Filter English stopwords and NL framing words from a scoped bare symbol bag
/// (`~test: & (How does X implement Y)`), matching the exact sanitization applied to bare
/// natural-language queries by [`sanitize_nl_to_bare_bag`].
#[must_use]
pub fn filter_bag_stopwords<'a>(raw_tokens: &[&'a str]) -> Vec<&'a str> {
    if raw_tokens.len() <= 2 {
        return raw_tokens.to_vec();
    }
    let owned: Vec<String> = raw_tokens.iter().map(|s| (*s).to_string()).collect();
    let joined = owned.join(" ");
    let nl_mode = crate::rank_signals::is_natural_language_query(&joined, &owned);
    let filtered: Vec<&'a str> = raw_tokens
        .iter()
        .copied()
        .filter(|t| {
            !is_nl_stopword(t)
                && !(nl_mode && is_nl_framing_word(t))
                && !(nl_mode && matches!(*t, "a" | "i" | "s"))
        })
        .collect();
    if filtered.is_empty() {
        raw_tokens.to_vec()
    } else {
        filtered
    }
}

#[must_use]
pub fn is_nl_stopword(tok: &str) -> bool {
    let lower = tok.to_ascii_lowercase();
    NL_STOPWORDS.contains(&lower.as_str())
}

/// Question-framing words are dropped only when every character is lowercase, so a
/// code identifier such as `Handle` or `Support` is still kept.
fn is_nl_framing_word(tok: &str) -> bool {
    tok.bytes().all(|b| b.is_ascii_lowercase())
        && crate::rank_signals::NL_FRAMING_WORDS.contains(&tok)
}

fn extract_sanitized_tokens(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen_lower = std::collections::HashSet::new();

    // Split on whitespace and NL punctuation delimiters while keeping `.`, `/`, `_`, `-`, `::`
    // inside identifiers, qualified names (`Class.method`, `mod::fn`), filenames (`watch.go`),
    // and routes (`/api/v1/users`).
    let mut cur = String::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        // Strip English possessive `'s` cleanly (e.g. `Flask's` -> `Flask`).
        if (ch == '\'' || ch == '\u{2019}')
            && i + 1 < chars.len()
            && matches!(chars[i + 1], 's' | 'S')
            && (i + 2 == chars.len() || !chars[i + 2].is_alphanumeric())
        {
            push_cleaned_piece(&mut cur, &mut out, &mut seen_lower);
            i += 2;
            continue;
        }
        if ch.is_whitespace()
            || matches!(
                ch,
                '(' | ')'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | ','
                    | ';'
                    | '?'
                    | '!'
                    | '"'
                    | '\''
                    | '`'
                    | '\u{2018}'
                    | '\u{2019}'
                    | '\u{201c}'
                    | '\u{201d}'
            )
        {
            push_cleaned_piece(&mut cur, &mut out, &mut seen_lower);
        } else {
            cur.push(ch);
        }
        i += 1;
    }
    push_cleaned_piece(&mut cur, &mut out, &mut seen_lower);
    out
}

fn push_cleaned_piece(
    buf: &mut String,
    out: &mut Vec<String>,
    seen_lower: &mut std::collections::HashSet<String>,
) {
    if buf.is_empty() {
        return;
    }
    let piece = std::mem::take(buf);

    // Split on single `:` while preserving `::` (Rust/C++ qualified paths).
    let mut sub = String::new();
    let bytes = piece.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b':' {
            if bytes.get(i + 1) == Some(&b':') {
                sub.push_str("::");
                i += 2;
                continue;
            }
            push_trimmed_token(&mut sub, out, seen_lower);
            i += 1;
            continue;
        }
        let ch = piece[i..].chars().next().unwrap();
        sub.push(ch);
        i += ch.len_utf8();
    }
    push_trimmed_token(&mut sub, out, seen_lower);
}

fn push_trimmed_token(
    buf: &mut String,
    out: &mut Vec<String>,
    seen_lower: &mut std::collections::HashSet<String>,
) {
    if buf.is_empty() {
        return;
    }
    let raw = std::mem::take(buf);
    let trimmed = raw.trim_matches(|c: char| {
        matches!(
            c,
            ':' | '.'
                | '-'
                | '*'
                | '='
                | '<'
                | '>'
                | '&'
                | '|'
                | '~'
                | '^'
                | '$'
                | '#'
                | '@'
                | '%'
                | '+'
                | '\\'
        )
    });
    // Trim trailing `/` on non-root paths while preserving leading `/` for routes like `/api/users`.
    let trimmed = if trimmed.len() > 1 {
        trimmed.trim_end_matches('/')
    } else {
        trimmed
    };
    if trimmed.is_empty() || !trimmed.chars().any(|c| c.is_alphanumeric()) {
        return;
    }
    let lower = trimmed.to_ascii_lowercase();
    if seen_lower.insert(lower) {
        out.push(trimmed.to_string());
    }
}

/// Auto-classify a bare unprefixed token into `file:`, `diff:`, or bare `sym:`.
#[must_use]
pub fn classify_bare_token(raw: &str) -> SelectorExpr {
    if raw.contains("..") && !raw.starts_with("./") && !raw.starts_with("../") {
        return SelectorExpr::Predicate(Predicate::Diff(Some(raw.to_string())));
    }
    if looks_like_file_path(raw) {
        return SelectorExpr::Predicate(Predicate::File(raw.to_string()));
    }
    SelectorExpr::Predicate(Predicate::Sym {
        name: raw.to_string(),
        bare: true,
    })
}

fn looks_like_file_path(token: &str) -> bool {
    if token.contains('/') {
        return true;
    }
    let Some((_, ext)) = token.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "rs" | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "go"
            | "py"
            | "java"
            | "kt"
            | "kts"
            | "rb"
            | "php"
            | "c"
            | "h"
            | "cc"
            | "cpp"
            | "cxx"
            | "hpp"
            | "hh"
            | "cs"
            | "swift"
            | "scala"
            | "lua"
            | "dart"
            | "ex"
            | "exs"
            | "erl"
            | "hrl"
            | "sol"
            | "tf"
            | "nix"
            | "sql"
            | "proto"
            | "graphql"
            | "gql"
            | "vue"
            | "svelte"
            | "toml"
            | "yaml"
            | "yml"
            | "json"
            | "md"
            | "sh"
            | "pas"
            | "dfm"
            | "vb"
            | "m"
            | "mm"
            | "cob"
            | "cbl"
            | "cfc"
            | "cfm"
            | "cfs"
            | "r"
    )
}

fn parse_node_kind_alias(raw: &str) -> Option<NodeKind> {
    match raw.to_ascii_lowercase().as_str() {
        "file" => Some(NodeKind::File),
        "mod" | "module" => Some(NodeKind::Module),
        "class" | "cls" => Some(NodeKind::Class),
        "struct" => Some(NodeKind::Struct),
        "iface" | "interface" => Some(NodeKind::Interface),
        "trait" => Some(NodeKind::Trait),
        "proto" | "protocol" => Some(NodeKind::Protocol),
        "fn" | "func" | "function" => Some(NodeKind::Function),
        "method" | "meth" => Some(NodeKind::Method),
        "prop" | "property" => Some(NodeKind::Property),
        "field" => Some(NodeKind::Field),
        "var" | "variable" => Some(NodeKind::Variable),
        "const" | "constant" => Some(NodeKind::Constant),
        "enum" => Some(NodeKind::Enum),
        "enum_member" | "variant" => Some(NodeKind::EnumMember),
        "type" | "type_alias" => Some(NodeKind::TypeAlias),
        "ns" | "namespace" => Some(NodeKind::Namespace),
        "param" | "parameter" => Some(NodeKind::Parameter),
        "import" => Some(NodeKind::Import),
        "export" => Some(NodeKind::Export),
        "route" | "endpoint" => Some(NodeKind::Route),
        "comp" | "component" => Some(NodeKind::Component),
        "union" => Some(NodeKind::Union),
        _ => None,
    }
}

fn parse_contract_token(raw: &str) -> Option<ContractFilterToken> {
    match raw.to_ascii_lowercase().as_str() {
        "http" | "rest" | "api" => Some(ContractFilterToken::Kind(ContractKind::Http)),
        "grpc" | "rpc" => Some(ContractFilterToken::Kind(ContractKind::Grpc)),
        "sql" | "db" | "table" => Some(ContractFilterToken::Kind(ContractKind::Table)),
        "migration" | "migrations" => Some(ContractFilterToken::Kind(ContractKind::Migration)),
        "queue" | "job" | "temporal" | "workflow" => {
            Some(ContractFilterToken::Kind(ContractKind::Temporal))
        }
        "ws" | "websocket" => Some(ContractFilterToken::Kind(ContractKind::Ws)),
        "topic" | "event" | "pubsub" => Some(ContractFilterToken::Kind(ContractKind::Topic)),
        "env" | "config" => Some(ContractFilterToken::Kind(ContractKind::Env)),
        "openapi" | "swagger" => Some(ContractFilterToken::Kind(ContractKind::OpenApi)),
        "graphql" | "gql" => Some(ContractFilterToken::Kind(ContractKind::GraphQl)),
        "matched" | "ok" => Some(ContractFilterToken::Status(ContractStatusFilter::Matched)),
        "orphan" | "orphans" => Some(ContractFilterToken::Status(ContractStatusFilter::Orphan)),
        "drift" | "drifted" => Some(ContractFilterToken::Status(ContractStatusFilter::Drift)),
        "undef" | "undefined" => Some(ContractFilterToken::Status(ContractStatusFilter::Undef)),
        _ => None,
    }
}

const VALID_KINDS: &[&str] = &[
    "fn", "method", "class", "struct", "trait", "iface", "protocol", "type", "route", "comp", "const",
    "var", "enum", "field", "prop", "mod", "file",
];

fn closest(unknown: &str, valid: &[&'static str]) -> Option<&'static str> {
    let mut best: Option<(&'static str, usize)> = None;
    for &cand in valid {
        let dist = levenshtein(unknown, cand);
        if dist <= 2 {
            match best {
                Some((_, b_dist)) if dist >= b_dist => {}
                _ => best = Some((cand, dist)),
            }
        }
    }
    best.map(|(s, _)| s)
}

pub(crate) fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut curr = vec![0usize; b.len() + 1];
    for (i, &ca) in a.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b.len()]
}
