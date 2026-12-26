//! Pass 4b: edges for dispatch that no single call site spells out.
//!
//! Each synthesizer has two halves. The **collector** reads one file's tokens and records
//! [`SynthFact`]s: a definition (a struct field of function type), a binding (a value stored in
//! it) or a call (the field is invoked). The **linker** joins facts that share a key and emits
//! `Calls` edges flagged `SYNTHESIZED | DYNAMIC`, with metadata that says how the call travels.
//!
//! A linker only joins facts with the same key, so a sync that touches one file needs the files
//! that share a key with it and no others. [`keys`] stores the keys of every file for that.

use std::collections::HashSet;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::lexer::{Dialect, Tokens};
use crate::passes::ResolvedFileInput;

pub mod cjs_mixins;
pub mod cpp_templates;
pub mod event_emitter;
pub mod go_func_field;
pub(crate) mod keys;
pub(crate) mod link;
pub mod object_literal_stores;
pub mod parameter_flow;
pub(crate) mod route_keys;
pub(crate) mod scan;
pub mod swift_objc_bridge;

/// Which synthesizer a fact belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SynthPass {
    EventEmitter,
    GoFuncField,
    CppTemplates,
    ParameterFlow,
    SwiftObjcBridge,
    ObjectLiteralStores,
    CjsMixins,
}

impl SynthPass {
    /// Short prefix of the persisted keys.
    const fn tag(self) -> &'static str {
        match self {
            Self::EventEmitter => "ev",
            Self::GoFuncField => "gf",
            Self::CppTemplates => "ct",
            Self::ParameterFlow => "pf",
            Self::SwiftObjcBridge => "oc",
            Self::ObjectLiteralStores => "st",
            Self::CjsMixins => "mx",
        }
    }}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Role {
    Define,
    Bind,
    Call,
}

/// One observation in one file. What `receiver`, `target`, `index` and `slot` hold is documented
/// in the module of the pass.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SynthFact {
    pub pass: SynthPass,
    pub role: Role,
    pub key: String,
    /// 1-based line and 0-based column of the token that the fact is about.
    pub line: u32,
    pub col: u16,
    pub receiver: String,
    pub target: String,
    pub index: u16,
    pub slot: u16,
}

impl SynthFact {
    fn at(t: &Tokens<'_>, i: usize, pass: SynthPass, role: Role, key: impl Into<String>) -> Self {
        let (line, col) = t.get(i).map_or((1, 0), |tok| (tok.line, tok.col));
        Self {
            pass,
            role,
            key: key.into(),
            line,
            col,
            receiver: String::new(),
            target: String::new(),
            index: 0,
            slot: 0,
        }
    }

    fn receiver(mut self, receiver: impl Into<String>) -> Self {
        self.receiver = receiver.into();
        self
    }

    fn target(mut self, target: impl Into<String>) -> Self {
        self.target = target.into();
        self
    }

    const fn index(mut self, index: usize) -> Self {
        self.index = if index < UNKNOWN_INDEX as usize { index as u16 } else { UNKNOWN_INDEX };
        self
    }

    const fn slot(mut self, slot: u16) -> Self {
        self.slot = slot;
        self
    }

    /// `pass:key`, the text under which the fact is grouped and persisted.
    pub(crate) fn full_key(&self) -> String {
        format!("{}:{}", self.pass.tag(), self.key)
    }
}

/// Argument position of a call site whose arguments cannot be matched to parameters.
pub(crate) const UNKNOWN_INDEX: u16 = u16::MAX;

/// Keys that some file defines.
#[derive(Debug, Clone, Default)]
pub struct Anchors {
    keys: HashSet<(SynthPass, String)>,
    passes: HashSet<SynthPass>,
}

impl Anchors {
    pub(crate) fn insert(&mut self, pass: SynthPass, key: &str) {
        self.passes.insert(pass);
        self.keys.insert((pass, key.to_owned()));
    }

    fn has(&self, pass: SynthPass, key: &str) -> bool {
        // Most files ask about passes that nothing in the workspace defines.
        self.passes.contains(&pass) && self.keys.contains(&(pass, key.to_owned()))
    }

    fn has_pass(&self, pass: SynthPass) -> bool {
        self.passes.contains(&pass)
    }

    pub(crate) fn add_definitions(&mut self, facts: &[SynthFact]) {
        for f in facts.iter().filter(|f| f.role == Role::Define) {
            self.insert(f.pass, &f.key);
        }
    }
}

/// First half of collection: everything that does not depend on other files.
pub(crate) fn collect_definitions(dialect: Dialect, t: &Tokens<'_>) -> Vec<SynthFact> {
    let mut out = Vec::new();
    match dialect {
        Dialect::JsTs => {
            event_emitter::collect(dialect, t, &mut out);
            parameter_flow::collect_definitions(dialect, t, &mut out);
            object_literal_stores::collect_definitions(t, &mut out);
            cjs_mixins::collect(t, &mut out);
        }
        Dialect::Python => {
            event_emitter::collect(dialect, t, &mut out);
            parameter_flow::collect_definitions(dialect, t, &mut out);
        }
        Dialect::Ruby => parameter_flow::collect_definitions(dialect, t, &mut out),
        Dialect::Go => {
            event_emitter::collect(dialect, t, &mut out);
            go_func_field::collect_definitions(t, &mut out);
        }
        Dialect::Cpp => cpp_templates::collect_definitions(t, &mut out),
        Dialect::Swift => swift_objc_bridge::collect_swift_definitions(t, &mut out),
        Dialect::ObjC => swift_objc_bridge::collect_objc_definitions(t, &mut out),
        Dialect::Rust | Dialect::Java => {}
    }
    out
}

/// Second half: bindings and calls of keys that `anchors` defines.
fn collect_uses(dialect: Dialect, t: &Tokens<'_>, anchors: &Anchors, out: &mut Vec<SynthFact>) {
    match dialect {
        Dialect::JsTs => {
            parameter_flow::collect_uses(dialect, t, anchors, out);
            object_literal_stores::collect_uses(t, anchors, out);
        }
        Dialect::Python | Dialect::Ruby => {
            parameter_flow::collect_uses(dialect, t, anchors, out);
        }
        Dialect::Go => go_func_field::collect_uses(t, anchors, out),
        Dialect::Cpp => cpp_templates::collect_uses(t, anchors, out),
        Dialect::Swift => swift_objc_bridge::collect_swift_uses(t, anchors, out),
        Dialect::ObjC => swift_objc_bridge::collect_objc_uses(t, anchors, out),
        Dialect::Rust | Dialect::Java => {}
    }
}

const fn passes_of(dialect: Dialect) -> &'static [SynthPass] {
    match dialect {
        Dialect::JsTs => &[SynthPass::ParameterFlow, SynthPass::ObjectLiteralStores],
        Dialect::Python | Dialect::Ruby => &[SynthPass::ParameterFlow],
        Dialect::Go => &[SynthPass::GoFuncField],
        Dialect::Cpp => &[SynthPass::CppTemplates],
        Dialect::Swift | Dialect::ObjC => &[SynthPass::SwiftObjcBridge],
        Dialect::Rust | Dialect::Java => &[],
    }
}

/// Add the uses of `anchors` to facts that hold definitions only.
pub(crate) fn add_uses(
    language: &str,
    source: &[u8],
    anchors: &Anchors,
    facts: &mut Vec<SynthFact>,
) {
    let Some(dialect) = Dialect::from_language(language) else {
        return;
    };
    if passes_of(dialect).iter().any(|&p| anchors.has_pass(p))
        && let Ok(text) = std::str::from_utf8(source)
    {
        collect_uses(dialect, &Tokens::lex(text, dialect), anchors, facts);
    }
}

/// [`add_uses`] for a batch of files, in parallel.
pub(crate) fn add_uses_to_files<'s>(
    files: &mut [ResolvedFileInput],
    anchors: &Anchors,
    source_of: impl Fn(&ResolvedFileInput) -> Option<&'s [u8]> + Sync,
) {
    files.par_iter_mut().for_each(|f| {
        if let Some(source) = source_of(f) {
            add_uses(&f.language, source, anchors, &mut f.source.synth);
        }
    });
}
