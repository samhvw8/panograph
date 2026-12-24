//! Per-file facts read from source text rather than from extracted nodes and references.

use crate::lexer::{Dialect, Tokens};
use crate::receiver::{CallShapes, DeclaredTypes};

/// Facts attached to a [`crate::ResolvedFileInput`] whose source was read in this run.
///
/// Files loaded back from the index carry the default (empty) value: they are lookup targets
/// only, and nothing is resolved *from* them.
#[derive(Debug, Clone, Default)]
pub struct SourceFacts {
    pub declared: DeclaredTypes,
    pub call_shapes: CallShapes,
}

impl SourceFacts {
    #[must_use]
    pub fn collect(language: &str, source: &[u8]) -> Self {
        let Some(dialect) = Dialect::from_language(language) else {
            return Self::default();
        };
        let Ok(text) = std::str::from_utf8(source) else {
            return Self::default();
        };
        let toks = Tokens::lex(text, dialect);
        Self {
            declared: DeclaredTypes::collect(dialect, &toks),
            call_shapes: CallShapes::collect(dialect, &toks),
        }
    }
}
