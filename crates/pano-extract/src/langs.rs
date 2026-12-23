//! Grammar registry bridge delegating directly to `pano-grammars`.
//!
//! Preserves the internal `langs::LANGUAGES` and `langs::grammar_for` interface
//! expected by the salvaged AST walkers and document extractors without
//! duplicating any tree-sitter grammar crates or C scanner bindings.

use tree_sitter::Language;

/// All 31 tree-sitter code languages supported by `pano-extract`.
pub const LANGUAGES: [&str; 31] = [
    "typescript",
    "tsx",
    "javascript",
    "jsx",
    "java",
    "python",
    "go",
    "c",
    "cpp",
    "rust",
    "csharp",
    "ruby",
    "php",
    "swift",
    "kotlin",
    "r",
    "lua",
    "luau",
    "scala",
    "dart",
    "nix",
    "vbnet",
    "terraform",
    "arkts",
    "solidity",
    "erlang",
    "objc",
    "pascal",
    "cobol",
    "cfscript",
    "cfquery",
];

/// Resolves a canonical language name (all 31 [`pano_grammars::LanguageId`] names
/// plus `"cfml"` for the CFML tag grammar) to its compiled tree-sitter [`Language`].
#[must_use]
pub fn grammar_for(language: &str) -> Option<Language> {
    if language == "cfml" {
        return Some(pano_grammars::cfml_tag_language());
    }
    pano_grammars::LanguageId::from_name(language).map(pano_grammars::language_for)
}
