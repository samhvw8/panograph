//! Grammar registry bridge delegating directly to `pano-grammars`.
//!
//! Preserves the internal `langs::LANGUAGES` and `langs::grammar_for` interface
//! expected by the salvaged AST walkers and document extractors without
//! duplicating any tree-sitter grammar crates or C scanner bindings.

use tree_sitter::Language;

/// All 34 tree-sitter code languages supported by `pano-extract`.
pub const LANGUAGES: [&str; 34] = [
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
    "tla",
    "spock",
    "lean",
];

/// Resolves a canonical language name (all 34 [`pano_grammars::LanguageId`] names
/// plus `"cfml"`, `"html"`, `"graphql"`/`"gql"`, and `"yaml"`/`"yml"`) to its compiled
/// tree-sitter [`Language`].
#[must_use]
pub fn grammar_for(language: &str) -> Option<Language> {
    pano_grammars::grammar_for_name(language)
}
