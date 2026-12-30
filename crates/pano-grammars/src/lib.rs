//! Tree-sitter grammar registry and patched native scanners for Panograph (`pano-grammars`).
//!
//! Provides deterministic bindings to all 34 tree-sitter code languages (17 languages
//! across 15 pinned grammar crates + 17 languages across 16 vendored C grammar directories
//! including patched scanners for Ruby, Swift, VB.NET, COBOL, and CFML/CFQuery, plus
//! upstream TLA+, Spock, and Lean 4 grammars), plus the
//! CFML tag grammar used by the CFML document extractor and the 9-format `DocFormat` enum.

use std::fmt;
use std::path::Path;

use thiserror::Error;
pub use tree_sitter;
use tree_sitter::{Language, Parser, Tree};

unsafe extern "C" {
    fn tree_sitter_kotlin() -> *const ();
    fn tree_sitter_lua() -> *const ();
    fn tree_sitter_scala() -> *const ();
    fn tree_sitter_dart() -> *const ();
    fn tree_sitter_swift() -> *const ();
    fn tree_sitter_ruby() -> *const ();
    fn tree_sitter_nix() -> *const ();
    fn tree_sitter_vbnet() -> *const ();
    fn tree_sitter_terraform() -> *const ();
    fn tree_sitter_solidity() -> *const ();
    fn tree_sitter_objc() -> *const ();
    fn tree_sitter_COBOL() -> *const ();
    fn tree_sitter_cfscript() -> *const ();
    fn tree_sitter_cfquery() -> *const ();
    fn tree_sitter_cfml() -> *const ();
    fn tree_sitter_tlaplus() -> *const ();
    fn tree_sitter_spock() -> *const ();
    fn tree_sitter_lean() -> *const ();
}

/// Errors returned while configuring a tree-sitter parser or parsing source text.
#[derive(Debug, Error)]
pub enum GrammarError {
    /// Setting the tree-sitter language on a parser failed (ABI mismatch).
    #[error("failed to load tree-sitter grammar for {language}: {source}")]
    LanguageSetup {
        language: LanguageId,
        #[source]
        source: tree_sitter::LanguageError,
    },

    /// Setting the CFML tag grammar on a parser failed.
    #[error("failed to load tree-sitter grammar for cfml tags: {0}")]
    CfmlTagLanguageSetup(#[source] tree_sitter::LanguageError),

    /// `tree_sitter::Parser::parse` returned `None` (cancelled or unconfigured).
    #[error("tree-sitter parser returned no syntax tree for {language}")]
    ParseFailed { language: LanguageId },

    /// The built-in smoke test detected syntax errors or an empty parse tree.
    #[error("grammar smoke test failed for {language}: {detail}")]
    SmokeParseError {
        language: LanguageId,
        detail: String,
    },
}

/// All 34 tree-sitter code languages supported by Panograph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LanguageId {
    TypeScript,
    Tsx,
    JavaScript,
    Jsx,
    Java,
    Python,
    Go,
    C,
    Cpp,
    Rust,
    CSharp,
    Ruby,
    Php,
    Swift,
    Kotlin,
    R,
    Lua,
    Luau,
    Scala,
    Dart,
    Nix,
    VbNet,
    Terraform,
    ArkTs,
    Solidity,
    Erlang,
    ObjC,
    Pascal,
    Cobol,
    CfScript,
    CfQuery,
    Tla,
    Spock,
    Lean,
}

/// Canonical ordered list of all 34 supported code languages.
/// Append-only so compact `u8` codes (`1..=31`, `32..=34`) remain stable across indexes.
pub const ALL_LANGUAGES: [LanguageId; 34] = [
    LanguageId::TypeScript,
    LanguageId::Tsx,
    LanguageId::JavaScript,
    LanguageId::Jsx,
    LanguageId::Java,
    LanguageId::Python,
    LanguageId::Go,
    LanguageId::C,
    LanguageId::Cpp,
    LanguageId::Rust,
    LanguageId::CSharp,
    LanguageId::Ruby,
    LanguageId::Php,
    LanguageId::Swift,
    LanguageId::Kotlin,
    LanguageId::R,
    LanguageId::Lua,
    LanguageId::Luau,
    LanguageId::Scala,
    LanguageId::Dart,
    LanguageId::Nix,
    LanguageId::VbNet,
    LanguageId::Terraform,
    LanguageId::ArkTs,
    LanguageId::Solidity,
    LanguageId::Erlang,
    LanguageId::ObjC,
    LanguageId::Pascal,
    LanguageId::Cobol,
    LanguageId::CfScript,
    LanguageId::CfQuery,
    LanguageId::Tla,
    LanguageId::Spock,
    LanguageId::Lean,
];

impl LanguageId {
    /// Returns the canonical lowercase identifier for this language.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TypeScript => "typescript",
            Self::Tsx => "tsx",
            Self::JavaScript => "javascript",
            Self::Jsx => "jsx",
            Self::Java => "java",
            Self::Python => "python",
            Self::Go => "go",
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::Rust => "rust",
            Self::CSharp => "csharp",
            Self::Ruby => "ruby",
            Self::Php => "php",
            Self::Swift => "swift",
            Self::Kotlin => "kotlin",
            Self::R => "r",
            Self::Lua => "lua",
            Self::Luau => "luau",
            Self::Scala => "scala",
            Self::Dart => "dart",
            Self::Nix => "nix",
            Self::VbNet => "vbnet",
            Self::Terraform => "terraform",
            Self::ArkTs => "arkts",
            Self::Solidity => "solidity",
            Self::Erlang => "erlang",
            Self::ObjC => "objc",
            Self::Pascal => "pascal",
            Self::Cobol => "cobol",
            Self::CfScript => "cfscript",
            Self::CfQuery => "cfquery",
            Self::Tla => "tla",
            Self::Spock => "spock",
            Self::Lean => "lean",
        }
    }

    /// Resolves a canonical language name to its [`LanguageId`].
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "typescript" => Some(Self::TypeScript),
            "tsx" => Some(Self::Tsx),
            "javascript" => Some(Self::JavaScript),
            "jsx" => Some(Self::Jsx),
            "java" => Some(Self::Java),
            "python" => Some(Self::Python),
            "go" => Some(Self::Go),
            "c" => Some(Self::C),
            "cpp" => Some(Self::Cpp),
            "rust" => Some(Self::Rust),
            "csharp" => Some(Self::CSharp),
            "ruby" => Some(Self::Ruby),
            "php" => Some(Self::Php),
            "swift" => Some(Self::Swift),
            "kotlin" => Some(Self::Kotlin),
            "r" => Some(Self::R),
            "lua" => Some(Self::Lua),
            "luau" => Some(Self::Luau),
            "scala" => Some(Self::Scala),
            "dart" => Some(Self::Dart),
            "nix" => Some(Self::Nix),
            "vbnet" => Some(Self::VbNet),
            "terraform" => Some(Self::Terraform),
            "arkts" => Some(Self::ArkTs),
            "solidity" => Some(Self::Solidity),
            "erlang" => Some(Self::Erlang),
            "objc" => Some(Self::ObjC),
            "pascal" => Some(Self::Pascal),
            "cobol" => Some(Self::Cobol),
            "cfscript" => Some(Self::CfScript),
            "cfquery" => Some(Self::CfQuery),
            "tla" | "tlaplus" => Some(Self::Tla),
            "spock" => Some(Self::Spock),
            "lean" | "lean4" => Some(Self::Lean),
            _ => None,
        }
    }
}

impl fmt::Display for LanguageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// All 9 composite/template document formats handled by dedicated document extractors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DocFormat {
    Svelte,
    Vue,
    Astro,
    Cfml,
    MyBatis,
    Liquid,
    Dfm,
    Razor,
    ObjCpp,
}

/// Canonical ordered list of all 9 document formats.
pub const ALL_DOC_FORMATS: [DocFormat; 9] = [
    DocFormat::Svelte,
    DocFormat::Vue,
    DocFormat::Astro,
    DocFormat::Cfml,
    DocFormat::MyBatis,
    DocFormat::Liquid,
    DocFormat::Dfm,
    DocFormat::Razor,
    DocFormat::ObjCpp,
];

impl DocFormat {
    /// Returns the canonical lowercase identifier for this document format.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Svelte => "svelte",
            Self::Vue => "vue",
            Self::Astro => "astro",
            Self::Cfml => "cfml",
            Self::MyBatis => "mybatis",
            Self::Liquid => "liquid",
            Self::Dfm => "dfm",
            Self::Razor => "razor",
            Self::ObjCpp => "objcpp",
        }
    }

    /// Resolves a canonical document format name to its [`DocFormat`].
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "svelte" => Some(Self::Svelte),
            "vue" => Some(Self::Vue),
            "astro" => Some(Self::Astro),
            "cfml" => Some(Self::Cfml),
            "mybatis" => Some(Self::MyBatis),
            "liquid" => Some(Self::Liquid),
            "dfm" => Some(Self::Dfm),
            "razor" => Some(Self::Razor),
            "objcpp" => Some(Self::ObjCpp),
            _ => None,
        }
    }
}

impl fmt::Display for DocFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Returns the number of tree-sitter code languages registered in this build (`34`).
#[must_use]
pub const fn registered_language_count() -> usize {
    ALL_LANGUAGES.len()
}

/// Returns the static slice of all 34 registered tree-sitter code languages.
#[must_use]
pub fn all_languages() -> &'static [LanguageId] {
    &ALL_LANGUAGES
}

/// Returns the static slice of all 9 document formats.
#[must_use]
pub fn all_doc_formats() -> &'static [DocFormat] {
    &ALL_DOC_FORMATS
}

/// Returns the compiled tree-sitter [`Language`] for the given [`LanguageId`].
#[must_use]
pub fn language_for(lang: LanguageId) -> Language {
    match lang {
        LanguageId::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        LanguageId::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
        LanguageId::JavaScript | LanguageId::Jsx => tree_sitter_javascript::LANGUAGE.into(),
        LanguageId::Java => tree_sitter_java::LANGUAGE.into(),
        LanguageId::Python => tree_sitter_python::LANGUAGE.into(),
        LanguageId::Go => tree_sitter_go::LANGUAGE.into(),
        LanguageId::C => tree_sitter_c::LANGUAGE.into(),
        LanguageId::Cpp => tree_sitter_cpp::LANGUAGE.into(),
        LanguageId::Rust => tree_sitter_rust::LANGUAGE.into(),
        LanguageId::CSharp => tree_sitter_c_sharp::LANGUAGE.into(),
        LanguageId::Ruby => {
            unsafe { tree_sitter_language::LanguageFn::from_raw(tree_sitter_ruby) }.into()
        }
        // Full HTML-interleaving PHP grammar — never `LANGUAGE_PHP_ONLY`.
        LanguageId::Php => tree_sitter_php::LANGUAGE_PHP.into(),
        LanguageId::Swift => {
            unsafe { tree_sitter_language::LanguageFn::from_raw(tree_sitter_swift) }.into()
        }
        LanguageId::Kotlin => {
            unsafe { tree_sitter_language::LanguageFn::from_raw(tree_sitter_kotlin) }.into()
        }
        LanguageId::R => tree_sitter_r::LANGUAGE.into(),
        LanguageId::Lua => {
            unsafe { tree_sitter_language::LanguageFn::from_raw(tree_sitter_lua) }.into()
        }
        LanguageId::Luau => tree_sitter_luau::LANGUAGE.into(),
        LanguageId::Scala => {
            unsafe { tree_sitter_language::LanguageFn::from_raw(tree_sitter_scala) }.into()
        }
        LanguageId::Dart => {
            unsafe { tree_sitter_language::LanguageFn::from_raw(tree_sitter_dart) }.into()
        }
        LanguageId::Nix => {
            unsafe { tree_sitter_language::LanguageFn::from_raw(tree_sitter_nix) }.into()
        }
        LanguageId::VbNet => {
            unsafe { tree_sitter_language::LanguageFn::from_raw(tree_sitter_vbnet) }.into()
        }
        LanguageId::Terraform => {
            unsafe { tree_sitter_language::LanguageFn::from_raw(tree_sitter_terraform) }.into()
        }
        LanguageId::ArkTs => tree_sitter_arkts::LANGUAGE.into(),
        LanguageId::Solidity => {
            unsafe { tree_sitter_language::LanguageFn::from_raw(tree_sitter_solidity) }.into()
        }
        LanguageId::Erlang => tree_sitter_erlang::LANGUAGE.into(),
        LanguageId::ObjC => {
            unsafe { tree_sitter_language::LanguageFn::from_raw(tree_sitter_objc) }.into()
        }
        LanguageId::Pascal => tree_sitter_pascal::LANGUAGE.into(),
        LanguageId::Cobol => {
            unsafe { tree_sitter_language::LanguageFn::from_raw(tree_sitter_COBOL) }.into()
        }
        LanguageId::CfScript => {
            unsafe { tree_sitter_language::LanguageFn::from_raw(tree_sitter_cfscript) }.into()
        }
        LanguageId::CfQuery => {
            unsafe { tree_sitter_language::LanguageFn::from_raw(tree_sitter_cfquery) }.into()
        }
        LanguageId::Tla => {
            unsafe { tree_sitter_language::LanguageFn::from_raw(tree_sitter_tlaplus) }.into()
        }
        LanguageId::Spock => {
            unsafe { tree_sitter_language::LanguageFn::from_raw(tree_sitter_spock) }.into()
        }
        LanguageId::Lean => {
            unsafe { tree_sitter_language::LanguageFn::from_raw(tree_sitter_lean) }.into()
        }
    }
}

/// Returns the CFML tag grammar (`tree_sitter_cfml`), used exclusively by the CFML
/// document reader (`DocFormat::Cfml`) and not counted in the 34 code languages.
#[must_use]
pub fn cfml_tag_language() -> Language {
    unsafe { tree_sitter_language::LanguageFn::from_raw(tree_sitter_cfml) }.into()
}

/// Resolves a canonical grammar name (all 34 [`LanguageId`] names plus `"cfml"`, `"html"`,
/// `"graphql"` / `"gql"`, and `"yaml"` / `"yml"`) directly to its compiled tree-sitter [`Language`].
#[must_use]
pub fn grammar_for_name(name: &str) -> Option<Language> {
    match name {
        "cfml" => return Some(cfml_tag_language()),
        "html" => return Some(tree_sitter_html::LANGUAGE.into()),
        "graphql" | "gql" => return Some(tree_sitter_graphql::LANGUAGE.into()),
        "yaml" | "yml" => return Some(tree_sitter_yaml::LANGUAGE.into()),
        _ => {}
    }
    LanguageId::from_name(name).map(language_for)
}

/// Bundled upstream `.scm` query patterns shipped by locked `tree-sitter-*` grammar crates.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UpstreamQueries {
    pub locals: Option<&'static str>,
    pub tags: Option<&'static str>,
    pub injections: Option<&'static str>,
}

/// Returns the bundled upstream `locals.scm`, `tags.scm`, and `injections.scm` query strings
/// for `language` when shipped by its pinned `tree-sitter-*` crate.
#[must_use]
pub fn upstream_queries_for(language: &str) -> UpstreamQueries {
    let non_empty = |s: &'static str| (!s.trim().is_empty()).then_some(s);
    match language {
        "javascript" | "jsx" => UpstreamQueries {
            locals: non_empty(tree_sitter_javascript::LOCALS_QUERY),
            tags: non_empty(tree_sitter_javascript::TAGS_QUERY),
            injections: non_empty(tree_sitter_javascript::INJECTIONS_QUERY),
        },
        "typescript" | "tsx" => UpstreamQueries {
            locals: non_empty(tree_sitter_typescript::LOCALS_QUERY),
            tags: non_empty(tree_sitter_typescript::TAGS_QUERY),
            injections: None,
        },
        "python" => UpstreamQueries {
            locals: None,
            tags: non_empty(tree_sitter_python::TAGS_QUERY),
            injections: None,
        },
        "rust" => UpstreamQueries {
            locals: None,
            tags: non_empty(tree_sitter_rust::TAGS_QUERY),
            injections: non_empty(tree_sitter_rust::INJECTIONS_QUERY),
        },
        "go" => UpstreamQueries {
            locals: None,
            tags: non_empty(tree_sitter_go::TAGS_QUERY),
            injections: None,
        },
        "java" => UpstreamQueries {
            locals: None,
            tags: non_empty(tree_sitter_java::TAGS_QUERY),
            injections: None,
        },
        "php" => UpstreamQueries {
            locals: None,
            tags: non_empty(tree_sitter_php::TAGS_QUERY),
            injections: non_empty(tree_sitter_php::INJECTIONS_QUERY),
        },
        "c" => UpstreamQueries {
            locals: None,
            tags: non_empty(tree_sitter_c::TAGS_QUERY),
            injections: None,
        },
        "cpp" => UpstreamQueries {
            locals: None,
            tags: non_empty(tree_sitter_cpp::TAGS_QUERY),
            injections: None,
        },
        "csharp" => UpstreamQueries {
            locals: None,
            tags: non_empty(tree_sitter_c_sharp::TAGS_QUERY),
            injections: None,
        },
        "arkts" => UpstreamQueries {
            locals: non_empty(tree_sitter_arkts::LOCALS_QUERY),
            tags: non_empty(tree_sitter_arkts::TAGS_QUERY),
            injections: None,
        },
        "luau" => UpstreamQueries {
            locals: non_empty(tree_sitter_luau::LOCALS_QUERY),
            tags: None,
            injections: non_empty(tree_sitter_luau::INJECTIONS_QUERY),
        },
        "r" => UpstreamQueries {
            locals: non_empty(tree_sitter_r::LOCALS_QUERY),
            tags: non_empty(tree_sitter_r::TAGS_QUERY),
            injections: None,
        },
        "html" => UpstreamQueries {
            locals: None,
            tags: None,
            injections: non_empty(tree_sitter_html::INJECTIONS_QUERY),
        },
        _ => UpstreamQueries::default(),
    }
}

fn normalized_extension(path: &str) -> Option<String> {
    // Handle both POSIX `/` and Windows `\` separators cleanly on all hosts.
    let file_name = path.rsplit(['/', '\\']).next()?;
    let ext = Path::new(file_name).extension()?.to_str()?;
    Some(ext.to_ascii_lowercase())
}

/// Detects the tree-sitter [`LanguageId`] from a file path's extension.
#[must_use]
pub fn detect_language(path: &str) -> Option<LanguageId> {
    let ext = normalized_extension(path)?;
    match ext.as_str() {
        "ts" | "mts" | "cts" => Some(LanguageId::TypeScript),
        "tsx" => Some(LanguageId::Tsx),
        "ets" => Some(LanguageId::ArkTs),
        "js" | "mjs" | "cjs" | "xsjs" | "xsjslib" => Some(LanguageId::JavaScript),
        "jsx" => Some(LanguageId::Jsx),
        "py" | "pyw" => Some(LanguageId::Python),
        "go" => Some(LanguageId::Go),
        "rs" => Some(LanguageId::Rust),
        "java" => Some(LanguageId::Java),
        "c" | "h" => Some(LanguageId::C),
        "cpp" | "cc" | "cxx" | "hpp" | "hxx" | "metal" | "cu" | "cuh" => Some(LanguageId::Cpp),
        "cs" => Some(LanguageId::CSharp),
        "php" | "module" | "install" | "theme" | "inc" => Some(LanguageId::Php),
        "rb" | "rake" => Some(LanguageId::Ruby),
        "swift" => Some(LanguageId::Swift),
        "kt" | "kts" => Some(LanguageId::Kotlin),
        "dart" => Some(LanguageId::Dart),
        "r" => Some(LanguageId::R),
        "pas" | "dpr" | "dpk" | "lpr" => Some(LanguageId::Pascal),
        "scala" | "sc" => Some(LanguageId::Scala),
        "lua" => Some(LanguageId::Lua),
        "luau" => Some(LanguageId::Luau),
        "m" | "mm" => Some(LanguageId::ObjC),
        "sol" => Some(LanguageId::Solidity),
        "cfs" => Some(LanguageId::CfScript),
        "nix" => Some(LanguageId::Nix),
        "cbl" | "cob" | "cobol" | "cpy" => Some(LanguageId::Cobol),
        "vb" => Some(LanguageId::VbNet),
        "erl" | "hrl" | "escript" => Some(LanguageId::Erlang),
        "tf" | "tfvars" | "tofu" => Some(LanguageId::Terraform),
        "tla" => Some(LanguageId::Tla),
        "spock" => Some(LanguageId::Spock),
        "lean" => Some(LanguageId::Lean),
        _ => None,
    }
}

/// Detects the composite [`DocFormat`] from a file path's extension.
#[must_use]
pub fn detect_doc_format(path: &str) -> Option<DocFormat> {
    let ext = normalized_extension(path)?;
    match ext.as_str() {
        "svelte" => Some(DocFormat::Svelte),
        "vue" => Some(DocFormat::Vue),
        "astro" => Some(DocFormat::Astro),
        "cfc" | "cfm" | "cfs" => Some(DocFormat::Cfml),
        "xml" => Some(DocFormat::MyBatis),
        "liquid" => Some(DocFormat::Liquid),
        "dfm" | "fmx" => Some(DocFormat::Dfm),
        "cshtml" | "razor" => Some(DocFormat::Razor),
        "mm" => Some(DocFormat::ObjCpp),
        _ => None,
    }
}

/// Parses `source` using the tree-sitter grammar for `lang`.
pub fn parse_source(lang: LanguageId, source: &[u8]) -> Result<Tree, GrammarError> {
    let mut parser = Parser::new();
    parser
        .set_language(&language_for(lang))
        .map_err(|source| GrammarError::LanguageSetup {
            language: lang,
            source,
        })?;
    parser
        .parse(source, None)
        .ok_or(GrammarError::ParseFailed { language: lang })
}

/// Parses `source` using the vendored CFML tag grammar (`tree_sitter_cfml`).
pub fn parse_cfml_tags(source: &[u8]) -> Result<Tree, GrammarError> {
    let mut parser = Parser::new();
    parser
        .set_language(&cfml_tag_language())
        .map_err(GrammarError::CfmlTagLanguageSetup)?;
    parser.parse(source, None).ok_or(GrammarError::ParseFailed {
        language: LanguageId::CfScript,
    })
}

/// Single-language result recorded by [`self_test_all`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfTestEntry {
    pub language: LanguageId,
    pub root_kind: &'static str,
    pub node_count: usize,
    pub has_error: bool,
}

/// Aggregate result returned by [`self_test_all`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfTestReport {
    pub passed: usize,
    pub total: usize,
    pub entries: Vec<SelfTestEntry>,
}

fn count_tree_nodes(tree: &Tree) -> usize {
    let mut cursor = tree.walk();
    let mut count = 0usize;
    loop {
        count += 1;
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return count;
            }
        }
    }
}

fn smoke_snippet(lang: LanguageId) -> String {
    match lang {
        LanguageId::TypeScript => "export function add(a: number, b: number): number { return a + b; }\n".to_owned(),
        LanguageId::Tsx => "export const Greeting = ({ name }: { name: string }) => <div>{name}</div>;\n".to_owned(),
        LanguageId::JavaScript => "export function add(a, b) { return a + b; }\n".to_owned(),
        LanguageId::Jsx => "export const Greeting = ({ name }) => <span>{name}</span>;\n".to_owned(),
        LanguageId::Java => "public class Adder { public int add(int a, int b) { return a + b; } }\n".to_owned(),
        LanguageId::Python => "def add(a: int, b: int) -> int:\n    return a + b\n".to_owned(),
        LanguageId::Go => "package math\nfunc Add(a int, b int) int { return a + b }\n".to_owned(),
        LanguageId::C => "int add(int a, int b) { return a + b; }\n".to_owned(),
        LanguageId::Cpp => "namespace math { int add(int a, int b) { return a + b; } }\n".to_owned(),
        LanguageId::Rust => "pub fn add(a: i32, b: i32) -> i32 { a + b }\n".to_owned(),
        LanguageId::CSharp => "namespace Demo { public class Adder { public int Add(int a, int b) => a + b; } }\n".to_owned(),
        // Exercises the patched Ruby scanner (ad907a69) with a 260-char heredoc delimiter
        // (unpatched tree-sitter-ruby 0.23.1 aborts on heredoc identifiers >= 256 bytes).
        LanguageId::Ruby => {
            let tag = "H".repeat(260);
            format!("def greet\n  <<~{tag}\n    hello panograph\n  {tag}\nend\n")
        }
        // Exercises full HTML-interleaving PHP grammar (`LANGUAGE_PHP`, not `LANGUAGE_PHP_ONLY`).
        LanguageId::Php => "<!DOCTYPE html><html><body><?php function add(int $a, int $b): int { return $a + $b; } ?></body></html>\n".to_owned(),
        // Exercises the patched Swift scanner with a directive word right at EOF (no trailing newline).
        LanguageId::Swift => "#if DEBUG\nfunc add(_ a: Int, _ b: Int) -> Int { return a + b }\n#endif".to_owned(),
        LanguageId::Kotlin => "class Adder { fun add(a: Int, b: Int): Int = a + b }\n".to_owned(),
        LanguageId::R => "add <- function(a, b) { a + b }\n".to_owned(),
        LanguageId::Lua => "local function add(a, b) return a + b end\nreturn add\n".to_owned(),
        LanguageId::Luau => "local function add(a: number, b: number): number return a + b end\nreturn add\n".to_owned(),
        LanguageId::Scala => "object Adder { def add(a: Int, b: Int): Int = a + b }\n".to_owned(),
        LanguageId::Dart => "int add(int a, int b) { return a + b; }\n".to_owned(),
        LanguageId::Nix => "{ a, b }: { sum = a + b; }\n".to_owned(),
        LanguageId::VbNet => "Public Module Adder\n    Public Function Add(ByVal a As Integer, ByVal b As Integer) As Integer\n        Return a + b\n    End Function\nEnd Module\n".to_owned(),
        LanguageId::Terraform => "resource \"null_resource\" \"example\" {\n  triggers = { key = \"value\" }\n}\n".to_owned(),
        LanguageId::ArkTs => "@Component struct Index { build() { Text('hello') } }\n".to_owned(),
        LanguageId::Solidity => "pragma solidity ^0.8.0;\ncontract Adder { function add(uint a, uint b) public pure returns (uint) { return a + b; } }\n".to_owned(),
        LanguageId::Erlang => "-module(adder).\n-export([add/2]).\nadd(A, B) -> A + B.\n".to_owned(),
        LanguageId::ObjC => "@interface Adder : NSObject\n- (int)add:(int)a to:(int)b;\n@end\n".to_owned(),
        LanguageId::Pascal => "unit Adder;\ninterface\nfunction Add(A, B: Integer): Integer;\nimplementation\nfunction Add(A, B: Integer): Integer;\nbegin\n  Result := A + B;\nend;\nend.\n".to_owned(),
        LanguageId::Cobol => concat!(
            "       IDENTIFICATION DIVISION.\n",
            "       PROGRAM-ID. HELLO.\n",
            "       PROCEDURE DIVISION.\n",
            "           DISPLAY \"HELLO\".\n",
            "           STOP RUN.\n"
        )
        .to_owned(),
        LanguageId::CfScript => "component {\n  public numeric function add(numeric a, numeric b) {\n    return a + b;\n  }\n}\n".to_owned(),
        LanguageId::CfQuery => "SELECT id, name FROM users WHERE active = 1\n".to_owned(),
        LanguageId::Tla => "---- MODULE Adder ----\nEXTENDS Naturals\nAdd(a, b) == a + b\n====\n".to_owned(),
        LanguageId::Spock => "const N: Int = 1;\nstruct State { count: Int }\nfn add(a: Int, b: Int) -> Int { a + b }\n".to_owned(),
        LanguageId::Lean => "import Init\ndef add (a b : Nat) : Nat := a + b\ntheorem add_zero (n : Nat) : n + 0 = n := by simp\n".to_owned(),
    }
}

/// Parses a representative smoke snippet with every one of the 34 registered
/// grammars and verifies every parse tree completes cleanly without syntax errors.
pub fn self_test_all() -> Result<SelfTestReport, GrammarError> {
    let mut entries = Vec::with_capacity(ALL_LANGUAGES.len());

    for &lang in &ALL_LANGUAGES {
        let snippet = smoke_snippet(lang);
        let tree = parse_source(lang, snippet.as_bytes())?;
        let root = tree.root_node();
        let node_count = count_tree_nodes(&tree);
        let has_error = root.has_error();
        if has_error || node_count <= 1 {
            return Err(GrammarError::SmokeParseError {
                language: lang,
                detail: format!(
                    "root={}, node_count={node_count}, has_error={has_error}, sexp={}",
                    root.kind(),
                    root.to_sexp()
                ),
            });
        }
        entries.push(SelfTestEntry {
            language: lang,
            root_kind: root.kind(),
            node_count,
            has_error,
        });
    }

    let passed = entries.len();
    Ok(SelfTestReport {
        passed,
        total: ALL_LANGUAGES.len(),
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_all_34_code_languages_and_9_doc_formats() {
        assert_eq!(registered_language_count(), 34);
        assert_eq!(all_languages().len(), 34);
        assert_eq!(all_doc_formats().len(), 9);

        for &lang in all_languages() {
            assert_eq!(LanguageId::from_name(lang.as_str()), Some(lang));
            assert!(grammar_for_name(lang.as_str()).is_some());
        }
        assert_eq!(LanguageId::from_name("tlaplus"), Some(LanguageId::Tla));
        assert_eq!(LanguageId::from_name("lean4"), Some(LanguageId::Lean));
        assert!(grammar_for_name("cfml").is_some());

        for &doc in all_doc_formats() {
            assert_eq!(DocFormat::from_name(doc.as_str()), Some(doc));
        }
    }

    #[test]
    fn self_test_all_34_grammars_parse_cleanly() {
        let report = self_test_all().expect("all 34 tree-sitter grammars must parse cleanly");
        assert_eq!(report.total, 34);
        assert_eq!(report.passed, 34);
        assert_eq!(report.entries.len(), 34);
        assert!(report.entries.iter().all(|e| !e.has_error && e.node_count > 1));
    }

    #[test]
    fn spock_grammar_parses_real_storage_concurrency_spec_cleanly() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../formal/storage_concurrency.spock"
        );
        let src = std::fs::read(path).expect("read formal/storage_concurrency.spock");
        let tree = parse_source(LanguageId::Spock, &src).expect("parse storage_concurrency.spock");
        assert!(
            !tree.root_node().has_error(),
            "spock spec had parse error: {}",
            tree.root_node().to_sexp()
        );
    }

    #[test]
    fn ruby_patched_scanner_handles_long_and_latin1_heredocs() {
        let long_tag = "X".repeat(300);
        let src = format!("s = <<~{long_tag}\n  body\n{long_tag}\n");
        let tree = parse_source(LanguageId::Ruby, src.as_bytes()).expect("ruby long heredoc");
        assert!(!tree.root_node().has_error(), "{}", tree.root_node().to_sexp());

        // Non-ASCII / Latin-1 byte in heredoc identifier exercises signed-char consistency.
        let latin1_src = b"s = <<~CAF\xE9\n  ok\nCAF\xE9\n";
        let tree2 = parse_source(LanguageId::Ruby, latin1_src).expect("ruby latin1 heredoc");
        assert!(count_tree_nodes(&tree2) > 1);
    }

    #[test]
    fn swift_patched_scanner_handles_eof_and_nul_directives() {
        let eof_directive = b"#if DEBUG\nlet x = 1\n#endif";
        let tree = parse_source(LanguageId::Swift, eof_directive).expect("swift EOF directive");
        assert!(!tree.root_node().has_error(), "{}", tree.root_node().to_sexp());

        // Bare directive word immediately before EOF or NUL must never crash or OOB-read.
        let bare_eof = b"#if";
        let t_bare = parse_source(LanguageId::Swift, bare_eof).expect("swift bare #if at EOF");
        assert!(count_tree_nodes(&t_bare) >= 1);

        let with_nul = b"#elseif\0";
        let t_nul = parse_source(LanguageId::Swift, with_nul).expect("swift directive before NUL");
        assert!(count_tree_nodes(&t_nul) >= 1);
    }

    #[test]
    fn php_grammar_supports_leading_html_interleaving() {
        let src = b"<!DOCTYPE html><p>hi</p><?php class Foo { public function bar(): int { return 42; } } ?><footer>bye</footer>";
        let tree = parse_source(LanguageId::Php, src).expect("php HTML interleaving");
        assert!(!tree.root_node().has_error(), "{}", tree.root_node().to_sexp());
    }

    #[test]
    fn cfml_tag_grammar_parses_component_and_cfquery() {
        let src = b"<cfcomponent><cffunction name=\"getUsers\"><cfquery name=\"q\">SELECT * FROM users</cfquery></cffunction></cfcomponent>";
        let tree = parse_cfml_tags(src).expect("cfml tag grammar");
        assert!(!tree.root_node().has_error(), "{}", tree.root_node().to_sexp());
    }

    #[test]
    fn extension_detection_covers_code_and_doc_formats() {
        assert_eq!(detect_language("src/app.ts"), Some(LanguageId::TypeScript));
        assert_eq!(detect_language("src/App.TSX"), Some(LanguageId::Tsx));
        assert_eq!(detect_language("src/main.mts"), Some(LanguageId::TypeScript));
        assert_eq!(detect_language("entry/pages/Index.ets"), Some(LanguageId::ArkTs));
        assert_eq!(detect_language("web/index.xsjs"), Some(LanguageId::JavaScript));
        assert_eq!(detect_language("kernels/gemm.cu"), Some(LanguageId::Cpp));
        assert_eq!(detect_language("shaders/blur.metal"), Some(LanguageId::Cpp));
        assert_eq!(detect_language("drupal/my.module"), Some(LanguageId::Php));
        assert_eq!(detect_language("Rakefile.rake"), Some(LanguageId::Ruby));
        assert_eq!(detect_language("infra/main.tofu"), Some(LanguageId::Terraform));
        assert_eq!(detect_language("legacy/PAYROLL.CBL"), Some(LanguageId::Cobol));
        assert_eq!(detect_language("src/Service.cfs"), Some(LanguageId::CfScript));
        assert_eq!(detect_language("windows\\path\\Main.vb"), Some(LanguageId::VbNet));
        assert_eq!(detect_language("formal/Lock.tla"), Some(LanguageId::Tla));
        assert_eq!(detect_language("formal/model.spock"), Some(LanguageId::Spock));
        assert_eq!(detect_language("proofs/Main.lean"), Some(LanguageId::Lean));
        assert_eq!(detect_language("README.md"), None);
        assert_eq!(detect_language("Makefile"), None);

        assert_eq!(detect_doc_format("App.svelte"), Some(DocFormat::Svelte));
        assert_eq!(detect_doc_format("Card.vue"), Some(DocFormat::Vue));
        assert_eq!(detect_doc_format("Index.astro"), Some(DocFormat::Astro));
        assert_eq!(detect_doc_format("User.cfc"), Some(DocFormat::Cfml));
        assert_eq!(detect_doc_format("view.cfm"), Some(DocFormat::Cfml));
        assert_eq!(detect_doc_format("Mapper.xml"), Some(DocFormat::MyBatis));
        assert_eq!(detect_doc_format("theme.liquid"), Some(DocFormat::Liquid));
        assert_eq!(detect_doc_format("MainForm.dfm"), Some(DocFormat::Dfm));
        assert_eq!(detect_doc_format("Pages/Home.cshtml"), Some(DocFormat::Razor));
        assert_eq!(detect_doc_format("Bridge.mm"), Some(DocFormat::ObjCpp));
        assert_eq!(detect_doc_format("src/lib.rs"), None);
    }

    #[test]
    fn guest_grammars_html_graphql_yaml_parse_cleanly() {
        let cases: &[(&str, &str)] = &[
            ("html", "<!doctype html><html><body><script>fetch('/api/orders')</script></body></html>"),
            ("graphql", "type Query { orders(limit: Int): [Order!]! }\nquery GetOrders { orders { id } }"),
            ("yaml", "services:\n  api:\n    image: node:22\n    ports:\n      - \"8080:8080\"\n"),
        ];
        for &(name, src) in cases {
            let lang = grammar_for_name(name).expect("guest grammar registered");
            let mut parser = Parser::new();
            parser.set_language(&lang).expect("set_language ABI match");
            let tree = parser.parse(src, None).expect("parse guest source");
            assert!(
                !tree.root_node().has_error(),
                "{name} parse error: {}",
                tree.root_node().to_sexp()
            );
            assert!(count_tree_nodes(&tree) > 3, "{name} too few nodes");
        }
        assert!(grammar_for_name("gql").is_some());
        assert!(grammar_for_name("yml").is_some());
    }

    #[test]
    fn bundled_upstream_queries_compile_against_their_grammars() {
        let langs = [
            "javascript", "typescript", "tsx", "python", "rust", "go", "java", "php",
            "c", "cpp", "csharp", "arkts", "luau", "r", "html", "graphql",
        ];
        let mut compiled = 0usize;
        for lang_name in langs {
            let lang = grammar_for_name(lang_name).expect("grammar exists");
            let q = upstream_queries_for(lang_name);
            for (kind, src) in [
                ("locals", q.locals),
                ("tags", q.tags),
                ("injections", q.injections),
            ] {
                if let Some(scm) = src {
                    tree_sitter::Query::new(&lang, scm).unwrap_or_else(|e| {
                        panic!("upstream {lang_name}/{kind} query failed to compile: {e}")
                    });
                    compiled += 1;
                }
            }
        }
        assert!(compiled >= 20, "expected >= 20 compiled upstream queries, got {compiled}");
    }
}
