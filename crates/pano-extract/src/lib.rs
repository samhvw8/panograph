//! Single-pass multi-language AST extraction, document extraction, and
//! [`pano_contracts::FileFacts`] population (`pano-extract`).
//!
//! Salvages all 31 tree-sitter language walkers, 9 composite document extractors,
//! and pre-parse normalization hooks with zero Node/N-API or `regress` debt,
//! exposing a clean native Rust API and deterministic `rayon` batch extraction.

#![deny(clippy::all)]

/// First statement of every recursive walker function (see `stack.rs`):
/// once the stack pointer enters the red zone or the arena budget is exceeded,
/// stop descending cleanly so pathological inputs cannot overflow the thread stack.
macro_rules! stack_guard {
    () => {
        if $crate::stack::exhausted() {
            return ::core::default::Default::default();
        }
    };
}

// --- Clean native Rust glue modules (0 warnings allowed) ---
mod cst_facts;
mod facts_extract;
mod formal_specs;
mod injection;
mod langs;
mod routes;
mod scope_tree;
mod shell;
mod toml_extract;
mod wrapper_flow;

// --- Verbatim salvaged extractor, document, and pre-parse modules ---
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod buffers;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod ccpp;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
pub mod cfnptr;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod cfscript;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod cobol;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod commonjs;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod csharp;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod dart;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod doc;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod docstring;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod erlang;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod go;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod ids;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod java;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod jstext;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod kotlin;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod lua;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod nix;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod objc;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod panic_guard;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod parse_budget;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod pascal;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod php;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod preparse;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod python;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod rlang;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod ruby;
#[allow(dead_code, unused_imports, unused_variables, unused_mut, clippy::all)]
mod rustlang;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod scala;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod solidity;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod stack;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod swift;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod terraform;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod textutil;
#[cfg(test)]
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod timing;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod tree;
mod ts_query;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod tsjs;
mod value_reads;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod vbnet;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod written;

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};

use pano_contracts::FileFacts;
use pano_core::{
    EdgeFlags, EdgeKind, NodeKind, PathValidationError, ProvenanceTier, Span, TomlIndexMode,
    validate_repo_rel_path,
};
use pano_grammars::{DocFormat, LanguageId};
use rayon::prelude::*;
pub use toml_extract::is_mise_toml_path;
pub use ts_query::{QUERY_MATCH_LIMIT, TsQueryError, TsQuerySet};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default parse budget (ms) for a single file before scaling on file size.
const DEFAULT_PARSE_BUDGET_BASE_MS: u32 = 10_000;

/// Errors returned by [`extract_file`] and [`extract_batch_parallel`].
#[derive(Debug, Error)]
pub enum ExtractError {
    /// Repository-relative POSIX path validation failed (`E302`).
    #[error(transparent)]
    InvalidPath(#[from] PathValidationError),

    /// Input bytes were not valid UTF-8.
    #[error("file '{rel_path}' is not valid UTF-8: {source}")]
    InvalidUtf8 {
        rel_path: String,
        #[source]
        source: std::str::Utf8Error,
    },

    /// File extension / filename does not match any supported code, document, or contract format.
    #[error("unsupported file format for '{rel_path}'")]
    UnsupportedFile { rel_path: String },

    /// Explicit language identifier is unknown.
    #[error("unsupported language '{language}' for '{rel_path}'")]
    UnsupportedLanguage { rel_path: String, language: String },

    /// Extraction failed (timeout, stack/arena guard, or internal walker error).
    #[error("extraction failed for '{rel_path}' ({language}): {detail}")]
    ExtractionFailed {
        rel_path: String,
        language: String,
        detail: String,
    },
}

/// Extracted AST/document symbol node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedNode {
    pub local_key: String,
    pub kind: NodeKind,
    pub name: String,
    pub qualified_name: String,
    pub signature: Option<String>,
    pub docstring: Option<String>,
    pub span: Span,
    pub arity: u16,
    pub is_exported: bool,
    pub is_test: bool,
    #[serde(default)]
    pub validated_must: bool,
    #[serde(default)]
    pub validated_may: bool,
    #[serde(default)]
    pub macro_heavy: bool,
    pub parent_key: Option<String>,
    pub decorators: Vec<String>,
    pub metadata_json: Option<String>,
}

/// Extracted unresolved symbol reference or intra-file relationship.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedRef {
    pub from_key: String,
    pub target_name: String,
    pub receiver: Option<String>,
    pub edge_kind: EdgeKind,
    pub line: u32,
    pub col: u16,
    pub flags: EdgeFlags,
}

/// Complete single-pass extraction output for one repository file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedFile {
    pub rel_path: String,
    pub language: String,
    pub content_hash: [u8; 32],
    pub nodes: Vec<ExtractedNode>,
    pub refs: Vec<ExtractedRef>,
    pub file_facts: FileFacts,
    pub warnings: Vec<String>,
}

/// Canonical names of all 34 supported tree-sitter code languages.
pub const SUPPORTED_LANGUAGES: &[&str; 34] = &langs::LANGUAGES;

/// Returns the number of supported tree-sitter code languages (`34`).
#[must_use]
pub const fn supported_language_count() -> usize {
    pano_grammars::registered_language_count()
}

/// Returns the number of supported composite document formats (`9`).
#[must_use]
pub const fn supported_doc_format_count() -> usize {
    pano_grammars::ALL_DOC_FORMATS.len()
}

/// Internal classification of a repository file path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileTarget {
    Document(DocFormat, &'static str),
    Language(LanguageId),
    DotEnv,
    Sql,
    Proto,
    GraphQl,
    Shell,
    Toml,
    RouteFile(routes::RouteFileKind),
}

impl FileTarget {
    fn language_name(self) -> &'static str {
        match self {
            Self::Document(_, tag) => tag,
            Self::Language(id) => id.as_str(),
            Self::DotEnv => "dotenv",
            Self::Sql => "sql",
            Self::Proto => "proto",
            Self::GraphQl => "graphql",
            Self::Shell => "shell",
            Self::Toml => "toml",
            Self::RouteFile(kind) => kind.language(),
        }
    }
}

/// Returns `true` if `rel_path` has a supported code language, composite document
/// format, or declarative contract file extension that [`extract_file`] can parse
/// under the default [`TomlIndexMode::All`] policy.
#[must_use]
pub fn is_supported_path(rel_path: &str) -> bool {
    is_supported_path_with_toml(rel_path, TomlIndexMode::All)
}

/// Returns `true` if `rel_path` is supported under the configured [`TomlIndexMode`].
#[must_use]
pub fn is_supported_path_with_toml(rel_path: &str, toml_mode: TomlIndexMode) -> bool {
    match classify_path(rel_path) {
        Some(FileTarget::Toml) => match toml_mode {
            TomlIndexMode::All => true,
            TomlIndexMode::MiseOnly => is_mise_toml_path(rel_path),
            TomlIndexMode::Off => false,
        },
        Some(_) => true,
        None => false,
    }
}

fn is_panograph_metadata_toml(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    norm.split('/').enumerate().any(|(idx, seg)| {
        seg == ".panograph"
            && norm
                .split('/')
                .nth(idx + 1)
                .is_some_and(|next| {
                    next.eq_ignore_ascii_case("config.toml")
                        || next.eq_ignore_ascii_case("config.local.toml")
                        || next == "frameworks"
                })
    })
}

fn classify_path(rel_path: &str) -> Option<FileTarget> {
    let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    let lower_name = file_name.to_ascii_lowercase();

    // `.env`, `.env.local`, `.env.production`, `prod.env`
    if lower_name == ".env" || lower_name.starts_with(".env.") || lower_name.ends_with(".env") {
        return Some(FileTarget::DotEnv);
    }

    if let Some(kind) = routes::RouteFileKind::of_path(rel_path) {
        return Some(FileTarget::RouteFile(kind));
    }

    let ext = Path::new(file_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)?;

    // Contract / IDL / formal spec / shell / TOML files
    match ext.as_str() {
        "sql" => return Some(FileTarget::Sql),
        "proto" => return Some(FileTarget::Proto),
        "graphql" | "gql" => return Some(FileTarget::GraphQl),
        "sh" | "bash" | "zsh" => return Some(FileTarget::Shell),
        "toml" => {
            if is_panograph_metadata_toml(rel_path) {
                return None;
            }
            return Some(FileTarget::Toml);
        }
        "cfq" | "cfquery" => return Some(FileTarget::Language(LanguageId::CfQuery)),
        _ => {}
    }

    // Check composite document formats BEFORE single-language extensions
    // (`.mm` -> ObjCpp, `.cfs`/`.cfc`/`.cfm` -> Cfml, `.xml` -> MyBatis, etc.)
    if let Some(doc_fmt) = pano_grammars::detect_doc_format(rel_path) {
        let lang_tag = match doc_fmt {
            DocFormat::Svelte => "svelte",
            DocFormat::Vue => "vue",
            DocFormat::Astro => "astro",
            DocFormat::Cfml => {
                if ext == "cfs" {
                    "cfscript"
                } else {
                    "cfml"
                }
            }
            DocFormat::MyBatis => "xml",
            DocFormat::Liquid => "liquid",
            DocFormat::Dfm => "pascal",
            DocFormat::Razor => "razor",
            DocFormat::ObjCpp => "objc",
        };
        return Some(FileTarget::Document(doc_fmt, lang_tag));
    }

    pano_grammars::detect_language(rel_path).map(FileTarget::Language)
}

/// Extract AST symbols, unresolved references, and [`FileFacts`] from a single
/// repository file in one in-memory pass.
///
/// Auto-detects all 34 tree-sitter code languages, all 9 composite document
/// formats (`svelte`, `vue`, `astro`, `cfml`, `mybatis`, `liquid`, `dfm`,
/// `razor`, `objcpp`), and declarative contract files (`.env`, `.sql`,
/// `.proto`, `.graphql`/`.gql`).
///
/// The `ts_query` rules of the built-in framework packs run on the tree in the same pass. Use
/// [`extract_file_with_queries`] to run the rules of custom packs.
pub fn extract_file(rel_path: &str, source: &[u8]) -> Result<ExtractedFile, ExtractError> {
    extract_file_with_queries(rel_path, source, TsQuerySet::builtin())
}

/// [`extract_file`] with an explicit set of `ts_query` rules.
pub fn extract_file_with_queries(
    rel_path: &str,
    source: &[u8],
    queries: &Arc<TsQuerySet>,
) -> Result<ExtractedFile, ExtractError> {
    validate_repo_rel_path(rel_path)?;
    let text = std::str::from_utf8(source).map_err(|source| ExtractError::InvalidUtf8 {
        rel_path: rel_path.to_owned(),
        source,
    })?;
    let content_hash = *blake3::hash(source).as_bytes();

    let Some(target) = classify_path(rel_path) else {
        return Err(ExtractError::UnsupportedFile {
            rel_path: rel_path.to_owned(),
        });
    };

    if let Some(reason) = oversized_generated_file(text) {
        let language = target.language_name();
        let mut file = build_contract_only_file(
            rel_path,
            language,
            content_hash,
            text,
            FileFacts::new(pano_core::FileId::INVALID, rel_path, language),
        );
        file.warnings.push(reason);
        return Ok(file);
    }

    match target {
        FileTarget::RouteFile(kind) => Ok(build_contract_only_file(
            rel_path,
            kind.language(),
            content_hash,
            text,
            routes::extract_route_file_facts(rel_path, text, kind),
        )),
        FileTarget::DotEnv => Ok(build_contract_only_file(
            rel_path,
            "dotenv",
            content_hash,
            text,
            facts_extract::extract_dotenv_facts(rel_path, text),
        )),
        FileTarget::Sql => Ok(build_contract_only_file(
            rel_path,
            "sql",
            content_hash,
            text,
            facts_extract::extract_sql_facts(rel_path, text),
        )),
        FileTarget::Proto => Ok(build_contract_only_file(
            rel_path,
            "proto",
            content_hash,
            text,
            facts_extract::extract_proto_facts(rel_path, text),
        )),
        FileTarget::GraphQl => Ok(build_contract_only_file(
            rel_path,
            "graphql",
            content_hash,
            text,
            facts_extract::extract_graphql_facts(rel_path, text),
        )),
        FileTarget::Shell => Ok(shell::extract_shell(rel_path, text, content_hash)),
        FileTarget::Toml => Ok(toml_extract::extract_toml(rel_path, text, content_hash)),
        FileTarget::Document(doc_fmt, lang_tag) => {
            extract_document_inner(rel_path, text, content_hash, doc_fmt, lang_tag, queries)
        }
        FileTarget::Language(lang_id) => {
            extract_language_inner(rel_path, text, content_hash, lang_id.as_str(), queries)
        }
    }
}

/// Extract a file using an explicit canonical language name (all 34 code
/// languages) or document format name (all 9 document formats).
pub fn extract_file_with_language(
    rel_path: &str,
    source: &[u8],
    language: &str,
) -> Result<ExtractedFile, ExtractError> {
    validate_repo_rel_path(rel_path)?;
    let text = std::str::from_utf8(source).map_err(|source| ExtractError::InvalidUtf8 {
        rel_path: rel_path.to_owned(),
        source,
    })?;
    let content_hash = *blake3::hash(source).as_bytes();

    if let Some(doc_fmt) = DocFormat::from_name(language) {
        let lang_tag = match doc_fmt {
            DocFormat::Svelte => "svelte",
            DocFormat::Vue => "vue",
            DocFormat::Astro => "astro",
            DocFormat::Cfml => "cfml",
            DocFormat::MyBatis => "xml",
            DocFormat::Liquid => "liquid",
            DocFormat::Dfm => "pascal",
            DocFormat::Razor => "razor",
            DocFormat::ObjCpp => "objc",
        };
        return extract_document_inner(
            rel_path,
            text,
            content_hash,
            doc_fmt,
            lang_tag,
            TsQuerySet::builtin(),
        );
    }

    if let Some(lang_id) = LanguageId::from_name(language) {
        return extract_language_inner(
            rel_path,
            text,
            content_hash,
            lang_id.as_str(),
            TsQuerySet::builtin(),
        );
    }

    match language {
        "dotenv" | "env" => Ok(build_contract_only_file(
            rel_path,
            "dotenv",
            content_hash,
            text,
            facts_extract::extract_dotenv_facts(rel_path, text),
        )),
        "sql" => Ok(build_contract_only_file(
            rel_path,
            "sql",
            content_hash,
            text,
            facts_extract::extract_sql_facts(rel_path, text),
        )),
        "proto" | "protobuf" => Ok(build_contract_only_file(
            rel_path,
            "proto",
            content_hash,
            text,
            facts_extract::extract_proto_facts(rel_path, text),
        )),
        "graphql" | "gql" => Ok(build_contract_only_file(
            rel_path,
            "graphql",
            content_hash,
            text,
            facts_extract::extract_graphql_facts(rel_path, text),
        )),
        "shell" | "sh" | "bash" | "zsh" => Ok(shell::extract_shell(rel_path, text, content_hash)),
        "toml" => Ok(toml_extract::extract_toml(rel_path, text, content_hash)),
        _ => Err(ExtractError::UnsupportedLanguage {
            rel_path: rel_path.to_owned(),
            language: language.to_owned(),
        }),
    }
}

/// Extract a batch of repository files in parallel using `rayon`.
///
/// Output order matches input order deterministically regardless of thread
/// scheduling, and every [`ExtractedFile`] carries deterministic node/ref/fact
/// ordering.
#[must_use]
pub fn extract_batch_parallel(
    files: &[(String, Vec<u8>)],
) -> Vec<Result<ExtractedFile, ExtractError>> {
    extract_batch_parallel_with_queries(files, TsQuerySet::builtin())
}

/// [`extract_batch_parallel`] with an explicit set of `ts_query` rules.
///
/// At most [`MAX_SOURCE_BYTES_IN_FLIGHT`] of source text is parsed at the same time. A syntax
/// tree takes many times the memory of its text, so an unbounded batch lets one group of large
/// files decide the peak memory of the whole index run.
#[must_use]
pub fn extract_batch_parallel_with_queries(
    files: &[(String, Vec<u8>)],
    queries: &Arc<TsQuerySet>,
) -> Vec<Result<ExtractedFile, ExtractError>> {
    let budget = ByteBudget::new(MAX_SOURCE_BYTES_IN_FLIGHT);
    files
        .par_iter()
        .with_max_len(1)
        .map(|(rel_path, bytes)| {
            let _permit = budget.acquire(bytes.len());
            extract_file_with_queries(rel_path, bytes, queries)
        })
        .collect()
}

/// Source text that may be in parsing at the same time across all threads of a batch.
pub const MAX_SOURCE_BYTES_IN_FLIGHT: usize = 6 * 1024 * 1024;

/// Files above this size are parsed only when they do not carry a generated-code marker.
const MAX_GENERATED_BYTES: usize = 1024 * 1024;

/// Files above this size are never parsed.
const MAX_PARSED_BYTES: usize = 8 * 1024 * 1024;

/// Why a file is indexed as a file node only, or `None` when it is parsed.
fn oversized_generated_file(text: &str) -> Option<String> {
    let size = text.len();
    if size > MAX_PARSED_BYTES {
        return Some(format!(
            "not parsed: {size} bytes is above the {MAX_PARSED_BYTES}-byte limit"
        ));
    }
    if size <= MAX_GENERATED_BYTES {
        return None;
    }
    let mut head_end = 4096;
    while !text.is_char_boundary(head_end) {
        head_end -= 1;
    }
    let head = text[..head_end].to_ascii_lowercase();
    ["generated by", "@generated", "auto-generated", "autogenerated", "do not edit", "#define language_version"]
        .iter()
        .find(|marker| head.contains(*marker))
        .map(|marker| format!("not parsed: generated file of {size} bytes (marker '{marker}')"))
}

/// Counting semaphore over source bytes. A file larger than the whole budget runs alone.
struct ByteBudget {
    total: usize,
    used: Mutex<usize>,
    freed: Condvar,
}

struct BytePermit<'b> {
    budget: &'b ByteBudget,
    bytes: usize,
}

impl ByteBudget {
    fn new(total: usize) -> Self {
        Self {
            total,
            used: Mutex::new(0),
            freed: Condvar::new(),
        }
    }

    fn acquire(&self, bytes: usize) -> BytePermit<'_> {
        let bytes = bytes.min(self.total);
        let mut used = self.used.lock().unwrap_or_else(|e| e.into_inner());
        while *used + bytes > self.total {
            used = self.freed.wait(used).unwrap_or_else(|e| e.into_inner());
        }
        *used += bytes;
        BytePermit { budget: self, bytes }
    }
}

impl Drop for BytePermit<'_> {
    fn drop(&mut self) {
        let mut used = self.budget.used.lock().unwrap_or_else(|e| e.into_inner());
        *used -= self.bytes;
        drop(used);
        self.budget.freed.notify_all();
    }
}

fn build_contract_only_file(
    rel_path: &str,
    language: &str,
    content_hash: [u8; 32],
    text: &str,
    file_facts: FileFacts,
) -> ExtractedFile {
    let line_count = u32::try_from(text.lines().count().max(1)).unwrap_or(u32::MAX);
    let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    let file_node = ExtractedNode {
        local_key: ids::file_node_id(rel_path),
        kind: NodeKind::File,
        name: file_name.to_owned(),
        qualified_name: rel_path.to_owned(),
        signature: None,
        docstring: None,
        span: Span::new(1, line_count, 0, 0),
        arity: 0,
        is_exported: false,
        is_test: false,
        validated_must: false,
        validated_may: false,
        macro_heavy: false,
        parent_key: None,
        decorators: Vec::new(),
        metadata_json: None,
    };

    ExtractedFile {
        rel_path: rel_path.to_owned(),
        language: language.to_owned(),
        content_hash,
        nodes: vec![file_node],
        refs: Vec::new(),
        file_facts,
        warnings: Vec::new(),
    }
}

fn scaled_parse_budget_ms(base_ms: u32, content_length: usize) -> u32 {
    let steps = (content_length / 100_000) as u64;
    let scaled = u64::from(base_ms) + steps * 10_000;
    scaled.min(u64::from(base_ms.max(20_000))) as u32
}

pub(crate) fn guarded<T>(
    budget_ms: Option<u32>,
    source_bytes: usize,
    f: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    panic_guard::catch(|| {
        parse_budget::with_budget(budget_ms, || stack::run_guarded(source_bytes, f))
    })
}

#[cfg(test)]
pub(crate) fn extract_as_written(
    file_path: &str,
    content: &str,
    language: &str,
    parse_budget_ms: Option<u32>,
    parse_budget_base_ms: Option<u32>,
    write_requires: bool,
    mint_macro_methods: bool,
) -> Result<buffers::EmitOut, String> {
    let prepared = panic_guard::catch(|| preparse::apply(language, file_path, content))?;
    let text = prepared.text.as_deref().unwrap_or(content);
    let written = prepared.re_exports_as_written.then_some(content);
    let budget = match parse_budget_base_ms {
        Some(base) => Some(scaled_parse_budget_ms(base, text.len())),
        None => preparse::rewritten_budget(parse_budget_ms, content, prepared.text.as_deref()),
    };
    let requires = if preparse::reads_as_written(language) {
        content
    } else {
        text
    };
    guarded(budget, text.len(), || {
        let mut out = run_walker(
            file_path,
            text,
            content,
            language,
            written,
            prepared.text.is_some(),
        )?;
        if write_requires {
            commonjs::append_file_requires(&mut out, requires, language);
        }
        if mint_macro_methods && language == "cpp" {
            preparse::cpp_macro_methods::append(&mut out, file_path, content, text)?;
        }
        Ok(out)
    })
}

fn extract_formal_spec_inner(
    rel_path: &str,
    content: &str,
    content_hash: [u8; 32],
    language: &str,
    queries: &Arc<TsQuerySet>,
) -> Result<ExtractedFile, ExtractError> {
    let budget = Some(scaled_parse_budget_ms(
        DEFAULT_PARSE_BUDGET_BASE_MS,
        content.len(),
    ));
    let (res, mut found) = ts_query::collecting(queries, rel_path, None, || {
        guarded(budget, content.len(), || {
            formal_specs::extract_with_tree(rel_path, content, content_hash, language)
        })
    });
    let mut file = res.map_err(|detail| ExtractError::ExtractionFailed {
        rel_path: rel_path.to_owned(),
        language: language.to_owned(),
        detail,
    })?;
    file.warnings.append(&mut found.warnings);
    found.append_to(&mut file.file_facts);
    append_synthesized_refs(&file.file_facts, &file.nodes, &mut file.refs);
    let mut seen_imports: HashSet<(u32, String)> = file
        .file_facts
        .imports
        .iter()
        .map(|i| (i.line, i.module_path.clone()))
        .collect();
    for r in &file.refs {
        if r.edge_kind == EdgeKind::Imports
            && !r.target_name.is_empty()
            && seen_imports.insert((r.line, r.target_name.clone()))
        {
            file.file_facts.imports.push(pano_contracts::ImportFact {
                module_path: r.target_name.clone(),
                imported_names: Vec::new(),
                alias: None,
                is_default: false,
                line: r.line,
            });
        }
    }
    Ok(file)
}

fn extract_language_inner(
    rel_path: &str,
    content: &str,
    content_hash: [u8; 32],
    language: &str,
    queries: &Arc<TsQuerySet>,
) -> Result<ExtractedFile, ExtractError> {
    if matches!(language, "tla" | "spock" | "lean") {
        return extract_formal_spec_inner(rel_path, content, content_hash, language, queries);
    }
    let has_preparse = preparse::PRE_PARSE.contains(&language);
    let (prepared_text, re_exports_as_written) = if has_preparse {
        let prepared = panic_guard::catch(|| preparse::apply(language, rel_path, content))
            .map_err(|detail| ExtractError::ExtractionFailed {
                rel_path: rel_path.to_owned(),
                language: language.to_owned(),
                detail,
            })?;
        (prepared.text, prepared.re_exports_as_written)
    } else {
        (None, false)
    };

    let parse_text = prepared_text.as_deref().unwrap_or(content);
    let written = re_exports_as_written.then_some(content);
    let budget = Some(scaled_parse_budget_ms(
        DEFAULT_PARSE_BUDGET_BASE_MS,
        parse_text.len(),
    ));

    let write_cjs = commonjs::COMMON_JS.contains(&language);
    let requires_src = if preparse::reads_as_written(language) {
        content
    } else {
        parse_text
    };

    let (emit_result, found) = ts_query::collecting(queries, rel_path, None, || {
        let emit_result = guarded(budget, parse_text.len(), || {
        let mut out = run_walker(
            rel_path,
            parse_text,
            content,
            language,
            written,
            prepared_text.is_some(),
        )?;
        if write_cjs {
            commonjs::append_file_requires(&mut out, requires_src, language);
        }
        if language == "cpp" {
            preparse::cpp_macro_methods::append(&mut out, rel_path, content, parse_text)?;
        }
        Ok(out)
        });

    // If a salvaged walker deferred on a non-ASCII syntax-error tree (wasm parity
    // guard from codegraph-kernel), re-run once under `Policy::All` so Panograph
    // extracts every symbol natively without requiring any JS/wasm fallback.
    match emit_result {
        Err(err) if err.starts_with("defer:") => {
            ts_query::restart();
            guarded(budget, parse_text.len(), || {
                tree::set_policy_override(language, Some(tree::Policy::All));
                let res = (|| {
                    let mut out = run_walker(
                        rel_path,
                        parse_text,
                        content,
                        language,
                        written,
                        prepared_text.is_some(),
                    )?;
                    if write_cjs {
                        commonjs::append_file_requires(&mut out, requires_src, language);
                    }
                    if language == "cpp" {
                        preparse::cpp_macro_methods::append(
                            &mut out,
                            rel_path,
                            content,
                            parse_text,
                        )?;
                    }
                    Ok(out)
                })();
                tree::set_policy_override(language, None);
                res
            })
        }
        done => done,
    }
    });
    let emit_out = emit_result.map_err(|detail| ExtractError::ExtractionFailed {
        rel_path: rel_path.to_owned(),
        language: language.to_owned(),
        detail,
    })?;

    Ok(decode_emit_out(rel_path, language, content, content_hash, &emit_out, found))
}

fn run_walker(
    rel_path: &str,
    parse_text: &str,
    content: &str,
    language: &str,
    written: Option<&str>,
    was_rewritten: bool,
) -> Result<buffers::EmitOut, String> {
    match language {
        "java" => java::extract(rel_path, parse_text),
        "python" => python::extract(rel_path, parse_text),
        "go" => go::extract(rel_path, parse_text),
        "c" | "cpp" => ccpp::extract(rel_path, parse_text, language),
        "rust" => rustlang::extract(rel_path, parse_text),
        "csharp" => csharp::extract(rel_path, parse_text),
        "ruby" => ruby::extract(rel_path, parse_text),
        "php" => php::extract(rel_path, parse_text),
        "swift" => swift::extract(rel_path, parse_text),
        "kotlin" => kotlin::extract(rel_path, parse_text),
        "r" => rlang::extract(rel_path, parse_text),
        "lua" | "luau" => lua::extract(rel_path, parse_text, language),
        "scala" => scala::extract(rel_path, parse_text),
        "dart" => dart::extract(rel_path, parse_text),
        "nix" => nix::extract(rel_path, parse_text),
        "vbnet" => vbnet::extract(rel_path, parse_text),
        "terraform" => terraform::extract(rel_path, parse_text),
        "solidity" => solidity::extract(rel_path, parse_text),
        "erlang" => erlang::extract(rel_path, parse_text),
        "objc" => objc::extract(rel_path, parse_text),
        "pascal" => pascal::extract(rel_path, parse_text, was_rewritten.then_some(content)),
        "cobol" => cobol::extract(rel_path, parse_text),
        "cfscript" | "cfquery" => cfscript::extract(rel_path, parse_text, language),
        "javascript" | "jsx" => tsjs::extract_as_written(rel_path, parse_text, content, language),
        _ => tsjs::extract_with(rel_path, parse_text, language, written),
    }
}

fn extract_document_inner(
    rel_path: &str,
    content: &str,
    content_hash: [u8; 32],
    doc_fmt: DocFormat,
    lang_tag: &str,
    queries: &Arc<TsQuerySet>,
) -> Result<ExtractedFile, ExtractError> {
    let kind = doc_fmt.as_str();
    let budget = Some(scaled_parse_budget_ms(
        DEFAULT_PARSE_BUDGET_BASE_MS,
        content.len(),
    ));

    let (emit_out, found) = ts_query::collecting(queries, rel_path, Some(content), || {
        guarded(budget, content.len(), || {
            doc::extract(rel_path, content, kind, lang_tag)
        })
    });
    let emit_out = emit_out.map_err(|detail| ExtractError::ExtractionFailed {
        rel_path: rel_path.to_owned(),
        language: kind.to_owned(),
        detail,
    })?;

    Ok(decode_emit_out(rel_path, kind, content, content_hash, &emit_out, found))
}

fn decode_emit_out(
    rel_path: &str,
    language: &str,
    content: &str,
    content_hash: [u8; 32],
    emit_out: &buffers::EmitOut,
    mut found: ts_query::Collected,
) -> ExtractedFile {
    let (vresult, errors_json) = doc::values::read(emit_out);

    let row_keys: Vec<String> = vresult.nodes.iter().map(|n| n.id.clone()).collect();
    let resolve_end = |end: &doc::values::End| -> String {
        match end {
            doc::values::End::Row(idx) => row_keys
                .get(*idx as usize)
                .cloned()
                .unwrap_or_else(|| ids::file_node_id(rel_path)),
            doc::values::End::Id(id) => id.clone(),
        }
    };

    // Derive parent_key from `contains` edges (kind == 0) and collect non-contains edges.
    let mut parent_by_child: HashMap<String, String> = HashMap::new();
    let mut direct_refs: Vec<ExtractedRef> = Vec::new();
    for edge in &vresult.edges {
        let src_key = resolve_end(&edge.source);
        if edge.kind == 0 {
            let tgt_key = resolve_end(&edge.target);
            parent_by_child.entry(tgt_key).or_insert(src_key);
        } else {
            let target_name = match &edge.target {
                doc::values::End::Row(idx) => vresult
                    .nodes
                    .get(*idx as usize)
                    .map(|n| n.name.clone())
                    .unwrap_or_default(),
                doc::values::End::Id(id) => id.clone(),
            };
            if !target_name.is_empty() {
                let (edge_kind, flags) = map_edge_kind(edge.kind);
                let line = if edge.line == buffers::NONE { 0 } else { edge.line };
                let col = if edge.column == buffers::NONE {
                    0
                } else {
                    u16::try_from(edge.column).unwrap_or(u16::MAX)
                };
                direct_refs.push(ExtractedRef {
                    from_key: src_key,
                    target_name,
                    receiver: None,
                    edge_kind,
                    line,
                    col,
                    flags,
                });
            }
        }
    }

    let file_is_test = is_test_path(rel_path);
    let rust_test_ranges = if language == "rust" && !file_is_test {
        find_rust_cfg_test_line_ranges(content)
    } else {
        Vec::new()
    };
    let rust_lines: Vec<&str> = if language == "rust" && !file_is_test {
        content.lines().collect()
    } else {
        Vec::new()
    };
    let mut nodes: Vec<ExtractedNode> = Vec::with_capacity(vresult.nodes.len());
    let macro_heavy_mask: u16 = 0b11 << (buffers::FLAG_MACRO_HEAVY * 2);
    for vnode in &vresult.nodes {
        let kind = NodeKind::from_u8(vnode.kind).unwrap_or(NodeKind::Variable);
        let is_exported = (vnode.flags & 0b11) == 0b11
            || (language == "rust"
                && (vnode.visibility == 1
                    || (kind != NodeKind::File
                        && rust_declaration(&rust_lines, vnode.start_line, vnode.end_line)
                            .is_some_and(|decl| {
                                decl.starts_with("pub ") || decl.starts_with("pub(")
                            }))));
        let macro_heavy = (vnode.flags & macro_heavy_mask) == macro_heavy_mask;
        let decorators: Vec<String> = vnode
            .decorators
            .as_deref()
            .map(|s| {
                s.split('\0')
                    .filter(|d| !d.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let arity = parse_signature_arity(kind, vnode.signature.as_deref());
        let is_rust_inline_test = language == "rust"
            && !file_is_test
            && (rust_test_ranges
                .iter()
                .any(|&(lo, hi)| vnode.start_line >= lo && vnode.start_line <= hi)
                || has_rust_test_attr_above(&rust_lines, vnode.start_line));
        let is_test =
            file_is_test || is_rust_inline_test || is_test_symbol(kind, &vnode.name, &decorators);
        let parent_key = parent_by_child.get(&vnode.id).cloned();
        let metadata_json = build_node_metadata(vnode);
        let (validated_must, validated_may) = if matches!(
            kind,
            NodeKind::Function | NodeKind::Method | NodeKind::Component | NodeKind::Route
        ) {
            match_validator_summary(
                &found.cst.validator_summaries,
                &vnode.name,
                vnode.start_line,
                vnode.end_line,
            )
        } else {
            (false, false)
        };

        nodes.push(ExtractedNode {
            local_key: vnode.id.clone(),
            kind,
            name: vnode.name.clone(),
            qualified_name: vnode.qualified_name.clone(),
            signature: vnode.signature.clone(),
            docstring: vnode.docstring.clone(),
            span: Span::new(
                vnode.start_line,
                vnode.end_line,
                u16::try_from(vnode.start_column).unwrap_or(u16::MAX),
                u16::try_from(vnode.end_column).unwrap_or(u16::MAX),
            ),
            arity,
            is_exported,
            is_test,
            validated_must,
            validated_may,
            macro_heavy,
            parent_key,
            decorators,
            metadata_json,
        });
    }

    let mut refs: Vec<ExtractedRef> = Vec::with_capacity(vresult.refs.len() + direct_refs.len());
    refs.extend(direct_refs);
    for (ref_idx, vref) in vresult.refs.iter().enumerate() {
        let from_key = resolve_end(&vref.from);
        let (edge_kind, mut flags) = map_edge_kind(vref.kind);
        let raw_flags_byte = emit_out
            .refs
            .get(ref_idx * buffers::REF_ROW_SIZE + 5)
            .copied()
            .unwrap_or(0);
        if (raw_flags_byte & buffers::REF_FLAG_GUARDED) != 0 {
            flags = flags
                .union(EdgeFlags::GUARDED)
                .with_provenance(ProvenanceTier::Inferred);
        }
        let (receiver, target_name) = split_receiver(edge_kind, &vref.name);
        refs.push(ExtractedRef {
            from_key,
            target_name,
            receiver,
            edge_kind,
            line: vref.line,
            col: u16::try_from(vref.column).unwrap_or(u16::MAX),
            flags,
        });
    }

    let mut warnings = parse_warnings_json(errors_json.as_deref());
    warnings.append(&mut found.warnings);
    let has_cst = found.cst.has_cst;
    let mut file_facts =
        facts_extract::extract_code_facts(rel_path, language, content, &nodes, has_cst);
    let reads = std::mem::take(&mut found.value_reads);
    found.append_to(&mut file_facts);
    // Backfill walker `EdgeKind::Imports` refs only when CST extraction did not already record
    // an `ImportFact` for the same `(line, module_path)`.
    {
        let mut seen_imports: HashSet<(u32, String)> = file_facts
            .imports
            .iter()
            .map(|i| (i.line, i.module_path.clone()))
            .collect();
        for r in &refs {
            if r.edge_kind == EdgeKind::Imports
                && !r.target_name.is_empty()
                && seen_imports.insert((r.line, r.target_name.clone()))
            {
                file_facts.imports.push(pano_contracts::ImportFact {
                    module_path: r.target_name.clone(),
                    imported_names: Vec::new(),
                    alias: None,
                    is_default: false,
                    line: r.line,
                });
            }
        }
    }
    let mut local_exported_names: HashSet<&str> = HashSet::new();
    if let Some(ref def_name) = file_facts.default_export {
        local_exported_names.insert(def_name.as_str());
    }
    for r in &file_facts.reexports {
        if r.module.is_none() {
            local_exported_names.insert(r.imported.as_str());
        }
    }
    if !local_exported_names.is_empty() {
        for n in &mut nodes {
            if local_exported_names.contains(n.name.as_str())
                && !matches!(
                    n.kind,
                    NodeKind::File | NodeKind::Import | NodeKind::Export | NodeKind::Parameter
                )
            {
                n.is_exported = true;
            }
        }
    }
    routes::append_file_route_facts(rel_path, language, content, &mut file_facts);
    append_synthesized_refs(&file_facts, &nodes, &mut refs);
    file_facts.value_reads = value_reads::attribute(reads, &nodes);
    drop_repeated_value_refs(&file_facts, &mut refs);
    let py_decorator_lines: Option<HashSet<u32>> = (language == "python")
        .then(|| file_facts.attrs.iter().map(|a| a.line).collect());
    routes::append_framework_routes(
        rel_path,
        language,
        content,
        file_is_test,
        py_decorator_lines.as_ref(),
        &mut nodes,
        &mut refs,
    );

    ExtractedFile {
        rel_path: rel_path.to_owned(),
        language: language.to_owned(),
        content_hash,
        nodes,
        refs,
        file_facts,
        warnings,
    }
}

/// Turn the call hints of a file into refs from the symbol that holds them. A hint repeats what
/// the walker already recorded when both name the same target on the same line.
fn append_synthesized_refs(facts: &FileFacts, nodes: &[ExtractedNode], refs: &mut Vec<ExtractedRef>) {
    if facts.call_hints.is_empty() {
        return;
    }
    let mut seen: HashSet<(String, u32, String, EdgeKind)> = refs
        .iter()
        .map(|r| (r.from_key.clone(), r.line, r.target_name.clone(), r.edge_kind))
        .collect();
    for hint in &facts.call_hints {
        let holder = hint
            .from
            .as_deref()
            .and_then(|from_name| {
                nodes
                    .iter()
                    .filter(|n| {
                        n.name == from_name
                            && !matches!(n.kind, NodeKind::File | NodeKind::Import | NodeKind::Route)
                    })
                    .max_by_key(|n| {
                        let encloses = n.span.start_line <= hint.line && hint.line <= n.span.end_line;
                        (encloses, n.span.start_line, std::cmp::Reverse(n.span.end_line))
                    })
            })
            .or_else(|| {
                nodes
                    .iter()
                    .filter(|n| {
                        n.span.start_line <= hint.line
                            && hint.line <= n.span.end_line
                            && !matches!(n.kind, NodeKind::Import | NodeKind::Route)
                    })
                    // The innermost symbol: the latest start, then the earliest end.
                    .max_by_key(|n| {
                        (
                            n.kind != NodeKind::File,
                            n.span.start_line,
                            std::cmp::Reverse(n.span.end_line),
                        )
                    })
            });
        let Some(holder) = holder else { continue };
        let edge_kind = if matches!(hint.label.as_str(), "render" | "call" | "flow" | "guard") {
            EdgeKind::Calls
        } else {
            EdgeKind::References
        };
        let (receiver, target_name) = split_receiver(edge_kind, &hint.to);
        if holder.name == target_name
            || !seen.insert((
                holder.local_key.clone(),
                hint.line,
                target_name.clone(),
                edge_kind,
            ))
        {
            continue;
        }
        refs.push(ExtractedRef {
            from_key: holder.local_key.clone(),
            target_name,
            receiver,
            edge_kind,
            line: hint.line,
            col: 0,
            flags: EdgeFlags::SYNTHESIZED,
        });
    }
}

/// A walker reports a constant that a function reads without its line. The value reads of the file
/// hold the same fact with the line.
fn drop_repeated_value_refs(facts: &FileFacts, refs: &mut Vec<ExtractedRef>) {
    if facts.value_reads.is_empty() {
        return;
    }
    let known: HashSet<(&str, &str)> = facts
        .value_reads
        .iter()
        .filter(|r| r.receiver.is_none())
        .map(|r| (r.from_key.as_str(), r.name.as_str()))
        .collect();
    refs.retain(|r| {
        r.line != 0
            || r.receiver.is_some()
            || r.edge_kind != EdgeKind::References
            || !known.contains(&(r.from_key.as_str(), r.target_name.as_str()))
    });
}

fn map_edge_kind(raw: u8) -> (EdgeKind, EdgeFlags) {
    if raw == buffers::FUNCTION_REF_CODE {
        return (EdgeKind::References, EdgeFlags::DYNAMIC);
    }
    if let Some(kind) = EdgeKind::from_u8(raw) {
        return (kind, EdgeFlags::NONE);
    }
    // `navigates` (index 12 in codegraph-kernel) maps to `References` + `SYNTHESIZED`.
    (EdgeKind::References, EdgeFlags::SYNTHESIZED)
}

fn split_receiver(kind: EdgeKind, raw_name: &str) -> (Option<String>, String) {
    if matches!(kind, EdgeKind::Imports | EdgeKind::Exports) {
        return (None, raw_name.to_owned());
    }
    for sep in ["::", "->", "."] {
        if let Some((lhs, rhs)) = raw_name.rsplit_once(sep) {
            if !lhs.is_empty()
                && !rhs.is_empty()
                && !rhs.contains('/')
                && rhs.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'?' | b'!'))
            {
                return (Some(lhs.to_owned()), rhs.to_owned());
            }
        }
    }
    (None, raw_name.to_owned())
}

fn parse_signature_arity(kind: NodeKind, sig: Option<&str>) -> u16 {
    if !matches!(kind, NodeKind::Function | NodeKind::Method) {
        return 0;
    }
    let Some(s) = sig else {
        return 0;
    };
    let Some(open) = s.find('(') else {
        return 0;
    };
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut close = None;
    for (i, &b) in bytes.iter().enumerate().skip(open) {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    close = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let inner = match close {
        Some(end) => s[open + 1..end].trim(),
        None => return 0,
    };
    if inner.is_empty() || inner == "void" {
        return 0;
    }

    let mut count = 0u16;
    let mut start = 0usize;
    let mut nested = 0usize;
    for (i, &b) in inner.as_bytes().iter().enumerate() {
        match b {
            b'(' | b'[' | b'{' | b'<' => nested += 1,
            b')' | b']' | b'}' | b'>' => nested = nested.saturating_sub(1),
            b',' if nested == 0 => {
                let piece = inner[start..i].trim();
                if !piece.is_empty() && piece != "*" && piece != "/" {
                    count = count.saturating_add(1);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() && tail != "*" && tail != "/" {
        count = count.saturating_add(1);
    }
    count
}

fn is_test_path(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    lower.contains("/__tests__/")
        || lower.starts_with("__tests__/")
        || lower.contains("/tests/")
        || lower.starts_with("tests/")
        || lower.ends_with("_test.go")
        || lower.ends_with("_test.rs")
        || lower.ends_with("_spec.rb")
        || lower.contains(".test.")
        || lower.contains(".spec.")
        || lower
            .rsplit('/')
            .next()
            .is_some_and(|f| f.starts_with("test_"))
}

fn is_test_symbol(kind: NodeKind, name: &str, decorators: &[String]) -> bool {
    if !matches!(kind, NodeKind::Function | NodeKind::Method) {
        return false;
    }
    if decorators.iter().any(|d| {
        let lower = d.to_ascii_lowercase();
        lower.contains("test") || lower == "@fact" || lower == "@theory" || lower == "fact"
    }) {
        return true;
    }
    name.starts_with("test_") || (name.starts_with("Test") && name.len() > 4)
}

/// Find 1-based inclusive `(start_line, end_line)` spans of Rust `#[cfg(test)]` blocks
/// (such as `#[cfg(test)] mod tests { ... }`) using a lightweight brace-balanced line scan.
fn find_rust_cfg_test_line_ranges(content: &str) -> Vec<(u32, u32)> {
    let lines: Vec<&str> = content.lines().collect();
    let mut ranges = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        let compact: String = lines[i].chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("#[cfg(test)]") || compact.contains("#[cfg(all(test,") {
            let start_line = (i + 1) as u32;
            let mut j = i;
            let mut depth = 0i32;
            let mut saw_open = false;
            while j < lines.len() {
                let code_part = lines[j].split("//").next().unwrap_or("");
                let mut in_str = false;
                let mut prev_esc = false;
                for ch in code_part.chars() {
                    if in_str {
                        if prev_esc {
                            prev_esc = false;
                        } else if ch == '\\' {
                            prev_esc = true;
                        } else if ch == '"' {
                            in_str = false;
                        }
                        continue;
                    }
                    match ch {
                        '"' => in_str = true,
                        '{' => {
                            depth += 1;
                            saw_open = true;
                        }
                        '}' => {
                            depth -= 1;
                        }
                        _ => {}
                    }
                }
                if saw_open && depth <= 0 {
                    ranges.push((start_line, (j + 1) as u32));
                    i = j + 1;
                    break;
                }
                // Single-line item without braces (e.g. `#[cfg(test)] mod tests;`)
                if !saw_open && j > i && code_part.trim().ends_with(';') {
                    ranges.push((start_line, (j + 1) as u32));
                    i = j + 1;
                    break;
                }
                j += 1;
            }
            if j >= lines.len() {
                if saw_open {
                    ranges.push((start_line, lines.len() as u32));
                }
                break;
            }
        } else {
            i += 1;
        }
    }
    ranges
}

/// The declaration in the 1-based lines `start..=end`, from its first word on. Steps over the
/// attributes and comments in front of it.
fn rust_declaration<'a>(lines: &[&'a str], start: u32, end: u32) -> Option<&'a str> {
    let first = start.saturating_sub(1) as usize;
    let last = (end.max(start) as usize).min(lines.len());
    let mut in_comment = false;
    // Open `[` of an attribute that goes on over several lines.
    let mut open = 0usize;
    for line in lines.get(first..last)? {
        let mut rest = line.trim_start();
        loop {
            if in_comment {
                let Some((_, after)) = rest.split_once("*/") else { break };
                in_comment = false;
                rest = after.trim_start();
            } else if open > 0 || rest.starts_with("#[") {
                let mut in_string = false;
                let mut escaped = false;
                let mut close = None;
                for (i, c) in rest.char_indices() {
                    match c {
                        _ if escaped => escaped = false,
                        '\\' if in_string => escaped = true,
                        '"' => in_string = !in_string,
                        '[' if !in_string => open += 1,
                        ']' if !in_string => {
                            open = open.saturating_sub(1);
                            if open == 0 {
                                close = Some(i + 1);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                let Some(close) = close else { break };
                rest = rest[close..].trim_start();
            } else if let Some(after) = rest.strip_prefix("/*") {
                in_comment = true;
                rest = after;
            } else if rest.is_empty() || rest.starts_with("//") {
                break;
            } else {
                return Some(rest);
            }
        }
    }
    None
}

/// True when the Rust item at 1-based `start_line` is immediately preceded by a test attribute
/// such as `#[test]`, `#[tokio::test]`, `#[crate::test]`, `#[async_std::test]`, or `#[rstest]`.
fn has_rust_test_attr_above(lines: &[&str], start_line: u32) -> bool {
    if start_line <= 1 || lines.is_empty() {
        return false;
    }
    let idx = (start_line as usize).saturating_sub(2).min(lines.len() - 1);
    let lo = idx.saturating_sub(4);
    for l in lines[lo..=idx].iter().rev() {
        let trimmed = l.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        if trimmed.starts_with("#[") {
            let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
            if compact == "#[test]"
                || compact.starts_with("#[test(")
                || compact.contains("::test]")
                || compact.contains("::test(")
                || compact.starts_with("#[rstest")
                || compact.starts_with("#[cfg(test)]")
            {
                return true;
            }
            continue;
        }
        break;
    }
    false
}

fn build_node_metadata(vnode: &doc::values::VNode) -> Option<String> {
    let vis = match vnode.visibility {
        1 => Some("public"),
        2 => Some("private"),
        3 => Some("protected"),
        4 => Some("internal"),
        _ => None,
    };
    let is_async = (vnode.flags >> 2) & 0b11 == 0b11;
    let is_static = (vnode.flags >> 4) & 0b11 == 0b11;
    let is_abstract = (vnode.flags >> 6) & 0b11 == 0b11;
    let has_extra_fields = vis.is_some()
        || is_async
        || is_static
        || is_abstract
        || vnode.return_type.is_some()
        || vnode.type_parameters.is_some();

    if !has_extra_fields {
        return vnode.extra_json.clone();
    }

    let mut map: serde_json::Map<String, serde_json::Value> = vnode
        .extra_json
        .as_deref()
        .and_then(|s| serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(s).ok())
        .unwrap_or_default();

    if let Some(v) = vis {
        map.insert("visibility".to_owned(), serde_json::Value::String(v.to_owned()));
    }
    if is_async {
        map.insert("isAsync".to_owned(), serde_json::Value::Bool(true));
    }
    if is_static {
        map.insert("isStatic".to_owned(), serde_json::Value::Bool(true));
    }
    if is_abstract {
        map.insert("isAbstract".to_owned(), serde_json::Value::Bool(true));
    }
    if let Some(rt) = &vnode.return_type {
        map.insert("returnType".to_owned(), serde_json::Value::String(rt.clone()));
    }
    if let Some(tp) = &vnode.type_parameters {
        let items: Vec<serde_json::Value> = tp
            .split('\0')
            .filter(|t| !t.is_empty())
            .map(|t| serde_json::Value::String(t.to_owned()))
            .collect();
        if !items.is_empty() {
            map.insert("typeParameters".to_owned(), serde_json::Value::Array(items));
        }
    }

    serde_json::to_string(&map).ok()
}

fn match_validator_summary(
    summaries: &[cst_facts::ValidatorSummary],
    name: &str,
    start_line: u32,
    end_line: u32,
) -> (bool, bool) {
    if summaries.is_empty() {
        return (false, false);
    }
    if let Some(s) = summaries
        .iter()
        .find(|s| s.start_line == start_line && s.end_line == end_line)
    {
        return (s.validated_must, s.validated_may);
    }
    if let Some(s) = summaries.iter().find(|s| {
        s.end_line == end_line
            && s.name.as_deref() == Some(name)
            && s.start_line.abs_diff(start_line) <= 8
    }) {
        return (s.validated_must, s.validated_may);
    }
    (false, false)
}

fn parse_warnings_json(raw: Option<&str>) -> Vec<String> {
    let Some(json) = raw else {
        return Vec::new();
    };
    if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(json) {
        return arr
            .into_iter()
            .filter_map(|v| {
                v.get("message")
                    .and_then(|m| m.as_str())
                    .map(str::to_owned)
                    .or_else(|| Some(v.to_string()))
            })
            .collect();
    }
    vec![json.to_owned()]
}

#[cfg(test)]
mod rust_declaration_tests {
    use super::rust_declaration;

    #[test]
    fn a_declaration_is_found_behind_attributes_and_comments() {
        let find = |src: &str| {
            let lines: Vec<&str> = src.lines().collect();
            rust_declaration(&lines, 1, lines.len() as u32).map(str::to_owned)
        };
        for front in [
            "",
            "#[must_use]\n",
            "#[cfg(unix)] ",
            "#[doc = \"a ] \\\" [\"]\n",
            "#[allow(\n    dead_code,\n)]\n\n",
            "/// Doc with pub fn.\n//! more\n",
            "/* pub fn\n old */ #[inline]\n// note\n",
        ] {
            for decl in ["pub async fn f() {}", "pub(crate) const A: u8 = 1;", "fn pub_like() {}"] {
                assert_eq!(find(&format!("{front}{decl}")).as_deref(), Some(decl), "{front:?}");
            }
        }
        assert_eq!(find("#[open(\n"), None);
        assert_eq!(rust_declaration(&[], 1, 3), None);
        assert_eq!(rust_declaration(&["pub fn a() {}"], 5, 9), None);
    }
}

#[cfg(test)]
mod w14_hardening_tests {
    use std::sync::Arc;

    use pano_contracts::{DependencySet, PackRegistry, parse_framework_pack};
    use pano_core::{EdgeFlags, EdgeKind, NodeKind, ProvenanceTier};

    use super::{TsQuerySet, extract_file, extract_file_with_queries};

    #[test]
    fn malformed_scm_match_isolates_error_emits_dedup_warning_and_keeps_siblings() {
        let toml = r#"
schema_version = 1
id = "w14-test"
name = "W1.4 Test Pack"
languages = ["typescript"]

[[rules]]
id = "route-rule"
primitive = "ts_query"
emit = "route"
query = '''(call_expression
  function: (member_expression
    object: (identifier) @route.owner
    property: (property_identifier) @route.method)
  arguments: (arguments . (_) @route.path . (identifier) @route.handler))'''
"#;
        let mut reg = PackRegistry::empty();
        reg.register(parse_framework_pack(toml, None).expect("pack parses"));
        let set = Arc::new(
            TsQuerySet::from_registry(&reg, &DependencySet::new()).expect("query compiles"),
        );

        let src = r#"
export function okOne() { return 1; }
export function okTwo() { return 2; }
app.get('/healthy-one', okOne);
app.get((1 + ), okOne);
app.get((2 + ), okTwo);
app.post('/healthy-two', okTwo);
"#;
        let extracted = extract_file_with_queries("src/routes.ts", src.as_bytes(), &set)
            .expect("extraction succeeds");

        // At most 1 deduplicated soft warning for (src/routes.ts, w14-test, route-rule).
        let rule_warnings: Vec<&String> = extracted
            .warnings
            .iter()
            .filter(|w| w.contains("w14-test/route-rule"))
            .collect();
        assert!(
            rule_warnings.len() <= 1,
            "expected <= 1 deduplicated warning per (file, pack, rule), got: {:?}",
            extracted.warnings
        );

        // Both valid sibling routes and both valid sibling functions are retained 100%.
        let route_paths: Vec<&str> = extracted
            .file_facts
            .routes
            .iter()
            .map(|r| r.path.as_str())
            .collect();
        assert!(route_paths.contains(&"/healthy-one"), "routes: {route_paths:?}");
        assert!(route_paths.contains(&"/healthy-two"), "routes: {route_paths:?}");

        let fn_names: Vec<&str> = extracted
            .nodes
            .iter()
            .filter(|n| n.kind == NodeKind::Function)
            .map(|n| n.name.as_str())
            .collect();
        assert!(fn_names.contains(&"okOne"), "fns: {fn_names:?}");
        assert!(fn_names.contains(&"okTwo"), "fns: {fn_names:?}");
    }

    #[test]
    fn malformed_python_lambda_skips_broken_expr_emits_one_warning_and_keeps_siblings() {
        let src = r#"
import os

def helper():
    return 42

broken_one = (lambda :)
broken_two = list(map(lambda x, : , [1, 2]))

def before_fn():
    bad_local = (lambda y: )
    return helper()

class GoodService:
    def run(self):
        return before_fn()
"#;
        let extracted = extract_file("app/service.py", src.as_bytes())
            .expect("malformed python lambda must not fail file extraction");

        assert!(
            extracted.warnings.len() <= 1,
            "expected <= 1 deduplicated warning, got: {:?}",
            extracted.warnings
        );
        assert!(
            !extracted.warnings.is_empty(),
            "expected 1 soft diagnostic warning for malformed lambda/CST"
        );

        let names: Vec<(&str, NodeKind)> = extracted
            .nodes
            .iter()
            .map(|n| (n.name.as_str(), n.kind))
            .collect();
        assert!(names.contains(&("helper", NodeKind::Function)), "nodes: {names:?}");
        assert!(names.contains(&("before_fn", NodeKind::Function)), "nodes: {names:?}");
        assert!(names.contains(&("GoodService", NodeKind::Class)), "nodes: {names:?}");
        assert!(names.contains(&("run", NodeKind::Method)), "nodes: {names:?}");
        assert!(
            extracted
                .refs
                .iter()
                .any(|r| r.edge_kind == EdgeKind::Imports && r.target_name == "os"),
            "expected valid `import os` retained"
        );
        assert!(
            extracted
                .refs
                .iter()
                .any(|r| r.edge_kind == EdgeKind::Calls && r.target_name == "helper"),
            "expected valid call `helper()` retained"
        );
        assert!(
            extracted
                .refs
                .iter()
                .any(|r| r.edge_kind == EdgeKind::Calls && r.target_name == "before_fn"),
            "expected valid call `before_fn()` retained"
        );
    }

    #[test]
    fn validator_summaries_distinguish_must_may_and_unvalidated() {
        let ts_src = r#"
export function mustEarlyReturn(req: any) {
  if (!isAuthorized(req)) return null;
  return save(req);
}

export function mustThrow(input: any) {
  if (!input) {
    throw new Error('missing');
  }
  return save(input);
}

export function mustCall(payload: any) {
  validatePayload(payload);
  return save(payload);
}

export function mayConditional(payload: any, strict: boolean) {
  if (strict) {
    validatePayload(payload);
  }
  return save(payload);
}

export function mayAfterReturn(id: string, cached: boolean) {
  if (cached) {
    return readCache(id);
  }
  validateId(id);
  return readDb(id);
}

export function unvalidatedAdd(a: number, b: number) {
  return a + b;
}
"#;
        let extracted = extract_file("src/auth.ts", ts_src.as_bytes()).expect("extracts ts");
        let flags_of = |name: &str| -> (bool, bool) {
            let n = extracted
                .nodes
                .iter()
                .find(|n| n.name == name)
                .unwrap_or_else(|| panic!("missing fn {name}"));
            (n.validated_must, n.validated_may)
        };
        assert_eq!(flags_of("mustEarlyReturn"), (true, false));
        assert_eq!(flags_of("mustThrow"), (true, false));
        assert_eq!(flags_of("mustCall"), (true, false));
        assert_eq!(flags_of("mayConditional"), (false, true));
        assert_eq!(flags_of("mayAfterReturn"), (false, true));
        assert_eq!(flags_of("unvalidatedAdd"), (false, false));
    }

    #[test]
    fn c_dual_ifdef_walks_both_branches_guarded_and_detects_macro_heavy() {
        let c_src = r#"
void tls_connect(void) {}
void plain_connect(void) {}
void always_log(void) {}

void connect_peer(void) {
    always_log();
#ifdef USE_TLS
    tls_connect();
#else
    plain_connect();
#endif
}
"#;
        let extracted = extract_file("src/net.c", c_src.as_bytes()).expect("extracts c");
        let file_node = extracted
            .nodes
            .iter()
            .find(|n| n.kind == NodeKind::File)
            .expect("file node");
        assert!(!file_node.macro_heavy, "normal C file must not be macro_heavy");

        let find_call = |target: &str| {
            extracted
                .refs
                .iter()
                .find(|r| r.edge_kind == EdgeKind::Calls && r.target_name == target)
                .unwrap_or_else(|| panic!("missing call to {target}"))
        };
        let tls_ref = find_call("tls_connect");
        let plain_ref = find_call("plain_connect");
        let always_ref = find_call("always_log");

        assert!(tls_ref.flags.contains(EdgeFlags::GUARDED));
        assert_eq!(tls_ref.flags.provenance(), ProvenanceTier::Inferred);
        assert!(plain_ref.flags.contains(EdgeFlags::GUARDED));
        assert_eq!(plain_ref.flags.provenance(), ProvenanceTier::Inferred);
        assert!(!always_ref.flags.contains(EdgeFlags::GUARDED));

        // 8 function-like macros trigger `macro_heavy`.
        let many_macros = (0..8)
            .map(|i| format!("#define FN_M{i}(x) ((x) + {i})\n"))
            .collect::<String>()
            + "int ok(int x) { return FN_M0(x); }\n";
        let ext_many = extract_file("src/macros.c", many_macros.as_bytes()).expect("extracts");
        assert!(
            ext_many
                .nodes
                .iter()
                .find(|n| n.kind == NodeKind::File)
                .unwrap()
                .macro_heavy
        );

        // 3 token-pasting (`##`) macros trigger `macro_heavy`.
        let paste_macros = r#"
#define P1(a, b) a##b
#define P2(a, b) a##b
#define P3(a, b) a##b
int ok(int x) { return x; }
"#;
        let ext_paste = extract_file("src/paste.c", paste_macros.as_bytes()).expect("extracts");
        assert!(
            ext_paste
                .nodes
                .iter()
                .find(|n| n.kind == NodeKind::File)
                .unwrap()
                .macro_heavy
        );
    }
}
