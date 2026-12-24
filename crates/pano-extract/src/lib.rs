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
mod facts_extract;
mod langs;
mod routes;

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
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod tsjs;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod vbnet;
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod written;

use std::collections::HashMap;
use std::path::Path;

use pano_contracts::FileFacts;
use pano_core::{
    EdgeFlags, EdgeKind, NodeKind, PathValidationError, Span, validate_repo_rel_path,
};
use pano_grammars::{DocFormat, LanguageId};
use rayon::prelude::*;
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

/// Canonical names of all 31 supported tree-sitter code languages.
pub const SUPPORTED_LANGUAGES: &[&str; 31] = &langs::LANGUAGES;

/// Returns the number of supported tree-sitter code languages (`31`).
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
}

/// Returns `true` if `rel_path` has a supported code language, composite document
/// format, or declarative contract file extension that [`extract_file`] can parse.
///
/// Use this before `fs::read` in indexing, incremental sync, and worktree overlay
/// loops so unsupported assets (`.png`, `.md`, `.lock`, `.json`, `.csv`, etc.) are
/// skipped with zero file I/O.
#[must_use]
pub fn is_supported_path(rel_path: &str) -> bool {
    classify_path(rel_path).is_some()
}

fn classify_path(rel_path: &str) -> Option<FileTarget> {
    let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    let lower_name = file_name.to_ascii_lowercase();

    // `.env`, `.env.local`, `.env.production`, `prod.env`
    if lower_name == ".env" || lower_name.starts_with(".env.") || lower_name.ends_with(".env") {
        return Some(FileTarget::DotEnv);
    }

    let ext = Path::new(file_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)?;

    // Contract / IDL files
    match ext.as_str() {
        "sql" => return Some(FileTarget::Sql),
        "proto" => return Some(FileTarget::Proto),
        "graphql" | "gql" => return Some(FileTarget::GraphQl),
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
/// Auto-detects all 31 tree-sitter code languages, all 9 composite document
/// formats (`svelte`, `vue`, `astro`, `cfml`, `mybatis`, `liquid`, `dfm`,
/// `razor`, `objcpp`), and declarative contract files (`.env`, `.sql`,
/// `.proto`, `.graphql`/`.gql`).
pub fn extract_file(rel_path: &str, source: &[u8]) -> Result<ExtractedFile, ExtractError> {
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

    match target {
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
        FileTarget::Document(doc_fmt, lang_tag) => {
            extract_document_inner(rel_path, text, content_hash, doc_fmt, lang_tag)
        }
        FileTarget::Language(lang_id) => {
            extract_language_inner(rel_path, text, content_hash, lang_id.as_str())
        }
    }
}

/// Extract a file using an explicit canonical language name (all 31 code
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
        return extract_document_inner(rel_path, text, content_hash, doc_fmt, lang_tag);
    }

    if let Some(lang_id) = LanguageId::from_name(language) {
        return extract_language_inner(rel_path, text, content_hash, lang_id.as_str());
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
    files
        .par_iter()
        .map(|(rel_path, bytes)| extract_file(rel_path, bytes))
        .collect()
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

fn extract_language_inner(
    rel_path: &str,
    content: &str,
    content_hash: [u8; 32],
    language: &str,
) -> Result<ExtractedFile, ExtractError> {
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
    let emit_out = match emit_result {
        Ok(out) => out,
        Err(err) if err.starts_with("defer:") => {
            let retry = guarded(budget, parse_text.len(), || {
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
            });
            retry.map_err(|detail| ExtractError::ExtractionFailed {
                rel_path: rel_path.to_owned(),
                language: language.to_owned(),
                detail,
            })?
        }
        Err(detail) => {
            return Err(ExtractError::ExtractionFailed {
                rel_path: rel_path.to_owned(),
                language: language.to_owned(),
                detail,
            });
        }
    };

    Ok(decode_emit_out(rel_path, language, content, content_hash, &emit_out))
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
) -> Result<ExtractedFile, ExtractError> {
    let kind = doc_fmt.as_str();
    let budget = Some(scaled_parse_budget_ms(
        DEFAULT_PARSE_BUDGET_BASE_MS,
        content.len(),
    ));

    let emit_out = guarded(budget, content.len(), || {
        doc::extract(rel_path, content, kind, lang_tag)
    })
    .map_err(|detail| ExtractError::ExtractionFailed {
        rel_path: rel_path.to_owned(),
        language: kind.to_owned(),
        detail,
    })?;

    Ok(decode_emit_out(rel_path, kind, content, content_hash, &emit_out))
}

fn decode_emit_out(
    rel_path: &str,
    language: &str,
    content: &str,
    content_hash: [u8; 32],
    emit_out: &buffers::EmitOut,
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
    for vnode in &vresult.nodes {
        let kind = NodeKind::from_u8(vnode.kind).unwrap_or(NodeKind::Variable);
        let is_exported = (vnode.flags & 0b11) == 0b11
            || (language == "rust"
                && (vnode.visibility == 1
                    || rust_lines
                        .get(vnode.start_line.saturating_sub(1) as usize)
                        .is_some_and(|l| {
                            let t = l.trim_start();
                            t.starts_with("pub ") || t.starts_with("pub(")
                        })));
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
            parent_key,
            decorators,
            metadata_json,
        });
    }

    let mut refs: Vec<ExtractedRef> = Vec::with_capacity(vresult.refs.len() + direct_refs.len());
    refs.extend(direct_refs);
    for vref in &vresult.refs {
        let from_key = resolve_end(&vref.from);
        let (edge_kind, flags) = map_edge_kind(vref.kind);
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

    let warnings = parse_warnings_json(errors_json.as_deref());
    let file_facts = facts_extract::extract_code_facts(rel_path, language, content, &nodes, &refs);
    routes::append_framework_routes(
        rel_path,
        language,
        content,
        file_is_test,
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

    let mut count = 1u16;
    let mut nested = 0usize;
    for &b in inner.as_bytes() {
        match b {
            b'(' | b'[' | b'{' | b'<' => nested += 1,
            b')' | b']' | b'}' | b'>' => nested = nested.saturating_sub(1),
            b',' if nested == 0 => count = count.saturating_add(1),
            _ => {}
        }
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
