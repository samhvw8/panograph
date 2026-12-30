//! 5-pass typed resolution, Salsa/DBSP incremental synthesis, bounded demand-driven
//! query slicing, and D1 full/incremental/worktree indexing orchestrator (`pano-resolve`).
//!
//! Strictly synchronous: zero `tokio`, `hyper`, `axum`, `napi`, or `regress` dependencies.

#![deny(clippy::all)]

pub(crate) mod aliases;
pub mod impact;
pub mod incremental;
pub(crate) mod lexer;
pub(crate) mod package_links;
pub mod passes;
pub mod pipeline;
pub mod read_deps;
pub mod receiver;
pub mod rust_source;
pub mod slicer;
pub mod source_facts;
pub mod surface_codec;
pub mod synthesizers;

use pano_contracts::ContractError;
use pano_core::{PanoError, PathValidationError};
use pano_extract::{ExtractError, ExtractedNode, TsQueryError};
use pano_grammars::{DocFormat, LanguageId};
use pano_storage::StorageError;
use pano_storage::cg_format::{
    NODE_FLAG_ABSTRACT, NODE_FLAG_ASYNC, NODE_FLAG_ENTRYPOINT, NODE_FLAG_EXPORTED,
    NODE_FLAG_MACRO_HEAVY, NODE_FLAG_STATIC, NODE_FLAG_TEST, NODE_FLAG_VALIDATED_MAY,
    NODE_FLAG_VALIDATED_MUST,
};
use pano_workspace::WorkspaceError;
use thiserror::Error;

pub use impact::WorkspaceFiles;
pub use incremental::{
    DirtyPlan, FileInterfaceHash, IncrementalDeltaPlan, build_cumulative_delta,
    compute_dirty_plan, compute_interface_hash,
};
pub use passes::{
    AllocatedSymbol, ResolutionOutput, ResolutionStats, ResolvedEdge, ResolvedFileInput,
    UnresolvedOutcome, discover_dependencies, is_hard_negative_ref, resolve_workspace,
};
pub use pipeline::{
    IndexOptions, IndexReport, MAX_DELTA_BYTES, MAX_INCREMENTAL_DIRTY_FILES, META_NESTED_REPOS,
    OverlayReport, PortableBundleSummary, SymbolTexts, SyncMode, SyncOptions, SyncReport,
    deterministic_file_id, has_unsynced_changes, index_project, open_stacked_graph, symbol_texts,
    sync_project, sync_worktree_overlay, sync_worktree_overlay_prefix_with_options,
    sync_worktree_overlay_with_options,
};
pub use slicer::{
    DEFAULT_SLICE_BUDGET, MAX_SLICE_BUDGET, SliceCandidate, SliceProvenance, SliceResult,
    demand_slice,
};

/// Number of static resolution passes in the typed pipeline (Passes 1..=5 after Pass 0 gate).
pub const RESOLUTION_PASS_COUNT: usize = 5;

/// Errors surfaced by `pano-resolve`.
#[derive(Debug, Error)]
pub enum ResolveError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Core(#[from] PanoError),

    #[error(transparent)]
    PathValidation(#[from] PathValidationError),

    #[error(transparent)]
    Workspace(#[from] WorkspaceError),

    #[error(transparent)]
    Storage(#[from] StorageError),

    #[error(transparent)]
    Extract(#[from] ExtractError),

    #[error(transparent)]
    Contract(#[from] ContractError),

    #[error(transparent)]
    TsQuery(#[from] TsQueryError),

    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("invalid resolver state: {0}")]
    InvalidState(String),
}

/// Convenience result alias for `pano-resolve`.
pub type Result<T> = std::result::Result<T, ResolveError>;

/// Deterministic compact `u8` language code shared across `panograph.db`, `graph.cg`,
/// and Pass 5 language-scoped Roaring bitmaps.
#[must_use]
pub fn language_to_u8(language: &str) -> u8 {
    let lower = language.trim().to_ascii_lowercase();
    if let Some(lang_id) = LanguageId::from_name(&lower) {
        for (idx, candidate) in pano_grammars::ALL_LANGUAGES.iter().enumerate() {
            if *candidate == lang_id {
                return (idx as u8).saturating_add(1);
            }
        }
    }
    if let Some(doc_fmt) = DocFormat::from_name(&lower) {
        for (idx, candidate) in pano_grammars::ALL_DOC_FORMATS.iter().enumerate() {
            if *candidate == doc_fmt {
                return 64u8.saturating_add(idx as u8);
            }
        }
    }
    match lower.as_str() {
        "sql" => 128,
        "dotenv" | "env" => 129,
        "proto" | "protobuf" => 130,
        "graphql" | "gql" => 131,
        "xml" => 132,
        _ => 0,
    }
}

/// Language name behind a [`language_to_u8`] code.
pub(crate) fn language_name(code: u8) -> &'static str {
    if code >= 1
        && (code as usize) <= pano_grammars::ALL_LANGUAGES.len()
        && let Some(lang) = pano_grammars::ALL_LANGUAGES.get((code - 1) as usize)
    {
        return lang.as_str();
    }
    if (64..=72).contains(&code)
        && let Some(doc) = pano_grammars::ALL_DOC_FORMATS.get((code - 64) as usize)
    {
        return doc.as_str();
    }
    match code {
        128 => "sql",
        129 => "dotenv",
        130 => "proto",
        131 => "graphql",
        132 => "xml",
        _ => "unknown",
    }
}

/// Compute `nodes.flags` bitmask from an [`ExtractedNode`].
#[must_use]
pub fn compute_node_flags(node: &ExtractedNode) -> u32 {
    let mut flags = 0u32;
    if node.is_exported {
        flags |= NODE_FLAG_EXPORTED;
    }
    if node.is_test {
        flags |= NODE_FLAG_TEST;
    }
    if node.validated_must {
        flags |= NODE_FLAG_VALIDATED_MUST;
    } else if node.validated_may {
        flags |= NODE_FLAG_VALIDATED_MAY;
    }
    if node.macro_heavy {
        flags |= NODE_FLAG_MACRO_HEAVY;
    }
    if node.kind == pano_core::NodeKind::Route
        || (matches!(node.kind, pano_core::NodeKind::Function) && node.name == "main")
    {
        flags |= NODE_FLAG_ENTRYPOINT;
    }
    if let Some(sig) = node.signature.as_deref() {
        let lower = sig.to_ascii_lowercase();
        if lower.starts_with("async ") || lower.contains(" async ") {
            flags |= NODE_FLAG_ASYNC;
        }
        if lower.starts_with("static ") || lower.contains(" static ") {
            flags |= NODE_FLAG_STATIC;
        }
        if lower.starts_with("abstract ") || lower.contains(" abstract ") {
            flags |= NODE_FLAG_ABSTRACT;
        }
    }
    if let Some(meta) = node.metadata_json.as_deref() {
        if meta.contains("\"isAsync\":true") || meta.contains("\"async\":true") {
            flags |= NODE_FLAG_ASYNC;
        }
        if meta.contains("\"isStatic\":true") || meta.contains("\"static\":true") {
            flags |= NODE_FLAG_STATIC;
        }
        if meta.contains("\"isAbstract\":true") || meta.contains("\"abstract\":true") {
            flags |= NODE_FLAG_ABSTRACT;
        }
    }
    flags
}

/// Compute a deterministic 64-bit signature hash for `nodes.sig_hash`.
#[must_use]
pub fn compute_sig_hash(node: &ExtractedNode) -> u64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[node.kind as u8]);
    hasher.update(node.qualified_name.as_bytes());
    hasher.update(&[0x00]);
    if let Some(sig) = node.signature.as_deref() {
        hasher.update(sig.as_bytes());
    }
    hasher.update(&[0x00]);
    hasher.update(&node.arity.to_le_bytes());
    let digest = hasher.finalize();
    let bytes = digest.as_bytes();
    u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

/// Encode bytes into lowercase hexadecimal.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode a lowercase/uppercase hexadecimal string into bytes.
#[must_use]
pub fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    let bytes = hex.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = from_hex_digit(pair[0])?;
        let lo = from_hex_digit(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

const fn from_hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
