//! Single-pass extraction into `FileFacts` and high-signal literals
//! (`pano-extract`).

/// Placeholder extractor capability check until Phase 1 language salvage lands.
#[must_use]
pub const fn supported_language_count() -> usize {
    pano_grammars::registered_language_count()
}
