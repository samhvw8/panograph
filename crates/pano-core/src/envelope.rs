//! Strict `pano.v1` JSON CLI output envelope (`pano-core::envelope`).

use serde::{Deserialize, Serialize};

use crate::version::CURRENT_CLI_JSON_VER;

/// Freshness state of the graph snapshot serving a CLI command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FreshnessMode {
    /// Snapshot matched HEAD/working tree with zero dirty files (`<4 ms` direct `mmap`).
    #[default]
    Fresh,
    /// Incremental `delta.cg` auto-sync ran before answering.
    Synced,
    /// Caller passed `--no-sync`; working tree was not checked against the snapshot.
    NotSynced,
    /// Single-writer `flock` was busy; served prior immutable snapshot without blocking.
    Stale,
    /// Repository is read-only (`0444`/`0555`) or legacy `.codegraph/` RO fallback.
    ReadOnly,
    /// Answered via remote `/v1/query` endpoint.
    Remote,
}

/// Freshness metadata embedded in every `pano.v1` JSON envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Freshness {
    pub mode: FreshnessMode,
    pub sync_ms: f64,
    pub dirty_files_synced: u32,
    pub read_only: bool,
    pub legacy_compat: bool,
    pub worktree_overlay: bool,
}

impl Default for Freshness {
    fn default() -> Self {
        Self {
            mode: FreshnessMode::Fresh,
            sync_ms: 0.0,
            dirty_files_synced: 0,
            read_only: false,
            legacy_compat: false,
            worktree_overlay: false,
        }
    }
}

/// Strict `pano.v1` JSON output envelope shared across all `pano --json` commands.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PanoEnvelope<T> {
    pub schema_version: String,
    pub command: String,
    pub selector: Option<String>,
    pub repo_root: String,
    pub snapshot_epoch: u64,
    pub freshness: Freshness,
    pub data: T,
    pub warnings: Vec<String>,
    pub truncated: bool,
}

impl<T> PanoEnvelope<T> {
    /// Create a new `pano.v1` envelope with `schema_version = "pano.v1"`.
    #[must_use]
    pub fn new(
        command: impl Into<String>,
        selector: Option<String>,
        repo_root: impl Into<String>,
        snapshot_epoch: u64,
        freshness: Freshness,
        data: T,
    ) -> Self {
        Self {
            schema_version: CURRENT_CLI_JSON_VER.to_string(),
            command: command.into(),
            selector,
            repo_root: repo_root.into(),
            snapshot_epoch,
            freshness,
            data,
            warnings: Vec::new(),
            truncated: false,
        }
    }

    /// Append a non-fatal warning string.
    #[must_use]
    pub fn with_warning(mut self, warning: impl Into<String>) -> Self {
        self.warnings.push(warning.into());
        self
    }

    /// Mark whether output payload was truncated by a budget/limit.
    #[must_use]
    pub const fn with_truncated(mut self, truncated: bool) -> Self {
        self.truncated = truncated;
        self
    }

    /// Serialize to compact canonical JSON.
    pub fn to_json_string(&self) -> Result<String, serde_json::Error>
    where
        T: Serialize,
    {
        serde_json::to_string(self)
    }

    /// Serialize to pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error>
    where
        T: Serialize,
    {
        serde_json::to_string_pretty(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_serializes_strict_pano_v1_schema() {
        let env = PanoEnvelope::new(
            "find",
            Some("sym:AuthService".to_string()),
            "/repo",
            42,
            Freshness {
                mode: FreshnessMode::Synced,
                sync_ms: 2.8,
                dirty_files_synced: 3,
                read_only: false,
                legacy_compat: false,
                worktree_overlay: true,
            },
            serde_json::json!({ "matches": 1 }),
        )
        .with_warning("1 stale overlay rebased")
        .with_truncated(false);

        let raw = env.to_json_string().unwrap();
        let val: serde_json::Value = serde_json::from_str(&raw).unwrap();

        assert_eq!(val["schema_version"], "pano.v1");
        assert_eq!(val["command"], "find");
        assert_eq!(val["selector"], "sym:AuthService");
        assert_eq!(val["repo_root"], "/repo");
        assert_eq!(val["snapshot_epoch"], 42);
        assert_eq!(val["freshness"]["mode"], "synced");
        assert_eq!(val["freshness"]["dirty_files_synced"], 3);
        assert_eq!(val["freshness"]["worktree_overlay"], true);
        assert_eq!(val["data"]["matches"], 1);
        assert_eq!(val["warnings"][0], "1 stale overlay rebased");
        assert_eq!(val["truncated"], false);
    }
}
