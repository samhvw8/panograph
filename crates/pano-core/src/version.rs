//! Unified Version-Lock (`VersionEnvelope`), 4 deterministic upgrade classes, and
//! versioned migration planning (`pano-core::version`).

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical command shown whenever an older `pano` binary encounters a newer on-disk index or TOML.
pub const UPGRADE_COMMAND: &str = "mise up github:samhvw8/panograph";

/// Current SQLite schema version (`panograph.db`).
pub const CURRENT_DB_SCHEMA_VER: u32 = 3;

/// Current binary `mmap` snapshot format version (`graph.cg` / `delta.cg`).
pub const CURRENT_CG_FORMAT_VER: u32 = 2;

/// Current extractor ABI version.
pub const CURRENT_EXTRACTOR_ABI_VER: u32 = 1;

/// Current declarative framework DSL version.
pub const CURRENT_FRAMEWORK_DSL_VER: u32 = 1;

/// Current CLI JSON envelope schema identifier.
pub const CURRENT_CLI_JSON_VER: &str = "pano.v1";

/// Current MCP schema identifier.
pub const CURRENT_MCP_SCHEMA_VER: &str = "pano-mcp.v1";

/// Minimum `pano` binary semver required to read current snapshots.
pub const CURRENT_MIN_READER_VER: &str = "0.1.0";

/// Errors arising from version parsing or migration planning.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum VersionError {
    #[error("invalid semver string '{input}': expected MAJOR.MINOR.PATCH")]
    InvalidSemVer { input: String },

    #[error("semver component exceeds packed 10-bit limit: {version}")]
    SemVerOutOfRange { version: String },

    #[error("incomplete migration chain from v{from} to v{to}: missing step at v{missing_at}")]
    IncompleteMigrationChain { from: u32, to: u32, missing_at: u32 },
}

/// Compact `MAJOR.MINOR.PATCH` semantic version with 32-bit packing compatible with `GraphHeader`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SemVer {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
}

impl SemVer {
    /// Construct a new [`SemVer`].
    #[must_use]
    pub const fn new(major: u16, minor: u16, patch: u16) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// Parse `"MAJOR.MINOR.PATCH"` (stripping optional `-pre` or `+build` metadata).
    pub fn parse(input: &str) -> Result<Self, VersionError> {
        let core = input
            .split(['-', '+'])
            .next()
            .unwrap_or(input)
            .trim();
        let mut parts = core.split('.');
        let (Some(maj), Some(min), Some(pat), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(VersionError::InvalidSemVer {
                input: input.to_string(),
            });
        };

        let major = maj.parse::<u16>().map_err(|_| VersionError::InvalidSemVer {
            input: input.to_string(),
        })?;
        let minor = min.parse::<u16>().map_err(|_| VersionError::InvalidSemVer {
            input: input.to_string(),
        })?;
        let patch = pat.parse::<u16>().map_err(|_| VersionError::InvalidSemVer {
            input: input.to_string(),
        })?;

        Ok(Self {
            major,
            minor,
            patch,
        })
    }

    /// Pack into `((major << 20) | (minor << 10) | patch)` as stored in `GraphHeader.min_reader_ver`.
    pub fn pack_u32(self) -> Result<u32, VersionError> {
        if self.major > 0x0FFF || self.minor > 0x03FF || self.patch > 0x03FF {
            return Err(VersionError::SemVerOutOfRange {
                version: self.to_string(),
            });
        }
        Ok(((u32::from(self.major)) << 20)
            | ((u32::from(self.minor)) << 10)
            | u32::from(self.patch))
    }

    /// Unpack from `((major << 20) | (minor << 10) | patch)`.
    #[must_use]
    pub const fn unpack_u32(packed: u32) -> Self {
        Self {
            major: ((packed >> 20) & 0x0FFF) as u16,
            minor: ((packed >> 10) & 0x03FF) as u16,
            patch: (packed & 0x03FF) as u16,
        }
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Structured version envelope persisted in `.panograph/current.manifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionEnvelope {
    pub binary_semver: String,
    pub min_reader_ver: String,
    pub db_schema_ver: u32,
    pub cg_format_ver: u32,
    pub extractor_abi_ver: u32,
    pub framework_dsl_ver: u32,
    pub cli_json_ver: String,
    pub mcp_schema_ver: String,
}

impl VersionEnvelope {
    /// Compiled binary's current [`VersionEnvelope`].
    #[must_use]
    pub fn current() -> Self {
        Self {
            binary_semver: env!("CARGO_PKG_VERSION").to_string(),
            min_reader_ver: CURRENT_MIN_READER_VER.to_string(),
            db_schema_ver: CURRENT_DB_SCHEMA_VER,
            cg_format_ver: CURRENT_CG_FORMAT_VER,
            extractor_abi_ver: CURRENT_EXTRACTOR_ABI_VER,
            framework_dsl_ver: CURRENT_FRAMEWORK_DSL_VER,
            cli_json_ver: CURRENT_CLI_JSON_VER.to_string(),
            mcp_schema_ver: CURRENT_MCP_SCHEMA_VER.to_string(),
        }
    }

    /// Pack `min_reader_ver` into the 32-bit `GraphHeader` representation.
    pub fn min_reader_packed(&self) -> Result<u32, VersionError> {
        SemVer::parse(&self.min_reader_ver)?.pack_u32()
    }
}

/// Deterministic 4-class upgrade classification (plus `UpToDate`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "class", rename_all = "snake_case")]
pub enum UpgradeClass {
    /// On-disk index matches the compiled binary; zero migration work required.
    UpToDate,

    /// Class 1: Only `cg_format_ver` increased — zero AST re-parse, shadow recompile `graph.cg`
    /// from `panograph.db` and atomically flip `current.manifest`.
    MmapRecompileOnly,

    /// Class 2: Additive `db_schema_ver` bump — acquire OS `flock`, write `.bak.<ts>` backup,
    /// run transactional SQLite `vN -> vN+1` steps, shadow-build `graph.cg`, flip manifest.
    AdditiveSqlite,

    /// Class 3: Breaking `extractor_abi_ver`, `framework_dsl_ver`, or breaking `db_schema_ver`
    /// bump — keep serving prior `graph.<epoch>.cg` strictly read-only while shadow-rebuilding
    /// `.panograph/rebuild.<ver>/`, then atomically swap and flip `current.manifest`.
    BreakingShadowRebuild,

    /// Class 4: Newer index opened by older `pano` binary — refuse writes cleanly and instruct
    /// user to upgrade.
    UnsupportedNewerIndex {
        required_min_ver: String,
        current_ver: String,
        upgrade_cmd: String,
    },
}

impl UpgradeClass {
    /// Numeric upgrade class (`0` = UpToDate, `1..=4` = Blueprint Classes 1–4).
    #[must_use]
    pub const fn class_number(&self) -> u8 {
        match self {
            Self::UpToDate => 0,
            Self::MmapRecompileOnly => 1,
            Self::AdditiveSqlite => 2,
            Self::BreakingShadowRebuild => 3,
            Self::UnsupportedNewerIndex { .. } => 4,
        }
    }

    /// True if this binary is allowed to read/upgrade the on-disk index.
    #[must_use]
    pub const fn is_supported(&self) -> bool {
        !matches!(self, Self::UnsupportedNewerIndex { .. })
    }
}

/// Classify version skew between an on-disk [`VersionEnvelope`] and the compiled binary's
/// [`VersionEnvelope`] into one of the deterministic upgrade classes.
#[must_use]
pub fn classify_upgrade(disk: &VersionEnvelope, current: &VersionEnvelope) -> UpgradeClass {
    classify_upgrade_with_breaking_db_floor(disk, current, None)
}

/// Variant of [`classify_upgrade`] that additionally treats any SQLite `db_schema_ver` below
/// `breaking_db_floor` as Class 3 (`BreakingShadowRebuild`) instead of Class 2 (`AdditiveSqlite`).
#[must_use]
pub fn classify_upgrade_with_breaking_db_floor(
    disk: &VersionEnvelope,
    current: &VersionEnvelope,
    breaking_db_floor: Option<u32>,
) -> UpgradeClass {
    // Class 4: Check newer-index / min_reader_ver incompatibility first.
    let min_reader_too_new = match (
        SemVer::parse(&disk.min_reader_ver),
        SemVer::parse(&current.binary_semver),
    ) {
        (Ok(required), Ok(actual)) => required > actual,
        // Unparseable version string from a future format must fail safe as unsupported.
        _ => disk.min_reader_ver != current.min_reader_ver,
    };

    let format_too_new = disk.db_schema_ver > current.db_schema_ver
        || disk.cg_format_ver > current.cg_format_ver
        || disk.extractor_abi_ver > current.extractor_abi_ver
        || disk.framework_dsl_ver > current.framework_dsl_ver;

    if min_reader_too_new || format_too_new {
        let required_min_ver = if min_reader_too_new {
            disk.min_reader_ver.clone()
        } else {
            match (
                SemVer::parse(&disk.binary_semver),
                SemVer::parse(&current.binary_semver),
            ) {
                (Ok(disk_bin), Ok(cur_bin)) if disk_bin > cur_bin => disk.binary_semver.clone(),
                _ => disk.min_reader_ver.clone(),
            }
        };

        return UpgradeClass::UnsupportedNewerIndex {
            required_min_ver,
            current_ver: current.binary_semver.clone(),
            upgrade_cmd: UPGRADE_COMMAND.to_string(),
        };
    }

    // Class 3: Breaking extractor ABI, framework DSL, uninitialized schema 0, or breaking DB floor.
    let breaking_db = disk.db_schema_ver == 0
        || breaking_db_floor.is_some_and(|floor| disk.db_schema_ver < floor);

    if disk.extractor_abi_ver < current.extractor_abi_ver
        || disk.framework_dsl_ver < current.framework_dsl_ver
        || breaking_db
    {
        return UpgradeClass::BreakingShadowRebuild;
    }

    // Class 2: Additive SQLite schema migration (also rebuilds shadow graph.cg).
    if disk.db_schema_ver < current.db_schema_ver {
        return UpgradeClass::AdditiveSqlite;
    }

    // Class 1: Zero-reparse mmap graph.cg recompile only.
    if disk.cg_format_ver < current.cg_format_ver {
        return UpgradeClass::MmapRecompileOnly;
    }

    UpgradeClass::UpToDate
}

/// A single planned, auditable action inside a [`MigrationPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum MigrationAction {
    /// Write a timestamped backup (`<src>.bak.<YYYYMMDDTHHMMSSZ>`) before mutating `src`.
    BackupFile { src: String },

    /// Run a transactional SQLite migration step (`vN -> vN+1`).
    MigrateSqlite {
        step_id: String,
        from_ver: u32,
        to_ver: u32,
        description: String,
    },

    /// Zero-reparse shadow recompile of `graph.<epoch+1>.cg` from `panograph.db`.
    RecompileMmap { from_ver: u32, to_ver: u32 },

    /// Serve prior `graph.<epoch>.cg` RO while shadow-rebuilding `.panograph/rebuild.<ver>/`.
    ShadowRebuild {
        reason: String,
        target_dir: String,
    },

    /// Upgrade a TOML configuration or framework rule file (`schema_version`).
    MigrateToml {
        path: String,
        from_ver: u32,
        to_ver: u32,
    },

    /// Migrate legacy `.codegraph/` into `.panograph/` (pruning `.codegraph/` only if requested).
    MigrateLegacyCodegraph { prune_legacy: bool },

    /// Atomically rename `.panograph/current.manifest` to publish the upgraded snapshot.
    FlipManifest,
}

/// Ordered, deterministic migration plan rendered by `pano migrate --dry-run` or executed live.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationPlan {
    pub upgrade_class: UpgradeClass,
    pub dry_run: bool,
    pub actions: Vec<MigrationAction>,
    pub touched_files: Vec<String>,
    pub requires_backup: bool,
}

impl MigrationPlan {
    /// True if no migration actions are needed (`UpToDate`).
    #[must_use]
    pub fn is_up_to_date(&self) -> bool {
        self.upgrade_class == UpgradeClass::UpToDate && self.actions.is_empty()
    }

    /// True if the current binary can execute this plan (not Class 4 `UnsupportedNewerIndex`).
    #[must_use]
    pub const fn is_supported(&self) -> bool {
        self.upgrade_class.is_supported()
    }
}

/// Trait implemented by each versioned idempotent migration step in `pano-storage::migrate`.
pub trait MigrationStep: Send + Sync {
    /// Stable identifier for this step (e.g. `"sqlite_v1_to_v2"`).
    fn id(&self) -> &'static str;

    /// Source schema version required before this step runs.
    fn source_version(&self) -> u32;

    /// Target schema version produced after this step succeeds.
    fn target_version(&self) -> u32;

    /// Short human-readable summary of the migration.
    fn description(&self) -> &'static str;

    /// True if this step cannot run in-place and requires Class 3 shadow rebuild.
    fn is_breaking(&self) -> bool {
        false
    }

    /// Files mutated by this step (repo-relative POSIX paths).
    fn touched_files(&self) -> Vec<String> {
        vec![".panograph/panograph.db".to_string()]
    }

    /// Planned actions emitted by this step.
    fn planned_actions(&self) -> Vec<MigrationAction> {
        vec![MigrationAction::MigrateSqlite {
            step_id: self.id().to_string(),
            from_ver: self.source_version(),
            to_ver: self.target_version(),
            description: self.description().to_string(),
        }]
    }
}

/// Registry of ordered [`MigrationStep`]s used to construct deterministic [`MigrationPlan`]s.
#[derive(Default)]
pub struct MigrationRegistry {
    steps: Vec<Box<dyn MigrationStep>>,
}

impl MigrationRegistry {
    /// Create an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self { steps: Vec::new() }
    }

    /// Register a migration step.
    pub fn register(&mut self, step: Box<dyn MigrationStep>) {
        self.steps.push(step);
        self.steps
            .sort_by_key(|s| (s.source_version(), s.target_version(), s.id()));
    }

    /// Build a deterministic [`MigrationPlan`] transitioning `disk` -> `current`.
    pub fn plan(
        &self,
        disk: &VersionEnvelope,
        current: &VersionEnvelope,
        dry_run: bool,
    ) -> Result<MigrationPlan, VersionError> {
        let mut class = classify_upgrade(disk, current);

        // Check whether any registered SQLite step along disk -> current is marked breaking.
        let mut chain: Vec<&dyn MigrationStep> = Vec::new();
        if class == UpgradeClass::AdditiveSqlite {
            let mut cursor = disk.db_schema_ver;
            while cursor < current.db_schema_ver {
                let next = self
                    .steps
                    .iter()
                    .find(|s| s.source_version() == cursor && s.target_version() > cursor)
                    .ok_or(VersionError::IncompleteMigrationChain {
                        from: disk.db_schema_ver,
                        to: current.db_schema_ver,
                        missing_at: cursor,
                    })?;
                if next.is_breaking() {
                    class = UpgradeClass::BreakingShadowRebuild;
                    break;
                }
                cursor = next.target_version();
                chain.push(next.as_ref());
            }
        }

        let mut actions = Vec::new();
        let mut touched = Vec::new();
        let mut requires_backup = false;

        match &class {
            UpgradeClass::UpToDate | UpgradeClass::UnsupportedNewerIndex { .. } => {}
            UpgradeClass::MmapRecompileOnly => {
                actions.push(MigrationAction::RecompileMmap {
                    from_ver: disk.cg_format_ver,
                    to_ver: current.cg_format_ver,
                });
                actions.push(MigrationAction::FlipManifest);
                touched.push(".panograph/current.manifest".to_string());
            }
            UpgradeClass::AdditiveSqlite => {
                requires_backup = true;
                actions.push(MigrationAction::BackupFile {
                    src: ".panograph/panograph.db".to_string(),
                });
                for step in chain {
                    actions.extend(step.planned_actions());
                    for file in step.touched_files() {
                        if !touched.contains(&file) {
                            touched.push(file);
                        }
                    }
                }
                actions.push(MigrationAction::RecompileMmap {
                    from_ver: disk.cg_format_ver,
                    to_ver: current.cg_format_ver,
                });
                actions.push(MigrationAction::FlipManifest);
                if !touched.contains(&".panograph/current.manifest".to_string()) {
                    touched.push(".panograph/current.manifest".to_string());
                }
            }
            UpgradeClass::BreakingShadowRebuild => {
                requires_backup = true;
                let reason = if disk.extractor_abi_ver < current.extractor_abi_ver {
                    format!(
                        "extractor_abi_ver {} -> {}",
                        disk.extractor_abi_ver, current.extractor_abi_ver
                    )
                } else if disk.framework_dsl_ver < current.framework_dsl_ver {
                    format!(
                        "framework_dsl_ver {} -> {}",
                        disk.framework_dsl_ver, current.framework_dsl_ver
                    )
                } else {
                    format!(
                        "breaking db_schema_ver {} -> {}",
                        disk.db_schema_ver, current.db_schema_ver
                    )
                };
                let target_dir = format!(".panograph/rebuild.v{}", current.db_schema_ver);
                actions.push(MigrationAction::BackupFile {
                    src: ".panograph/panograph.db".to_string(),
                });
                actions.push(MigrationAction::ShadowRebuild {
                    reason,
                    target_dir: target_dir.clone(),
                });
                actions.push(MigrationAction::FlipManifest);
                touched.push(target_dir);
                touched.push(".panograph/current.manifest".to_string());
            }
        }

        Ok(MigrationPlan {
            upgrade_class: class,
            dry_run,
            actions,
            touched_files: touched,
            requires_backup,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyStep {
        id: &'static str,
        from: u32,
        to: u32,
        breaking: bool,
    }

    impl MigrationStep for DummyStep {
        fn id(&self) -> &'static str {
            self.id
        }
        fn source_version(&self) -> u32 {
            self.from
        }
        fn target_version(&self) -> u32 {
            self.to
        }
        fn description(&self) -> &'static str {
            "test migration step"
        }
        fn is_breaking(&self) -> bool {
            self.breaking
        }
    }

    #[test]
    fn semver_parse_and_pack_roundtrip() {
        let v = SemVer::parse("1.23.45").unwrap();
        assert_eq!(v, SemVer::new(1, 23, 45));
        let packed = v.pack_u32().unwrap();
        assert_eq!(SemVer::unpack_u32(packed), v);

        let pre = SemVer::parse("0.2.1-beta.1+abc").unwrap();
        assert_eq!(pre, SemVer::new(0, 2, 1));
        assert!(SemVer::parse("not-a-version").is_err());
    }

    #[test]
    fn all_four_upgrade_classes_and_up_to_date() {
        let current = VersionEnvelope {
            binary_semver: "0.2.0".to_string(),
            min_reader_ver: "0.1.0".to_string(),
            db_schema_ver: 2,
            cg_format_ver: 3,
            extractor_abi_ver: 2,
            framework_dsl_ver: 1,
            cli_json_ver: "pano.v1".to_string(),
            mcp_schema_ver: "pano-mcp.v1".to_string(),
        };

        // UpToDate
        assert_eq!(classify_upgrade(&current, &current), UpgradeClass::UpToDate);

        // Class 1: cg_format_ver bump only
        let mut disk_c1 = current.clone();
        disk_c1.cg_format_ver = 2;
        assert_eq!(
            classify_upgrade(&disk_c1, &current),
            UpgradeClass::MmapRecompileOnly
        );

        // Class 2: additive db_schema_ver bump (even if cg_format_ver also lags)
        let mut disk_c2 = current.clone();
        disk_c2.db_schema_ver = 1;
        disk_c2.cg_format_ver = 1;
        assert_eq!(
            classify_upgrade(&disk_c2, &current),
            UpgradeClass::AdditiveSqlite
        );

        // Class 3: breaking extractor_abi_ver bump
        let mut disk_c3 = current.clone();
        disk_c3.extractor_abi_ver = 1;
        assert_eq!(
            classify_upgrade(&disk_c3, &current),
            UpgradeClass::BreakingShadowRebuild
        );

        // Class 3: breaking framework_dsl_ver bump
        let mut current_dsl = current.clone();
        current_dsl.framework_dsl_ver = 2;
        assert_eq!(
            classify_upgrade(&current, &current_dsl),
            UpgradeClass::BreakingShadowRebuild
        );

        // Class 4: newer index (min_reader_ver > binary_semver)
        let mut disk_c4 = current.clone();
        disk_c4.min_reader_ver = "0.3.0".to_string();
        assert_eq!(
            classify_upgrade(&disk_c4, &current),
            UpgradeClass::UnsupportedNewerIndex {
                required_min_ver: "0.3.0".to_string(),
                current_ver: "0.2.0".to_string(),
                upgrade_cmd: UPGRADE_COMMAND.to_string(),
            }
        );

        // Class 4: newer db_schema_ver even if min_reader_ver wasn't bumped
        let mut disk_c4_schema = current.clone();
        disk_c4_schema.db_schema_ver = 3;
        assert!(matches!(
            classify_upgrade(&disk_c4_schema, &current),
            UpgradeClass::UnsupportedNewerIndex { .. }
        ));
    }

    #[test]
    fn migration_registry_builds_ordered_plans_and_detects_breaking_steps() {
        let mut reg = MigrationRegistry::new();
        reg.register(Box::new(DummyStep {
            id: "v1_to_v2",
            from: 1,
            to: 2,
            breaking: false,
        }));
        reg.register(Box::new(DummyStep {
            id: "v2_to_v3",
            from: 2,
            to: 3,
            breaking: true,
        }));

        let mut disk = VersionEnvelope::current();
        disk.db_schema_ver = 1;
        let mut target_v2 = disk.clone();
        target_v2.db_schema_ver = 2;

        let plan_v2 = reg.plan(&disk, &target_v2, true).unwrap();
        assert_eq!(plan_v2.upgrade_class, UpgradeClass::AdditiveSqlite);
        assert!(plan_v2.dry_run);
        assert!(plan_v2.requires_backup);
        assert!(plan_v2
            .actions
            .iter()
            .any(|a| matches!(a, MigrationAction::MigrateSqlite { step_id, .. } if step_id == "v1_to_v2")));

        // Upgrading v1 -> v3 crosses breaking v2_to_v3 step -> escalates to Class 3 ShadowRebuild.
        let mut target_v3 = disk.clone();
        target_v3.db_schema_ver = 3;
        let plan_v3 = reg.plan(&disk, &target_v3, false).unwrap();
        assert_eq!(plan_v3.upgrade_class, UpgradeClass::BreakingShadowRebuild);
        assert!(plan_v3
            .actions
            .iter()
            .any(|a| matches!(a, MigrationAction::ShadowRebuild { .. })));

        // Idempotency: current -> current produces empty plan.
        let noop = reg.plan(&disk, &disk, false).unwrap();
        assert!(noop.is_up_to_date());
    }

    mod prop_tests {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn prop_semver_pack_unpack_roundtrip(
                major in 0u16..4096u16,
                minor in 0u16..1024u16,
                patch in 0u16..1024u16,
            ) {
                let v = SemVer::new(major, minor, patch);
                let packed = v.pack_u32().unwrap();
                prop_assert_eq!(SemVer::unpack_u32(packed), v);
            }

            #[test]
            fn prop_newer_on_disk_schema_always_classified_unsupported(
                cur_db in 1u32..50u32,
                delta in 1u32..10u32,
            ) {
                let mut current = VersionEnvelope::current();
                current.db_schema_ver = cur_db;
                let mut disk = current.clone();
                disk.db_schema_ver = cur_db + delta;
                let class = classify_upgrade(&disk, &current);
                let is_unsupported = matches!(class, UpgradeClass::UnsupportedNewerIndex { .. });
                prop_assert!(is_unsupported);
                prop_assert!(!class.is_supported());
            }
        }
    }
}
