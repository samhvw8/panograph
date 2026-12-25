//! Declarative framework and cross-tier contract engine (`pano-contracts`).
//!
//! Architecture:
//! - [`facts`]: Single-pass typed [`FileFacts`] IR and structural [`EnvKeyOnly`] secret sanitizer.
//! - [`primitives`]: All 7 declarative [`RulePrimitive`] variants for `.panograph/frameworks/*.toml`.
//! - [`toml_pack`]: `schema_version = 1` TOML pack loader, [`DependencySet`] gating (`O(active_packs)`),
//!   and the embedded built-in framework packs.
//! - [`escape`]: [`CustomFrameworkPack`] escape-hatch trait plus the router-mount linker,
//!   ordered SQL migration timelines, Next proxy matchers, CICS, C fn-ptr, and Liquid packs.
//! - [`matcher`]: [`ContractEngine`], cross-tier [`link_contracts`], [`analyze_contracts`],
//!   HTTP/gRPC/SQL/topic/env normalizers, and drift detection.

pub mod escape;
pub mod facts;
pub mod matcher;
pub mod primitives;
pub mod toml_pack;

/// Current `schema_version` required on `.panograph/frameworks/*.toml` files.
pub const FRAMEWORK_DSL_VERSION: u32 = pano_core::CURRENT_FRAMEWORK_DSL_VER;

pub use escape::{
    CFnPtrPack, CicsPack, ContractKeyRewrite, CustomFrameworkPack, EscapeHatchOutput,
    LiquidPack, MigrationStep, MigrationStepKind,
    NextProxyMatcherPack, RouterMountPack, RoutingProfile, SqlMigrationTimelinePack,
    TableMigrationTimeline, default_escape_hatches, module_word, routing_targets,
};
pub use facts::{
    AttrFact, CallFact, EnvAccessRole, EnvKeyOnly, EnvSanitizeError, ExtractedRoute, FileFacts,
    HttpClientCall, ImportBinding, ImportFact, JsxOrTemplateTagFact, LiteralFact, LiteralKind,
    ReexportFact, RouterMount, SchemaFact, SchemaFactKind, SynthesizedCallHint, TopicEvent,
    ValueRead,
};
pub use matcher::{
    ContractEngine, ContractLink, ContractLinkKind, DriftKind, DriftWarning, EmittedContract,
    EvaluationResult, LinkReport, NormalizedHttpPath, analyze_contracts,
    best_matching_http_templates, di_contract_key, env_contract_key, evaluate_pack_on_file,
    extract_migration_seq, graphql_contract_key, grpc_contract_key, http_contract_key,
    http_template_specificity, is_plausible_http_route_path, join_route_path, link_contracts,
    normalize_http_path, parse_http_contract_key, table_contract_key, temporal_contract_key,
    topic_contract_key, ws_contract_key,
};
pub use primitives::{
    AsyncChannelKind, ContractRole, MethodMapping, RulePrimitive, TS_QUERY_CAPTURES,
    TagRoutePattern, TsQueryEmitKind,
};
pub use toml_pack::{
    BUILTIN_AXUM_TOML, BUILTIN_ENV_CONFIG_TOML, BUILTIN_EXPRESS_TOML, BUILTIN_FASTAPI_TOML,
    BUILTIN_GIN_TOML, BUILTIN_GRPC_ASYNC_TOML, BUILTIN_NEXTJS_TOML, BUILTIN_SPRING_TOML,
    BUILTIN_SQL_MIGRATIONS_TOML, ContractError, DependencySet, FrameworkPack, PackRegistry,
    PackRule, builtin_pack_tomls, parse_framework_pack,
};
