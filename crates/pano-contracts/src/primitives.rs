//! The 7 declarative framework rule primitives (`RulePrimitive`) for `.panograph/frameworks/*.toml`.
//!
//! Each primitive encodes a reusable structural pattern evaluated over single-pass [`FileFacts`]:
//! 1. [`RulePrimitive::AttributeRoute`] — decorator / attribute HTTP routes
//! 2. [`RulePrimitive::BuilderCallRoute`] — fluent / builder call HTTP routes & clients
//! 3. [`RulePrimitive::FilesystemConventionRouter`] — file-path convention routers
//! 4. [`RulePrimitive::DiBinding`] — dependency injection providers and consumers
//! 5. [`RulePrimitive::OrmAndSqlTable`] — SQL DDL/migrations and ORM table bindings
//! 6. [`RulePrimitive::AsyncTopicAndRpc`] — pub/sub topics, gRPC, GraphQL, WebSocket, and env channels
//! 7. [`RulePrimitive::TsQuery`] — tree-sitter `.scm` queries run by `pano-extract` on the live tree

use std::collections::BTreeMap;

use pano_core::ContractKind;
use serde::{Deserialize, Serialize};

use crate::facts::SchemaFactKind;

/// Role of an emitted cross-boundary contract.
///
/// Discriminants align with the `role INTEGER` column in `pano-storage`'s `contracts` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum ContractRole {
    /// Defines or serves the contract (route handler, publisher, gRPC server, DI service, `.env` def).
    Producer = 0,
    /// Calls or depends on the contract (`fetch`, subscriber, gRPC client, SQL query, `env::var` read).
    Consumer = 1,
    /// Declares persistent structure (`CREATE TABLE`, ORM model, `.proto` schema).
    Schema = 2,
    /// Ordered schema evolution step (`ALTER TABLE`, `DROP TABLE`, versioned migration).
    Migration = 3,
}

impl ContractRole {
    /// Convert a raw `u8` discriminant back into a [`ContractRole`].
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Producer),
            1 => Some(Self::Consumer),
            2 => Some(Self::Schema),
            3 => Some(Self::Migration),
            _ => None,
        }
    }

    /// Canonical lowercase string name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Producer => "producer",
            Self::Consumer => "consumer",
            Self::Schema => "schema",
            Self::Migration => "migration",
        }
    }
}

/// Optional explicit attribute/callee -> HTTP verb mapping inside TOML rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MethodMapping {
    pub name: String,
    pub http_method: String,
}

/// Optional JSX / template tag route consumer pattern (e.g. `<Link href="/users/1">`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TagRoutePattern {
    pub tag_name: String,
    pub attr_name: String,
    #[serde(default = "default_get_method")]
    pub http_method: String,
}

/// Channel family for [`RulePrimitive::AsyncTopicAndRpc`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AsyncChannelKind {
    Topic,
    Grpc,
    GraphQl,
    WebSocket,
    Temporal,
    Env,
}

const fn default_producer_role() -> ContractRole {
    ContractRole::Producer
}

const fn default_schema_role() -> ContractRole {
    ContractRole::Schema
}

const fn default_true() -> bool {
    true
}

fn default_get_method() -> String {
    "GET".to_owned()
}

/// What the matches of a [`RulePrimitive::TsQuery`] rule become.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TsQueryEmitKind {
    /// `@route.path` becomes an `ExtractedRoute`; `@route.resource` expands to the REST actions.
    /// Without a path capture the route has the path of its scope or router (`@Get()`).
    #[default]
    Route,
    /// `@scope.prefix` applies to every route of the same pack inside `@scope.body`
    /// (controller class, Rails `namespace`, Laravel `group`, chi `Route`, Vapor `group`).
    Scope,
    /// `@client.url` becomes an `HttpClientCall`.
    Client,
    /// `@mount.prefix` and/or `@mount.target` become a `RouterMount`.
    Mount,
    /// `@topic.name` becomes a `TopicEvent`.
    Topic,
    /// `@edge.to` becomes a `SynthesizedCallHint` (JSX render, template handler, ...).
    Edge,
    /// `@di.target` becomes a `TopicEvent` keyed `di::<target>`.
    Di,
    /// `@table.name` becomes a `TopicEvent` keyed `table::<name>`.
    Table,
    /// Declarative wrapper, internal RPC, or HTTP helper flow (`@flow.from`, `@flow.to`,
    /// `@flow.sink`, `@flow.method`, `@flow.prefix`).
    Flow,
    /// Declarative middleware / auth / guard attachment (`@guard.middleware`, `@guard.target`).
    Guard,
    /// Declarative ORM / schema table & model overlays (`@schema.table`, `@schema.model`,
    /// `@schema.column`, `@schema.relation`, `@schema.op`).
    #[serde(alias = "schema")]
    Orm,
    /// Declarative key-only environment variable reads/definitions (`@env.key`, strictly via
    /// [`crate::EnvKeyOnly`] — never captures or stores secret values).
    Env,
    /// Native `injections.scm`-style host->guest sub-range parsing (`@inject.content`, optional
    /// `@inject.language` or rule `inject_language`).
    Inject,
}

impl TsQueryEmitKind {
    /// Canonical lowercase name of this emit kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Route => "route",
            Self::Scope => "scope",
            Self::Client => "client",
            Self::Mount => "mount",
            Self::Topic => "topic",
            Self::Edge => "edge",
            Self::Di => "di",
            Self::Table => "table",
            Self::Flow => "flow",
            Self::Guard => "guard",
            Self::Orm => "orm",
            Self::Env => "env",
            Self::Inject => "inject",
        }
    }

    /// Captures of which a query must bind at least one for this emit kind.
    #[must_use]
    pub const fn required_captures(self) -> &'static [&'static str] {
        match self {
            Self::Route => &["route.path", "route.resource", "route.method", "route.owner"],
            Self::Scope => &["scope.body"],
            Self::Client => &["client.url"],
            Self::Mount => &["mount.prefix", "mount.target"],
            Self::Topic => &["topic.name"],
            Self::Edge => &["edge.to"],
            Self::Di => &["di.target"],
            Self::Table => &["table.name"],
            Self::Flow => &["flow.to", "flow.sink", "flow.prefix", "flow.method"],
            Self::Guard => &["guard.middleware"],
            Self::Orm => &["schema.table", "schema.model"],
            Self::Env => &["env.key"],
            Self::Inject => &["inject.content"],
        }
    }

    /// All standard captures (required and optional) associated with this emit kind.
    #[must_use]
    pub const fn allowed_captures(self) -> &'static [&'static str] {
        match self {
            Self::Route => &[
                "route.path",
                "route.method",
                "route.handler",
                "route.prefix",
                "route.owner",
                "route.chain",
                "route.resource",
                "route.only",
                "route.except",
            ],
            Self::Scope => &[
                "scope.body",
                "scope.prefix",
                "scope.name",
                "scope.resource",
                "scope.collection",
            ],
            Self::Client => &[
                "client.url",
                "client.method",
                "client.options",
                "client.receiver",
            ],
            Self::Mount => &[
                "mount.prefix",
                "mount.target",
                "mount.module",
                "mount.owner",
                "mount.handlers",
            ],
            Self::Topic => &["topic.name"],
            Self::Edge => &["edge.to", "edge.from", "edge.label"],
            Self::Di => &["di.target"],
            Self::Table => &["table.name"],
            Self::Flow => &[
                "flow.to",
                "flow.from",
                "flow.sink",
                "flow.method",
                "flow.prefix",
            ],
            Self::Guard => &["guard.middleware", "guard.target"],
            Self::Orm => &[
                "schema.table",
                "schema.model",
                "schema.column",
                "schema.relation",
                "schema.op",
            ],
            Self::Env => &["env.key"],
            Self::Inject => &["inject.content", "inject.language"],
        }
    }
}

/// Every capture name a `ts_query` rule may bind, directly or through `capture_map`.
///
/// Captures that start with `_` are private to the query (predicates) and are ignored.
pub const TS_QUERY_CAPTURES: &[&str] = &[
    "route.path", "route.method", "route.handler", "route.prefix", "route.owner",
    "route.chain", "route.resource", "route.only", "route.except",
    "scope.prefix", "scope.body", "scope.name", "scope.resource", "scope.collection",
    "mount.target", "mount.module", "mount.prefix", "mount.owner", "mount.handlers",
    "client.url", "client.method", "client.options", "client.receiver",
    "topic.name", "edge.from", "edge.to", "edge.label", "di.target", "table.name",
    "flow.from", "flow.to", "flow.sink", "flow.method", "flow.prefix",
    "guard.middleware", "guard.target",
    "schema.table", "schema.model", "schema.column", "schema.relation", "schema.op",
    "env.key",
    "inject.content", "inject.language",
];

/// The 7 declarative rule primitives supported by `.panograph/frameworks/*.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "primitive", rename_all = "snake_case")]
pub enum RulePrimitive {
    /// Primitive 1: Attribute/decorator HTTP route definitions (FastAPI `@app.get`, Axum/Actix
    /// `#[get]`, Spring `@GetMapping`, NestJS `@Get`, ASP.NET `[HttpGet]`, Vapor).
    AttributeRoute {
        /// Attribute/decorator names to match (exact or `.suffix` match).
        attributes: Vec<String>,
        /// Optional explicit attribute-to-HTTP-verb overrides.
        #[serde(default)]
        method_map: Vec<MethodMapping>,
        /// Optional fallback HTTP verb when it cannot be inferred from the attribute name.
        #[serde(default)]
        default_method: Option<String>,
        /// Optional enclosing class/controller attributes supplying a path prefix (e.g. `@RequestMapping`, `@Controller`).
        #[serde(default)]
        class_prefix_attrs: Vec<String>,
        /// Positional argument index carrying the route path (default `0`).
        #[serde(default)]
        path_arg_index: usize,
        /// Optional named argument carrying the route path (e.g. `"path"`, `"value"`).
        #[serde(default)]
        path_named_arg: Option<String>,
        /// Emitted contract role (default `producer`).
        #[serde(default = "default_producer_role")]
        role: ContractRole,
    },

    /// Primitive 2: Fluent or builder-call HTTP route definitions and HTTP client consumers
    /// (Express `app.get`/`router.post`, Gin `r.GET`, Elysia `.get`, Flask, Fiber, Rails
    /// `get`/`resources`, Laravel `Route::get`, and client calls such as `fetch`/`axios.get`).
    BuilderCallRoute {
        /// Allowed receiver names or suffixes; empty matches any receiver or bare call.
        #[serde(default)]
        receivers: Vec<String>,
        /// Callee names to match (e.g. `["get", "post", "put", "patch", "delete"]`).
        methods: Vec<String>,
        /// Match callee names case-insensitively (default `true`).
        #[serde(default = "default_true")]
        case_insensitive_method: bool,
        /// Positional argument index carrying the route path (default `0`).
        #[serde(default)]
        path_arg_index: usize,
        /// Optional positional argument index carrying the handler symbol name.
        #[serde(default)]
        handler_arg_index: Option<usize>,
        /// Optional explicit HTTP method override (e.g. `"ANY"` for `fetch`); if unset, inferred from callee.
        #[serde(default)]
        http_method_override: Option<String>,
        /// Optional JSX/template tag route patterns to emit alongside builder calls (e.g. `<Link href>`).
        #[serde(default)]
        tag_patterns: Vec<TagRoutePattern>,
        /// Emitted contract role (default `producer`).
        #[serde(default = "default_producer_role")]
        role: ContractRole,
    },

    /// Primitive 3: Filesystem-convention routers (Next.js App/Pages Router `app/**/route.ts` &
    /// `page.tsx`, SvelteKit `+server.ts`, Nuxt `server/api/**`, Expo Router).
    FilesystemConventionRouter {
        /// Root directory prefixes that define route trees (e.g. `["app", "src/app"]`).
        root_dirs: Vec<String>,
        /// Exact filenames that trigger route emission (e.g. `["route.ts", "page.tsx"]`); empty matches any file under `root_dirs`.
        #[serde(default)]
        file_names: Vec<String>,
        /// Strip parenthesized route groups such as `(marketing)` (default `true`).
        #[serde(default = "default_true")]
        strip_route_groups: bool,
        /// Optional URL prefix prepended to derived routes (e.g. `"/api"` for Nuxt `server/api`).
        #[serde(default)]
        url_prefix: Option<String>,
        /// Inspect exported HTTP verb symbols (`GET`, `POST`, ...) in `FileFacts` for route files.
        #[serde(default)]
        export_http_methods: bool,
        /// Default HTTP method when `export_http_methods` is false or no verb is found (default `"GET"`).
        #[serde(default = "default_get_method")]
        default_method: String,
        /// Emitted contract role (default `producer`).
        #[serde(default = "default_producer_role")]
        role: ContractRole,
    },

    /// Primitive 4: Dependency injection providers and consumers (Spring `@Service`/`@Autowired`,
    /// NestJS `@Injectable`, ASP.NET `AddScoped`, FastAPI `Depends`, Axum `State`).
    DiBinding {
        /// Attributes marking DI service providers (e.g. `["Service", "Component", "Injectable"]`).
        #[serde(default)]
        provide_attrs: Vec<String>,
        /// Attributes marking DI injection points (e.g. `["Autowired", "Inject"]`).
        #[serde(default)]
        consume_attrs: Vec<String>,
        /// Call names registering DI providers (e.g. `["AddScoped", "AddSingleton", "with_state"]`).
        #[serde(default)]
        provide_calls: Vec<String>,
        /// Call names consuming DI bindings (e.g. `["Depends", "State", "GetRequiredService"]`).
        #[serde(default)]
        consume_calls: Vec<String>,
        /// Positional argument index carrying the service/type key on call sites (default `0`).
        #[serde(default)]
        key_arg_index: usize,
    },

    /// Primitive 5: SQL DDL/ordered migrations and ORM model <-> table bindings (SQL `CREATE TABLE`
    /// / `ALTER TABLE`, SQLx, Prisma, TypeORM, Drizzle, SQLAlchemy, ActiveRecord, GORM).
    OrmAndSqlTable {
        /// `SchemaFactKind` variants to emit as table schemas or migrations.
        #[serde(default)]
        schema_kinds: Vec<SchemaFactKind>,
        /// Attributes declaring ORM model -> table mappings (e.g. `["Entity", "Table"]`).
        #[serde(default)]
        model_attrs: Vec<String>,
        /// Call names declaring ORM table definitions (e.g. `["pgTable", "mysqlTable", "sqliteTable"]`).
        #[serde(default)]
        define_calls: Vec<String>,
        /// Call names querying tables as consumers (e.g. `["Table", "from", "select", "findMany"]`).
        #[serde(default)]
        query_calls: Vec<String>,
        /// Positional argument index carrying the table name on calls (default `0`).
        #[serde(default)]
        table_arg_index: usize,
        /// Emit ordered `ContractKind::Migration` contracts with `seq_order` for DDL migrations (default `true`).
        #[serde(default = "default_true")]
        emit_migrations: bool,
        /// Default role for ORM/DDL schema definitions (default `schema`).
        #[serde(default = "default_schema_role")]
        role: ContractRole,
    },

    /// Primitive 6: Async topics/queues, gRPC RPCs, GraphQL operations, WebSocket events, and
    /// sanitized env channels.
    AsyncTopicAndRpc {
        /// Channel type determining the canonical contract kind and key format.
        channel: AsyncChannelKind,
        /// Call names that produce/publish/serve on the channel (e.g. `["publish", "emit", "send"]`).
        #[serde(default)]
        produce_calls: Vec<String>,
        /// Call names that consume/subscribe/call on the channel (e.g. `["subscribe", "on", "var", "getenv"]`).
        #[serde(default)]
        consume_calls: Vec<String>,
        /// Optional receiver filter for call matching; empty matches any receiver.
        #[serde(default)]
        receivers: Vec<String>,
        /// Positional argument index carrying the topic/method/key name (default `0`).
        #[serde(default)]
        key_arg_index: usize,
        /// `SchemaFactKind` variants to emit as channel producers/schemas (e.g. `ProtoRpc`, `GraphQlQuery`).
        #[serde(default)]
        schema_kinds: Vec<SchemaFactKind>,
        /// Also match matching `LiteralFact` entries (e.g. `LiteralKind::EnvKey`, `LiteralKind::TopicName`).
        #[serde(default)]
        match_literals: bool,
    },

    /// Primitive 7: a tree-sitter query (`.scm` S-expression) run on the live syntax tree in the
    /// single extraction pass. This crate stores the query as text only; `pano-extract` compiles
    /// it once per language and reports a query that does not compile.
    TsQuery {
        /// Query source. Several patterns may share one rule.
        query: String,
        /// Kind of fact each match becomes (default `route`).
        #[serde(default)]
        emit: TsQueryEmitKind,
        /// Contract kind override for `topic`, `di` and `table` emits.
        #[serde(default)]
        contract_kind: Option<ContractKind>,
        /// Contract role override (defaults: route = producer, client = consumer, topic/di = consumer).
        #[serde(default)]
        role: Option<ContractRole>,
        /// HTTP verb when the match binds none (route default `ANY`, client default `GET`).
        #[serde(default)]
        default_method: Option<String>,
        /// Prefix put before the captured key of a `topic`, `di` or `table` emit.
        #[serde(default)]
        key_prefix: Option<String>,
        /// Edge label when the match binds no `@edge.label`. `render` and `call` become call edges.
        #[serde(default)]
        label: Option<String>,
        /// Query capture name -> standard capture name (see [`TS_QUERY_CAPTURES`]).
        #[serde(default)]
        capture_map: BTreeMap<String, String>,
        /// Run only on files whose text contains one of these strings; empty means every file.
        #[serde(default)]
        requires: Vec<String>,
        /// Run only on files whose path contains one of these strings; empty means every path.
        #[serde(default)]
        paths: Vec<String>,
        /// Target guest language for `emit = "inject"` rules when `@inject.language` is omitted
        /// (e.g. `"sql"`, `"graphql"`, `"javascript"`, `"typescript"`, `"yaml"`).
        #[serde(default)]
        inject_language: Option<String>,
    },
}

impl RulePrimitive {
    /// Stable snake_case identifier of this primitive kind.
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::AttributeRoute { .. } => "attribute_route",
            Self::BuilderCallRoute { .. } => "builder_call_route",
            Self::FilesystemConventionRouter { .. } => "filesystem_convention_router",
            Self::DiBinding { .. } => "di_binding",
            Self::OrmAndSqlTable { .. } => "orm_and_sql_table",
            Self::AsyncTopicAndRpc { .. } => "async_topic_and_rpc",
            Self::TsQuery { .. } => "ts_query",
        }
    }
}
