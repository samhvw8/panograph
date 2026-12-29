//! Comprehensive unit & integration tests for `pano-contracts`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use pano_contracts::{
    AttrFact, CallFact, ContractEngine, ContractError, ContractLinkKind, ContractRole,
    DependencySet, DriftKind, EmittedContract, EnvAccessRole, EnvKeyOnly, EnvSanitizeError,
    FileFacts, ImportFact, JsxOrTemplateTagFact, LiteralFact, LiteralKind, MigrationStepKind,
    PackRegistry, SchemaFact, SchemaFactKind, analyze_contracts, builtin_pack_tomls,
    extract_migration_seq, http_contract_key, link_contracts, normalize_http_path,
    parse_framework_pack,
};
use pano_core::config::ConfigError;
use pano_core::{ContractKind, FileId};

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("pano-contracts-test-{label}-{pid}-{n}"));
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

// ============================================================================
// 1. Schema version validation & built-in packs
// ============================================================================

#[test]
fn all_builtin_packs_parse_and_validate_schema_v1() {
    let raw_list = builtin_pack_tomls();

    let registry = PackRegistry::with_builtins().expect("all built-in packs must parse");
    assert_eq!(registry.len(), raw_list.len(), "two built-in packs share an id");
    for expected_id in [
        "express",
        "nextjs",
        "fastapi",
        "gin",
        "axum",
        "spring",
        "sql-migrations",
        "grpc-async",
        "env-config",
        "angular",
        "aspnet",
        "astro",
        "codeigniter",
        "django",
        "elysia",
        "expo",
        "flask",
        "go-http",
        "goframe",
        "http-clients",
        "laravel",
        "nestjs",
        "nuxt",
        "rails",
        "razor",
        "react",
        "react-router",
        "sveltekit",
        "tanstack-router",
        "tauri",
        "vapor",
        "vue-router",
    ] {
        let pack = registry
            .get(expected_id)
            .unwrap_or_else(|| panic!("missing built-in pack `{expected_id}`"));
        assert_eq!(pack.schema_version, 1);
        assert!(!pack.rules.is_empty(), "pack `{expected_id}` has no rules");
    }
}

#[test]
fn schema_version_validation_rejects_missing_newer_and_invalid_versions() {
    let missing = r#"
id = "custom"
name = "Missing Version"
"#;
    let err = parse_framework_pack(missing, None).unwrap_err();
    assert!(matches!(
        err,
        ContractError::InvalidSchemaVersion {
            source: ConfigError::MissingSchemaVersion,
            ..
        }
    ));

    let newer = r#"
schema_version = 2
id = "custom"
name = "Future Version"
"#;
    let err = parse_framework_pack(newer, None).unwrap_err();
    assert!(matches!(
        err,
        ContractError::InvalidSchemaVersion {
            source: ConfigError::UnsupportedNewerSchemaVersion { found: 2, .. },
            ..
        }
    ));

    let invalid_zero = r#"
schema_version = 0
id = "custom"
name = "Zero Version"
"#;
    let err = parse_framework_pack(invalid_zero, None).unwrap_err();
    assert!(matches!(
        err,
        ContractError::InvalidSchemaVersion {
            source: ConfigError::InvalidSchemaVersion { .. },
            ..
        }
    ));
}

// ============================================================================
// 2. Dependency gating (O(active_packs), zero false positives)
// ============================================================================

#[test]
fn dependency_gating_inactive_pack_emits_zero_contracts() {
    let engine = ContractEngine::with_defaults().expect("default engine");

    let mut ts_file = FileFacts::new(FileId(1), "src/routes.ts", "typescript");
    ts_file.calls.push(CallFact {
        receiver: Some("app".to_owned()),
        callee: "get".to_owned(),
        args: vec!["/v2/users/:id".to_owned(), "getUser".to_owned()],
        enclosing_symbol: None,
        assigned_to: None,
        line: 12,
    });

    // Without `express` in DependencySet, the `express` pack MUST NOT activate!
    let empty_deps = DependencySet::new();
    let res_inactive = engine.evaluate(&[ts_file.clone()], &empty_deps);
    assert!(
        !res_inactive.active_pack_ids.iter().any(|id| id == "express"),
        "express should not be active when not declared in deps"
    );
    assert!(
        res_inactive
            .contracts
            .iter()
            .all(|c| c.contract_type != ContractKind::Http),
        "inactive express pack must emit 0 HTTP contracts, got: {:?}",
        res_inactive.contracts
    );

    // With `express` declared, the exact same file emits the route contract.
    let express_deps = DependencySet::from_deps(["express"]);
    let res_active = engine.evaluate(&[ts_file.clone()], &express_deps);
    assert!(res_active.active_pack_ids.iter().any(|id| id == "express"));
    assert_eq!(res_active.contracts.len(), 1);
    assert_eq!(res_active.contracts[0].key, "http::GET::/v2/users/{p1}");
    assert_eq!(res_active.contracts[0].role, ContractRole::Producer);

    // Explicit pack override also activates without dependency declaration.
    let mut override_deps = DependencySet::new();
    override_deps.enable_pack("express");
    let res_override = engine.evaluate(&[ts_file], &override_deps);
    assert_eq!(res_override.contracts.len(), 1);
}

// ============================================================================
// 3. All 6 declarative rule primitives
// ============================================================================

#[test]
fn primitive_1_attribute_route_fastapi_axum_and_spring_class_prefix() {
    let engine = ContractEngine::with_defaults().expect("default engine");

    // FastAPI `@app.get("/v2/users/{id}")`
    let mut py_file = FileFacts::new(FileId(1), "app/users.py", "python");
    py_file.attrs.push(AttrFact {
        name: "app.get".to_owned(),
        args: vec!["/v2/users/{id}".to_owned()],
        named_args: vec![],
        target_symbol: Some("get_user".to_owned()),
        enclosing_symbol: None,
        line: 8,
    });

    // Spring `@RequestMapping("/api/v2")` on class + `@PostMapping("/orders/{orderId}")` on method
    let mut java_file = FileFacts::new(FileId(2), "src/OrderController.java", "java");
    java_file.attrs.push(AttrFact {
        name: "RequestMapping".to_owned(),
        args: vec!["/api/v2".to_owned()],
        named_args: vec![],
        target_symbol: Some("OrderController".to_owned()),
        enclosing_symbol: None,
        line: 5,
    });
    java_file.attrs.push(AttrFact {
        name: "PostMapping".to_owned(),
        args: vec!["/orders/{orderId}".to_owned()],
        named_args: vec![],
        target_symbol: Some("createOrder".to_owned()),
        enclosing_symbol: Some("OrderController".to_owned()),
        line: 14,
    });

    // Actix/Axum `#[delete("/sessions/{sid}")]`
    let mut rs_file = FileFacts::new(FileId(3), "src/handlers.rs", "rust");
    rs_file.attrs.push(AttrFact {
        name: "delete".to_owned(),
        args: vec!["/sessions/{sid}".to_owned()],
        named_args: vec![],
        target_symbol: Some("logout".to_owned()),
        enclosing_symbol: None,
        line: 22,
    });

    let deps = DependencySet::from_deps([
        "fastapi",
        "org.springframework.boot:spring-boot-starter-web",
        "actix-web",
    ]);
    let res = engine.evaluate(&[py_file, java_file, rs_file], &deps);

    let keys: Vec<&str> = res.contracts.iter().map(|c| c.key.as_str()).collect();
    assert!(keys.contains(&"http::GET::/v2/users/{p1}"), "got {keys:?}");
    assert!(
        keys.contains(&"http::POST::/api/v2/orders/{p1}"),
        "Spring class prefix must compose, got {keys:?}"
    );
    assert!(keys.contains(&"http::DELETE::/sessions/{p1}"), "got {keys:?}");
}

#[test]
fn primitive_2_builder_call_route_gin_and_rails_resources() {
    // Add a custom Rails pack using BuilderCallRoute `resources`
    let rails_toml = r#"
schema_version = 1
id = "rails"
name = "Ruby on Rails"
languages = ["ruby"]
detect_deps = ["rails"]

[[rules]]
id = "rails-routes"
primitive = "builder_call_route"
receivers = [""]
methods = ["get", "post", "resources"]
path_arg_index = 0
role = "producer"
"#;
    let rails_pack = parse_framework_pack(rails_toml, None).expect("valid rails pack");
    let mut registry = PackRegistry::with_builtins().expect("builtins");
    registry.register(rails_pack);
    let engine = ContractEngine::new(registry, vec![]);

    let mut go_file = FileFacts::new(FileId(1), "server/routes.go", "go");
    go_file.calls.push(CallFact {
        receiver: Some("r".to_owned()),
        callee: "GET".to_owned(),
        args: vec!["/v1/health".to_owned(), "healthHandler".to_owned()],
        enclosing_symbol: Some("RegisterRoutes".to_owned()),
        assigned_to: None,
        line: 15,
    });

    let mut rb_file = FileFacts::new(FileId(2), "config/routes.rb", "ruby");
    rb_file.calls.push(CallFact {
        receiver: None,
        callee: "resources".to_owned(),
        args: vec![":articles".to_owned()],
        enclosing_symbol: None,
        assigned_to: None,
        line: 4,
    });

    let deps = DependencySet::from_deps(["github.com/gin-gonic/gin", "rails"]);
    let res = engine.evaluate(&[go_file, rb_file], &deps);
    let keys: Vec<&str> = res.contracts.iter().map(|c| c.key.as_str()).collect();

    assert!(keys.contains(&"http::GET::/v1/health"), "got {keys:?}");
    assert!(keys.contains(&"http::GET::/articles"), "got {keys:?}");
    assert!(keys.contains(&"http::POST::/articles"), "got {keys:?}");
    assert!(keys.contains(&"http::GET::/articles/{p1}"), "got {keys:?}");
    assert!(keys.contains(&"http::DELETE::/articles/{p1}"), "got {keys:?}");
}

#[test]
fn primitive_3_nextjs_filesystem_convention_router_app_pages_and_link_consumer() {
    let engine = ContractEngine::with_defaults().expect("default engine");

    // 1. Next.js App Router API route with exported GET and POST handlers
    let mut api_route = FileFacts::new(
        FileId(1),
        "src/app/api/v2/users/[id]/route.ts",
        "typescript",
    );
    api_route.literals.push(LiteralFact {
        kind: LiteralKind::ExportedHttpMethod,
        value: "GET".to_owned(),
        enclosing_symbol: Some("GET".to_owned()),
        line: 3,
    });
    api_route.literals.push(LiteralFact {
        kind: LiteralKind::ExportedHttpMethod,
        value: "POST".to_owned(),
        enclosing_symbol: Some("POST".to_owned()),
        line: 12,
    });

    // 2. Next.js App Router page inside a `(marketing)` route group -> `/pricing`
    let page_file = FileFacts::new(
        FileId(2),
        "src/app/(marketing)/pricing/page.tsx",
        "tsx",
    );

    // 3. Frontend component calling `fetch` + `<Link href="/pricing">`
    let mut nav_file = FileFacts::new(FileId(3), "src/components/Header.tsx", "tsx");
    nav_file.calls.push(CallFact {
        receiver: None,
        callee: "fetch".to_owned(),
        args: vec!["/api/v2/users/${userId}".to_owned()],
        enclosing_symbol: Some("Header".to_owned()),
        assigned_to: None,
        line: 9,
    });
    nav_file.tags.push(JsxOrTemplateTagFact {
        tag_name: "Link".to_owned(),
        attrs: vec![("href".to_owned(), "/pricing".to_owned())],
        enclosing_symbol: Some("Header".to_owned()),
        line: 18,
    });

    let deps = DependencySet::from_deps(["next"]);
    let res = engine.evaluate(&[api_route, page_file, nav_file], &deps);

    let keys: Vec<(&str, ContractRole)> = res
        .contracts
        .iter()
        .map(|c| (c.key.as_str(), c.role))
        .collect();
    assert!(
        keys.contains(&("http::GET::/api/v2/users/{p1}", ContractRole::Producer)),
        "got {keys:?}"
    );
    assert!(
        keys.contains(&("http::POST::/api/v2/users/{p1}", ContractRole::Producer)),
        "got {keys:?}"
    );
    assert!(
        keys.contains(&("http::GET::/pricing", ContractRole::Producer)),
        "route group `(marketing)` must be stripped, got {keys:?}"
    );
    assert!(
        keys.contains(&("http::GET::/pricing", ContractRole::Consumer)),
        "<Link href> must emit GET consumer, got {keys:?}"
    );

    // Verify cross-tier links connected BOTH `/pricing` (<Link>) AND `/api/v2/users/{p1}` (`fetch`)!
    assert!(
        res.links
            .iter()
            .any(|l| l.normalized_key == "http::GET::/pricing"),
        "expected link for /pricing, got {:?}",
        res.links
    );
    assert!(
        res.links
            .iter()
            .any(|l| l.normalized_key == "http::GET::/api/v2/users/{p1}"),
        "expected link for /api/v2/users/{{p1}}, got {:?}",
        res.links
    );
}

#[test]
fn primitive_4_di_binding_spring_and_axum_link_producer_to_consumer() {
    let engine = ContractEngine::with_defaults().expect("default engine");

    let mut svc_file = FileFacts::new(FileId(1), "src/BillingService.java", "java");
    svc_file.attrs.push(AttrFact {
        name: "Service".to_owned(),
        args: vec![],
        named_args: vec![],
        target_symbol: Some("BillingService".to_owned()),
        enclosing_symbol: None,
        line: 4,
    });

    let mut ctrl_file = FileFacts::new(FileId(2), "src/InvoiceController.java", "java");
    ctrl_file.attrs.push(AttrFact {
        name: "Autowired".to_owned(),
        args: vec!["BillingService".to_owned()],
        named_args: vec![],
        target_symbol: Some("billingService".to_owned()),
        enclosing_symbol: Some("InvoiceController".to_owned()),
        line: 9,
    });

    let mut axum_file = FileFacts::new(FileId(3), "src/main.rs", "rust");
    axum_file.calls.push(CallFact {
        receiver: Some("router".to_owned()),
        callee: "with_state".to_owned(),
        args: vec!["AppState".to_owned()],
        enclosing_symbol: Some("main".to_owned()),
        assigned_to: None,
        line: 20,
    });
    axum_file.calls.push(CallFact {
        receiver: None,
        callee: "State".to_owned(),
        args: vec!["AppState".to_owned()],
        enclosing_symbol: Some("list_items".to_owned()),
        assigned_to: None,
        line: 35,
    });

    let deps = DependencySet::from_deps(["spring-web", "axum"]);
    let res = engine.evaluate(&[svc_file, ctrl_file, axum_file], &deps);

    assert!(res.contracts.iter().any(|c| c.is_di_binding() && c.key == "di::BillingService"));
    assert!(
        res.links
            .iter()
            .any(|l| l.normalized_key == "di::BillingService" && l.link_kind == ContractLinkKind::ProducerToConsumer),
        "Spring @Service <-> @Autowired should link, got {:?}",
        res.links
    );
    assert!(
        res.links
            .iter()
            .any(|l| l.normalized_key == "di::AppState" && l.link_kind == ContractLinkKind::ProducerToConsumer),
        "Axum with_state <-> State should link, got {:?}",
        res.links
    );
}

#[test]
fn primitive_5_and_6_orm_sql_grpc_topics_and_ws_cross_tier_linking() {
    let engine = ContractEngine::with_defaults().expect("default engine");

    // gRPC `.proto` definition + Go client consumer (different package qualification)
    let mut proto_file = FileFacts::new(FileId(1), "proto/user.proto", "proto");
    proto_file.schemas.push(SchemaFact {
        kind: SchemaFactKind::ProtoRpc,
        name: "GetUser".to_owned(),
        parent: Some("acme.v1.UserService".to_owned()),
        detail: None,
        seq_order: None,
        line: 10,
    });

    let mut go_client = FileFacts::new(FileId(2), "client/user.go", "go");
    go_client.calls.push(CallFact {
        receiver: Some("grpcClient".to_owned()),
        callee: "invokeGrpc".to_owned(),
        args: vec!["UserService.GetUser".to_owned()],
        enclosing_symbol: Some("FetchProfile".to_owned()),
        assigned_to: None,
        line: 42,
    });

    // Kafka topic producer + consumer
    let mut pub_file = FileFacts::new(FileId(3), "src/orders/publisher.ts", "typescript");
    pub_file.calls.push(CallFact {
        receiver: Some("kafka".to_owned()),
        callee: "publish".to_owned(),
        args: vec!["orders.created".to_owned()],
        enclosing_symbol: Some("createOrder".to_owned()),
        assigned_to: None,
        line: 19,
    });

    let mut sub_file = FileFacts::new(FileId(4), "src/billing/worker.ts", "typescript");
    sub_file.calls.push(CallFact {
        receiver: Some("kafka".to_owned()),
        callee: "subscribe".to_owned(),
        args: vec!["orders.created".to_owned()],
        enclosing_symbol: Some("onOrderCreated".to_owned()),
        assigned_to: None,
        line: 7,
    });

    // ORM Drizzle `pgTable` + query consumer
    let mut schema_ts = FileFacts::new(FileId(5), "src/db/schema.ts", "typescript");
    schema_ts.calls.push(CallFact {
        receiver: None,
        callee: "pgTable".to_owned(),
        args: vec!["invoices".to_owned()],
        enclosing_symbol: None,
        assigned_to: Some("invoicesTable".to_owned()),
        line: 3,
    });

    let mut repo_ts = FileFacts::new(FileId(6), "src/db/repo.ts", "typescript");
    repo_ts.calls.push(CallFact {
        receiver: Some("db".to_owned()),
        callee: "selectFrom".to_owned(),
        args: vec!["invoices".to_owned()],
        enclosing_symbol: Some("listInvoices".to_owned()),
        assigned_to: None,
        line: 11,
    });

    let res = engine.evaluate(
        &[proto_file, go_client, pub_file, sub_file, schema_ts, repo_ts],
        &DependencySet::new(),
    );

    assert!(
        res.links.iter().any(|l| l.contract_type == ContractKind::Grpc
            && l.normalized_key == "grpc::acme.v1.UserService::GetUser"),
        "gRPC tail-service match failed: {:?}",
        res.links
    );
    assert!(
        res.links.iter().any(|l| l.contract_type == ContractKind::Topic
            && l.normalized_key == "topic::orders.created"),
        "Async topic link failed: {:?}",
        res.links
    );
    assert!(
        res.links.iter().any(|l| l.contract_type == ContractKind::Table
            && l.normalized_key == "table::invoices"
            && l.link_kind == ContractLinkKind::SchemaToConsumer),
        "ORM table Schema <-> Consumer link failed: {:?}",
        res.links
    );
}

// ============================================================================
// 4. Custom `.panograph/frameworks/*.toml` pack loading from repo
// ============================================================================

#[test]
fn loads_custom_framework_pack_from_panograph_frameworks_dir() {
    let dir = TempDirGuard::new("custom-pack");
    let fw_dir = dir.path().join(".panograph").join("frameworks");
    fs::create_dir_all(&fw_dir).expect("mkdir frameworks");

    let custom_toml = r#"
schema_version = 1
id = "acme-rpc"
name = "Acme Internal RPC"
languages = ["rust"]
detect_deps = ["acme-rpc-sdk"]

[[rules]]
id = "acme-rpc-handlers"
primitive = "async_topic_and_rpc"
channel = "topic"
produce_calls = ["register_acme_handler"]
consume_calls = ["call_acme_handler"]
key_arg_index = 0
"#;
    fs::write(fw_dir.join("acme-rpc.toml"), custom_toml).expect("write custom toml");

    let mut engine = ContractEngine::with_defaults().expect("default engine");
    let count = engine
        .load_project_packs(dir.path())
        .expect("load project packs");
    assert_eq!(count, 1);
    assert!(engine.registry().get("acme-rpc").is_some());

    let mut f1 = FileFacts::new(FileId(1), "src/server.rs", "rust");
    f1.calls.push(CallFact {
        receiver: None,
        callee: "register_acme_handler".to_owned(),
        args: vec!["billing.charge".to_owned()],
        enclosing_symbol: Some("init".to_owned()),
        assigned_to: None,
        line: 5,
    });
    let mut f2 = FileFacts::new(FileId(2), "src/client.rs", "rust");
    f2.calls.push(CallFact {
        receiver: None,
        callee: "call_acme_handler".to_owned(),
        args: vec!["billing.charge".to_owned()],
        enclosing_symbol: Some("checkout".to_owned()),
        assigned_to: None,
        line: 12,
    });

    let deps = DependencySet::from_deps(["acme-rpc-sdk"]);
    let res = engine.evaluate(&[f1, f2], &deps);
    assert!(
        res.links
            .iter()
            .any(|l| l.normalized_key == "topic::billing.charge"),
        "custom pack should link billing.charge, got {:?}",
        res.links
    );
}

#[test]
fn rejects_custom_pack_without_schema_version_with_path_context() {
    let dir = TempDirGuard::new("bad-pack");
    let fw_dir = dir.path().join(".panograph").join("frameworks");
    fs::create_dir_all(&fw_dir).expect("mkdir frameworks");

    let bad_path = fw_dir.join("broken.toml");
    fs::write(&bad_path, "id = \"broken\"\nname = \"Missing Version\"\n").expect("write");

    let mut engine = ContractEngine::with_defaults().expect("default engine");
    let err = engine.load_project_packs(dir.path()).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("broken.toml"), "error must include path: {msg}");
    assert!(
        msg.contains("schema_version"),
        "error must mention schema_version: {msg}"
    );
}

// ============================================================================
// 5. Express `/prefix` mount composition (ExpressMountPack)
// ============================================================================

#[test]
fn express_mount_pack_composes_multi_level_prefix_and_links_with_fetch_consumer() {
    let engine = ContractEngine::with_defaults().expect("default engine");

    // src/app.ts: imports `./api`, mounts `app.use('/api', apiRouter)`
    let mut app_ts = FileFacts::new(FileId(1), "src/app.ts", "typescript");
    app_ts.imports.push(ImportFact {
        module_path: "./api".to_owned(),
        imported_names: vec![],
        alias: Some("apiRouter".to_owned()),
        is_default: true,
        line: 2,
    });
    app_ts.calls.push(CallFact {
        receiver: Some("app".to_owned()),
        callee: "use".to_owned(),
        args: vec!["/api".to_owned(), "apiRouter".to_owned()],
        enclosing_symbol: None,
        assigned_to: None,
        line: 10,
    });

    // src/api.ts: imports `./routes/users`, mounts `router.use('/v2/users', usersRouter)`
    let mut api_ts = FileFacts::new(FileId(2), "src/api.ts", "typescript");
    api_ts.imports.push(ImportFact {
        module_path: "./routes/users".to_owned(),
        imported_names: vec!["usersRouter".to_owned()],
        alias: None,
        is_default: false,
        line: 1,
    });
    api_ts.calls.push(CallFact {
        receiver: Some("router".to_owned()),
        callee: "use".to_owned(),
        args: vec!["/v2/users".to_owned(), "usersRouter".to_owned()],
        enclosing_symbol: None,
        assigned_to: None,
        line: 5,
    });

    // src/routes/users.ts: defines `router.get('/:id', getUser)`
    let mut users_ts = FileFacts::new(FileId(3), "src/routes/users.ts", "typescript");
    users_ts.calls.push(CallFact {
        receiver: Some("router".to_owned()),
        callee: "get".to_owned(),
        args: vec!["/:id".to_owned(), "getUser".to_owned()],
        enclosing_symbol: None,
        assigned_to: None,
        line: 7,
    });

    // web/client.ts: calls `fetch("/api/v2/users/${userId}")`
    let mut client_ts = FileFacts::new(FileId(4), "web/client.ts", "typescript");
    client_ts.calls.push(CallFact {
        receiver: None,
        callee: "fetch".to_owned(),
        args: vec!["/api/v2/users/${userId}".to_owned()],
        enclosing_symbol: Some("loadUser".to_owned()),
        assigned_to: None,
        line: 15,
    });

    let deps = DependencySet::from_deps(["express"]);
    let res = engine.evaluate(&[app_ts, api_ts, users_ts, client_ts], &deps);

    assert!(
        res.contracts.iter().any(|c| {
            c.file_id == FileId(3)
                && c.key == "http::GET::/api/v2/users/{p1}"
                && c.role == ContractRole::Producer
        }),
        "expected composed prefix `/api/v2/users/{{p1}}`, got: {:?}",
        res.contracts
    );
    assert!(
        res.links.iter().any(|l| {
            l.contract_type == ContractKind::Http
                && l.normalized_key == "http::GET::/api/v2/users/{p1}"
                && l.from.file_id == FileId(3)
                && l.to.file_id == FileId(4)
        }),
        "composed Express route must link to frontend fetch consumer, got: {:?}",
        res.links
    );
}

// ============================================================================
// 6. Ordered SQL CREATE TABLE + ALTER TABLE migration timeline
// ============================================================================

#[test]
fn ordered_sql_migration_timeline_sorts_steps_links_chain_and_detects_anomalies() {
    let engine = ContractEngine::with_defaults().expect("default engine");

    // Deliberately feed migrations out of order!
    let mut m3 = FileFacts::new(FileId(3), "migrations/0003_add_role.sql", "sql");
    m3.schemas.push(SchemaFact {
        kind: SchemaFactKind::SqlAlterTable,
        name: "users".to_owned(),
        parent: None,
        detail: Some("ADD COLUMN role TEXT".to_owned()),
        seq_order: None,
        line: 1,
    });

    let mut m1 = FileFacts::new(FileId(1), "migrations/0001_create_users.sql", "sql");
    m1.schemas.push(SchemaFact {
        kind: SchemaFactKind::SqlCreateTable,
        name: "users".to_owned(),
        parent: None,
        detail: Some("CREATE TABLE users (id INT PRIMARY KEY)".to_owned()),
        seq_order: None,
        line: 1,
    });

    let mut m2 = FileFacts::new(FileId(2), "migrations/0002_add_email.sql", "sql");
    m2.schemas.push(SchemaFact {
        kind: SchemaFactKind::SqlAlterTable,
        name: "users".to_owned(),
        parent: None,
        detail: Some("ADD COLUMN email TEXT".to_owned()),
        seq_order: None,
        line: 1,
    });

    // Also include a broken migration: ALTER TABLE orphan_tbl with no CREATE TABLE!
    let mut bad_mig = FileFacts::new(FileId(4), "migrations/0001_bad_alter.sql", "sql");
    bad_mig.schemas.push(SchemaFact {
        kind: SchemaFactKind::SqlAlterTable,
        name: "orphan_tbl".to_owned(),
        parent: None,
        detail: Some("ADD COLUMN x INT".to_owned()),
        seq_order: None,
        line: 2,
    });

    let res = engine.evaluate(&[m3, m1, m2, bad_mig], &DependencySet::new());

    // Verify `users` timeline is ordered [1: CreateTable, 2: AlterTable, 3: AlterTable]
    let users_tl = res
        .migration_timelines
        .iter()
        .find(|tl| tl.table_name == "users")
        .expect("users migration timeline");
    assert!(!users_tl.alter_before_create);
    assert!(!users_tl.mutated_after_drop);
    let seqs: Vec<(u32, MigrationStepKind)> = users_tl
        .steps
        .iter()
        .map(|s| (s.seq_order, s.kind))
        .collect();
    assert_eq!(
        seqs,
        vec![
            (1, MigrationStepKind::CreateTable),
            (2, MigrationStepKind::AlterTable),
            (3, MigrationStepKind::AlterTable),
        ]
    );

    // Verify `MigrationSequence` links chain 1 -> 2 -> 3
    let chain_links: Vec<(Option<u32>, Option<u32>)> = res
        .links
        .iter()
        .filter(|l| {
            l.normalized_key == "table::users"
                && l.link_kind == ContractLinkKind::MigrationSequence
        })
        .map(|l| (l.from.seq_order, l.to.seq_order))
        .collect();
    assert_eq!(chain_links, vec![(Some(1), Some(2)), (Some(2), Some(3))]);

    // Verify anomaly warning for `orphan_tbl`
    assert!(
        res.drift_warnings.iter().any(|w| {
            w.kind == DriftKind::MigrationWithoutCreateTable && w.key == "table::orphan_tbl"
        }),
        "expected MigrationWithoutCreateTable drift warning, got: {:?}",
        res.drift_warnings
    );

    // Verify 14-digit timestamp filenames preserve chronological ordering
    let t1 = extract_migration_seq("migrations/20260101090000_create.sql").unwrap();
    let t2 = extract_migration_seq("migrations/20260201120000_alter.sql").unwrap();
    assert!(t1 < t2, "timestamp migration order must be monotonic: {t1} < {t2}");
}

// ============================================================================
// 7. Normalized HTTP path equivalence & drift warnings
// ============================================================================

#[test]
fn http_route_normalization_unifies_all_framework_param_syntaxes() {
    let variants = [
        "/v2/users/:id",
        "/v2/users/{id}",
        "/v2/users/${id}",
        "/v2/users/[id]",
        "/v2/users/<int:id>",
        "https://api.example.com/v2/users/${userId}?active=true#section",
        "${API_BASE}/v2/users/${userId}/",
    ];
    for raw in variants {
        let norm = normalize_http_path(raw);
        assert_eq!(
            norm.norm_path, "/v2/users/{p1}",
            "failed to normalize `{raw}`"
        );
    }

    // Verify `link_contracts` matches raw/normalized HTTP routes and flags drift!
    let contracts = vec![
        EmittedContract {
            file_id: FileId(1),
            contract_type: ContractKind::Http,
            key: http_contract_key("GET", "/v2/users/:id"),
            role: ContractRole::Producer,
            seq_order: None,
            line: 10,
            symbol_name: Some("getUser".to_owned()),
            framework_id: "express".to_owned(),
        },
        EmittedContract {
            file_id: FileId(2),
            contract_type: ContractKind::Http,
            key: http_contract_key("GET", "/v2/users/${userId}"),
            role: ContractRole::Consumer,
            seq_order: None,
            line: 25,
            symbol_name: Some("UserCard".to_owned()),
            framework_id: "nextjs".to_owned(),
        },
        EmittedContract {
            file_id: FileId(3),
            contract_type: ContractKind::Http,
            key: http_contract_key("DELETE", "/v2/ghost-endpoint"),
            role: ContractRole::Consumer,
            seq_order: None,
            line: 40,
            symbol_name: Some("deleteGhost".to_owned()),
            framework_id: "nextjs".to_owned(),
        },
    ];

    let links = link_contracts(&contracts);
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].normalized_key, "http::GET::/v2/users/{p1}");

    let report = analyze_contracts(&contracts);
    assert_eq!(report.drift_warnings.len(), 1);
    assert_eq!(report.drift_warnings[0].kind, DriftKind::UnmatchedConsumer);
    assert_eq!(report.drift_warnings[0].key, "http::DELETE::/v2/ghost-endpoint");
}

// ============================================================================
// 8. Strict `EnvKeyOnly` secret stripping security invariant
// ============================================================================

#[test]
fn env_key_only_structurally_strips_and_rejects_secrets_everywhere() {
    let secret_db = "postgres://admin:UltraSecretPass123!@prod.internal:5432/billing";
    let secret_api = "sk-live-999999999999999999";

    // 1. `EnvKeyOnly::sanitize` strips `=value` completely.
    let k1 = EnvKeyOnly::sanitize(
        &format!("DATABASE_URL={secret_db}"),
        EnvAccessRole::Define,
        FileId(1),
        1,
    )
    .expect("sanitize DATABASE_URL");
    assert_eq!(k1.key(), "DATABASE_URL");
    assert_eq!(k1.role(), EnvAccessRole::Define);
    assert_eq!(k1.file_id(), FileId(1));
    assert_eq!(k1.line(), 1);
    let dbg1 = format!("{k1:?}");
    assert!(!dbg1.contains("UltraSecretPass123"));
    assert!(!dbg1.contains("postgres://"));

    let k2 = EnvKeyOnly::sanitize(
        &format!("export API_KEY=\"{secret_api}\""),
        EnvAccessRole::Define,
        FileId(1),
        2,
    )
    .expect("sanitize exported API_KEY");
    assert_eq!(k2.key(), "API_KEY");
    assert!(!format!("{k2:?}").contains(secret_api));

    // 2. `EnvKeyOnly::strict_key` rejects assignments WITHOUT leaking the secret in the error message.
    let strict_err = EnvKeyOnly::strict_key(
        &format!("API_KEY={secret_api}"),
        EnvAccessRole::Read,
        FileId(2),
        10,
    )
    .unwrap_err();
    assert_eq!(strict_err, EnvSanitizeError::ContainsAssignmentValue);
    assert!(!strict_err.to_string().contains(secret_api));

    // 3. End-to-end dotenv ingestion + code read + ContractEngine linking:
    //    NEVER retains any secret value even if passed raw into a CallFact or LiteralFact.
    let mut env_file = FileFacts::new(FileId(1), ".env.example", "dotenv");
    let dotenv_body = format!(
        "# Production secrets\nDATABASE_URL={secret_db}\nexport API_KEY={secret_api}\n"
    );
    let ingested = env_file.ingest_dotenv_lines(&dotenv_body);
    assert_eq!(ingested.len(), 2);

    let mut rust_file = FileFacts::new(FileId(2), "src/config.rs", "rust");
    rust_file.calls.push(CallFact {
        receiver: Some("std::env".to_owned()),
        callee: "var".to_owned(),
        // Simulate a buggy extractor accidentally passing `KEY=SECRET`!
        args: vec![format!("DATABASE_URL={secret_db}")],
        enclosing_symbol: Some("load_config".to_owned()),
        assigned_to: None,
        line: 14,
    });
    rust_file
        .push_env_key("API_KEY", EnvAccessRole::Read, 15, Some("load_config".to_owned()))
        .expect("push API_KEY read");

    let engine = ContractEngine::with_defaults().expect("default engine");
    let res = engine.evaluate(&[env_file, rust_file], &DependencySet::new());

    // Assert zero secret material appears anywhere in emitted contracts or serialized output!
    let serialized = toml::to_string(&res).expect("serialize result");
    assert!(!serialized.contains("UltraSecretPass123"));
    assert!(!serialized.contains(secret_api));
    assert!(!serialized.contains("postgres://"));

    assert!(
        res.links
            .iter()
            .any(|l| l.contract_type == ContractKind::Env && l.normalized_key == "env::DATABASE_URL"),
        "expected env::DATABASE_URL link, got {:?}",
        res.links
    );
    assert!(
        res.links
            .iter()
            .any(|l| l.contract_type == ContractKind::Env && l.normalized_key == "env::API_KEY"),
        "expected env::API_KEY link, got {:?}",
        res.links
    );
}

// ============================================================================
// 9. Stateful escape hatches (Elysia, Next proxy matcher, Liquid)
// ============================================================================

#[test]
fn escape_hatches_liquid_and_next_proxy_matcher_link_contracts() {
    let engine = ContractEngine::with_defaults().expect("default engine");

    // Liquid snippet producer + template consumer
    let snippet = FileFacts::new(FileId(1), "snippets/product-card.liquid", "liquid");
    let mut page = FileFacts::new(FileId(2), "sections/collection.liquid", "liquid");
    page.tags.push(JsxOrTemplateTagFact {
        tag_name: "render".to_owned(),
        attrs: vec![("name".to_owned(), "product-card".to_owned())],
        enclosing_symbol: None,
        line: 8,
    });

    // Next.js route + middleware.ts `config.matcher`
    let route = FileFacts::new(FileId(3), "app/admin/page.tsx", "tsx");
    let mut middleware = FileFacts::new(FileId(4), "middleware.ts", "typescript");
    middleware.literals.push(LiteralFact {
        kind: LiteralKind::RoutePath,
        value: "/admin/:path*".to_owned(),
        enclosing_symbol: Some("config".to_owned()),
        line: 12,
    });

    let deps = DependencySet::from_deps(["next"]);
    let res = engine.evaluate(&[snippet, page, route, middleware], &deps);

    assert!(
        res.links
            .iter()
            .any(|l| l.normalized_key == "topic::liquid:product-card"),
        "Liquid snippet <-> render link failed: {:?}",
        res.links
    );
    assert!(
        res.links
            .iter()
            .any(|l| l.normalized_key == "http::GET::/admin"),
        "Next.js middleware matcher <-> /admin page link failed: {:?}",
        res.links
    );
}

#[test]
fn express_multi_mount_local_router_and_cycle_safety() {
    let engine = ContractEngine::with_defaults().expect("default engine");

    // Mount same router under BOTH `/v1` and `/v2`, plus a same-file local router mount.
    let mut app_ts = FileFacts::new(FileId(1), "src/app.ts", "typescript");
    app_ts.imports.push(ImportFact {
        module_path: "./items".to_owned(),
        imported_names: vec![],
        alias: Some("itemsRouter".to_owned()),
        is_default: true,
        line: 1,
    });
    app_ts.calls.push(CallFact {
        receiver: Some("app".to_owned()),
        callee: "use".to_owned(),
        args: vec!["/v1".to_owned(), "itemsRouter".to_owned()],
        enclosing_symbol: None,
        assigned_to: None,
        line: 5,
    });
    app_ts.calls.push(CallFact {
        receiver: Some("app".to_owned()),
        callee: "use".to_owned(),
        args: vec!["/v2".to_owned(), "itemsRouter".to_owned()],
        enclosing_symbol: None,
        assigned_to: None,
        line: 6,
    });
    // Same-file local sub-router
    app_ts.calls.push(CallFact {
        receiver: Some("app".to_owned()),
        callee: "use".to_owned(),
        args: vec!["/internal".to_owned(), "apiRouter".to_owned()],
        enclosing_symbol: None,
        assigned_to: None,
        line: 7,
    });
    app_ts.calls.push(CallFact {
        receiver: Some("apiRouter".to_owned()),
        callee: "post".to_owned(),
        args: vec!["/ping".to_owned(), "ping".to_owned()],
        enclosing_symbol: None,
        assigned_to: None,
        line: 12,
    });

    let mut items_ts = FileFacts::new(FileId(2), "src/items.ts", "typescript");
    items_ts.calls.push(CallFact {
        receiver: Some("router".to_owned()),
        callee: "get".to_owned(),
        args: vec!["/items/:id".to_owned(), "getItem".to_owned()],
        enclosing_symbol: None,
        assigned_to: None,
        line: 8,
    });

    // Cyclic mount pair (`cycle_a.ts <-> cycle_b.ts`) must terminate without overflowing the stack.
    let mut cycle_a = FileFacts::new(FileId(3), "src/cycle_a.ts", "typescript");
    cycle_a.imports.push(ImportFact {
        module_path: "./cycle_b".to_owned(),
        imported_names: vec![],
        alias: Some("bRouter".to_owned()),
        is_default: true,
        line: 1,
    });
    cycle_a.calls.push(CallFact {
        receiver: Some("router".to_owned()),
        callee: "use".to_owned(),
        args: vec!["/a".to_owned(), "bRouter".to_owned()],
        enclosing_symbol: None,
        assigned_to: None,
        line: 3,
    });
    let mut cycle_b = FileFacts::new(FileId(4), "src/cycle_b.ts", "typescript");
    cycle_b.imports.push(ImportFact {
        module_path: "./cycle_a".to_owned(),
        imported_names: vec![],
        alias: Some("aRouter".to_owned()),
        is_default: true,
        line: 1,
    });
    cycle_b.calls.push(CallFact {
        receiver: Some("router".to_owned()),
        callee: "use".to_owned(),
        args: vec!["/b".to_owned(), "aRouter".to_owned()],
        enclosing_symbol: None,
        assigned_to: None,
        line: 3,
    });
    cycle_b.calls.push(CallFact {
        receiver: Some("router".to_owned()),
        callee: "get".to_owned(),
        args: vec!["/leaf".to_owned(), "leafHandler".to_owned()],
        enclosing_symbol: None,
        assigned_to: None,
        line: 6,
    });

    let deps = DependencySet::from_deps(["express"]);
    let res = engine.evaluate(&[app_ts, items_ts, cycle_a, cycle_b], &deps);
    let keys: Vec<&str> = res.contracts.iter().map(|c| c.key.as_str()).collect();
    assert!(keys.contains(&"http::GET::/v1/items/{p1}"), "got {keys:?}");
    assert!(keys.contains(&"http::GET::/v2/items/{p1}"), "got {keys:?}");
    assert!(keys.contains(&"http::POST::/internal/ping"), "got {keys:?}");
    assert!(keys.contains(&"http::GET::/a/leaf"), "got {keys:?}");
}

#[test]
fn sql_migration_after_drop_emits_drift_warning() {
    let engine = ContractEngine::with_defaults().expect("default engine");

    let mut m1 = FileFacts::new(FileId(1), "db/V1__create_sessions.sql", "sql");
    m1.schemas.push(SchemaFact {
        kind: SchemaFactKind::SqlCreateTable,
        name: "sessions".to_owned(),
        parent: None,
        detail: None,
        seq_order: None,
        line: 1,
    });
    let mut m2 = FileFacts::new(FileId(2), "db/V2__drop_sessions.sql", "sql");
    m2.schemas.push(SchemaFact {
        kind: SchemaFactKind::SqlDropTable,
        name: "sessions".to_owned(),
        parent: None,
        detail: None,
        seq_order: None,
        line: 1,
    });
    let mut m3 = FileFacts::new(FileId(3), "db/V3__alter_sessions.sql", "sql");
    m3.schemas.push(SchemaFact {
        kind: SchemaFactKind::SqlAlterTable,
        name: "sessions".to_owned(),
        parent: None,
        detail: Some("ADD COLUMN ttl INT".to_owned()),
        seq_order: None,
        line: 1,
    });

    let res = engine.evaluate(&[m1, m2, m3], &DependencySet::new());
    let tl = res
        .migration_timelines
        .iter()
        .find(|t| t.table_name == "sessions")
        .expect("sessions timeline");
    assert!(tl.mutated_after_drop);
    assert!(
        res.drift_warnings
            .iter()
            .any(|w| w.kind == DriftKind::MigrationAfterDropTable && w.key == "table::sessions"),
        "expected MigrationAfterDropTable warning, got {:?}",
        res.drift_warnings
    );
}

#[test]
fn websocket_and_graphql_cross_tier_linking() {
    let engine = ContractEngine::with_defaults().expect("default engine");

    let mut gql_schema = FileFacts::new(FileId(1), "schema.graphql", "graphql");
    gql_schema.schemas.push(SchemaFact {
        kind: SchemaFactKind::GraphQlQuery,
        name: "currentUser".to_owned(),
        parent: None,
        detail: None,
        seq_order: None,
        line: 4,
    });

    let mut client = FileFacts::new(FileId(2), "src/client.ts", "typescript");
    client.calls.push(CallFact {
        receiver: None,
        callee: "useQuery".to_owned(),
        args: vec!["Query.currentUser".to_owned()],
        enclosing_symbol: Some("Profile".to_owned()),
        assigned_to: None,
        line: 9,
    });
    client.calls.push(CallFact {
        receiver: Some("socket".to_owned()),
        callee: "on".to_owned(),
        args: vec!["chat.message".to_owned()],
        enclosing_symbol: Some("ChatBox".to_owned()),
        assigned_to: None,
        line: 20,
    });

    let mut server = FileFacts::new(FileId(3), "src/ws.ts", "typescript");
    server.calls.push(CallFact {
        receiver: Some("io".to_owned()),
        callee: "emit".to_owned(),
        args: vec!["chat.message".to_owned()],
        enclosing_symbol: Some("broadcastMessage".to_owned()),
        assigned_to: None,
        line: 14,
    });

    let res = engine.evaluate(&[gql_schema, client, server], &DependencySet::new());
    assert!(
        res.links.iter().any(|l| l.contract_type == ContractKind::GraphQl
            && l.normalized_key == "graphql::Query::currentUser"),
        "GraphQL link failed: {:?}",
        res.links
    );
    assert!(
        res.links.iter().any(|l| l.contract_type == ContractKind::Ws
            && l.normalized_key == "ws::chat.message"),
        "WebSocket link failed: {:?}",
        res.links
    );
}

// ============================================================================
// ts_query rules: checks that need no grammar
// ============================================================================

#[test]
fn ts_query_rules_are_checked_when_the_pack_is_parsed() {
    let pack = |languages: &str, rule: &str| {
        parse_framework_pack(
            &format!(
                "schema_version = 1\nid = \"custom\"\nname = \"Custom\"\n{languages}\n[[rules]]\nid = \"r\"\nprimitive = \"ts_query\"\n{rule}"
            ),
            None,
        )
    };
    let ts = "languages = [\"typescript\"]";
    assert!(pack(ts, "query = '((string) @route.path)'").is_ok());
    assert!(pack(ts, "emit = \"topic\"\ncapture_map = { t = \"topic.name\" }\nquery = '((string) @t)'").is_ok());

    for (languages, rule, reason) in [
        ("", "query = '((string) @route.path)'", "languages"),
        (ts, "query = ''", "route.path"),
        (ts, "emit = \"topic\"\nquery = '((string) @route.path)'", "topic.name"),
        (ts, "capture_map = { t = \"topic.nme\" }\nquery = '((string) @t)'", "topic.nme"),
    ] {
        let err = pack(languages, rule).expect_err(reason).to_string();
        assert!(err.contains(reason), "{err}");
    }
}

#[test]
fn umbrella_repo_prefixes_isolate_nestjs_global_prefix_and_sql_migration_timelines() {
    let mut engine = ContractEngine::with_defaults().expect("default engine");
    engine.set_repo_prefixes(vec!["repo-a".to_owned(), "repo-b".to_owned()]);

    // NestJS `setGlobalPrefix("/v1")` in `repo-a` must NOT leak onto `repo-b` routes.
    let mut a_main = FileFacts::new(FileId(10), "repo-a/src/main.ts", "typescript");
    a_main.mounts.push(pano_contracts::RouterMount {
        pack_id: "nestjs".to_owned(),
        rule_id: "nest_global_prefix".to_owned(),
        owner: None,
        owner_scope: None,
        target: "*".to_owned(),
        target_is_module: false,
        prefix: "/v1".to_owned(),
        prefix_symbol: None,
        default_method: None,
        line: 3,
    });
    let mut a_ctrl = FileFacts::new(FileId(11), "repo-a/src/orders.controller.ts", "typescript");
    a_ctrl.routes.push(pano_contracts::ExtractedRoute {
        pack_id: "nestjs".to_owned(),
        rule_id: "nest_get".to_owned(),
        method: "GET".to_owned(),
        path: "/orders".to_owned(),
        handler: Some("listOrders".to_owned()),
        owner: Some("OrdersController".to_owned()),
        owner_scope: None,
        role: ContractRole::Producer,
        line: 5,
    });
    let mut b_ctrl = FileFacts::new(FileId(12), "repo-b/src/orders.controller.ts", "typescript");
    b_ctrl.routes.push(pano_contracts::ExtractedRoute {
        pack_id: "nestjs".to_owned(),
        rule_id: "nest_get".to_owned(),
        method: "GET".to_owned(),
        path: "/orders".to_owned(),
        handler: Some("listOrders".to_owned()),
        owner: Some("OrdersController".to_owned()),
        owner_scope: None,
        role: ContractRole::Producer,
        line: 5,
    });

    // SQL `DROP TABLE sessions` in `repo-a` must NOT cause `MigrationAfterDropTable` in `repo-b`.
    let mut a_m1 = FileFacts::new(FileId(20), "repo-a/migrations/001_create_sessions.sql", "sql");
    a_m1.schemas.push(SchemaFact {
        kind: SchemaFactKind::SqlCreateTable,
        name: "sessions".to_owned(),
        parent: None,
        detail: None,
        seq_order: Some(1),
        line: 1,
    });
    let mut a_m2 = FileFacts::new(FileId(21), "repo-a/migrations/002_drop_sessions.sql", "sql");
    a_m2.schemas.push(SchemaFact {
        kind: SchemaFactKind::SqlDropTable,
        name: "sessions".to_owned(),
        parent: None,
        detail: None,
        seq_order: Some(2),
        line: 1,
    });
    let mut b_m3 = FileFacts::new(FileId(22), "repo-b/migrations/003_alter_sessions.sql", "sql");
    b_m3.schemas.push(SchemaFact {
        kind: SchemaFactKind::SqlAlterTable,
        name: "sessions".to_owned(),
        parent: None,
        detail: Some("ADD COLUMN ttl INT".to_owned()),
        seq_order: Some(3),
        line: 1,
    });

    let deps = DependencySet::from_deps(["@nestjs/core"]);
    let res = engine.evaluate(&[a_main, a_ctrl, b_ctrl, a_m1, a_m2, b_m3], &deps);
    let a_routes: Vec<&str> = res
        .contracts
        .iter()
        .filter(|c| c.contract_type == ContractKind::Http && c.file_id == FileId(11))
        .map(|c| c.key.as_str())
        .collect();
    let b_routes: Vec<&str> = res
        .contracts
        .iter()
        .filter(|c| c.contract_type == ContractKind::Http && c.file_id == FileId(12))
        .map(|c| c.key.as_str())
        .collect();
    assert!(
        a_routes.contains(&"http::GET::/v1/orders"),
        "expected /v1 prefix in repo-a, got {a_routes:?}"
    );
    assert!(
        !b_routes.contains(&"http::GET::/v1/orders"),
        "repo-a global prefix leaked into repo-b: {b_routes:?}"
    );
    assert!(
        !res.drift_warnings
            .iter()
            .any(|w| w.kind == DriftKind::MigrationAfterDropTable && w.key == "table::sessions"),
        "repo-a DROP TABLE leaked into repo-b timeline: {:?}",
        res.drift_warnings
    );
}
