//! `ts_query` rules: compilation, limits, captures and errors.

use std::sync::Arc;

use pano_contracts::{
    ContractRole, DependencySet, PackRegistry, RulePrimitive, parse_framework_pack,
};
use pano_core::EdgeKind;
use pano_extract::{
    TsQueryError, TsQuerySet, extract_batch_parallel, extract_file, extract_file_with_queries,
    is_supported_path,
};

fn compile(rule: &str) -> Result<Arc<TsQuerySet>, TsQueryError> {
    let toml = format!(
        "schema_version = 1\nid = \"custom\"\nname = \"Custom\"\nlanguages = [\"typescript\"]\n\n[[rules]]\nid = \"r\"\nprimitive = \"ts_query\"\n{rule}"
    );
    let mut registry = PackRegistry::empty();
    registry.register(parse_framework_pack(&toml, None).expect("pack parses"));
    TsQuerySet::from_registry(&registry, &DependencySet::new()).map(Arc::new)
}

fn run(rule: &str, source: &str) -> pano_extract::ExtractedFile {
    let set = compile(rule).expect("query compiles");
    extract_file_with_queries("src/app.ts", source.as_bytes(), &set).expect("extracts")
}

#[test]
fn every_builtin_query_compiles_for_every_language_it_names() {
    let registry = PackRegistry::with_builtins().expect("built-in packs parse");
    let mut rules = 0;
    let mut failures = Vec::new();
    for pack in registry.all_packs() {
        let mut deps = DependencySet::new();
        deps.enable_pack(&pack.id);
        for rule in &pack.rules {
            if !matches!(rule.primitive, RulePrimitive::TsQuery { .. }) {
                continue;
            }
            rules += 1;
            let mut single = pack.clone();
            single.rules = vec![rule.clone()];
            let mut one = PackRegistry::empty();
            one.register(single);
            if let Err(e) = TsQuerySet::from_registry(&one, &deps) {
                failures.push(e.to_string());
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
    assert!(rules > 60, "{rules}");
}

#[test]
fn only_the_packs_of_present_dependencies_are_compiled() {
    let registry = PackRegistry::with_builtins().expect("built-in packs parse");
    let of = |deps: &[&str]| {
        TsQuerySet::from_registry(&registry, &DependencySet::from_deps(deps.iter().copied()))
            .expect("compiles")
            .len()
    };
    let (none, django, both) = (of(&[]), of(&["django"]), of(&["django", "vue-router"]));
    assert!(
        none < django && django < both && both < TsQuerySet::builtin().len(),
        "{none} {django} {both}"
    );
}

#[test]
fn a_query_that_tree_sitter_rejects_names_its_rule_and_language() {
    let err =
        compile("emit = \"route\"\nquery = '(call_expresion (string) @route.path)'\n").unwrap_err();
    assert_eq!(
        (
            err.pack_id.as_str(),
            err.rule_id.as_str(),
            err.language.as_str()
        ),
        ("custom", "r", "typescript")
    );
    assert!(err.message.contains("call_expresion"), "{}", err.message);

    let err =
        compile("emit = \"route\"\nquery = '((string) @route.path @route.pth)'\n").unwrap_err();
    assert!(err.message.contains("route.pth"), "{}", err.message);
}

#[test]
fn captures_become_typed_facts() {
    let facts = run(
        "emit = \"route\"\nquery = '''(call_expression function: (member_expression object: (identifier) @route.owner property: (property_identifier) @route.method) arguments: (arguments . (string) @route.path . (identifier) @route.handler))'''\n",
        "web.post('/orders', create);\n",
    )
    .file_facts;
    let r = &facts.routes[0];
    assert_eq!(
        (
            r.pack_id.as_str(),
            r.method.as_str(),
            r.path.as_str(),
            r.handler.as_deref(),
            r.owner.as_deref(),
            r.line
        ),
        ("custom", "POST", "/orders", Some("create"), Some("web"), 1)
    );

    // A pack may keep its own capture names and map them.
    let facts = run(
        "emit = \"topic\"\nrole = \"consumer\"\ncapture_map = { name = \"topic.name\" }\nquery = '(call_expression function: (identifier) @_f arguments: (arguments . (string) @name) (#eq? @_f \"listen\"))'\n",
        "\nlisten('orders.created');\nother('no');\n",
    )
    .file_facts;
    assert_eq!(facts.topic_events.len(), 1);
    assert!(facts.topic_events[0].key.ends_with("orders.created"));
    assert_eq!(
        (facts.topic_events[0].role, facts.topic_events[0].line),
        (ContractRole::Consumer, 2)
    );

    let facts = run(
        "emit = \"mount\"\nquery = '(call_expression function: (identifier) @_m arguments: (arguments . (string) @mount.prefix . (identifier) @mount.target) (#eq? @_m \"mount\"))'\n",
        "mount('/v1', orders);\n",
    )
    .file_facts;
    assert_eq!(
        (
            facts.mounts[0].prefix.as_str(),
            facts.mounts[0].target.as_str()
        ),
        ("/v1", "orders")
    );
}

#[test]
fn edge_rules_add_synthesized_references() {
    let file = run(
        "emit = \"edge\"\nlabel = \"call\"\nquery = '(call_expression function: (identifier) @_d arguments: (arguments . (string) @edge.to) (#eq? @_d \"dispatch\"))'\n",
        "function save() { dispatch('persistOrder'); }\n",
    );
    let hit = file
        .refs
        .iter()
        .find(|r| r.target_name == "persistOrder")
        .expect("synthesized reference");
    assert_eq!(hit.edge_kind, EdgeKind::Calls);
    assert!(
        file.nodes
            .iter()
            .any(|n| n.name == "save" && n.local_key == hit.from_key)
    );
}

#[test]
fn a_query_past_the_match_limit_stops_with_a_warning() {
    let numbers = (0..160)
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let file = run(
        "emit = \"topic\"\nquery = '(array (number) @_a (number) @_b (number) @_c (string) @topic.name)'\n",
        &format!("export const xs = [{numbers}, 'end'];\n"),
    );
    assert!(
        file.warnings
            .iter()
            .any(|w| w.contains("custom/r") && w.contains("10000")),
        "{:?}",
        file.warnings
    );
    assert!(
        file.nodes.iter().any(|n| n.name == "xs"),
        "the file itself must still be extracted"
    );
}

#[test]
fn a_huge_generated_file_gets_a_file_node_and_a_warning() {
    let mut parser = String::from("/* Automatically @generated by tree-sitter */\n");
    while parser.len() < 2 * 1024 * 1024 {
        parser.push_str("static const int state_table_row[] = { 1, 2, 3, 4, 5, 6, 7, 8 };\n");
    }
    let file = extract_file("vendor/parser.c", parser.as_bytes()).expect("no error");
    assert_eq!(file.nodes.len(), 1);
    assert!(
        file.warnings.iter().any(|w| w.contains("not parsed")),
        "{:?}",
        file.warnings
    );
}

/// The incremental walk filters by bare file name; a route file it rejects would be deleted from
/// the index on the first sync after a full index.
#[test]
fn route_files_are_supported_by_path_and_by_bare_name() {
    for path in [
        "play/conf/routes",
        "conf/admin.routes",
        "m/shop.routing.yml",
        "src/list.component.html",
    ] {
        assert!(is_supported_path(path), "{path}");
        assert!(
            is_supported_path(path.rsplit('/').next().unwrap()),
            "name of {path}"
        );
    }
    assert!(!is_supported_path("src/routes"));
    assert!(!is_supported_path("deploy/values.yml"));
    assert!(!is_supported_path("public/index.html"));
}

#[test]
fn a_batch_gives_the_results_of_single_files_in_input_order() {
    let sources: Vec<(String, Vec<u8>)> = (0..64)
        .map(|i| {
            let filler = "// filler\n".repeat(i * 400);
            (
                format!("src/f{i}.ts"),
                format!("{filler}app.get('/r{i}', h{i});\nexport function h{i}() {{}}\n")
                    .into_bytes(),
            )
        })
        .collect();
    let batch = extract_batch_parallel(&sources);
    assert_eq!(batch.len(), sources.len());
    for (result, (path, bytes)) in batch.iter().zip(&sources) {
        let single = extract_file(path, bytes).expect("extracts");
        let result = result.as_ref().expect("extracts");
        assert_eq!(&result.rel_path, path);
        assert_eq!(result.file_facts, single.file_facts);
    }
}

#[test]
fn overlay_engine_v2_flow_guard_orm_env_and_inject_preserve_lines_and_ignore_comments() {
    use pano_contracts::{EnvAccessRole, LiteralKind, SchemaFactKind};

    let toml = r##"
schema_version = 1
id = "team-v2"
name = "Team Overlay v2"
languages = ["typescript"]

[[rules]]
id = "rpc-flow"
primitive = "ts_query"
emit = "flow"
query = '''(call_expression
  function: (identifier) @_f
  arguments: (arguments . (string) @flow.to)
  (#eq? @_f "teamRpc"))'''

[[rules]]
id = "auth-guard"
primitive = "ts_query"
emit = "guard"
contract_kind = "topic"
query = '''(call_expression
  function: (identifier) @_g
  arguments: (arguments . (identifier) @guard.middleware . (identifier) @guard.target)
  (#eq? @_g "protect"))'''

[[rules]]
id = "orm-schema"
primitive = "ts_query"
emit = "orm"
role = "schema"
query = '''(call_expression
  function: (identifier) @schema.op
  arguments: (arguments . (string) @schema.table)
  (#eq? @schema.op "defineTable"))'''

[[rules]]
id = "env-read"
primitive = "ts_query"
emit = "env"
role = "consumer"
query = '''(call_expression
  function: (identifier) @_e
  arguments: (arguments . (string) @env.key)
  (#eq? @_e "readConfig"))'''

[[rules]]
id = "sql-inject"
primitive = "ts_query"
emit = "inject"
inject_language = "sql"
query = '''(call_expression
  function: (identifier) @_q
  arguments: (template_string) @inject.content
  (#eq? @_q "rawSql"))'''

[[rules]]
id = "gql-inject"
primitive = "ts_query"
emit = "inject"
inject_language = "graphql"
query = '''(call_expression
  function: (identifier) @_g
  arguments: (template_string) @inject.content
  (#eq? @_g "teamGql"))'''
"##;

    let mut registry = PackRegistry::empty();
    registry.register(parse_framework_pack(toml, None).expect("pack parses"));
    let set = Arc::new(
        TsQuerySet::from_registry(&registry, &DependencySet::new()).expect("overlay compiles"),
    );

    let src = "\
// teamRpc('ghostHandler');
// protect(ghostGuard, ghostRoute);
// defineTable('ghost_table');
// readConfig('GHOST_ENV');
/* rawSql`SELECT * FROM ghost_sql_table` */
/* teamGql`query Ghost { ghostField }` */
export function runOrder(id: string) {
  teamRpc('billingCharge');
  const key = readConfig('BILLING_API_KEY');
  const bad = readConfig('LEAKED=secret_value_never_kept');
  const q = rawSql`
    /* SELECT * FROM commented_sql_table */
    SELECT id, total
    FROM billing_invoices
    WHERE owner_id = ${id}
  `;
  const g = teamGql`
    # query Ignored { ignoredField }
    query FetchInvoice {
      invoiceById {
        id
      }
    }
  `;
  return { key, bad, q, g };
}
defineTable('billing_invoices');
protect(requireAuth, runOrder);
";

    let extracted =
        extract_file_with_queries("src/orders.ts", src.as_bytes(), &set).expect("extracts");
    let facts = &extracted.file_facts;

    // 1. Flow & Guard produce Calls refs and zero comment false positives.
    assert!(
        extracted
            .refs
            .iter()
            .any(|r| r.target_name == "billingCharge" && r.edge_kind == EdgeKind::Calls),
        "flow edge missing: {:?}",
        extracted.refs
    );
    assert!(
        extracted
            .refs
            .iter()
            .any(|r| r.target_name == "requireAuth" && r.edge_kind == EdgeKind::Calls),
        "guard edge missing: {:?}",
        extracted.refs
    );
    assert!(
        !extracted
            .refs
            .iter()
            .any(|r| r.target_name == "ghostHandler" || r.target_name == "ghostGuard"),
        "commented-out flow/guard leaked into refs: {:?}",
        extracted.refs
    );

    // 2. ORM schema emits OrmModel + table contract; comment decoy ignored.
    assert!(
        facts
            .schemas
            .iter()
            .any(|s| s.kind == SchemaFactKind::OrmModel && s.name == "billing_invoices"),
        "orm schema missing: {:?}",
        facts.schemas
    );
    assert!(
        !facts.schemas.iter().any(|s| s.name == "ghost_table"),
        "commented-out ORM table leaked"
    );

    // 3. EnvKeyOnly captures BILLING_API_KEY and structurally rejects `=secret` and comments.
    let env_keys: Vec<&str> = facts
        .literals
        .iter()
        .filter(|l| matches!(l.kind, LiteralKind::EnvKey(EnvAccessRole::Read)))
        .map(|l| l.value.as_str())
        .collect();
    assert_eq!(env_keys, vec!["BILLING_API_KEY"]);
    assert!(
        !facts
            .topic_events
            .iter()
            .any(|t| t.key.contains("LEAKED") || t.key.contains("secret_value")),
        "secret assignment leaked into topic_events: {:?}",
        facts.topic_events
    );

    // 4. Native SQL range injection keeps exact host line (line 14: `FROM billing_invoices`)
    //    and skips both outer comments and inner `/* ... */` SQL block comments.
    let sql_tables: Vec<(&str, u32)> = facts
        .literals
        .iter()
        .filter(|l| l.kind == LiteralKind::TableName)
        .map(|l| (l.value.as_str(), l.line))
        .collect();
    assert_eq!(sql_tables, vec![("billing_invoices", 14)]);

    // 5. Native GraphQL `set_included_ranges` injection keeps exact host line (line 20: `invoiceById`)
    //    and ignores `#` comments inside the template string.
    let gql_events: Vec<(&str, u32)> = facts
        .topic_events
        .iter()
        .filter(|t| t.key.starts_with("graphql::"))
        .map(|t| (t.key.as_str(), t.line))
        .collect();
    assert_eq!(gql_events, vec![("graphql::Query::invoiceById", 20)]);

    // 6. Built-in env-overlays pack extracts JS/TS, Python, Rust, Go, and Terraform env keys.
    let py = extract_file("app.py", b"import os\nx = os.getenv('PY_TOKEN')\ny = os.environ['PY_HOST']\n").expect("py");
    let py_envs: Vec<&str> = py
        .file_facts
        .literals
        .iter()
        .filter(|l| matches!(l.kind, LiteralKind::EnvKey(EnvAccessRole::Read)))
        .map(|l| l.value.as_str())
        .collect();
    assert!(py_envs.contains(&"PY_TOKEN") && py_envs.contains(&"PY_HOST"), "{py_envs:?}");

    let tf = extract_file(
        "main.tf",
        b"variable \"TF_DB_URL\" {}\nlocals { u = var.TF_DB_URL }\n",
    )
    .expect("tf");
    assert!(
        tf.file_facts
            .literals
            .iter()
            .any(|l| l.kind == LiteralKind::EnvKey(EnvAccessRole::Define) && l.value == "TF_DB_URL"),
        "terraform variable define missing: {:?}",
        tf.file_facts.literals
    );
    assert!(
        tf.file_facts
            .literals
            .iter()
            .any(|l| l.kind == LiteralKind::EnvKey(EnvAccessRole::Read) && l.value == "TF_DB_URL"),
        "terraform var.X read missing: {:?}",
        tf.file_facts.literals
    );
}

#[test]
fn repo_local_ts_query_rules_run_on_spock_tla_and_lean() {
    let spock_toml = r#"
schema_version = 1
id = "custom-spock"
name = "Custom Spock"
languages = ["spock"]

[[rules]]
id = "model-link"
primitive = "ts_query"
emit = "edge"
label = "call"
query = "(model_declaration name: (identifier) @edge.from (model_body (setting value: (scoped_identifier name: (identifier) @edge.to))))"
"#;
    let tla_toml = r#"
schema_version = 1
id = "custom-tla"
name = "Custom TLA+"
languages = ["tla"]

[[rules]]
id = "thm-ref"
primitive = "ts_query"
emit = "edge"
label = "call"
query = "(theorem name: (identifier) @edge.from statement: (identifier_ref) @edge.to)"
"#;
    let lean_toml = r#"
schema_version = 1
id = "custom-lean"
name = "Custom Lean"
languages = ["lean"]

[[rules]]
id = "thm-body"
primitive = "ts_query"
emit = "edge"
label = "call"
query = "(theorem name: (identifier) @edge.from body: (by stmt: (identifier) @edge.to))"
"#;

    let mut registry = PackRegistry::empty();
    for toml in [spock_toml, tla_toml, lean_toml] {
        registry.register(parse_framework_pack(toml, None).expect("pack parses"));
    }
    let set = Arc::new(TsQuerySet::for_project(&registry).expect("queries compile"));

    let spock = extract_file_with_queries(
        "formal/m.spock",
        b"model MyModel {\n  init = State::safe_init;\n}\n",
        &set,
    )
    .expect("spock extracts");
    assert!(
        spock
            .refs
            .iter()
            .any(|r| r.target_name == "safe_init" && r.edge_kind == EdgeKind::Calls),
        "missing spock ts_query edge: {:?}",
        spock.refs
    );

    let tla = extract_file_with_queries(
        "formal/m.tla",
        b"---- MODULE M ----\nSafe == TRUE\nTHEOREM Inv == Safe\n====\n",
        &set,
    )
    .expect("tla extracts");
    assert!(
        tla.refs
            .iter()
            .any(|r| r.target_name == "Safe" && r.edge_kind == EdgeKind::Calls),
        "missing tla ts_query edge: {:?}",
        tla.refs
    );

    let lean = extract_file_with_queries(
        "proofs/m.lean",
        b"theorem t : True := by\n  trivial\n",
        &set,
    )
    .expect("lean extracts");
    assert!(
        lean.refs
            .iter()
            .any(|r| r.target_name == "trivial" && r.edge_kind == EdgeKind::Calls),
        "missing lean ts_query edge: {:?}",
        lean.refs
    );
}
