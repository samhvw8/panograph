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
