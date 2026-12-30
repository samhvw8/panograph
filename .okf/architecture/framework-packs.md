---
type: Architecture
title: Framework Packs and Dynamic Dispatch
description: 37 built-in framework packs, 7 rule primitives including ts_query Overlay Engine v2 (flow/guard/orm/env/inject + native set_included_ranges), repo-local packs, and 7 synthesizers for calls that no single call site spells out.
tags: [architecture, frameworks, contracts, ts-query, synthesizers, injections]
keywords: [framework pack, frameworks toml, ts_query, tree-sitter query, scm, route, contract, custom framework, synthesizer, dynamic dispatch, event emitter, zustand, pinia, mixin, jsx, fetch options, method drift, router prefix, unresolved_prefix, dynamic mount, include_router, as_view, class-based view, overlay engine, flow, guard, orm, env-overlays, injections, set_included_ranges, tla, spock, lean]
covers: ["crates/pano-contracts/src/**", "crates/pano-extract/src/ts_query.rs", "crates/pano-extract/src/injection.rs", "crates/pano-extract/src/cst_facts.rs", "crates/pano-extract/src/scope_tree.rs", "crates/pano-extract/src/wrapper_flow.rs", "crates/pano-extract/src/formal_specs.rs", "crates/pano-resolve/src/synthesizers/**"]
status: stable
generated: { by: process:panograph-formal-grammars, at: "2026-12-30T15:30:00+07:00" }
---

# Overview

A framework pack is one TOML file with rules that turn source code into contracts (HTTP routes, topics, tables) and edges. A new framework needs a pack, not Rust code. The crates that run the rules are listed in [Architecture Overview](overview.md).

# Rule Primitives

| # | Primitive | Finds |
|---|---|---|
| 1 | `attribute_route` | Routes declared with an attribute or decorator |
| 2 | `builder_call_route` | Routes declared with a call, and HTTP client calls |
| 3 | `filesystem_convention_router` | Routes that follow from the file path |
| 4 | `di_binding` | Dependency-injection providers and consumers |
| 5 | `orm_and_sql_table` | SQL tables, migrations, and ORM models |
| 6 | `async_topic_and_rpc` | Topics, queues, RPC, GraphQL, and WebSocket events |
| 7 | `ts_query` | Anything a tree-sitter query (`.scm`) can match |

`ts_query` rules run on the live Tree-sitter 0.25 syntax tree in the single extraction pass (`crates/pano-extract/src/ts_query.rs`), alongside CST fact extraction (`cst_facts.rs`), exact byte-range lexical `ScopeTree` (`scope_tree.rs`, `ImportBinding.scope_span`), and unified intra-file `WrapperFlowSummary` (`wrapper_flow.rs`). This covers all `34` registered code languages — including `tla`/`tlaplus`, `spock`, and `lean`/`lean4` via `extract_formal_spec_inner` in `crates/pano-extract/src/lib.rs` — and `is_supported_inject_language` (`crates/pano-contracts/src/toml_pack.rs`) accepts those formal-spec aliases for `inject_language`. Supported `emit` kinds: `route`, `scope`, `client`, `mount`, `topic`, `edge`, `di`, `table`, plus Overlay Engine v2 kinds `flow` (`@flow.from`, `@flow.to`, `@flow.sink`, `@flow.method`, `@flow.prefix`), `guard` (`@guard.middleware`, `@guard.target`), `orm` / `schema` (`@schema.table`, `@schema.model`, `@schema.column`, `@schema.relation`, `@schema.op`), `env` (`@env.key`, strictly key-only via `EnvKeyOnly::strict_key`), and `inject` (`@inject.content`, optional `@inject.language` or `inject_language`). In `edge`, `flow`, and `guard` rules, the labels `call`, `render`, `flow`, and `guard` emit `Calls` edges (and `append_synthesized_refs` matches named `from` symbols even for top-level registrations such as `guardWith(requireAuth, handleOrder)`). Other labels emit `References` edges.

**Native host-to-guest range injection (`crates/pano-extract/src/injection.rs`):** `emit = "inject"` matches invoke `Parser::set_included_ranges` (`tree::parse_included_ranges_no_observe`, recursion depth `<= 2`) over exact UTF-8 byte/point ranges (splitting template strings at `string_fragment` nodes to skip `${...}` interpolations), preserving exact original host file line and column numbers with zero false positives in host or guest comments. Supports GraphQL (`tree-sitter-graphql 0.3.0`, emitting canonical `graphql::<Query|Mutation|Subscription>::<field>` keys with zero duplicate orphans and also powering standalone `.graphql`/`.gql` CST extraction), HTML (`tree-sitter-html 0.23.2`, including custom HTML guest `.scm` rules and `<script>` -> JS/TS), YAML (`tree-sitter-yaml 0.7.2`), any other grammar supported by `pano-grammars`, and comment-aware range-sliced SQL (`tree-sitter-sequel 0.3.13` was intentionally skipped because its `45.8 MB` C parser table would bloat the static binary; `tree-sitter-dockerfile-updated` was skipped for legacy `tree-sitter >= 0.21` coupling).

**SQL tables** come from `.sql` files, `emit = "inject"` SQL templates/calls, one-line CST string literals, and triple-quoted or backtick CST string literals that start with a statement (never inside comments). A name that a `WITH` clause defines is **not** a table in that statement. `FOR UPDATE`, `ON DUPLICATE KEY UPDATE`, `EXTRACT(x FROM y)`, `IS DISTINCT FROM` and `FROM fn(...)` name no table.

A Python signature references the functions it names, such as `Depends(get_conn)` or `key=normalize`, so `blast get_conn` lists the endpoints. Express middleware between the path and the handler gets **no** route edge. `blast` shows it as an import of the route file.

File-system routers accept an exported verb **only** in upper case (`const head = await bucket.head(key)` is a local variable, not a `HEAD` route); when a page file such as Next.js `app/page.tsx` has no exported HTTP verbs, it binds to `file.default_export` (and `resolve_contract_node` skips `Import`/`Export` nodes when falling back by line).

# How Clients, Routes and Handlers Are Matched

A value that the source does not state for certain is stored as unknown. It is never guessed. Concrete HTTP client path segments (such as `fetch('/things/1')`, `fetch('/api/f/a/b')`, or FastAPI `TestClient` `client.get('/v1/orders/1')`) match the highest-specificity parameterized producer template (`/things/{param}` for single-segment `[id]`/`<int:id>`/`:id`/`{id}`, `/api/f/{*param}` for required catch-alls `[...slug]`/`<path:...>`/`{id:path}`/`/*filepath`, and `/api/f/{**param}` for optional catch-alls `[[...slug]]`, requiring at least one literal segment match) strictly when no exact static producer serves the concrete path (so `/u/me` always wins over `/u/{id}`, and single-segment `{param}` beats catch-all `{*param}`).

## JSX tags

`<Header title="Orders" />` gives a render edge to `Header`, also when all props are strings. The text `Header title="Orders"` is **not** an assignment to a constant named `Header`.

## Method of a `fetch` call

`fetch(url, opts)` takes the method from the local variable `opts` when its value is certain.

| Source | Contract |
|---|---|
| `const opts = { method: 'PUT' }; fetch('/api/orders', opts)` | `http::PUT::/api/orders`. Against a `POST` route it is a `Drift`. |
| `opts` is a parameter, is assigned again, or its `method` changes later | The method is `ANY`. |

An `ANY` client matches a route of any verb. The edge metadata then says `http::ANY->POST::/api/orders`, and the flow hop shows `ANY->POST`, because the client never stated `POST`.

A drifted pair has no edge in the graph. Flow output still shows the hop and marks it `(drift)`, to **each** handler of the path.

## Router prefixes and client URL constants

The prefix of a router mount (FastAPI including `@app.api_route`/`app.add_api_route`/`add_route` with positional or keyword `path=`/`endpoint=` and `methods=[...]`, Flask including `@app.route`/`add_url_rule` with `methods=[...]`, Express, Django) or HTTP client base URL (`axios.create({ baseURL: API_BASE })`, same-file aliases `const B = API_BASE`, chained `axios.create({ baseURL }).get(...)`, `axios.defaults.baseURL = ...`, direct `axios({ url, method })`, and Python `requests`/`httpx`/`TestClient`/client objects `requests.request('GET', url)`, `requests.Session()`, `Session().request(...)`, `self.session`, `httpx.Client(base_url=...)` including trailing-slash `base_url` with relative paths, `async with httpx.AsyncClient() as c:`, `aiohttp.ClientSession('http://h/api/')` positional or keyword `base_url`) can be a string, a constant of the same file, or an imported constant: `app.include_router(router, prefix=API_PREFIX)`. Cross-file HTTP wrapper `RouterMount` entries carry `default_method` (propagated via `MountGraph.own_method`) so fixed-verb JS/TS wrappers (`send(url, body)` / `send({ url, body })` / `axios.post(url, body)`) and multi-parameter Python wrappers (`def call(method, path): return requests.request(method, 'http://h' + path)`, suppressing the full inner call line span) preserve exact HTTP verbs across files and `pano sync`. Express route extraction tracks AST router declarations (`express()`, `express.Router()`, `Router()`, `.use(...)`, and `: Router` annotations) rather than relying on variable names, while excluding HTTP client libraries and `axios.create` instances; built-in Express and Next.js empty-receiver (`""`) client rules match strictly `fetch` (and Python client rules match strictly identifier/attribute HTTP client receivers via `is_client_library`/`is_client_name`/`http_client_vars`) so non-HTTP chained `.get()`/`.delete()` calls (`Map.get`, `getStore().delete`, `{}.get('/k')`) never emit bogus HTTP contracts. Client calls (`fetch(\`${BASE}/items/${id}\`)`, Python `f"{BASE}/items/{id}"`, `fetch(USERS)`, local `const`/`let`/reassigned `u`, `u += '?k=v'` query appends and static path appends, ternary expressions `cond ? a : b`, same-file URL helper calls `const url = (id) => \`/api/...\``, `fetch(new URL(...))`, `fetch(new Request(...))`, thin JS/TS HTTP wrapper functions including destructured object params `({ url, method })`, `o.url` / `o.method`, `axios({ url, method })`, namespace imports `import * as client`, CJS `require`/`module.exports = { req(p) {...} }`/`exports.req`, anonymous `export default`, class fields `http = new Client()`, arrow fields `req = (p) => fetch(p)`, private `#req`, `super.req(...)`, 2-pass wrapper-calling-wrapper chains, 2nd-arg path `req('POST', '/api/items')`, object arg `req({ url: '/api/items' })`, cross-file subclasses (`class Api extends Base`), exported singletons (`export const api = new Api(); api.req('/api/items')`), injected constructor/field clients (`constructor(private http: Client)` + `this.http.req(...)`), object-literal wrappers (`const c = { get: (p) => fetch(p) }`), and Python wrapper functions/methods (`def req(p): return requests.get(f'{BASE}{p}')`, `self.req(...)`, `api.req(...)`) including origin-only `??`/`||` fallbacks and env-prefixed bases, suppressing both the inner wrapper call line and URL argument line so no orphan `/{param}` leaks) resolve static same-file and cross-file base expressions (`url_defs`: composed templates, `+` concatenations, object members `URLS.base`, `||`/`??` fallbacks including origin-only `http(s)://host` normalized to `/`, default exports, and `export *` / `from mod import *` wildcard re-exports) and respect lexical parameter shadowing; unresolvable or mutable client prefixes (`export let`, function parameters, unknown `baseURL`, `process.env.X`) emit `/{unresolved_prefix}/...` so they never falsely link to bare unprefixed routes, classify both consumer and matching served producer as `Matched` in `check --contracts` when their suffix matches a served route at max segment depth, and surface across `blast`, `simulate --sim remove`, and `simulate --sim change_route` via parameterized template suffix matching.

- `FileFacts.string_constants` holds **only** top-level constants whose value is a URL path or credential-free `http(s)://` base URL. Other strings, such as secrets, never reach the facts.
- A prefix that cannot be resolved (`get_prefix()`, `os.environ["P"]`) is unknown. Its text never becomes part of a path. FastAPI and Flask routes then keep a marker: `GET /{unresolved_prefix}/orders`. Without it, `/orders` would state a path that the server does not serve. Other frameworks have no marker, because an expression in front of an Express router can also be a middleware.
- **Incremental sync (`route_keys.rs`):** every file participating in router mounts, client base URLs (`axios.create({ baseURL })`, `axios.defaults.baseURL`), wildcard re-export barrels (`export * from` and Python `from mod import *` including non-`__init__.py` modules), or imported prefix constants records a digest row in `project_metadata`. `pano sync` and linked-worktree overlays read the unchanged mount/constant/barrel context files, re-evaluate cross-file route contracts, replace stale synthesized `NodeKind::Route` nodes, preserve `edge_meta.registered_at` across client delete-and-restore cycles (`intern_edge_meta` restores nulled `registered_at`), and re-resolve affected unchanged files (`impact::affected_files` with transitive barrel importers). Binary `+` URL chains resolve both same-file composed constants (`const V1 = ROOT + '/v1'; fetch(V1 + '/items/' + id)`) and shadowed parameters (`fetch(base + '/items/' + id)` -> `/{unresolved_prefix}/items/{param}`), while `function` HTTP wrappers suppress their inner `fetch` from `builder_call_route`. Editing a handler, a mount file, a barrel file, an imported prefix constant, or a client yields the same contracts and links as a fresh `pano index`.

## Handlers in another file

A route finds its handler through the import, also under an alias. The general rules for a call are in [Architecture Overview](overview.md). A plain name **without** an import does not reach another file in JS/TS or Python.

## Django class-based views

`path("invoices/", InvoiceView.as_view())` resolves to the class `InvoiceView`. A client that states its verb also gets an edge to the method for that verb, for example `InvoiceView::get`. The class has dispatch edges to each verb method that it defines. An inherited method has no edge.

# Built-in Packs (37)

`angular`, `aspnet`, `astro`, `axum`, `codeigniter`, `django`, `drupal`, `elysia`, `env-config`, `env-overlays`, `expo`, `express`, `fastapi`, `flask`, `gin`, `go-http`, `goframe`, `grpc-async`, `http-clients`, `injections`, `laravel`, `nestjs`, `nextjs`, `nuxt`, `orm-overlays`, `play`, `rails`, `razor`, `react`, `react-router`, `spring`, `sql-migrations`, `sveltekit`, `tanstack-router`, `tauri`, `vapor`, `vue-router`.

The list in code is `builtin_pack_tomls()` in `crates/pano-contracts/src/toml_pack.rs`. `env-overlays`, `orm-overlays`, and `injections` ship with `detect_deps = []` (always active) and execute purely via declarative Tree-sitter `.scm` queries.

# Repo-Local Packs

Put a pack in `.panograph/frameworks/<name>.toml` with `schema_version = 1`. `TsQuerySet::for_project` compiles its queries together with the built-in ones.

- `pano index`, `pano sync`, and the worktree overlay all run repo-local rules. An overlay uses the packs of its own worktree. Repo-local `builder_call_route` `role = "consumer"` rules are never suppressed by built-in `http-clients` deduplication.
- An invalid pack (syntax error, missing `schema_version = 1`, unknown top-level or rule key, unsupported `inject_language`, or invalid `.scm` query/capture) stops `pano index` and `pano sync` fail-closed with exit `1` rather than silently corrupting the index by dropping custom contracts. Read/query commands (`find`, `blast`, `simulate`, `check`) and MCP `pano_audit(action="health")` serve the last valid snapshot with `freshness.mode = "not_synced"` and explicit `WARN:` diagnostics. Unknown-capture diagnostics list every valid required and optional capture for the rule's `emit` kind (e.g. `@guard.middleware, @guard.target`).
- `META_WORKSPACE_CONFIG` fingerprints `.panograph/frameworks/*.toml` bytes alongside package manifests and `tsconfig.json`/`jsconfig.json` aliases, so editing or adding a pack file triggers a full re-index on `pano sync` (and full worktree re-extraction in linked worktrees).

# Dynamic-Dispatch Synthesizers (7)

Each synthesizer joins a definition, a binding, and a call that share a key. It emits `Calls` edges with the flags `SYNTHESIZED | DYNAMIC`.

| Synthesizer | Covers |
|---|---|
| `event_emitter` | `emitter.on("saved", fn)` and `emitter.emit("saved")` in JS/TS, Python, and Go |
| `go_func_field` | Go struct fields of function type |
| `cpp_templates` | C++ calls on a template parameter |
| `parameter_flow` | A method call on an untyped parameter when every call site passes a known class |
| `swift_objc_bridge` | Swift `@objc` members and Objective-C methods, in both directions |
| `object_literal_stores` | Actions of a Zustand, Pinia, or Vuex store |
| `cjs_mixins` | CommonJS mixins and `Object.assign(Foo.prototype, methods)` |
