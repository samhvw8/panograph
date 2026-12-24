---
type: Architecture
title: Framework Packs and Dynamic Dispatch
description: 34 built-in framework packs, 7 rule primitives including ts_query, repo-local packs, and 7 synthesizers for calls that no single call site spells out.
tags: [architecture, frameworks, contracts, ts-query, synthesizers]
keywords: [framework pack, frameworks toml, ts_query, tree-sitter query, scm, route, contract, custom framework, synthesizer, dynamic dispatch, event emitter, zustand, pinia, mixin]
covers: ["crates/pano-contracts/src/**", "crates/pano-extract/src/ts_query.rs", "crates/pano-resolve/src/synthesizers/**"]
status: stable
generated: { by: process:panograph-v3.5, at: "2026-12-25T00:52:00+07:00" }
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

`ts_query` rules run on the live syntax tree in the single extraction pass. `emit` says what a match becomes, for example `route`, `scope` (a route prefix), or `edge`. In an `edge` rule, **only** the labels `call` and `render` give a `Calls` edge. Other labels give a `References` edge.

File-system routers accept an exported verb **only** in upper case. `const head = await bucket.head(key)` is a local variable, not a `HEAD` route.

# Built-in Packs (34)

`angular`, `aspnet`, `astro`, `axum`, `codeigniter`, `django`, `drupal`, `elysia`, `env-config`, `expo`, `express`, `fastapi`, `flask`, `gin`, `go-http`, `goframe`, `grpc-async`, `http-clients`, `laravel`, `nestjs`, `nextjs`, `nuxt`, `play`, `rails`, `razor`, `react`, `react-router`, `spring`, `sql-migrations`, `sveltekit`, `tanstack-router`, `tauri`, `vapor`, `vue-router`.

The list in code is `builtin_pack_tomls()` in `crates/pano-contracts/src/toml_pack.rs`.

# Repo-Local Packs

Put a pack in `.panograph/frameworks/<name>.toml` with `schema_version = 1`. `TsQuerySet::for_project` compiles its queries together with the built-in ones.

- `pano index`, `pano sync`, and the worktree overlay all run repo-local rules. An overlay uses the packs of its own worktree.
- An invalid query stops the index with an error. It is never skipped silently.
- **Known gap:** `pano sync` does not extract unchanged files again after a pack file changes. Run `pano index` after you edit a pack.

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
