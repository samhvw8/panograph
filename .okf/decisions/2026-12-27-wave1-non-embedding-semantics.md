---
type: Decision
title: v0.2 Wave 1 Non-Embedding Semantic Upgrades (W1.1–W1.5)
description: Locks native pre-saturation 2-stage BM25F + Ronin splitting, CSR v2 / DB v3 packed edge provenance, anchor-only PPR + MaxIDF RRF + wordlist-free abstention + Sainte-Laguë bounded packing, Pass 1–5 hardening, and lazy seeded Leiden/Lengauer-Tarjan/Tarjan topology audits.
tags: [decision, wave1, bm25f, ppr, csr-v2, leiden, dominators, bridges, abstention]
keywords: [BM25F, Ronin, PPR, MaxIDF, RRF, Sainte-Lague, EdgeFlags, ProvenanceTier, CallKind, Leiden, MoJoFM, ARI, Lengauer-Tarjan, Tarjan, fts5vocab, file_bm25_stats]
covers: ["crates/pano-core/**", "crates/pano-storage/**", "crates/pano-extract/**", "crates/pano-resolve/**", "crates/pano-query/**", "crates/pano-mcp/**", "bins/pano/**"]
status: stable
generated: { by: process:panograph-v0.2-wave1, at: "2026-12-27T23:52:00+07:00" }
---

# Context

Panograph `v0.1.0` delivered sub-7 ms synchronous CLI reads and zero idle RAM, but left five high-leverage non-embedding semantic gaps identified in our retrieval and graph-audit research: (1) post-saturation SQLite FTS ranking lacked field-normalized pre-saturation BM25F and glued-identifier splitting, (2) CSR edges lacked packed structural provenance, call kind, validator flags, and confidence, (3) bare multi-word absent-capability queries dumped ~5,400 tokens of false-positive `SRC:` bodies (`1/14` abstained) while tight `--max-chars` budgets dropped multi-file declarations (`3/5`), (4) malformed `.scm` captures or Python lambdas and unfreed pre-resolve AST copies inflated noise and peak RSS (`3.31 GiB` on `gortex`), and (5) architectural topology audits (`communities`, `chokepoints`, `bridges`) were absent.

# Decision

Implement Wave 1 (`W1.1–W1.5`) purely in zero-`tokio`, zero-new-dependency Rust while preserving strictly **3 MCP tools** (`pano_query`, `pano_impact`, `pano_audit`), `daemon.mode = "off"`, lossless unbounded defaults, and `< +1 MiB` binary growth.

## 1. CSR v2 & SQLite Schema v3 (`W1.2` / `K2`)

- **Zero-byte-overhead CSR v2 packing (`cg_format_ver = 2`):**
  - `kind_flags: u16` packs 4-bit `EdgeKind` (`0..=11`) + 12-bit `EdgeFlags`: bits `0..=4` (`OBSERVED`, `SYNTHESIZED`, `DYNAMIC`, `GUARDED`, `CROSS_TIER`), bits `5..=6` 2-bit `ProvenanceTier` (`Extracted=0`, `Inferred=1`, `Ambiguous=2`, strictly orthogonal to `OBSERVED`), bits `7..=9` 3-bit `CallKind` (`0..=7`), bit `10` `VALIDATED_MUST`, bit `11` `VALIDATED_MAY`.
  - `callsite_line: u32` packs 24-bit line (`<= 16.7M`) + 8-bit `confidence` (`0..=100`).
  - `CgSnapshot` reads both `format_ver == 1` (backward-compatible zero-write RO on `0444`/`0555` v0.1.0 repos) and `format_ver == 2` while always writing `format_ver == 2`.
- **SQLite Schema v3 (`db_schema_ver = 3`, Class 2 additive):** adds `edges.confidence`, `file_bm25_stats`, and `file_content_vocab USING fts5vocab(file_content_fts, row)`. Single source of truth `apply_v2_to_v3_upgrade` is shared by `open_db_rw` and `V2ToV3EdgeProvenanceAndBm25Step`; writable `sync_project` auto-reindexes `v0.1.0` directories cleanly.
- **Query & Impact surfaces:** weakest-hop `min(edge.confidence)` on `FLOW:` (`[conf: NN%, <tier>]`), explicit `returned`/`total`/`truncated` (`[truncated: R/T]`) on bounded `blast`/`pano_impact`/`pano_query` while keeping unbounded default `blast` (`limit = 0`) lossless, and `Measured ([OBS])` vs `Inferred (static CSR)` TIA test provenance labels.

## 2. Native Pre-Saturation 2-Stage `BM25F` + `Ronin` (`W1.1` / `K1`)

- Implemented in `crates/pano-query/src/bm25f.rs` with punctuation-safe lexing, `RemoveLong(64)`, separate exact (`path_exact`, `symbol_exact`) vs split (`camelCase`/`snake_case`/repo-unigram greedy `Ronin`) fields (**never** Tsallis `q-log` on sub-token fields), PR/issue boilerplate stripping, deterministic `StackTrace`/`ProgramEntity`/`NaturalLanguage` query-class weights (`k1=1.2`, base `{path: 3.0/b=0.40, symbol: 2.5/b=0.50, sigdoc: 1.5/b=0.60, content: 1.0/b=0.75}`), `file_kind` multipliers (`code=1.00, test=0.85, other=0.60, config=0.35, doc=0.30, generated=0.15`), and sorted term/`(file_id, node_id)` `f64` sums (`0` ULP drift across `1,000` shuffled runs).
- **Doc-comment stemming A/B (`PANO_DOC_STEM=0|1`):** tied on `gortex` (`0.9920`), `munch` (`133/143` pre-calibration), and stack-trace (`3/3`), so doc stemming remains off (`0`) by default.

## 3. Anchor-Only `PPR`, `MaxIDF` RRF, Abstention Gate & `Sainte-Laguë` Packing (`W1.3` / `K3`)

- `crates/pano-query/src/ppr.rs`: `20`-iteration deterministic anchor-only PPR strictly over CSR structural edges (`Imports=1.0`, `References/TypeOf/Extends/Implements=0.8`, `Calls=0.5*(conf/100)`, `Config=0.3`; zero co-occurrence/git-history edges), `dangling=P`, `1/sqrt(in_deg)` + barrel (`0.35x`) + boilerplate verb (`0.5x`) + trivial Java/Kotlin accessor (`0.4x`) damping, `1`-hop fast path, `alpha = 0.70` (tied across `{0.60, 0.70, 0.85}` sweep).
- **Wordlist-free corpus-coverage abstention gate:** on bare non-selector queries where no compound code identifier/path/route matched, abstains cleanly when `matched_words == 0` (with empty `literal_hits`) OR unquoted multi-word NL queries (`>= 5` words) have `>= 4` absent words and `<= 35%` corpus coverage (using path-segment token equality). Lifts negative abstention from **`1/14 -> 13/14` (`92.9%`)** with **`0/260` false abstentions** on all 130 positive benchmark cases.
- **AST overlap dedup + bounded `Sainte-Laguë` (`1, 3, 5, ...`):** activates `DECL:` declaration-first packing (clamped `<= 160` chars/line) and per-file soft cap (`2`) **only** when `max_chars < DEFAULT_MAX_CHARS` truncates, leaving default `22,000`-char output lossless while lifting `--max-chars 2400` declaration recall from `3/5 -> 5/5`.

## 4. Pass 1–5 Hardening & Peak RSS Reduction (`W1.4` / `K4`)

- Per-match `.scm` bounds/UTF-8/`is_error` isolation (`ts_query.rs`, `injection.rs`) and malformed Python `lambda` isolation (`python.rs`) emit at most `1` deduplicated soft warning per `(file, rule_id)` while retaining `100%` of valid sibling symbols.
- Single-pass dominating-predicate `validated_must` / `validated_may` summaries (`cst_facts.rs`) propagate `NODE_FLAG_VALIDATED_MUST`/`MAY` and `EdgeFlags::VALIDATED_MUST`/`MAY`; C/C++ walks both `#ifdef`/`#if`/`#elif` and `#else` branches (`EdgeFlags::GUARDED`, `ProvenanceTier::Inferred`, `confidence=70`) and sets `NODE_FLAG_MACRO_HEAVY` (`rg` fallback `NOTE:`).
- High-water `256 KiB` buffer shrink (`buffers.rs`) plus freeing duplicate `indexed_files[i].extracted.{nodes,refs,file_facts}` before `resolve_workspace_with_allocator` cuts `gortex` full-index peak RSS by **`-369.4 MiB` (`-11.4%`: `3,305,776 -> 2,927,488 KiB`)**.

## 5. Lazy Off-Hot-Path Topology Audits (`W1.5` / `K5`)

- `crates/pano-query/src/topology.rs`: zero-dep seeded 3-phase CSR **Leiden** (`SplitMix64(0x5041_4E4F_4C45_4944)`, `eps=1e-10`, isolate filter, barrel exclusion, well-connected refinement, recursive split `>25% && >=10` nodes; never Louvain), iterative **Lengauer-Tarjan dominators** (unreachable islands pruned first), and iterative **`O(V+E)` Tarjan AP/bridges** (strict `low[u] = min(low[u], disc[v])`).
- Exposed via existing `pano_audit` (`action ∈ {communities, chokepoints, bridges}`, optional `gamma`) keeping **strictly 3 MCP tools**, and `pano check --communities|--chokepoints|--bridges [--gamma]`.
- **18-repo `gamma` sweep (`stage2-bench` + `stage3-holdout`):** `gamma = 0.25` achieved **`60.93%` overall `MoJoFM`** (`>= 60%` target; `stage2 = 70.71%`, `stage3 = 53.11%`, `ARI = 0.1596`, `splits = 23`), beating `0.50` (`58.37%`, `ARI = 0.1532`) and `1.00` (`51.83%`, `ARI = 0.1127`), so `DEFAULT_LEIDEN_GAMMA = 0.25` is locked.

# Verified K1–K5 & Systems Results (`v0.1.0@a3ebd4c` -> Wave 1)

| Gate / Oracle | `v0.1.0` Before | Wave 1 After | Status |
|---|---|---|---|
| `K1` `gortex` NDCG@10 / `1,000`-run ULP drift | `0.9920` / unverified | `0.9920` (`MRR=1.0`, `recall=1.0`) / `0` ULP | PASS |
| `K2` CSR size delta (`18` repos) / `v0.1 -> v0.2` upgrade | `68,828,288 B` / N/A | `68,828,288 B` (`0.00%`) / `express` `375 ms` (`v3/v2`) | PASS |
| `K3` Negative abstention / Bounded `2400` decl recall | `1/14` (`7.1%`) / `3/5` | `13/14` (`92.9%`, `0/260` FP) / `5/5` in `DECL:` | PASS |
| `K4` `gortex` peak RSS / `220`-seed diff proptest | `3,305,776 KiB` / `0` diffs | `2,927,488 KiB` (`-369.4 MiB`, `-11.4%`) / `0` diffs | PASS |
| `K5` Leiden `gamma=0.25` `MoJoFM` / MCP tools count | N/A / `3` | `60.93%` overall (`70.71%` stage2) / strictly `3` | PASS |
| 130-case shields (`705F WINS`, `same`/`op` tokens, `33` legacy DBs) | `0/130`, `656K`/`592K`, `33/33` | `0/130`, `633K` (`-3.5%`)/`572K` (`-3.3%`), `33/33` | PASS |
| Binary size / Cold boot (`--version`) | `95,308,768 B` / `<7 ms` | `95,712,800 B` (`+394.5 KiB`) / `6.12 ms` | PASS |

# Consequences

- Existing `v0.1.0` writable indexes auto-upgrade on first `pano sync` / `pano index` (and offline via `pano migrate`), while `0444`/`0555` read-only `v0.1.0` snapshots remain readable with zero writes.
- All Wave 1 ranking and topology checks run synchronously in-process with `0` idle RAM (`daemon.mode = "off"`) and `10/10` zero-`tokio` sync crates.
