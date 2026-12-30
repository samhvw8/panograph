use pano_contracts::{
    ContractEngine, DependencySet, EnvAccessRole, LiteralKind, SchemaFactKind,
};
use pano_core::{ContractKind, EdgeKind, FileId, NodeKind};
use pano_extract::{
    ExtractError, ExtractedFile, extract_batch_parallel, extract_file, extract_file_with_language,
    supported_doc_format_count, supported_language_count,
};
use pano_grammars::{ALL_DOC_FORMATS, ALL_LANGUAGES, DocFormat, LanguageId};

struct LanguageFixture {
    lang: LanguageId,
    rel_path: &'static str,
    source: &'static str,
    expected_symbol: &'static str,
    expected_kind: NodeKind,
}

fn all_31_language_fixtures() -> Vec<LanguageFixture> {
    vec![
        LanguageFixture {
            lang: LanguageId::TypeScript,
            rel_path: "src/math.ts",
            source: "export function computeTotal(a: number, b: number): number { return a + b; }\n",
            expected_symbol: "computeTotal",
            expected_kind: NodeKind::Function,
        },
        LanguageFixture {
            lang: LanguageId::Tsx,
            rel_path: "src/Greeting.tsx",
            source: "export function Greeting({ name }: { name: string }) { return <div>{name}</div>; }\n",
            expected_symbol: "Greeting",
            expected_kind: NodeKind::Function,
        },
        LanguageFixture {
            lang: LanguageId::JavaScript,
            rel_path: "src/helpers.js",
            source: "export function formatName(first, last) { return `${first} ${last}`; }\n",
            expected_symbol: "formatName",
            expected_kind: NodeKind::Function,
        },
        LanguageFixture {
            lang: LanguageId::Jsx,
            rel_path: "src/Badge.jsx",
            source: "export function Badge({ label }) { return <span>{label}</span>; }\n",
            expected_symbol: "Badge",
            expected_kind: NodeKind::Function,
        },
        LanguageFixture {
            lang: LanguageId::Java,
            rel_path: "src/Calculator.java",
            source: "public class Calculator { public int sum(int a, int b) { return a + b; } }\n",
            expected_symbol: "Calculator",
            expected_kind: NodeKind::Class,
        },
        LanguageFixture {
            lang: LanguageId::Python,
            rel_path: "src/billing.py",
            source: "def calculate_tax(amount: float) -> float:\n    return amount * 0.1\n",
            expected_symbol: "calculate_tax",
            expected_kind: NodeKind::Function,
        },
        LanguageFixture {
            lang: LanguageId::Go,
            rel_path: "pkg/math/add.go",
            source: "package math\nfunc AddNumbers(a int, b int) int { return a + b }\n",
            expected_symbol: "AddNumbers",
            expected_kind: NodeKind::Function,
        },
        LanguageFixture {
            lang: LanguageId::C,
            rel_path: "src/checksum.c",
            source: "int compute_crc(int x, int y) { return x ^ y; }\n",
            expected_symbol: "compute_crc",
            expected_kind: NodeKind::Function,
        },
        LanguageFixture {
            lang: LanguageId::Cpp,
            rel_path: "src/engine.cpp",
            source: "class Engine { public: int start(int rpm) { return rpm; } };\n",
            expected_symbol: "Engine",
            expected_kind: NodeKind::Class,
        },
        LanguageFixture {
            lang: LanguageId::Rust,
            rel_path: "src/lib.rs",
            source: "pub struct Ledger { pub balance: i64 }\npub fn credit(a: i64, b: i64) -> i64 { a + b }\n",
            expected_symbol: "credit",
            expected_kind: NodeKind::Function,
        },
        LanguageFixture {
            lang: LanguageId::CSharp,
            rel_path: "src/OrderService.cs",
            source: "namespace Shop { public class OrderService { public int Count() => 1; } }\n",
            expected_symbol: "OrderService",
            expected_kind: NodeKind::Class,
        },
        LanguageFixture {
            lang: LanguageId::Ruby,
            rel_path: "app/models/invoice.rb",
            source: "class Invoice\n  def total(a, b)\n    a + b\n  end\nend\n",
            expected_symbol: "Invoice",
            expected_kind: NodeKind::Class,
        },
        LanguageFixture {
            lang: LanguageId::Php,
            rel_path: "src/Mailer.php",
            source: "<?php\nclass Mailer { public function send(string $to): bool { return true; } }\n",
            expected_symbol: "Mailer",
            expected_kind: NodeKind::Class,
        },
        LanguageFixture {
            lang: LanguageId::Swift,
            rel_path: "Sources/Session.swift",
            source: "struct Session { func refresh(token: String) -> String { return token } }\n",
            expected_symbol: "Session",
            expected_kind: NodeKind::Struct,
        },
        LanguageFixture {
            lang: LanguageId::Kotlin,
            rel_path: "src/Account.kt",
            source: "class Account { fun deposit(amount: Int): Int = amount }\n",
            expected_symbol: "Account",
            expected_kind: NodeKind::Class,
        },
        LanguageFixture {
            lang: LanguageId::R,
            rel_path: "scripts/stats.r",
            source: "mean_score <- function(xs) { sum(xs) / length(xs) }\n",
            expected_symbol: "mean_score",
            expected_kind: NodeKind::Function,
        },
        LanguageFixture {
            lang: LanguageId::Lua,
            rel_path: "lua/router.lua",
            source: "local function dispatch(req) return req end\nreturn dispatch\n",
            expected_symbol: "dispatch",
            expected_kind: NodeKind::Function,
        },
        LanguageFixture {
            lang: LanguageId::Luau,
            rel_path: "luau/vec.luau",
            source: "local function dot(a: number, b: number): number return a * b end\nreturn dot\n",
            expected_symbol: "dot",
            expected_kind: NodeKind::Function,
        },
        LanguageFixture {
            lang: LanguageId::Scala,
            rel_path: "src/Metrics.scala",
            source: "object Metrics { def record(value: Int): Int = value }\n",
            expected_symbol: "Metrics",
            expected_kind: NodeKind::Module,
        },
        LanguageFixture {
            lang: LanguageId::Dart,
            rel_path: "lib/cache.dart",
            source: "class CacheStore { int lookup(String key) => 0; }\n",
            expected_symbol: "CacheStore",
            expected_kind: NodeKind::Class,
        },
        LanguageFixture {
            lang: LanguageId::Nix,
            rel_path: "nix/package.nix",
            source: "let buildPkg = name: { inherit name; }; in { inherit buildPkg; }\n",
            expected_symbol: "buildPkg",
            expected_kind: NodeKind::Function,
        },
        LanguageFixture {
            lang: LanguageId::VbNet,
            rel_path: "src/Pricing.vb",
            source: "Public Class Pricing\n    Public Function Discount(ByVal price As Integer) As Integer\n        Return price - 1\n    End Function\nEnd Class\n",
            expected_symbol: "Pricing",
            expected_kind: NodeKind::Class,
        },
        LanguageFixture {
            lang: LanguageId::Terraform,
            rel_path: "infra/network.tf",
            source: "resource \"aws_vpc\" \"primary\" {\n  cidr_block = \"10.0.0.0/16\"\n}\n",
            expected_symbol: "aws_vpc.primary",
            expected_kind: NodeKind::Class,
        },
        LanguageFixture {
            lang: LanguageId::ArkTs,
            rel_path: "entry/pages/Home.ets",
            source: "@Component\nstruct HomePage {\n  build() {\n    Text('hi')\n  }\n}\n",
            expected_symbol: "HomePage",
            expected_kind: NodeKind::Struct,
        },
        LanguageFixture {
            lang: LanguageId::Solidity,
            rel_path: "contracts/Vault.sol",
            source: "pragma solidity ^0.8.0;\ncontract Vault { function balance() public pure returns (uint256) { return 42; } }\n",
            expected_symbol: "Vault",
            expected_kind: NodeKind::Class,
        },
        LanguageFixture {
            lang: LanguageId::Erlang,
            rel_path: "src/worker.erl",
            source: "-module(worker).\n-export([start_link/1]).\nstart_link(Args) -> {ok, Args}.\n",
            expected_symbol: "start_link",
            expected_kind: NodeKind::Function,
        },
        LanguageFixture {
            lang: LanguageId::ObjC,
            rel_path: "ios/Profile.m",
            source: "@implementation Profile\n- (int)score { return 10; }\n@end\n",
            expected_symbol: "Profile",
            expected_kind: NodeKind::Class,
        },
        LanguageFixture {
            lang: LanguageId::Pascal,
            rel_path: "src/Ledger.pas",
            source: "unit Ledger;\ninterface\nfunction SumAll(A, B: Integer): Integer;\nimplementation\nfunction SumAll(A, B: Integer): Integer;\nbegin\n  Result := A + B;\nend;\nend.\n",
            expected_symbol: "SumAll",
            expected_kind: NodeKind::Function,
        },
        LanguageFixture {
            lang: LanguageId::Cobol,
            rel_path: "cobol/PAYROLL.cbl",
            source: concat!(
                "       IDENTIFICATION DIVISION.\n",
                "       PROGRAM-ID. PAYROLL.\n",
                "       PROCEDURE DIVISION.\n",
                "       CALC-GROSS.\n",
                "           DISPLAY \"OK\".\n",
                "           STOP RUN.\n"
            ),
            expected_symbol: "PAYROLL",
            expected_kind: NodeKind::Module,
        },
        LanguageFixture {
            lang: LanguageId::CfScript,
            rel_path: "cf/Service.cfs",
            source: "component {\n  public numeric function sumValues(numeric a, numeric b) {\n    return a + b;\n  }\n}\n",
            expected_symbol: "sumValues",
            expected_kind: NodeKind::Method,
        },
        LanguageFixture {
            lang: LanguageId::CfQuery,
            rel_path: "cf/find_users.cfq",
            source: "SELECT id, email FROM users WHERE active = 1\n",
            expected_symbol: "find_users.cfq",
            expected_kind: NodeKind::File,
        },
        LanguageFixture {
            lang: LanguageId::Tla,
            rel_path: "formal/Adder.tla",
            source: "---- MODULE Adder ----\nEXTENDS Naturals\nAdd(a, b) == a + b\n====\n",
            expected_symbol: "Add",
            expected_kind: NodeKind::Function,
        },
        LanguageFixture {
            lang: LanguageId::Spock,
            rel_path: "formal/adder.spock",
            source: "const N: Int = 1;\nfn add(a: Int, b: Int) -> Int { a + b }\n",
            expected_symbol: "add",
            expected_kind: NodeKind::Function,
        },
        LanguageFixture {
            lang: LanguageId::Lean,
            rel_path: "proofs/Adder.lean",
            source: "import Init\ndef add (a b : Nat) : Nat := a + b\n",
            expected_symbol: "add",
            expected_kind: NodeKind::Function,
        },
    ]
}

struct DocFixture {
    format: DocFormat,
    rel_path: &'static str,
    source: &'static str,
    expected_symbol: &'static str,
}

fn all_9_doc_fixtures() -> Vec<DocFixture> {
    vec![
        DocFixture {
            format: DocFormat::Svelte,
            rel_path: "src/Counter.svelte",
            source: "<script lang=\"ts\">\n  export function increment(n: number): number { return n + 1; }\n</script>\n<button on:click={() => increment(1)}>Click</button>\n",
            expected_symbol: "increment",
        },
        DocFixture {
            format: DocFormat::Vue,
            rel_path: "src/UserCard.vue",
            source: "<script setup lang=\"ts\">\nfunction loadProfile(id: string) { return id; }\n</script>\n<template><div>{{ loadProfile('1') }}</div></template>\n",
            expected_symbol: "loadProfile",
        },
        DocFixture {
            format: DocFormat::Astro,
            rel_path: "src/pages/About.astro",
            source: "---\nfunction buildMeta(title: string) { return title; }\nconst meta = buildMeta('About');\n---\n<html><body><h1>{meta}</h1></body></html>\n",
            expected_symbol: "buildMeta",
        },
        DocFixture {
            format: DocFormat::Cfml,
            rel_path: "components/UserDao.cfc",
            source: "<cfcomponent>\n  <cffunction name=\"getUserById\" access=\"public\">\n    <cfquery name=\"qUser\">SELECT id FROM users</cfquery>\n    <cfreturn qUser>\n  </cffunction>\n</cfcomponent>\n",
            expected_symbol: "getUserById",
        },
        DocFixture {
            format: DocFormat::MyBatis,
            rel_path: "mappers/UserMapper.xml",
            source: "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<mapper namespace=\"com.acme.UserMapper\">\n  <select id=\"findByEmail\" resultType=\"User\">\n    SELECT id, email FROM users WHERE email = #{email}\n  </select>\n</mapper>\n",
            expected_symbol: "findByEmail",
        },
        DocFixture {
            format: DocFormat::Liquid,
            rel_path: "sections/hero.liquid",
            source: "{% render 'button' %}\n{% schema %}\n{\n  \"name\": \"HeroBanner\"\n}\n{% endschema %}\n",
            expected_symbol: "HeroBanner",
        },
        DocFixture {
            format: DocFormat::Dfm,
            rel_path: "forms/MainForm.dfm",
            source: "object MainForm: TMainForm\n  object SaveBtn: TButton\n    OnClick = SaveBtnClick\n  end\nend\n",
            expected_symbol: "MainForm",
        },
        DocFixture {
            format: DocFormat::Razor,
            rel_path: "Pages/Dashboard.razor",
            source: "@page \"/dashboard\"\n@inject ILogger<Dashboard> Logger\n<Grid TItem=\"Order\" />\n@code {\n  private void Refresh() { LoadMetrics(); }\n}\n",
            expected_symbol: "Dashboard",
        },
        DocFixture {
            format: DocFormat::ObjCpp,
            rel_path: "ios/AudioBridge.mm",
            source: "class NativeMixer { public: int mix(int a, int b) { return a + b; } };\n@implementation AudioBridge\n- (void)play {}\n@end\n",
            expected_symbol: "NativeMixer",
        },
    ]
}

#[test]
fn extracts_all_34_code_languages() {
    assert_eq!(supported_language_count(), 34);
    let fixtures = all_31_language_fixtures();
    assert_eq!(fixtures.len(), ALL_LANGUAGES.len());

    // Confirm every single LanguageId in ALL_LANGUAGES is covered.
    for lang in ALL_LANGUAGES {
        assert!(
            fixtures.iter().any(|f| f.lang == lang),
            "missing fixture for language {lang}"
        );
    }

    for f in &fixtures {
        let extracted = if f.lang == LanguageId::CfScript {
            // `.cfs` auto-detects as Cfml doc format; verify direct CfScript language walker too.
            extract_file_with_language(f.rel_path, f.source.as_bytes(), "cfscript")
        } else {
            extract_file(f.rel_path, f.source.as_bytes())
        }
        .unwrap_or_else(|e| panic!("failed to extract {} ({}): {e}", f.lang, f.rel_path));

        assert_eq!(extracted.rel_path, f.rel_path);
        assert_eq!(extracted.language, f.lang.as_str());
        assert_eq!(
            extracted.content_hash,
            *blake3::hash(f.source.as_bytes()).as_bytes()
        );
        assert!(
            !extracted.nodes.is_empty(),
            "{} produced 0 nodes",
            f.lang
        );
        assert!(
            extracted.nodes.iter().any(|n| n.kind == NodeKind::File),
            "{} missing File node",
            f.lang
        );

        let found = extracted.nodes.iter().any(|n| n.name == f.expected_symbol);
        assert!(
            found,
            "{} ({}) did not extract expected symbol '{}'; got: {:?}",
            f.lang,
            f.rel_path,
            f.expected_symbol,
            extracted
                .nodes
                .iter()
                .map(|n| (&n.name, n.kind))
                .collect::<Vec<_>>()
        );

        // Verify expected kind is present for non-wildcard symbols (or exact symbol match).
        let exact_kind = extracted
            .nodes
            .iter()
            .any(|n| n.name == f.expected_symbol && n.kind == f.expected_kind);
        assert!(
            exact_kind,
            "{} ({}) extracted '{}' but not with expected kind {:?}; got: {:?}",
            f.lang,
            f.rel_path,
            f.expected_symbol,
            f.expected_kind,
            extracted
                .nodes
                .iter()
                .filter(|n| n.name == f.expected_symbol)
                .map(|n| (&n.name, n.kind))
                .collect::<Vec<_>>()
        );
    }
}

#[test]
fn extracts_all_9_document_formats() {
    assert_eq!(supported_doc_format_count(), 9);
    let fixtures = all_9_doc_fixtures();
    assert_eq!(fixtures.len(), ALL_DOC_FORMATS.len());

    for fmt in ALL_DOC_FORMATS {
        assert!(
            fixtures.iter().any(|f| f.format == fmt),
            "missing fixture for doc format {fmt}"
        );
    }

    for f in &fixtures {
        let extracted = extract_file(f.rel_path, f.source.as_bytes())
            .unwrap_or_else(|e| panic!("failed to extract doc {} ({}): {e}", f.format, f.rel_path));

        assert_eq!(extracted.language, f.format.as_str());
        assert!(
            !extracted.nodes.is_empty(),
            "doc format {} produced 0 nodes",
            f.format
        );
        assert!(
            extracted.nodes.iter().any(|n| n.name == f.expected_symbol),
            "doc format {} ({}) did not extract '{}'; got: {:?}",
            f.format,
            f.rel_path,
            f.expected_symbol,
            extracted
                .nodes
                .iter()
                .map(|n| (&n.name, n.kind))
                .collect::<Vec<_>>()
        );
        if f.format == DocFormat::Razor {
            assert!(
                extracted.refs.iter().any(|r| r.target_name == "LoadMetrics"),
                "razor @code block should emit C# call ref LoadMetrics; got {:?}",
                extracted.refs
            );
            assert!(
                extracted.refs.iter().any(|r| r.target_name == "Grid"),
                "razor markup should emit component tag ref Grid; got {:?}",
                extracted.refs
            );
        }
    }
}

#[test]
fn single_pass_file_facts_http_sql_dotenv_and_contracts_integration() {
    // 1. Express (TypeScript)
    let express_src = r#"
import express from 'express';
const app = express();
const apiKey = process.env.STRIPE_API_KEY;
app.get('/v2/users/:id', getUser);
export function getUser(req: any, res: any) {
  return fetch('https://api.example.com/profile');
}
"#;
    let express_file = extract_file("src/routes/users.ts", express_src.as_bytes())
        .expect("extract express");
    assert!(
        express_file
            .file_facts
            .imports
            .iter()
            .any(|i| i.module_path == "express")
    );
    assert!(express_file.file_facts.calls.iter().any(|c| {
        c.receiver.as_deref() == Some("app")
            && c.callee == "get"
            && c.args.first().map(String::as_str) == Some("/v2/users/:id")
    }));
    assert!(express_file.file_facts.literals.iter().any(|l| {
        l.kind == LiteralKind::RoutePath && l.value == "/v2/users/:id"
    }));
    assert!(express_file.file_facts.literals.iter().any(|l| {
        l.kind == LiteralKind::HttpUrl && l.value == "https://api.example.com/profile"
    }));
    assert!(express_file.file_facts.literals.iter().any(|l| {
        l.kind == LiteralKind::EnvKey(EnvAccessRole::Read) && l.value == "STRIPE_API_KEY"
    }));

    // 2. FastAPI (Python)
    let fastapi_src = r#"
from fastapi import FastAPI
import os

app = FastAPI()

@app.get("/v2/orders/{order_id}")
def get_order(order_id: str):
    db = os.getenv("DATABASE_URL")
    return {"id": order_id, "db": bool(db)}
"#;
    let fastapi_file =
        extract_file("app/orders.py", fastapi_src.as_bytes()).expect("extract fastapi");
    assert!(
        fastapi_file
            .file_facts
            .imports
            .iter()
            .any(|i| i.module_path == "fastapi")
    );
    assert!(fastapi_file.file_facts.attrs.iter().any(|a| {
        a.name == "app.get"
            && a.args.first().map(String::as_str) == Some("/v2/orders/{order_id}")
            && a.target_symbol.as_deref() == Some("get_order")
    }));
    assert!(fastapi_file.file_facts.literals.iter().any(|l| {
        l.kind == LiteralKind::EnvKey(EnvAccessRole::Read) && l.value == "DATABASE_URL"
    }));

    // 3. Axum / Actix (Rust)
    let rust_src = r#"
use axum::{Router, routing::get};

#[delete("/sessions/{sid}")]
pub fn logout() {}

pub fn router() -> Router {
    let secret = std::env::var("JWT_SECRET").unwrap_or_default();
    Router::new().route("/v1/items", get(list_items))
}

pub fn list_items() {}
"#;
    let rust_file = extract_file("src/http.rs", rust_src.as_bytes()).expect("extract rust");
    assert!(rust_file.file_facts.attrs.iter().any(|a| {
        a.name == "delete" && a.args.first().map(String::as_str) == Some("/sessions/{sid}")
    }));
    assert!(rust_file.file_facts.calls.iter().any(|c| {
        c.callee == "route"
            && c.args.first().map(String::as_str) == Some("/v1/items")
    }));
    assert!(rust_file.file_facts.literals.iter().any(|l| {
        l.kind == LiteralKind::EnvKey(EnvAccessRole::Read) && l.value == "JWT_SECRET"
    }));

    // 4. Gin (Go)
    let go_src = r#"
package server

import (
    "os"
    "github.com/gin-gonic/gin"
)

func RegisterRoutes(r *gin.Engine) {
    _ = os.Getenv("REDIS_URL")
    r.GET("/v1/health", healthHandler)
}

func healthHandler(c *gin.Context) {}
"#;
    let go_file = extract_file("server/routes.go", go_src.as_bytes()).expect("extract go");
    assert!(go_file.file_facts.calls.iter().any(|c| {
        c.receiver.as_deref() == Some("r")
            && c.callee == "GET"
            && c.args.first().map(String::as_str) == Some("/v1/health")
    }));
    assert!(go_file.file_facts.literals.iter().any(|l| {
        l.kind == LiteralKind::EnvKey(EnvAccessRole::Read) && l.value == "REDIS_URL"
    }));

    // 5. SQL migration (`CREATE TABLE` + `ALTER TABLE` + `DROP TABLE`)
    let sql_src = r#"
-- Initial schema migration
CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY,
    name TEXT NOT NULL
);
ALTER TABLE users ADD COLUMN email TEXT;
DROP TABLE IF EXISTS legacy_sessions;
"#;
    let sql_file =
        extract_file("migrations/0001_init.sql", sql_src.as_bytes()).expect("extract sql");
    assert_eq!(sql_file.language, "sql");
    assert!(sql_file.file_facts.schemas.iter().any(|s| {
        s.kind == SchemaFactKind::SqlCreateTable
            && s.name == "users"
            && s.seq_order == Some(1)
    }));
    assert!(sql_file.file_facts.schemas.iter().any(|s| {
        s.kind == SchemaFactKind::SqlAlterTable
            && s.name == "users"
            && s.detail
                .as_deref()
                .is_some_and(|d| d.contains("ADD COLUMN email"))
    }));
    assert!(sql_file.file_facts.schemas.iter().any(|s| {
        s.kind == SchemaFactKind::SqlDropTable && s.name == "legacy_sessions"
    }));

    // 6. `.env` key-only security invariant: secret values MUST NEVER be stored!
    let dotenv_src = concat!(
        "# Production secrets\n",
        "DATABASE_URL=postgres://admin:SUPER_SECRET_PASSWORD_999@db.internal:5432/prod\n",
        "export STRIPE_API_KEY=\"sk_live_TOPSECRET_TOKEN_XYZ\"\n",
        "JWT_SECRET='ultra_secret_signing_key'\n",
        "REDIS_URL=redis://:redis_secret_pw@cache:6379\n"
    );
    let dotenv_file = extract_file(".env", dotenv_src.as_bytes()).expect("extract .env");
    let env_keys: Vec<&str> = dotenv_file
        .file_facts
        .literals
        .iter()
        .filter(|l| l.kind == LiteralKind::EnvKey(EnvAccessRole::Define))
        .map(|l| l.value.as_str())
        .collect();
    assert_eq!(
        env_keys,
        vec!["DATABASE_URL", "STRIPE_API_KEY", "JWT_SECRET", "REDIS_URL"]
    );
    let serialized = serde_json::to_string(&dotenv_file).expect("serialize dotenv ExtractedFile");
    for secret in [
        "SUPER_SECRET_PASSWORD_999",
        "sk_live_TOPSECRET_TOKEN_XYZ",
        "ultra_secret_signing_key",
        "redis_secret_pw",
    ] {
        assert!(
            !serialized.contains(secret),
            "SECURITY VIOLATION: secret value '{secret}' leaked into ExtractedFile!"
        );
    }

    // 7. Protobuf & GraphQL contract files
    let proto_src = "syntax = \"proto3\";\nservice Billing {\n  rpc Charge(ChargeReq) returns (ChargeResp);\n}\n";
    let proto_file = extract_file("proto/billing.proto", proto_src.as_bytes()).expect("proto");
    assert!(proto_file.file_facts.schemas.iter().any(|s| {
        s.kind == SchemaFactKind::ProtoService && s.name == "Billing"
    }));
    assert!(proto_file.file_facts.schemas.iter().any(|s| {
        s.kind == SchemaFactKind::ProtoRpc
            && s.name == "Charge"
            && s.parent.as_deref() == Some("Billing")
    }));

    // 8. End-to-end verification: feed extracted `FileFacts` directly into `pano-contracts`!
    let mut facts_bundle = vec![
        express_file.file_facts,
        fastapi_file.file_facts,
        rust_file.file_facts,
        go_file.file_facts,
        sql_file.file_facts,
        dotenv_file.file_facts,
    ];
    for (idx, f) in facts_bundle.iter_mut().enumerate() {
        f.file_id = FileId(u32::try_from(idx + 1).unwrap());
    }
    let deps = DependencySet::from_deps([
        "express",
        "fastapi",
        "actix-web",
        "axum",
        "github.com/gin-gonic/gin",
    ]);
    let engine = ContractEngine::with_defaults().expect("default contract engine");
    let report = engine.evaluate(&facts_bundle, &deps);

    let keys: Vec<&str> = report.contracts.iter().map(|c| c.key.as_str()).collect();
    assert!(
        keys.contains(&"http::GET::/v2/users/{p1}"),
        "Express route missing in contract report: {keys:?}"
    );
    assert!(
        keys.contains(&"http::GET::/v2/orders/{p1}"),
        "FastAPI route missing in contract report: {keys:?}"
    );
    assert!(
        keys.contains(&"http::DELETE::/sessions/{p1}"),
        "Rust actix route missing in contract report: {keys:?}"
    );
    assert!(
        keys.contains(&"http::GET::/v1/health"),
        "Gin route missing in contract report: {keys:?}"
    );
    assert!(
        report
            .contracts
            .iter()
            .any(|c| c.contract_type == ContractKind::Env && c.key.contains("DATABASE_URL")),
        "Env contract missing: {keys:?}"
    );
}

#[test]
fn rayon_parallel_batch_extraction_is_deterministic() {
    let mut corpus: Vec<(String, Vec<u8>)> = Vec::new();
    for f in all_31_language_fixtures() {
        corpus.push((f.rel_path.to_owned(), f.source.as_bytes().to_vec()));
    }
    for f in all_9_doc_fixtures() {
        corpus.push((f.rel_path.to_owned(), f.source.as_bytes().to_vec()));
    }
    corpus.push((
        ".env".to_owned(),
        b"API_TOKEN=secret_val\nPORT=8080\n".to_vec(),
    ));
    corpus.push((
        "migrations/0002_items.sql".to_owned(),
        b"CREATE TABLE items (id INT);\n".to_vec(),
    ));
    corpus.push((
        "api/service.proto".to_owned(),
        b"service Ping {\n  rpc Check(Req) returns (Resp);\n}\n".to_vec(),
    ));

    let sequential: Vec<ExtractedFile> = corpus
        .iter()
        .map(|(p, b)| extract_file(p, b).expect("sequential extract"))
        .collect();

    for round in 0..5 {
        let parallel: Vec<ExtractedFile> = extract_batch_parallel(&corpus)
            .into_iter()
            .map(|r| r.expect("parallel extract"))
            .collect();
        assert_eq!(
            parallel, sequential,
            "rayon parallel batch diverged from sequential on round {round}"
        );
    }
}

#[test]
fn validates_paths_utf8_and_receiver_splitting() {
    assert!(matches!(
        extract_file("/abs/path.rs", b"fn main() {}"),
        Err(ExtractError::InvalidPath(_))
    ));
    assert!(matches!(
        extract_file("src\\win.rs", b"fn main() {}"),
        Err(ExtractError::InvalidPath(_))
    ));
    assert!(matches!(
        extract_file("../escape.rs", b"fn main() {}"),
        Err(ExtractError::InvalidPath(_))
    ));
    assert!(matches!(
        extract_file("src/bad.rs", &[0xFF, 0xFE, 0x00]),
        Err(ExtractError::InvalidUtf8 { .. })
    ));

    let ts = extract_file(
        "src/caller.ts",
        b"import { helper } from './util';\nexport function run(svc: any) { svc.save(); helper(); }\n",
    )
    .expect("extract caller.ts");
    assert!(
        ts.refs
            .iter()
            .any(|r| r.edge_kind == EdgeKind::Imports && r.target_name == "./util" && r.receiver.is_none()),
        "import ref should not split receiver: {:?}",
        ts.refs
    );
    assert!(
        ts.refs.iter().any(|r| {
            r.edge_kind == EdgeKind::Calls
                && r.target_name == "save"
                && r.receiver.as_deref() == Some("svc")
        }),
        "member call should split receiver: {:?}",
        ts.refs
    );
}

#[test]
fn extracts_go_struct_fields_and_tags() {
    let src = r#"package session

import "time"

type Base struct {
	ID string `json:"id"`
}

type Session struct {
	Base
	*time.Location `json:"-"`
	IsBot           bool      `json:"is_bot"`
	ExpiresAt       time.Time `json:"expires_at,omitempty"`
	DurationSeconds int64     `json:"duration_seconds"`
	X, Y            int
	secret          string
	Meta            struct {
		Region string `json:"region"`
	} `json:"meta"`
}
"#;

    let ext = extract_file("internal/session/session.go", src.as_bytes()).expect("extract go");
    let session_struct = ext
        .nodes
        .iter()
        .find(|n| n.kind == NodeKind::Struct && n.name == "Session")
        .expect("Session struct node");

    let field = |name: &str| {
        ext.nodes
            .iter()
            .find(|n| n.kind == NodeKind::Field && n.name == name)
            .unwrap_or_else(|| panic!("missing Go struct field '{name}' in {:?}", ext.nodes))
    };

    let is_bot = field("IsBot");
    assert_eq!(is_bot.qualified_name, "Session.IsBot");
    assert_eq!(is_bot.parent_key.as_deref(), Some(session_struct.local_key.as_str()));
    assert!(is_bot.is_exported);
    let is_bot_sig = is_bot.signature.as_deref().expect("IsBot signature");
    assert!(is_bot_sig.contains("bool"), "sig={is_bot_sig}");
    assert!(is_bot_sig.contains(r#"`json:"is_bot"`"#), "sig={is_bot_sig}");

    let expires_at = field("ExpiresAt");
    assert_eq!(expires_at.qualified_name, "Session.ExpiresAt");
    assert_eq!(expires_at.parent_key.as_deref(), Some(session_struct.local_key.as_str()));
    let exp_sig = expires_at.signature.as_deref().expect("ExpiresAt signature");
    assert!(exp_sig.contains("time.Time"), "sig={exp_sig}");
    assert!(exp_sig.contains(r#"`json:"expires_at,omitempty"`"#), "sig={exp_sig}");

    let duration = field("DurationSeconds");
    assert_eq!(duration.qualified_name, "Session.DurationSeconds");
    assert!(
        duration
            .signature
            .as_deref()
            .is_some_and(|s| s.contains(r#"`json:"duration_seconds"`"#))
    );

    // Multi-name field line `X, Y int`
    let x = field("X");
    let y = field("Y");
    assert_eq!(x.qualified_name, "Session.X");
    assert_eq!(y.qualified_name, "Session.Y");
    assert_eq!(x.parent_key.as_deref(), Some(session_struct.local_key.as_str()));
    assert_eq!(y.parent_key.as_deref(), Some(session_struct.local_key.as_str()));

    // Unexported field
    let secret = field("secret");
    assert_eq!(secret.qualified_name, "Session.secret");
    assert!(!secret.is_exported);

    // Embedded fields (`Base` and `*time.Location`)
    let base_embed = ext
        .nodes
        .iter()
        .find(|n| n.kind == NodeKind::Field && n.qualified_name == "Session.Base")
        .expect("embedded Base field");
    assert_eq!(base_embed.parent_key.as_deref(), Some(session_struct.local_key.as_str()));
    let loc_embed = field("Location");
    assert_eq!(loc_embed.qualified_name, "Session.Location");
    assert!(
        loc_embed
            .signature
            .as_deref()
            .is_some_and(|s| s.contains("*time.Location") && s.contains(r#"`json:"-"`"#))
    );

    // Nested inline struct field `Meta.Region`
    let meta = field("Meta");
    let region = field("Region");
    assert_eq!(region.qualified_name, "Session.Meta.Region");
    assert_eq!(region.parent_key.as_deref(), Some(meta.local_key.as_str()));
}

#[test]
fn extracts_sveltekit_nextjs_and_fastapi_flask_routes() {
    // 1. SvelteKit +server.ts with `(group)` route group and re-export
    let sk_src = r#"
import { json } from '@sveltejs/kit';
export const GET = async () => json({ ok: true });
export async function POST() { return json({ created: true }); }
async function remove() { return json({ deleted: true }); }
export { remove as DELETE };
"#;
    let sk = extract_file(
        "web/src/routes/(app)/api/transcripts/[id]/+server.ts",
        sk_src.as_bytes(),
    )
    .expect("extract sveltekit +server.ts");
    let sk_routes: Vec<&str> = sk
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Route)
        .map(|n| n.name.as_str())
        .collect();
    assert!(sk_routes.contains(&"GET /api/transcripts/[id]"), "got {sk_routes:?}");
    assert!(sk_routes.contains(&"POST /api/transcripts/[id]"), "got {sk_routes:?}");
    assert!(sk_routes.contains(&"DELETE /api/transcripts/[id]"), "got {sk_routes:?}");
    assert!(sk.refs.iter().any(|r| {
        r.edge_kind == EdgeKind::Calls && r.target_name == "remove" && r.from_key.starts_with("route:")
    }));

    // 2. SvelteKit +page.server.ts
    let sk_page = extract_file(
        "web/src/routes/(app)/transcripts/+page.server.ts",
        b"export const load = async () => ({});\nexport const actions = { default: async () => ({}) };\n",
    )
    .expect("extract +page.server.ts");
    let page_routes: Vec<&str> = sk_page
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Route)
        .map(|n| n.name.as_str())
        .collect();
    assert!(page_routes.contains(&"GET /transcripts"), "got {page_routes:?}");
    assert!(page_routes.contains(&"POST /transcripts"), "got {page_routes:?}");

    // 3. Next.js App Router `route.ts` and Pages API `pages/api/health.ts`
    let next_app = extract_file(
        "src/app/(admin)/users/[id]/route.ts",
        b"export async function GET() { return new Response('ok'); }\n",
    )
    .expect("extract next app route.ts");
    assert!(
        next_app
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Route && n.name == "GET /users/[id]")
    );
    let next_pages = extract_file(
        "pages/api/health.ts",
        b"export default function handler(req: any, res: any) { res.end('ok'); }\n",
    )
    .expect("extract next pages api");
    assert!(
        next_pages
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Route && n.name == "ANY /api/health")
    );

    // 4. FastAPI (literal, local const, imported const, multi-line) + Flask `@bp.route`
    let py_src = r#"
from fastapi import APIRouter

ITEMS_PATH = "/v1/items/{id}"
router = APIRouter()

@router.get("/items/{id}")
async def get_item(id: str):
    return {"id": id}

@router.post(
    ITEMS_PATH,
    status_code=201,
)
async def create_item():
    return {}

@router.get(paths.PURCHASE_ORDERS_PATH)
async def list_orders():
    return []

@bp.route("/health", methods=["GET", "HEAD"])
def health():
    return "ok"
"#;
    let py = extract_file("src/api/items.py", py_src.as_bytes()).expect("extract fastapi");
    let py_routes: Vec<&str> = py
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Route)
        .map(|n| n.name.as_str())
        .collect();
    assert!(py_routes.contains(&"GET /items/{id}"), "got {py_routes:?}");
    assert!(py_routes.contains(&"POST /v1/items/{id}"), "got {py_routes:?}");
    assert!(py_routes.contains(&"GET paths.PURCHASE_ORDERS_PATH"), "got {py_routes:?}");
    assert!(py_routes.contains(&"GET /health"), "got {py_routes:?}");
    assert!(py_routes.contains(&"HEAD /health"), "got {py_routes:?}");
    assert!(py.refs.iter().any(|r| {
        r.edge_kind == EdgeKind::Calls && r.target_name == "get_item" && r.from_key.starts_with("route:")
    }));
}

#[test]
fn rust_inline_cfg_test_and_pub_export_flags() {
    let rs_src = r#"
pub trait Extractor {
    fn extract(&self);
}

pub fn handle_request() {}

fn internal_helper() {}

#[cfg(test)]
mod tests {
    #[crate::test]
    async fn extracting_on_handler() {}

    #[tokio::test]
    async fn nested_handler_case() {}

    struct LocalFixture {
        value: usize,
    }
}
"#;
    let extracted = extract_file("src/extract/mod.rs", rs_src.as_bytes()).expect("extract rust");
    let find = |name: &str| {
        extracted
            .nodes
            .iter()
            .find(|n| n.name == name)
            .unwrap_or_else(|| panic!("missing symbol {name}"))
    };

    let extractor = find("Extractor");
    assert!(!extractor.is_test);
    assert!(extractor.is_exported);

    let handle_req = find("handle_request");
    assert!(!handle_req.is_test);
    assert!(handle_req.is_exported);

    let helper = find("internal_helper");
    assert!(!helper.is_test);
    assert!(!helper.is_exported);

    assert!(find("extracting_on_handler").is_test);
    assert!(find("nested_handler_case").is_test);
    assert!(find("LocalFixture").is_test);
}

#[test]
fn python_signatures_reference_the_functions_they_name() {
    let src = r#"
def read_token(): return 1
def normalize(x): return x
def limit(): return 9

def current_user(token=Depends(read_token)): return token

class Api:
    def me(self, user: Annotated[int, Security(current_user)], key=normalize, size: int = limit):
        return user
"#;
    let extracted = extract_file("api/deps.py", src.as_bytes()).expect("extract python");
    let refers = |from: &str, to: &str| {
        extracted.refs.iter().any(|r| {
            r.target_name == to
                && extracted.nodes.iter().any(|n| n.local_key == r.from_key && n.name == from)
        })
    };
    assert!(refers("current_user", "read_token"));
    assert!(refers("me", "current_user"));
    assert!(refers("me", "normalize"));
    assert!(refers("me", "limit"));
}
