//! Verification suite for `pano-viz` (determinism, zero-overlap geometry, anti-hairball rules,
//! GitHub-safe SVG audit, `<55 KB` offline HTML audit, pure-Rust terminal PNG/ANSI preview, and
//! live loopback `127.0.0.1:0` token/SSE/intent E2E).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use pano_core::NodeKind;
use pano_viz::layout::UNRELATED_CARD_OPACITY;
use pano_viz::{
    BoundaryCandidate, BrowserIntent, BrowserSyncServer, BundledCallPill, CallEdgeDetail,
    ComponentCard, CompoundPackage, DiffStatus, DynamicBoundaryCap, EffectCategory, IntentOp,
    LayoutRect, PortKind, PortSide, SyncEvent, TerminalProtocol, TerminalRenderOptions, TestStatus,
    ThemeMode, TypedPort, VizGraph, VizMode, compute_focus_cone, detect_terminal_protocol_with,
    enforce_anti_hairball, layout_graph, render_graph_png, render_html, render_svg,
    render_terminal_preview, svg_sha256, toggle_package,
};

/// Build a realistic 4-package / 9-card / 20-port / 8-pill monorepo fixture (with 1 boundary cap,
/// 1 broken contract drift, 1 back-edge cycle, and 1 synthesized event edge).
fn build_monorepo_fixture(mode: VizMode) -> VizGraph {
    let mut g = VizGraph::new(
        "acme-commerce",
        mode,
        Some("main".to_string()),
        "WORKTREE",
    );

    g.packages = vec![
        CompoundPackage {
            id: "pkg:web-checkout".into(),
            name: "packages/web-checkout".into(),
            language: "typescript".into(),
            layer_rank: 0,
            collapsed: false,
            card_ids: vec!["card:checkout-btn".into(), "card:api-client".into()],
            direct_dependents_r: 0,
            is_island: true,
            is_generated: false,
            diff_status: DiffStatus::Unchanged,
            hidden_unchanged_cards: 0,
            rect: None,
        },
        CompoundPackage {
            id: "pkg:api-gateway".into(),
            name: "services/api-gateway".into(),
            language: "go".into(),
            layer_rank: 0,
            collapsed: false,
            card_ids: vec!["card:handle-checkout".into(), "card:auth-guard".into()],
            direct_dependents_r: 11,
            is_island: false,
            is_generated: false,
            diff_status: DiffStatus::Modified,
            hidden_unchanged_cards: 0,
            rect: None,
        },
        CompoundPackage {
            id: "pkg:billing-core".into(),
            name: "services/billing-core".into(),
            language: "rust".into(),
            layer_rank: 0,
            collapsed: false,
            card_ids: vec![
                "card:charge-invoice".into(),
                "card:compute-tax".into(),
                "card:retry-worker".into(),
            ],
            direct_dependents_r: 19,
            is_island: false,
            is_generated: false,
            diff_status: DiffStatus::Broken,
            hidden_unchanged_cards: 0,
            rect: None,
        },
        CompoundPackage {
            id: "pkg:ledger-db".into(),
            name: "infra/ledger-db".into(),
            language: "sql".into(),
            layer_rank: 0,
            collapsed: false,
            card_ids: vec!["card:insert-tx".into(), "card:audit-sink".into()],
            direct_dependents_r: 24,
            is_island: false,
            is_generated: false,
            diff_status: DiffStatus::Added,
            hidden_unchanged_cards: 0,
            rect: None,
        },
    ];

    // 9 cards, 20 typed ports total.
    g.cards = vec![
        ComponentCard {
            id: "card:checkout-btn".into(),
            package_id: "pkg:web-checkout".into(),
            title: "CheckoutButton".into(),
            kind: NodeKind::Component,
            file_path: "packages/web-checkout/Checkout.tsx".into(),
            line_start: 18,
            line_end: 64,
            signature: "onSubmit(cart: Cart)".into(),
            ports: vec![
                TypedPort::new("p1", PortSide::In, PortKind::Export, "onPress", 22),
                TypedPort::new("p2", PortSide::Out, PortKind::Call, "submitCart", 44),
            ],
            effects: vec![EffectCategory::Network],
            diff_status: DiffStatus::Unchanged,
            test_status: TestStatus::Static(2),
            fan_in: 1,
            fan_out: 1,
            folded_members: 0,
            relevance: 1.0,
            hidden_by_diff: false,
            hidden_by_budget: false,
            rect: None,
        },
        ComponentCard {
            id: "card:api-client".into(),
            package_id: "pkg:web-checkout".into(),
            title: "checkoutClient".into(),
            kind: NodeKind::Function,
            file_path: "packages/web-checkout/client.ts".into(),
            line_start: 10,
            line_end: 38,
            signature: "postCheckout(payload)".into(),
            ports: vec![
                TypedPort::new("p3", PortSide::In, PortKind::Call, "submitCart", 10),
                TypedPort::new("p4", PortSide::Out, PortKind::Http, "POST /v2/checkout", 27),
            ],
            effects: vec![EffectCategory::Network],
            diff_status: DiffStatus::Unchanged,
            test_status: TestStatus::Observed(1),
            fan_in: 1,
            fan_out: 1,
            folded_members: 0,
            relevance: 1.0,
            hidden_by_diff: false,
            hidden_by_budget: false,
            rect: None,
        },
        ComponentCard {
            id: "card:handle-checkout".into(),
            package_id: "pkg:api-gateway".into(),
            title: "handleCheckout".into(),
            kind: NodeKind::Route,
            file_path: "services/api-gateway/src/checkout.go".into(),
            line_start: 40,
            line_end: 112,
            signature: "func handleCheckout(w, r)".into(),
            ports: vec![
                TypedPort::new("p5", PortSide::In, PortKind::Http, "POST /v2/checkout", 40),
                TypedPort::new("p6", PortSide::Out, PortKind::Call, "verifySession", 52),
                TypedPort::new("p7", PortSide::Out, PortKind::Rpc, "Billing.Charge", 88),
            ],
            effects: vec![EffectCategory::Auth, EffectCategory::Response],
            diff_status: DiffStatus::Modified,
            test_status: TestStatus::Observed(3),
            fan_in: 1,
            fan_out: 2,
            folded_members: 0,
            relevance: 1.5,
            hidden_by_diff: false,
            hidden_by_budget: false,
            rect: None,
        },
        ComponentCard {
            id: "card:auth-guard".into(),
            package_id: "pkg:api-gateway".into(),
            title: "verifySession".into(),
            kind: NodeKind::Function,
            file_path: "services/api-gateway/src/auth.go".into(),
            line_start: 14,
            line_end: 45,
            signature: "func verifySession(ctx)".into(),
            ports: vec![
                TypedPort::new("p8", PortSide::In, PortKind::Call, "verifySession", 14),
                TypedPort::new("p9", PortSide::Out, PortKind::Export, "AuthClaims", 42),
            ],
            effects: vec![EffectCategory::Auth, EffectCategory::Cache],
            diff_status: DiffStatus::Unchanged,
            test_status: TestStatus::Observed(4),
            fan_in: 1,
            fan_out: 0,
            folded_members: 0,
            relevance: 0.9,
            hidden_by_diff: false,
            hidden_by_budget: false,
            rect: None,
        },
        ComponentCard {
            id: "card:charge-invoice".into(),
            package_id: "pkg:billing-core".into(),
            title: "chargeInvoice".into(),
            kind: NodeKind::Function,
            file_path: "services/billing-core/src/charge.rs".into(),
            line_start: 42,
            line_end: 96,
            signature: "pub async fn charge_invoice(ctx, req)".into(),
            ports: vec![
                TypedPort::new("p10", PortSide::In, PortKind::Rpc, "Billing.Charge", 42),
                TypedPort::new("p11", PortSide::In, PortKind::Event, "retry.charge", 45),
                TypedPort::new("p12", PortSide::Out, PortKind::Call, "computeTaxV2", 52),
                TypedPort::new("p13", PortSide::Out, PortKind::Sql, "INSERT ledger_tx", 64),
                TypedPort::new("p14", PortSide::Out, PortKind::Event, "invoice.paid", 83),
            ],
            effects: vec![EffectCategory::Payments, EffectCategory::Database, EffectCategory::Queue],
            diff_status: DiffStatus::Broken,
            test_status: TestStatus::Observed(4),
            fan_in: 2,
            fan_out: 3,
            folded_members: 0,
            relevance: 2.0,
            hidden_by_diff: false,
            hidden_by_budget: false,
            rect: None,
        },
        ComponentCard {
            id: "card:compute-tax".into(),
            package_id: "pkg:billing-core".into(),
            title: "computeTaxV2".into(),
            kind: NodeKind::Function,
            file_path: "services/billing-core/src/tax.rs".into(),
            line_start: 108,
            line_end: 142,
            signature: "pub fn compute_tax_v2(req)".into(),
            ports: vec![TypedPort::new("p15", PortSide::In, PortKind::Call, "computeTaxV2", 108)],
            effects: vec![],
            diff_status: DiffStatus::Added,
            test_status: TestStatus::Untested,
            fan_in: 1,
            fan_out: 0,
            folded_members: 0,
            relevance: 1.4,
            hidden_by_diff: false,
            hidden_by_budget: false,
            rect: None,
        },
        ComponentCard {
            id: "card:retry-worker".into(),
            package_id: "pkg:billing-core".into(),
            title: "retryFailedJob".into(),
            kind: NodeKind::Function,
            file_path: "services/billing-core/src/retry.rs".into(),
            line_start: 20,
            line_end: 58,
            signature: "pub async fn retry_failed(job)".into(),
            ports: vec![
                TypedPort::new("p16", PortSide::In, PortKind::Event, "invoice.paid", 20),
                TypedPort::new("p17", PortSide::Out, PortKind::Event, "retry.charge", 34),
            ],
            effects: vec![EffectCategory::Queue],
            diff_status: DiffStatus::Modified,
            test_status: TestStatus::Static(1),
            fan_in: 1,
            fan_out: 1,
            folded_members: 0,
            relevance: 1.1,
            hidden_by_diff: false,
            hidden_by_budget: false,
            rect: None,
        },
        ComponentCard {
            id: "card:insert-tx".into(),
            package_id: "pkg:ledger-db".into(),
            title: "ledger.insertTx".into(),
            kind: NodeKind::Method,
            file_path: "infra/ledger-db/tx.sql".into(),
            line_start: 1,
            line_end: 28,
            signature: "INSERT INTO ledger_tx".into(),
            ports: vec![
                TypedPort::new("p18", PortSide::In, PortKind::Sql, "INSERT ledger_tx", 1),
                TypedPort::new("p19", PortSide::Out, PortKind::Event, "tx.committed", 24),
            ],
            effects: vec![EffectCategory::Database],
            diff_status: DiffStatus::Added,
            test_status: TestStatus::Observed(2),
            fan_in: 1,
            fan_out: 1,
            folded_members: 0,
            relevance: 1.3,
            hidden_by_diff: false,
            hidden_by_budget: false,
            rect: None,
        },
        ComponentCard {
            id: "card:audit-sink".into(),
            package_id: "pkg:ledger-db".into(),
            title: "auditSink".into(),
            kind: NodeKind::Function,
            file_path: "infra/ledger-db/audit.rs".into(),
            line_start: 12,
            line_end: 40,
            signature: "fn record_audit(ev)".into(),
            ports: vec![TypedPort::new("p20", PortSide::In, PortKind::Event, "tx.committed", 12)],
            effects: vec![EffectCategory::Telemetry],
            diff_status: DiffStatus::Unchanged,
            test_status: TestStatus::Static(1),
            fan_in: 1,
            fan_out: 0,
            folded_members: 0,
            relevance: 0.8,
            hidden_by_diff: false,
            hidden_by_budget: false,
            rect: None,
        },
    ];

    assert_eq!(g.packages.len(), 4);
    assert_eq!(g.cards.len(), 9);
    let total_ports: usize = g.cards.iter().map(|c| c.ports.len()).sum();
    assert_eq!(total_ports, 20);

    // 8 pills spanning all 4 packages (including 1 broken RPC, 1 synthesized event, 1 back-edge retry loop).
    g.pills = vec![
        BundledCallPill {
            id: "pill:1".into(),
            src_card: "card:checkout-btn".into(),
            dst_card: "card:api-client".into(),
            src_port: "p2".into(),
            dst_port: "p3".into(),
            port_kind: PortKind::Call,
            edge_count: 1,
            confidence_min: 1.0,
            synthesized_by: None,
            observed: true,
            guard_summary: Some("onPress · <PayButton>".into()),
            diff_status: DiffStatus::Unchanged,
            is_back_edge: false,
            hidden_transitive: false,
            edges: vec![CallEdgeDetail {
                file_path: "packages/web-checkout/Checkout.tsx".into(),
                line: 44,
                label: "submitCart(cart)".into(),
                guard: Some("WHEN cart.items.length > 0".into()),
                confidence: 1.0,
                synthesized_by: None,
                registered_at: None,
                observed: true,
                diff_status: DiffStatus::Unchanged,
            }],
            route: None,
        },
        BundledCallPill {
            id: "pill:2".into(),
            src_card: "card:api-client".into(),
            dst_card: "card:handle-checkout".into(),
            src_port: "p4".into(),
            dst_port: "p5".into(),
            port_kind: PortKind::Http,
            edge_count: 2,
            confidence_min: 0.95,
            synthesized_by: Some("http-tier".into()),
            observed: true,
            guard_summary: None,
            diff_status: DiffStatus::Unchanged,
            is_back_edge: false,
            hidden_transitive: false,
            edges: vec![CallEdgeDetail {
                file_path: "packages/web-checkout/client.ts".into(),
                line: 27,
                label: "fetch('/v2/checkout')".into(),
                guard: None,
                confidence: 0.95,
                synthesized_by: Some("http-tier".into()),
                registered_at: Some("services/api-gateway/src/checkout.go:40".into()),
                observed: true,
                diff_status: DiffStatus::Unchanged,
            }],
            route: None,
        },
        BundledCallPill {
            id: "pill:3".into(),
            src_card: "card:handle-checkout".into(),
            dst_card: "card:auth-guard".into(),
            src_port: "p6".into(),
            dst_port: "p8".into(),
            port_kind: PortKind::Call,
            edge_count: 1,
            confidence_min: 1.0,
            synthesized_by: None,
            observed: true,
            guard_summary: Some("WHEN auth.verified".into()),
            diff_status: DiffStatus::Unchanged,
            is_back_edge: false,
            hidden_transitive: false,
            edges: vec![],
            route: None,
        },
        BundledCallPill {
            id: "pill:4".into(),
            src_card: "card:handle-checkout".into(),
            dst_card: "card:charge-invoice".into(),
            src_port: "p7".into(),
            dst_port: "p10".into(),
            port_kind: PortKind::Rpc,
            edge_count: 3,
            confidence_min: 0.92,
            synthesized_by: Some("grpc-contract".into()),
            observed: true,
            guard_summary: Some("WHEN req.amount_cents > 0".into()),
            diff_status: DiffStatus::Broken,
            is_back_edge: false,
            hidden_transitive: false,
            edges: vec![CallEdgeDetail {
                file_path: "services/api-gateway/src/checkout.go".into(),
                line: 88,
                label: "s.billing.Charge(ctx, req)".into(),
                guard: Some("WHEN auth.verified AND req.idempKey".into()),
                confidence: 0.92,
                synthesized_by: Some("grpc-contract".into()),
                registered_at: Some("proto/billing.proto:18".into()),
                observed: true,
                diff_status: DiffStatus::Broken,
            }],
            route: None,
        },
        BundledCallPill {
            id: "pill:5".into(),
            src_card: "card:charge-invoice".into(),
            dst_card: "card:compute-tax".into(),
            src_port: "p12".into(),
            dst_port: "p15".into(),
            port_kind: PortKind::Call,
            edge_count: 1,
            confidence_min: 1.0,
            synthesized_by: None,
            observed: false,
            guard_summary: Some("WHEN NOT req.tax_exempt".into()),
            diff_status: DiffStatus::Added,
            is_back_edge: false,
            hidden_transitive: false,
            edges: vec![],
            route: None,
        },
        BundledCallPill {
            id: "pill:6".into(),
            src_card: "card:charge-invoice".into(),
            dst_card: "card:insert-tx".into(),
            src_port: "p13".into(),
            dst_port: "p18".into(),
            port_kind: PortKind::Sql,
            edge_count: 2,
            confidence_min: 0.9,
            synthesized_by: Some("sql-contract".into()),
            observed: true,
            guard_summary: None,
            diff_status: DiffStatus::Added,
            is_back_edge: false,
            hidden_transitive: false,
            edges: vec![],
            route: None,
        },
        BundledCallPill {
            id: "pill:7".into(),
            src_card: "card:charge-invoice".into(),
            dst_card: "card:retry-worker".into(),
            src_port: "p14".into(),
            dst_port: "p16".into(),
            port_kind: PortKind::Event,
            edge_count: 2,
            confidence_min: 0.85,
            synthesized_by: Some("event-bus".into()),
            observed: false,
            guard_summary: None,
            diff_status: DiffStatus::Modified,
            is_back_edge: false,
            hidden_transitive: false,
            edges: vec![],
            route: None,
        },
        BundledCallPill {
            id: "pill:8".into(),
            src_card: "card:insert-tx".into(),
            dst_card: "card:audit-sink".into(),
            src_port: "p19".into(),
            dst_port: "p20".into(),
            port_kind: PortKind::Event,
            edge_count: 1,
            confidence_min: 0.55, // < 0.6 renders dotted
            synthesized_by: None,
            observed: false,
            guard_summary: None,
            diff_status: DiffStatus::Unchanged,
            is_back_edge: false,
            hidden_transitive: false,
            edges: vec![],
            route: None,
        },
    ];
    assert_eq!(g.pills.len(), 8);

    g.boundaries = vec![DynamicBoundaryCap {
        id: "bound:provider".into(),
        parent_card_id: "card:charge-invoice".into(),
        dispatch_form: "computed member call".into(),
        static_key: None,
        file_path: "services/billing-core/src/charge.rs".into(),
        line: 71,
        candidates: vec![BoundaryCandidate {
            symbol: "StripeProcessor::charge".into(),
            file_path: "services/billing-core/src/stripe.rs".into(),
            line: 24,
            confidence: 0.72,
        }],
        rect: None,
    }];

    g
}

#[test]
fn deterministic_sha256_across_repeated_runs() {
    let base = build_monorepo_fixture(VizMode::Flow);
    let mut g1 = base.clone();
    let mut g2 = base.clone();
    let mut g3 = base;

    let t0 = Instant::now();
    layout_graph(&mut g1);
    let svg1 = render_svg(&g1, ThemeMode::Light);
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    layout_graph(&mut g2);
    let svg2 = render_svg(&g2, ThemeMode::Light);

    layout_graph(&mut g3);
    let svg3 = render_svg(&g3, ThemeMode::Light);

    let hash1 = svg_sha256(&svg1);
    let hash2 = svg_sha256(&svg2);
    let hash3 = svg_sha256(&svg3);

    assert_eq!(hash1.len(), 64);
    assert_eq!(hash1, hash2, "SHA-256 must be bit-identical across runs");
    assert_eq!(hash2, hash3, "SHA-256 must be bit-identical across runs");
    assert_eq!(svg1, svg2);
    eprintln!("[pano-viz metric] layout+svg latency: {elapsed_ms:.3} ms (sha256: {hash1})");
    assert!(
        elapsed_ms < 15.0,
        "layout + SVG render exceeded 15ms budget: {elapsed_ms:.2}ms"
    );
}

#[test]
fn zero_card_overlap_and_zero_pill_vs_card_aabb_overlap() {
    for mode in [VizMode::Flow, VizMode::Explore, VizMode::Contracts] {
        let mut g = build_monorepo_fixture(mode);
        layout_graph(&mut g);

        let pkg_rects: Vec<_> = g.packages.iter().filter_map(|p| p.rect.map(|r| (&p.id, r))).collect();
        assert_eq!(pkg_rects.len(), 4);
        for i in 0..pkg_rects.len() {
            for j in (i + 1)..pkg_rects.len() {
                assert!(
                    !pkg_rects[i].1.intersects(pkg_rects[j].1),
                    "mode {mode:?}: packages {} and {} overlap: {:?} vs {:?}",
                    pkg_rects[i].0,
                    pkg_rects[j].0,
                    pkg_rects[i].1,
                    pkg_rects[j].1
                );
            }
        }

        let card_rects: Vec<_> = g
            .cards
            .iter()
            .filter_map(|c| c.rect.map(|r| (&c.id, r)))
            .collect();
        assert_eq!(card_rects.len(), 9, "mode {mode:?}: all 9 cards must be laid out");
        for i in 0..card_rects.len() {
            for j in (i + 1)..card_rects.len() {
                assert!(
                    !card_rects[i].1.intersects(card_rects[j].1),
                    "mode {mode:?}: cards {} and {} overlap: {:?} vs {:?}",
                    card_rects[i].0,
                    card_rects[j].0,
                    card_rects[i].1,
                    card_rects[j].1
                );
            }
        }

        let pill_rects: Vec<_> = g
            .pills
            .iter()
            .filter(|p| !p.hidden_transitive)
            .filter_map(|p| p.route.as_ref().map(|rt| (&p.id, rt.pill_rect)))
            .collect();
        assert!(!pill_rects.is_empty());

        for (pid, pr) in &pill_rects {
            for (cid, cr) in &card_rects {
                assert!(
                    !pr.intersects(*cr),
                    "mode {mode:?}: pill {pid} ({pr:?}) overlaps card {cid} ({cr:?})"
                );
            }
        }
        for i in 0..pill_rects.len() {
            for j in (i + 1)..pill_rects.len() {
                assert!(
                    !pill_rects[i].1.intersects(pill_rects[j].1),
                    "mode {mode:?}: pills {} and {} overlap: {:?} vs {:?}",
                    pill_rects[i].0,
                    pill_rects[j].0,
                    pill_rects[i].1,
                    pill_rects[j].1
                );
            }
        }
    }
}

#[test]
fn anti_hairball_rules_budget_bundling_transitive_focus_toggle_and_diff() {
    // 1. >18 cards auto-folds to <=18 visible cards.
    let mut big = VizGraph::new("huge-monorepo", VizMode::Explore, None, "main");
    for p in 0..5 {
        let pkg_id = format!("pkg:{p}");
        let mut card_ids = Vec::new();
        for c in 0..5 {
            let cid = format!("card:{p}_{c}");
            card_ids.push(cid.clone());
            big.cards.push(ComponentCard {
                id: cid,
                package_id: pkg_id.clone(),
                title: format!("fn_{p}_{c}"),
                kind: NodeKind::Function,
                file_path: format!("pkg{p}/mod.rs"),
                line_start: (c as u32 + 1) * 10,
                line_end: (c as u32 + 1) * 10 + 8,
                signature: "fn()".into(),
                ports: vec![],
                effects: vec![],
                diff_status: if p == 0 && c == 0 {
                    DiffStatus::Broken
                } else {
                    DiffStatus::Unchanged
                },
                test_status: TestStatus::Static(1),
                fan_in: 1,
                fan_out: 1,
                folded_members: 0,
                relevance: (5 - p) as f32,
                hidden_by_diff: false,
                hidden_by_budget: false,
                rect: None,
            });
        }
        big.packages.push(CompoundPackage {
            id: pkg_id,
            name: format!("pkg-{p}"),
            language: "rust".into(),
            layer_rank: 0,
            collapsed: false,
            card_ids,
            direct_dependents_r: (5 - p) as u32,
            is_island: false,
            is_generated: false,
            diff_status: if p == 0 {
                DiffStatus::Broken
            } else {
                DiffStatus::Unchanged
            },
            hidden_unchanged_cards: 0,
            rect: None,
        });
    }
    assert_eq!(big.cards.len(), 25);
    layout_graph(&mut big);
    assert!(
        big.stats.visible_cards <= 18,
        "expected <=18 visible cards, got {}",
        big.stats.visible_cards
    );
    assert!(big.stats.folded_packages >= 2);
    assert!(!big.packages[0].collapsed, "Broken package must not auto-fold first");

    // 5. Progressive toggle_package keeps <=18 budget when expanding a folded package.
    let collapsed_id = big
        .packages
        .iter()
        .find(|p| p.collapsed)
        .expect("at least one folded pkg")
        .id
        .clone();
    assert!(toggle_package(&mut big, &collapsed_id));
    assert!(
        !big.packages.iter().find(|p| p.id == collapsed_id).unwrap().collapsed,
        "toggled package should now be expanded"
    );
    assert!(big.stats.visible_cards <= 18);

    // 2. Parallel call bundling + 3. Transitive reduction preserving Broken/Contract edges.
    let mut tr = VizGraph::new("tr-test", VizMode::Explore, Some("main".into()), "HEAD");
    tr.packages.push(CompoundPackage {
        id: "pkg:core".into(),
        name: "core".into(),
        language: "rust".into(),
        layer_rank: 0,
        collapsed: false,
        card_ids: vec!["a".into(), "b".into(), "c".into()],
        direct_dependents_r: 3,
        is_island: false,
        is_generated: false,
        diff_status: DiffStatus::Unchanged,
        hidden_unchanged_cards: 0,
        rect: None,
    });
    for id in ["a", "b", "c"] {
        tr.cards.push(ComponentCard {
            id: id.into(),
            package_id: "pkg:core".into(),
            title: format!("fn_{id}"),
            kind: NodeKind::Function,
            file_path: "core/lib.rs".into(),
            line_start: 1,
            line_end: 5,
            signature: String::new(),
            ports: vec![],
            effects: vec![],
            diff_status: DiffStatus::Unchanged,
            test_status: TestStatus::Untested,
            fan_in: 0,
            fan_out: 0,
            folded_members: 0,
            relevance: 1.0,
            hidden_by_diff: false,
            hidden_by_budget: false,
            rect: None,
        });
    }
    tr.pills = vec![
        // Two parallel Call edges A -> B should bundle into 1 pill with edge_count == 2.
        BundledCallPill {
            id: "ab1".into(),
            src_card: "a".into(),
            dst_card: "b".into(),
            src_port: "o".into(),
            dst_port: "i".into(),
            port_kind: PortKind::Call,
            edge_count: 1,
            confidence_min: 0.9,
            synthesized_by: None,
            observed: false,
            guard_summary: None,
            diff_status: DiffStatus::Unchanged,
            is_back_edge: false,
            hidden_transitive: false,
            edges: vec![],
            route: None,
        },
        BundledCallPill {
            id: "ab2".into(),
            src_card: "a".into(),
            dst_card: "b".into(),
            src_port: "o".into(),
            dst_port: "i".into(),
            port_kind: PortKind::Call,
            edge_count: 1,
            confidence_min: 0.7,
            synthesized_by: None,
            observed: true,
            guard_summary: None,
            diff_status: DiffStatus::Modified,
            is_back_edge: false,
            hidden_transitive: false,
            edges: vec![],
            route: None,
        },
        // B -> C
        BundledCallPill {
            id: "bc".into(),
            src_card: "b".into(),
            dst_card: "c".into(),
            src_port: "o".into(),
            dst_port: "i".into(),
            port_kind: PortKind::Call,
            edge_count: 1,
            confidence_min: 1.0,
            synthesized_by: None,
            observed: false,
            guard_summary: None,
            diff_status: DiffStatus::Unchanged,
            is_back_edge: false,
            hidden_transitive: false,
            edges: vec![],
            route: None,
        },
        // A -> C plain Call shortcut (MUST be hidden by transitive reduction).
        BundledCallPill {
            id: "ac_call".into(),
            src_card: "a".into(),
            dst_card: "c".into(),
            src_port: "o".into(),
            dst_port: "i".into(),
            port_kind: PortKind::Call,
            edge_count: 1,
            confidence_min: 1.0,
            synthesized_by: None,
            observed: false,
            guard_summary: None,
            diff_status: DiffStatus::Unchanged,
            is_back_edge: false,
            hidden_transitive: false,
            edges: vec![],
            route: None,
        },
        // A -> C Contract (Http) shortcut (MUST NEVER be hidden!).
        BundledCallPill {
            id: "ac_http".into(),
            src_card: "a".into(),
            dst_card: "c".into(),
            src_port: "o".into(),
            dst_port: "i".into(),
            port_kind: PortKind::Http,
            edge_count: 1,
            confidence_min: 1.0,
            synthesized_by: None,
            observed: false,
            guard_summary: None,
            diff_status: DiffStatus::Unchanged,
            is_back_edge: false,
            hidden_transitive: false,
            edges: vec![],
            route: None,
        },
        // A -> C Broken Export shortcut (MUST NEVER be hidden!).
        BundledCallPill {
            id: "ac_broken".into(),
            src_card: "a".into(),
            dst_card: "c".into(),
            src_port: "o".into(),
            dst_port: "i".into(),
            port_kind: PortKind::Export,
            edge_count: 1,
            confidence_min: 1.0,
            synthesized_by: None,
            observed: false,
            guard_summary: None,
            diff_status: DiffStatus::Broken,
            is_back_edge: false,
            hidden_transitive: false,
            edges: vec![],
            route: None,
        },
    ];
    layout_graph(&mut tr);

    let ab = tr
        .pills
        .iter()
        .find(|p| p.src_card == "a" && p.dst_card == "b" && p.port_kind == PortKind::Call)
        .expect("bundled A->B pill");
    assert_eq!(ab.edge_count, 2);
    assert_eq!(ab.diff_status, DiffStatus::Modified);
    assert!(ab.observed);

    let ac_call = tr.pills.iter().find(|p| p.id == "ac_call").unwrap();
    let ac_http = tr.pills.iter().find(|p| p.id == "ac_http").unwrap();
    let ac_broken = tr.pills.iter().find(|p| p.id == "ac_broken").unwrap();
    assert!(ac_call.hidden_transitive, "plain Call shortcut should be reduced");
    assert!(!ac_http.hidden_transitive, "Contract HTTP edge must never be dropped");
    assert!(!ac_broken.hidden_transitive, "Broken edge must never be dropped");
    assert_eq!(tr.stats.hidden_shortcuts_count, 1);

    // 4. Focus-cone dimming opacities.
    let mut focus_g = build_monorepo_fixture(VizMode::Flow);
    focus_g.focus_card_id = Some("card:charge-invoice".into());
    layout_graph(&mut focus_g);
    let cone = compute_focus_cone(&focus_g);
    assert!((cone.card("card:charge-invoice") - 1.0).abs() < 1e-4);
    assert!((cone.card("card:handle-checkout") - 1.0).abs() < 1e-4);
    assert!((cone.card("card:checkout-btn") - UNRELATED_CARD_OPACITY).abs() < 1e-4);
    assert!((cone.pill("pill:4") - 1.0).abs() < 1e-4);
    assert!((cone.pill("pill:1") - 0.08).abs() < 1e-4);

    // 5. Cards on a matched flow path, and the edges between them, are never dimmed.
    focus_g.stats.flow_card_ids = focus_g.cards.iter().map(|c| c.id.clone()).collect();
    let cone = compute_focus_cone(&focus_g);
    assert!(focus_g.cards.iter().all(|c| (cone.card(&c.id) - 1.0).abs() < 1e-4));
    assert!((cone.pill("pill:1") - 1.0).abs() < 1e-4);

    // 6. Diff-first subtraction collapses untouched packages outside 1-hop blast.
    let mut diff_g = build_monorepo_fixture(VizMode::Diff);
    assert!(diff_g.diff_only);
    enforce_anti_hairball(&mut diff_g);
    let web_pkg = diff_g
        .packages
        .iter()
        .find(|p| p.id == "pkg:web-checkout")
        .unwrap();
    // card:api-client is 1-hop from modified card:handle-checkout, while card:checkout-btn is 2-hop (hidden).
    let btn = diff_g
        .cards
        .iter()
        .find(|c| c.id == "card:checkout-btn")
        .unwrap();
    assert!(btn.hidden_by_diff, "2-hop unchanged card should be subtracted");
    assert_eq!(web_pkg.hidden_unchanged_cards, 1);
    assert!(diff_g.stats.hidden_unchanged_count >= 1);
}

#[test]
fn standalone_svg_is_github_safe_and_pure_presentation() {
    let mut g = build_monorepo_fixture(VizMode::Flow);
    layout_graph(&mut g);
    let svg = render_svg(&g, ThemeMode::Light);

    let lower = svg.to_ascii_lowercase();
    assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
    assert!(!lower.contains("<script"), "SVG must contain zero <script>");
    assert!(
        !lower.contains("<foreignobject"),
        "SVG must contain zero <foreignObject>"
    );

    // Strip the single allowed SVG namespace URI and ensure zero http:// or https:// remain.
    let stripped = lower.replace("xmlns=\"http://www.w3.org/2000/svg\"", "");
    assert!(
        !stripped.contains("http://") && !stripped.contains("https://"),
        "SVG must contain zero external URLs"
    );
    assert!(svg.contains("Where the graph stops"));
    assert!(svg.contains("chargeInvoice"));
    assert!(svg.contains("#F7F6F2"));
}

#[test]
fn offline_html_size_budget_and_zero_external_urls() {
    let mut g = build_monorepo_fixture(VizMode::Flow);
    layout_graph(&mut g);
    let html = render_html(&g, ThemeMode::Light);

    assert!(html.starts_with("<!doctype html>"));
    assert!(html.contains("<script id=\"pano-viz-data\" type=\"application/json\">"));
    assert!(html.contains("</html>"));

    let size_bytes = html.len();
    eprintln!("[pano-viz metric] offline html size: {size_bytes} bytes ({:.2} KB)", size_bytes as f64 / 1024.0);
    assert!(
        size_bytes < 55 * 1024,
        "offline HTML exceeded 55 KB budget: {size_bytes} bytes"
    );

    let stripped = html
        .to_ascii_lowercase()
        .replace("xmlns=\"http://www.w3.org/2000/svg\"", "");
    assert!(
        !stripped.contains("http://") && !stripped.contains("https://"),
        "offline HTML must contain zero external URLs"
    );
}

#[test]
fn terminal_preview_protocols_and_valid_png_encoder() {
    assert_eq!(
        detect_terminal_protocol_with(|k| (k == "KITTY_WINDOW_ID").then(|| "1".into())),
        TerminalProtocol::Kitty
    );
    assert_eq!(
        detect_terminal_protocol_with(|k| (k == "ITERM_SESSION_ID").then(|| "s1".into())),
        TerminalProtocol::ITerm2
    );
    assert_eq!(
        detect_terminal_protocol_with(|k| (k == "TERM").then(|| "foot".into())),
        TerminalProtocol::Sixel
    );
    assert_eq!(
        detect_terminal_protocol_with(|k| match k {
            "KITTY_WINDOW_ID" => Some("1".into()),
            "TMUX" => Some("/tmp/tmux-1".into()),
            _ => None,
        }),
        TerminalProtocol::UnicodeHalfBlock
    );

    let mut g = build_monorepo_fixture(VizMode::Flow);
    layout_graph(&mut g);

    // Pure-Rust PNG validation: signature + IHDR + IDAT + IEND.
    let png = render_graph_png(&g, ThemeMode::Dark, 320, 180);
    assert_eq!(&png[0..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
    assert_eq!(&png[12..16], b"IHDR");
    assert!(png.windows(4).any(|w| w == b"IDAT"));
    assert_eq!(&png[png.len() - 8..png.len() - 4], b"IEND");

    let kitty = render_terminal_preview(
        &g,
        TerminalRenderOptions {
            protocol: TerminalProtocol::Kitty,
            pixel_width: 240,
            pixel_height: 140,
            ..TerminalRenderOptions::default()
        },
    );
    assert!(kitty.starts_with("\x1b_Gf=100,a=T,"));

    let iterm = render_terminal_preview(
        &g,
        TerminalRenderOptions {
            protocol: TerminalProtocol::ITerm2,
            pixel_width: 240,
            pixel_height: 140,
            ..TerminalRenderOptions::default()
        },
    );
    assert!(iterm.starts_with("\x1b]1337;File=inline=1;"));
    assert!(iterm.ends_with('\x07'));

    let sixel = render_terminal_preview(
        &g,
        TerminalRenderOptions {
            protocol: TerminalProtocol::Sixel,
            pixel_width: 180,
            pixel_height: 108,
            ..TerminalRenderOptions::default()
        },
    );
    assert!(sixel.starts_with("\x1bPq"));
    assert!(sixel.ends_with("\x1b\\"));

    let half = render_terminal_preview(
        &g,
        TerminalRenderOptions {
            protocol: TerminalProtocol::UnicodeHalfBlock,
            cols: 60,
            rows: 16,
            no_color: false,
            ..TerminalRenderOptions::default()
        },
    );
    assert!(half.contains('▀'));
    assert!(half.contains("acme-commerce"));
}

fn http_raw_request(addr: std::net::SocketAddr, raw_req: &str) -> String {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("set_read_timeout");
    stream.write_all(raw_req.as_bytes()).expect("write req");
    stream.flush().expect("flush");
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    resp
}

#[test]
fn serve_loopback_e2e_token_auth_sse_intent_and_clean_shutdown() {
    let mut g = build_monorepo_fixture(VizMode::Flow);
    layout_graph(&mut g);

    let server = BrowserSyncServer::start(g, ThemeMode::Light).expect("start loopback server");
    let addr = server.addr();
    let port = server.port();
    let token = server.token().to_string();
    assert_eq!(token.len(), 32);
    assert!(server.url().starts_with(&format!("http://127.0.0.1:{port}/?token=")));

    // 1. Missing/invalid token rejected with 403.
    let bad_tok = http_raw_request(
        addr,
        &format!("GET /?token=deadbeef HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    );
    assert!(bad_tok.starts_with("HTTP/1.1 403 Forbidden"), "got: {bad_tok}");

    // 2. Foreign Host header (DNS rebinding) rejected with 403 even with valid token.
    let bad_host = http_raw_request(
        addr,
        &format!("GET /?token={token} HTTP/1.1\r\nHost: evil.example.com:{port}\r\n\r\n"),
    );
    assert!(bad_host.starts_with("HTTP/1.1 403 Forbidden"), "got: {bad_host}");

    // 3. Valid token on GET / returns 200 OK with CSP + interactive HTML.
    let ok_html = http_raw_request(
        addr,
        &format!("GET /?token={token} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    );
    assert!(ok_html.starts_with("HTTP/1.1 200 OK"));
    assert!(ok_html.contains("Content-Security-Policy: default-src 'none'"));
    assert!(ok_html.contains("<!doctype html>"));
    assert!(ok_html.contains(&token));

    // 4. Live SSE stream receives pushed SyncEvent.
    let mut sse_stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).expect("sse connect");
    sse_stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("sse timeout");
    let sse_req = format!(
        "GET /events?token={token} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept: text/event-stream\r\n\r\n"
    );
    sse_stream.write_all(sse_req.as_bytes()).expect("write sse");
    sse_stream.flush().expect("flush sse");

    let mut sse_reader = BufReader::new(sse_stream);
    let mut header_buf = String::new();
    loop {
        let mut line = String::new();
        let n = sse_reader.read_line(&mut line).expect("read sse header");
        assert!(n > 0);
        header_buf.push_str(&line);
        if line == "\r\n" {
            break;
        }
    }
    assert!(header_buf.starts_with("HTTP/1.1 200 OK"));
    assert!(header_buf.contains("text/event-stream"));

    // Read initial `: connected\n\n` handshake so server has registered the SSE client.
    let mut conn_line = String::new();
    sse_reader.read_line(&mut conn_line).expect("connected line");
    assert_eq!(conn_line.trim(), ": connected");
    let mut blank = String::new();
    sse_reader.read_line(&mut blank).expect("blank line");

    // Push focus_node event from TUI -> Browser.
    let delivered = server.push_event(SyncEvent::FocusNode {
        id: "card:charge-invoice".into(),
    });
    assert_eq!(delivered, 1);

    let mut ev_line = String::new();
    let mut data_line = String::new();
    sse_reader.read_line(&mut ev_line).expect("ev_line");
    sse_reader.read_line(&mut data_line).expect("data_line");
    assert_eq!(ev_line.trim(), "event: focus_node");
    assert!(data_line.contains("card:charge-invoice"));

    // 5. POST /intent delivers BrowserIntent to TUI receiver channel.
    let body = r#"{"op":"stage_basket","id":"card:charge-invoice"}"#;
    let post_resp = http_raw_request(
        addr,
        &format!(
            "POST /intent?token={token} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    );
    assert!(post_resp.starts_with("HTTP/1.1 200 OK"), "got: {post_resp}");
    let intent = server
        .recv_intent_timeout(Duration::from_secs(2))
        .expect("intent received");
    assert_eq!(
        intent,
        BrowserIntent {
            op: IntentOp::StageBasket,
            id: "card:charge-invoice".into(),
        }
    );

    // 6. Clean shutdown drops listener and sends shutdown event.
    server.shutdown();
    let connect_after = TcpStream::connect_timeout(&addr, Duration::from_millis(250));
    assert!(
        connect_after.is_err(),
        "listener should be closed after shutdown"
    );
}

#[test]
fn cycle_removal_marks_back_edges_without_distorting_ranks() {
    let mut g = build_monorepo_fixture(VizMode::Flow);
    // Add a reverse retry edge from retry-worker back to charge-invoice (2-cycle)
    // and a 3-package feedback edge from ledger-db back to api-gateway.
    g.pills.push(BundledCallPill {
        id: "pill:back-retry".into(),
        src_card: "card:retry-worker".into(),
        dst_card: "card:charge-invoice".into(),
        src_port: "p17".into(),
        dst_port: "p11".into(),
        port_kind: PortKind::Event,
        edge_count: 1, // lighter than forward pill:7 (edge_count = 2) -> must become back-edge
        confidence_min: 0.9,
        synthesized_by: Some("event-bus".into()),
        observed: false,
        guard_summary: None,
        diff_status: DiffStatus::Unchanged,
        is_back_edge: false,
        hidden_transitive: false,
        edges: vec![],
        route: None,
    });
    g.pills.push(BundledCallPill {
        id: "pill:back-macro".into(),
        src_card: "card:audit-sink".into(),
        dst_card: "card:handle-checkout".into(),
        src_port: "p20".into(),
        dst_port: "p5".into(),
        port_kind: PortKind::Event,
        edge_count: 1,
        confidence_min: 0.8,
        synthesized_by: Some("audit-hook".into()),
        observed: false,
        guard_summary: None,
        diff_status: DiffStatus::Unchanged,
        is_back_edge: false,
        hidden_transitive: false,
        edges: vec![],
        route: None,
    });

    layout_graph(&mut g);

    let retry = g.pills.iter().find(|p| p.id == "pill:back-retry").unwrap();
    let macro_back = g.pills.iter().find(|p| p.id == "pill:back-macro").unwrap();
    assert!(retry.is_back_edge, "lighter 2-cycle edge must be marked back-edge");
    assert!(macro_back.is_back_edge, "3-pkg feedback arc must be marked back-edge");
    assert_eq!(g.stats.back_edges, 2);

    // Every card and pill still has zero AABB overlap.
    let card_rects: Vec<_> = g.cards.iter().filter_map(|c| c.rect).collect();
    for pill in &g.pills {
        if let Some(route) = &pill.route {
            for cr in &card_rects {
                assert!(!route.pill_rect.intersects(*cr));
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Edge labels and card contrast, read back from the rendered SVG
// ---------------------------------------------------------------------------------------------

/// Value of `name="..."` in one SVG tag.
fn attr<'a>(tag: &'a str, name: &str) -> &'a str {
    tag.split_once(&format!(" {name}=\""))
        .and_then(|(_, rest)| rest.split_once('"'))
        .unwrap_or_else(|| panic!("no {name} in {tag}"))
        .0
}

fn num(tag: &str, name: &str) -> f32 {
    attr(tag, name).parse().unwrap()
}

/// The text of each `<g class="{class}" ...>` group up to its `</g>`.
fn groups<'a>(svg: &'a str, class: &str) -> Vec<&'a str> {
    svg.split(&format!("<g class=\"{class}\""))
        .skip(1)
        .map(|rest| rest.split_once("</g>").unwrap().0)
        .collect()
}

fn tag<'a>(group: &'a str, name: &str) -> &'a str {
    let rest = group.split_once(&format!("<{name} ")).unwrap().1;
    // Keep one leading space, so that `attr` finds the first attribute too.
    let start = group.len() - rest.len() - 1;
    group[start..].split_once('>').unwrap().0
}

/// Midpoint of a path: `B(0.5)` of a cubic, or the middle of the middle segment of a polyline
/// with rounded corners.
fn path_midpoint(d: &str) -> (f32, f32) {
    let mut corners: Vec<(f32, f32)> = Vec::new();
    let mut tokens = d.split(' ');
    let point = |tokens: &mut std::str::Split<'_, char>| {
        let (x, y) = tokens.next().unwrap().split_once(',').unwrap();
        (x.parse::<f32>().unwrap(), y.parse::<f32>().unwrap())
    };
    while let Some(command) = tokens.next() {
        match command {
            "M" | "L" => corners.push(point(&mut tokens)),
            "Q" => {
                // The control point is the corner. The `L` before it stops short of the corner.
                *corners.last_mut().unwrap() = point(&mut tokens);
                point(&mut tokens);
            }
            "C" => {
                let (p0, p1) = (corners[0], point(&mut tokens));
                let (p2, p3) = (point(&mut tokens), point(&mut tokens));
                return (
                    (p0.0 + 3.0 * p1.0 + 3.0 * p2.0 + p3.0) / 8.0,
                    (p0.1 + 3.0 * p1.1 + 3.0 * p2.1 + p3.1) / 8.0,
                );
            }
            other => panic!("unexpected path command {other} in {d}"),
        }
    }
    assert_eq!(corners.len() % 2, 0, "no middle segment: {d}");
    let (a, b) = (corners[corners.len() / 2 - 1], corners[corners.len() / 2]);
    ((a.0 + b.0) / 2.0, (a.1 + b.1) / 2.0)
}

/// Checks every edge label in the rendered SVG. Returns how many labels there are.
fn assert_labels_sit_on_their_edges(g: &VizGraph, context: &str) -> usize {
    let svg = render_svg(g, ThemeMode::Light);
    let (edges, pills) = (groups(&svg, "viz-edge"), groups(&svg, "viz-pill"));
    assert_eq!(edges.len(), pills.len(), "{context}");
    let cards: Vec<_> = g.cards.iter().filter_map(|c| c.rect).collect();
    let mut placed: Vec<LayoutRect> = Vec::new();
    for (edge, pill) in edges.iter().zip(&pills) {
        let id = attr(edge, "data-pill-id");
        assert_eq!(id, attr(pill, "data-pill-id"));
        let (mid_x, mid_y) = path_midpoint(attr(tag(edge, "path"), "d"));
        let rect = tag(pill, "rect");
        let r = LayoutRect {
            x: num(rect, "x"),
            y: num(rect, "y"),
            w: num(rect, "width"),
            h: num(rect, "height"),
        };
        let off = (r.x + r.w / 2.0 - mid_x).hypot(r.y + r.h / 2.0 - mid_y);
        assert!(off <= 2.0, "{context}: label of {id} is {off}px off its edge: {pill}");
        assert!((num(tag(pill, "text"), "x") - mid_x).abs() <= 2.0, "{context}: {pill}");
        assert!(attr(rect, "fill").starts_with('#') && !pill.contains("fill-opacity"), "{pill}");
        for other in cards.iter().chain(&placed) {
            assert!(!r.intersects(*other), "{context}: label of {id} covers {other:?}");
        }
        placed.push(r);
    }
    placed.len()
}

#[test]
fn edge_labels_sit_on_the_midpoint_of_their_edge() {
    const MODES: [VizMode; 4] = [VizMode::Flow, VizMode::Explore, VizMode::Diff, VizMode::Contracts];
    for mode in MODES {
        let mut g = build_monorepo_fixture(mode);
        layout_graph(&mut g);
        assert!(assert_labels_sit_on_their_edges(&g, &format!("fixture {mode:?}")) > 0);
    }

    // Random graphs: 1 to 4 packages, 2 to 18 cards, up to 60 edges, long and short labels.
    let base = build_monorepo_fixture(VizMode::Flow);
    let mut labels = 0;
    for seed in 0..240u64 {
        let mut rng = seed;
        let mut pick = |n: usize| {
            rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            ((rng >> 33) as usize) % n
        };
        let mode = MODES[seed as usize % MODES.len()];
        let mut g = VizGraph::new("random", mode, None, "HEAD");
        g.show_transitive_shortcuts = pick(2) == 0;
        for p in 0..1 + pick(4) {
            let mut pkg = base.packages[0].clone();
            (pkg.id, pkg.name) = (format!("pkg{p}"), format!("pkg{p}"));
            pkg.card_ids.clear();
            pkg.collapsed = pick(8) == 0;
            g.packages.push(pkg);
        }
        for c in 0..2 + pick(17) {
            let mut card = base.cards[pick(base.cards.len())].clone();
            card.id = format!("c{c}");
            let pkg = pick(g.packages.len());
            card.package_id = g.packages[pkg].id.clone();
            g.packages[pkg].card_ids.push(card.id.clone());
            g.cards.push(card);
        }
        for e in 0..1 + pick(60) {
            let mut pill = base.pills[pick(base.pills.len())].clone();
            pill.id = format!("e{e}");
            pill.src_card = format!("c{}", pick(g.cards.len()));
            pill.dst_card = format!("c{}", pick(g.cards.len()));
            pill.edge_count = [1, 2, 1234][pick(3)];
            g.pills.push(pill);
        }
        layout_graph(&mut g);
        labels += assert_labels_sit_on_their_edges(&g, &format!("seed {seed} {mode:?}"));
    }
    assert!(labels > 1000, "only {labels} labels checked");
}

fn relative_luminance(rgb: [f32; 3]) -> f32 {
    let linear = rgb.map(|v| {
        let v = v / 255.0;
        if v <= 0.04045 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
    });
    0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]
}

fn contrast(a: [f32; 3], b: [f32; 3]) -> f32 {
    let (a, b) = (relative_luminance(a), relative_luminance(b));
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

#[test]
fn overview_cards_are_readable_in_both_themes() {
    let mut g = build_monorepo_fixture(VizMode::Explore);
    // An overview without a query focuses the card with the most edges.
    g.focus_card_id = Some("card:charge-invoice".into());
    layout_graph(&mut g);
    for theme in [ThemeMode::Light, ThemeMode::Dark] {
        let rgb = |hex: &str| {
            assert!(hex.len() == 7 && hex.starts_with('#'), "not an opaque color: {hex}");
            pano_viz::ir::parse_hex_rgb(hex).map(f32::from)
        };
        let pal = pano_viz::Palette::for_theme(theme);
        let (canvas, package) = (rgb(pal.bg_base), rgb(pal.bg_elev));
        let svg = render_svg(&g, theme);
        let cards = groups(&svg, "viz-card");
        assert_eq!(cards.len(), 9);
        let dimmed = cards.iter().filter(|c| num(c, "opacity") < 1.0).count();
        assert!(dimmed > 0, "the fixture must have cards outside the focus cone");
        for card in cards {
            let opacity = num(card, "opacity");
            // What the reader sees: the card color over the package behind it.
            let seen = |hex: &str| {
                let color = rgb(hex);
                [0, 1, 2].map(|i| color[i] * opacity + package[i] * (1.0 - opacity))
            };
            let rect = tag(card, "rect");
            let (fill, stroke) = (seen(attr(rect, "fill")), seen(attr(rect, "stroke")));
            assert!(fill != canvas && fill != package, "{theme:?}: {rect}");
            for (what, behind) in [("canvas", canvas), ("package", package), ("fill", fill)] {
                let ratio = contrast(stroke, behind);
                assert!(ratio >= 3.0, "{theme:?}: border against {what} is {ratio}: {rect}");
            }
            for text in card.split("<text").skip(1) {
                let ratio = contrast(seen(attr(text, "fill")), fill);
                assert!(ratio >= 4.5, "{theme:?}: text contrast is {ratio}: {text}");
            }
        }
    }
    // The page script dims cards with the same value.
    let script = format!("nbr.has(cid)?'1.00':'{UNRELATED_CARD_OPACITY:.2}'");
    assert!(render_html(&g, ThemeMode::Dark).contains(&script));
}
