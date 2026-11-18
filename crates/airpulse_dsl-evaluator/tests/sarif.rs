#[path = "golden/_stubs/stubs.rs"]
mod stubs;

use airpulse_dsl_evaluator::schema::EVENT_FIELD_TARGET;
use airpulse_dsl_evaluator::{
    Engine, OfflineAuditSink, ProblemView, RunMode, Snapshot, StaticTopology, fixtures, to_sarif,
};
use airpulse_dsl_ir::FieldIdx;
use airpulse_dsl_store::{EventNode, EventProvenance, Limits};
use airpulse_dsl_types::{EventId, EventTime, EventType, ProblemKind, SarifId, ScopeId, Severity};

fn t(ms: i64) -> EventTime {
    EventTime::from_millis(ms)
}

fn session_scope() -> ScopeId {
    ScopeId::session((0x0a00_0001, 443), (0x0a00_0002, 51234))
}

fn evt(
    id: u64,
    event_type: &str,
    time_ms: i64,
    scope: ScopeId,
    fields: Vec<(FieldIdx, i64)>,
) -> EventNode {
    EventNode::new(
        EventId::new(id),
        EventType::new(event_type),
        t(time_ms),
        scope,
        fields,
        EventProvenance::default(),
    )
}

fn rtx(id: u64, time_ms: i64, scope: ScopeId, segment_size: i64) -> EventNode {
    evt(
        id,
        "tcp.retransmission_burst",
        time_ms,
        scope,
        vec![(fixtures::F_SEGMENT_SIZE, segment_size)],
    )
}

type OfflineEngine<'img> = Engine<'img, StaticTopology, OfflineAuditSink>;

fn offline_engine(img: &airpulse_dsl_ir::ProgramImage, topo: StaticTopology) -> OfflineEngine<'_> {
    Engine::new(
        img,
        topo,
        OfflineAuditSink::new(),
        Limits::default(),
        RunMode::Offline,
    )
}

#[test]
fn g01_sarif_snapshot_contains_expected_rule_id() {
    let img = fixtures::rule3_pmtud();
    let topo = StaticTopology::new(Limits::default().max_topology_hops);
    let mut eng = offline_engine(&img, topo);
    let s = session_scope();

    eng.ingest(rtx(1, 10_000, s, 1500));
    eng.ingest(evt(2, "icmp.ptb", 10_400, s, vec![]));
    eng.finish();

    let snap = eng.snapshot();
    assert_eq!(
        snap.problems[0]
            .cause_kinds
            .iter()
            .map(|k| k.as_str())
            .collect::<Vec<_>>(),
        vec!["PmtudBlackhole"]
    );
    let sarif = to_sarif(&snap);
    assert!(sarif.contains("\"ruleId\":\"l3_pmtud_blackhole\""));
    assert!(sarif.contains("\"causes\":[\"PmtudBlackhole\"]"));
    insta::assert_snapshot!("g01_minimal_sarif", sarif);
}

#[test]
fn sarif_is_deterministic_for_same_snapshot() {
    let img = fixtures::rule3_pmtud();
    let s = session_scope();

    let mut eng_a = offline_engine(
        &img,
        StaticTopology::new(Limits::default().max_topology_hops),
    );
    eng_a.ingest(rtx(1, 10_000, s, 1500));
    eng_a.ingest(evt(2, "icmp.ptb", 10_400, s, vec![]));
    eng_a.finish();
    let snap_a = eng_a.snapshot();

    let mut eng_b = offline_engine(
        &img,
        StaticTopology::new(Limits::default().max_topology_hops),
    );
    eng_b.ingest(rtx(1, 10_000, s, 1500));
    eng_b.ingest(evt(2, "icmp.ptb", 10_400, s, vec![]));
    eng_b.finish();
    let snap_b = eng_b.snapshot();

    assert_eq!(to_sarif(&snap_a), to_sarif(&snap_b));
}

#[test]
fn superseded_problems_are_excluded_from_results() {
    let img = fixtures::rule8_suppression(stubs::device_unreachable_stub_rules());
    let (r1, r2) = (ScopeId::port(1, 1), ScopeId::port(2, 1));
    let mut topo = StaticTopology::new(Limits::default().max_topology_hops);
    topo.upstream_edge(r1, r2);
    let mut eng = offline_engine(&img, topo);
    let k1 = eng.intern_scope(r1);
    let k2 = eng.intern_scope(r2);

    eng.ingest(evt(
        1,
        stubs::STUB_EVENT_TYPE,
        1_000,
        ScopeId::GLOBAL,
        vec![(EVENT_FIELD_TARGET, k1)],
    ));
    eng.ingest(evt(
        2,
        stubs::STUB_EVENT_TYPE,
        2_000,
        ScopeId::GLOBAL,
        vec![(EVENT_FIELD_TARGET, k2)],
    ));
    eng.finish();

    let snap = eng.snapshot();
    assert_eq!(snap.problems.iter().filter(|p| p.superseded).count(), 1);

    let sarif = to_sarif(&snap);
    assert_eq!(
        sarif
            .matches("\"ruleId\":\"ap_device_unreachable\"")
            .count(),
        1
    );
}

#[test]
fn escaping_handles_quotes_backslashes_and_newlines() {
    let snapshot = Snapshot {
        causes: Vec::new(),
        problems: vec![ProblemView {
            scope: ScopeId::GLOBAL,
            kind: ProblemKind::new("kind\"slash\\line\nend"),
            target: ScopeId::GLOBAL,
            time: EventTime::from_millis(1),
            severity: Severity::Low,
            sarif_id: SarifId::new("id"),
            cause_kinds: vec![],
            evidence_fields: std::collections::BTreeMap::new(),
            superseded: false,
        }],
        audit: Vec::new(),
        coverage: Vec::new(),
    };

    let sarif = to_sarif(&snapshot);
    assert!(sarif.contains("kind\\\"slash\\\\line\\nend"));
}

#[test]
fn pii_dst_ip_in_sarif_evidence_respects_strict_privacy() {
    use airpulse_dsl_catalog::{EventOrBindingType, resolve_metric_path};
    use airpulse_dsl_evaluator::{SarifOptions, to_sarif_with_options};

    let img = fixtures::rule3_pmtud();
    let s = session_scope();
    let dst_idx = resolve_metric_path(
        EventOrBindingType::Event(&EventType::new("tcp.retransmission_burst")),
        "dst_ip",
    )
    .expect("dst_ip")
    .0;

    let mut eng_open = offline_engine(
        &img,
        StaticTopology::new(Limits::default().max_topology_hops),
    );
    eng_open.ingest(evt(
        1,
        "tcp.retransmission_burst",
        10_000,
        s,
        vec![(fixtures::F_SEGMENT_SIZE, 1500), (dst_idx, 0x0a00_0001)],
    ));
    eng_open.ingest(evt(2, "icmp.ptb", 10_400, s, vec![]));
    eng_open.finish();
    let open_sarif = to_sarif_with_options(&eng_open.snapshot(), SarifOptions::default());
    assert!(open_sarif.contains("\"dst_ip\":\"167772161\""));

    let mut eng_strict = offline_engine(
        &img,
        StaticTopology::new(Limits::default().max_topology_hops),
    );
    eng_strict = eng_strict.with_strict_privacy(true);
    eng_strict.ingest(evt(
        1,
        "tcp.retransmission_burst",
        10_000,
        s,
        vec![(fixtures::F_SEGMENT_SIZE, 1500), (dst_idx, 0x0a00_0001)],
    ));
    eng_strict.ingest(evt(2, "icmp.ptb", 10_400, s, vec![]));
    eng_strict.finish();
    let strict_sarif = eng_strict.sarif();
    assert!(strict_sarif.contains("\"dst_ip\":\"<redacted>\""));
    assert!(!strict_sarif.contains("\"dst_ip\":\"167772161\""));
}

#[test]
fn evidence_survives_ring_retention_and_remains_privacy_redacted() {
    use airpulse_dsl_catalog::{EventOrBindingType, resolve_metric_path};

    let img = fixtures::rule3_pmtud();
    let s = session_scope();
    let dst_idx = resolve_metric_path(
        EventOrBindingType::Event(&EventType::new("tcp.retransmission_burst")),
        "dst_ip",
    )
    .expect("dst_ip")
    .0;
    let mut eng = offline_engine(
        &img,
        StaticTopology::new(Limits::default().max_topology_hops),
    )
    .with_strict_privacy(true);
    eng.ingest(evt(
        1,
        "tcp.retransmission_burst",
        10_000,
        s,
        vec![(fixtures::F_SEGMENT_SIZE, 1500), (dst_idx, 0x0a00_0001)],
    ));
    eng.ingest(evt(2, "icmp.ptb", 10_400, s, vec![]));
    eng.advance_watermark(t(11_001));
    let before = eng.snapshot();
    assert_eq!(before.problems.len(), 1);
    assert_eq!(before.causes[0].confidence.value(), 85);
    assert_eq!(before.problems[0].evidence_fields["segment_size"], "1500");
    let sarif_before = eng.sarif();

    eng.advance_watermark(t(100_000));
    assert_eq!(eng.store().ring(s).expect("ring exists").len(), 0);
    let after = eng.snapshot();
    assert_eq!(
        after, before,
        "GC must not erase an accepted finding's evidence"
    );
    assert_eq!(eng.sarif(), sarif_before);
    assert!(eng.sarif().contains("\"dst_ip\":\"<redacted>\""));
    assert!(!eng.sarif().contains("167772161"));
}

#[test]
fn only_accepted_inference_witnesses_enter_the_archive() {
    let img = fixtures::rule3_pmtud();
    let s = session_scope();
    let mut eng = offline_engine(&img, StaticTopology::new(16));
    eng.ingest(rtx(1, 10_000, s, 1500));
    eng.ingest(evt(2, "icmp.ptb", 10_400, s, vec![]));
    eng.advance_watermark(t(11_001));
    // Same dedup window and different field values must not replace evidence.
    eng.ingest(rtx(3, 10_100, s, 9000));
    eng.ingest(evt(4, "icmp.echo", 12_000, s, vec![]));
    eng.advance_watermark(t(100_000));
    let part = eng.store().partition(s).unwrap();
    assert!(part.evidence_event(EventId::new(1)).is_some());
    assert!(part.evidence_event(EventId::new(2)).is_some());
    assert!(
        part.evidence_event(EventId::new(3)).is_none(),
        "dedup rejected this infer"
    );
    assert!(
        part.evidence_event(EventId::new(4)).is_none(),
        "unrelated input is not evidence"
    );
    drop(part);
    assert_eq!(
        eng.snapshot().problems[0].evidence_fields["segment_size"],
        "1500"
    );
}

#[test]
fn cause_capacity_rejection_does_not_archive_witnesses() {
    let img = fixtures::rule3_pmtud();
    let s = session_scope();
    let mut eng = Engine::new(
        &img,
        StaticTopology::new(16),
        OfflineAuditSink::new(),
        Limits {
            max_causes_per_scope: 0,
            ..Limits::default()
        },
        RunMode::Offline,
    );
    eng.ingest(rtx(1, 10_000, s, 1500));
    eng.ingest(evt(2, "icmp.ptb", 10_400, s, vec![]));
    eng.finish();
    assert!(eng.snapshot().causes.is_empty());
    let part = eng.store().partition(s).unwrap();
    assert!(part.evidence_event(EventId::new(1)).is_none());
    assert!(part.evidence_event(EventId::new(2)).is_none());
}

#[test]
fn graph_snapshot_rebuilds_evidence_for_duplicate_historical_problems() {
    use airpulse_dsl_store::{EdgeEndpoint, EvidenceEdge, EvidenceEdgeKind};
    let img = fixtures::rule3_pmtud();
    let scope = session_scope();
    let mut eng = offline_engine(
        &img,
        StaticTopology::new(Limits::default().max_topology_hops),
    );
    eng.ingest(rtx(1, 10_000, scope, 1500));
    eng.ingest(evt(2, "icmp.ptb", 10_400, scope, vec![]));
    eng.advance_watermark(t(11_001));
    {
        let mut part = eng.store().partition_mut(scope);
        let problem = part.problems()[0].clone();
        part.push_problem(problem);
    }
    let before = eng.snapshot();
    assert_eq!(before.problems.len(), 2);
    assert!(
        before
            .problems
            .iter()
            .all(|p| p.evidence_fields["segment_size"] == "1500")
    );
    {
        let mut part = eng.store().partition_mut(scope);
        let cause = part.problems()[0].evidence[0];
        part.retain_evidence_event(&rtx(50, 11_002, scope, 1200));
        part.edges.push(EvidenceEdge {
            kind: EvidenceEdgeKind::Supports,
            src: EdgeEndpoint::Event(EventId::new(50)),
            dst: cause,
        });
    }
    let after = eng.snapshot();
    assert_eq!(after.problems.len(), 2);
    assert!(
        after
            .problems
            .iter()
            .all(|p| p.evidence_fields["segment_size"] == "1200")
    );
    assert!(
        before
            .problems
            .iter()
            .all(|p| p.evidence_fields["segment_size"] == "1500")
    );
}
