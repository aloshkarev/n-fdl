//! Evidence JSON extraction and PII redaction (`10-catalog-abi.md` §11, ADR-009).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use airpulse_dsl_catalog::{events, resolve_event};
use airpulse_dsl_store::{EdgeEndpoint, EventNode, GraphStore, ProblemNode, SubGraph};
use airpulse_dsl_types::{NodeId, ScopeId};

const REDACTED: &str = "<redacted>";

/// Original per-problem traversal, kept as a regression oracle for the cache.
#[cfg(test)]
#[must_use]
fn collect_problem_evidence(
    store: &GraphStore,
    scope: ScopeId,
    problem: &ProblemNode,
    part: &SubGraph,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let ring = store.ring(scope);
    for cause_id in &problem.evidence {
        let Some(cause) = part.causes.values().find(|node| node.id == *cause_id) else {
            continue;
        };
        for edge in &part.edges {
            if edge.dst != cause.id {
                continue;
            }
            let EdgeEndpoint::Event(event_id) = edge.src else {
                continue;
            };
            let Some(event) = part
                .evidence_event(event_id)
                .or_else(|| ring.as_ref().and_then(|ring| ring.get(event_id)))
            else {
                continue;
            };
            merge_event_fields(&mut out, event);
        }
    }
    out
}

/// One partition's evidence fields, rebuilt for each graph snapshot. Never
/// retain this across snapshots: existing causes can receive more evidence.
pub(crate) struct SnapshotEvidence {
    by_cause: HashMap<NodeId, BTreeMap<String, String>>,
}

impl SnapshotEvidence {
    pub(crate) fn new(store: &GraphStore, scope: ScopeId, part: &SubGraph) -> Self {
        let mut by_cause: HashMap<_, _> = part
            .causes
            .values()
            .map(|cause| (cause.id, BTreeMap::new()))
            .collect();
        let ring = store.ring(scope);
        // Keep insertion order, including contradictory/neutral evidence. The
        // last field value wins exactly as in collect_problem_evidence.
        for edge in &part.edges {
            let Some(fields) = by_cause.get_mut(&edge.dst) else {
                continue;
            };
            let EdgeEndpoint::Event(event_id) = edge.src else {
                continue;
            };
            let Some(event) = part
                .evidence_event(event_id)
                .or_else(|| ring.as_ref().and_then(|ring| ring.get(event_id)))
            else {
                continue;
            };
            merge_event_fields(fields, event);
        }
        Self { by_cause }
    }

    pub(crate) fn collect(&self, problem: &ProblemNode) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        // Do not deduplicate or sort cause references: later causes override
        // earlier ones, including repeated references to the same cause.
        for cause in &problem.evidence {
            if let Some(fields) = self.by_cause.get(cause) {
                out.extend(
                    fields
                        .iter()
                        .map(|(name, value)| (name.clone(), value.clone())),
                );
            }
        }
        out
    }
}

fn merge_event_fields(out: &mut BTreeMap<String, String>, event: &EventNode) {
    let Some(schema) = resolve_event(event.event_type.as_str()) else {
        return;
    };
    for (field_idx, value) in event.fields() {
        let Some(field) = schema.fields.iter().find(|f| f.idx == *field_idx) else {
            continue;
        };
        out.insert(field.name.to_string(), value.to_string());
    }
    for (field_idx, values) in event.int_list_fields() {
        let Some(field) = schema.fields.iter().find(|f| f.idx == *field_idx) else {
            continue;
        };
        let rendered = values
            .iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        out.insert(field.name.to_string(), format!("[{rendered}]"));
    }
}

/// Returns every catalog field name marked `[pii]`.
#[must_use]
pub fn catalog_pii_field_names() -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for schema in events() {
        for field in schema.fields.iter().filter(|f| f.pii) {
            names.insert(field.name.to_string());
        }
    }
    names
}

/// Applies strict-privacy redaction to a flat evidence field map (ADR-009).
#[must_use]
pub fn redact_evidence_field_map(
    fields: &BTreeMap<String, String>,
    strict: bool,
) -> BTreeMap<String, String> {
    if !strict {
        return fields.clone();
    }
    let pii = catalog_pii_field_names();
    let mut redacted = BTreeMap::new();
    for (name, value) in fields {
        redacted.insert(
            name.clone(),
            if pii.contains(name) {
                REDACTED.to_string()
            } else {
                value.clone()
            },
        );
    }
    redacted
}

#[cfg(test)]
mod tests {
    use super::{catalog_pii_field_names, redact_evidence_field_map};
    use airpulse_dsl_catalog::{EventOrBindingType, resolve_metric_path};
    use airpulse_dsl_store::{EventNode, EventProvenance};
    use airpulse_dsl_types::{EventId, EventTime, EventType, ScopeId};
    use std::collections::BTreeMap;

    fn evidence_fixture() -> (
        airpulse_dsl_store::GraphStore,
        airpulse_dsl_store::SubGraph,
        ScopeId,
    ) {
        use airpulse_dsl_store::{
            EdgeEndpoint, EvidenceEdge, EvidenceEdgeKind, GraphStore, Limits, SubGraph,
        };
        use airpulse_dsl_types::{CauseKind, NodeId};
        let scope = ScopeId::access_point(1);
        let store = GraphStore::new(Limits::default());
        let mut part = SubGraph::new();
        for id in [10, 20] {
            part.upsert_cause(
                CauseKind::new(format!("cause{id}")),
                scope,
                EventTime::from_millis(0),
                NodeId::new(id),
                &[],
            );
        }
        // Deliberately non-sorted IDs: precedence is insertion order, not ID order.
        for (event, cause, retained, value) in
            [(9, 10, true, 90), (2, 10, false, 20), (7, 20, true, 70)]
        {
            let node = evidence_event(event, scope, value);
            if retained {
                part.retain_evidence_event(&node);
            } else {
                let _ = store.push_event(node);
            }
            part.edges.push(EvidenceEdge {
                kind: EvidenceEdgeKind::Supports,
                src: EdgeEndpoint::Event(EventId::new(event)),
                dst: NodeId::new(cause),
            });
        }
        // A ring copy must never override the retained witness with the same ID.
        let _ = store.push_event(evidence_event(7, scope, 999));
        for (src, dst) in [
            (EdgeEndpoint::Event(EventId::new(404)), 10),
            (EdgeEndpoint::Node(NodeId::new(7)), 10),
            (EdgeEndpoint::Event(EventId::new(7)), 404),
        ] {
            part.edges.push(EvidenceEdge {
                kind: EvidenceEdgeKind::Explains,
                src,
                dst: NodeId::new(dst),
            });
        }
        (store, part, scope)
    }

    fn evidence_event(id: u64, scope: ScopeId, value: i64) -> EventNode {
        let idx = resolve_metric_path(
            EventOrBindingType::Event(&EventType::new("tcp.retransmission_burst")),
            "dst_ip",
        )
        .expect("dst_ip")
        .0;
        EventNode::new(
            EventId::new(id),
            EventType::new("tcp.retransmission_burst"),
            EventTime::from_millis(id as i64),
            scope,
            vec![(idx, value)],
            EventProvenance::default(),
        )
    }

    fn evidence_problem(scope: ScopeId, ids: &[u64]) -> airpulse_dsl_store::ProblemNode {
        use airpulse_dsl_types::{NodeId, ProblemKind, SarifId, Severity};
        airpulse_dsl_store::ProblemNode {
            id: NodeId::new(100),
            kind: ProblemKind::new("test"),
            target: scope,
            time: EventTime::from_millis(10),
            severity: Severity::Medium,
            evidence: ids.iter().copied().map(NodeId::new).collect(),
            sarif_id: SarifId::new("test"),
            superseded: false,
        }
    }

    #[test]
    fn snapshot_evidence_preserves_edge_and_cause_order_and_missing_refs() {
        let (store, part, scope) = evidence_fixture();
        let cached = super::SnapshotEvidence::new(&store, scope, &part);
        for (ids, expected) in [
            (vec![10], Some("20")),
            (vec![20], Some("70")),
            (vec![10, 20], Some("70")),
            (vec![20, 10], Some("20")),
            (vec![10, 20, 10], Some("20")),
            (vec![404, 10, 404], Some("20")),
            (vec![404], None),
            (vec![], None),
        ] {
            let p = evidence_problem(scope, &ids);
            // Duplicate historical problems must produce identical field maps.
            for _ in 0..3 {
                let fields = super::collect_problem_evidence(&store, scope, &p, &part);
                assert_eq!(
                    fields.get("dst_ip").map(String::as_str),
                    expected,
                    "{ids:?}"
                );
                assert_eq!(fields.len(), usize::from(expected.is_some()));
                assert_eq!(cached.collect(&p), fields);
            }
        }
    }

    #[test]
    fn snapshot_evidence_refreshes_after_new_edges_and_redacts_after_merge() {
        use airpulse_dsl_store::{EdgeEndpoint, EvidenceEdge, EvidenceEdgeKind};
        use airpulse_dsl_types::NodeId;
        let (store, mut part, scope) = evidence_fixture();
        let p = evidence_problem(scope, &[10]);
        let before = super::SnapshotEvidence::new(&store, scope, &part).collect(&p);
        assert_eq!(before["dst_ip"], "20");
        part.retain_evidence_event(&evidence_event(50, scope, 500));
        part.edges.push(EvidenceEdge {
            kind: EvidenceEdgeKind::Contradicts,
            src: EdgeEndpoint::Event(EventId::new(50)),
            dst: NodeId::new(10),
        });
        let after = super::SnapshotEvidence::new(&store, scope, &part).collect(&p);
        assert_eq!(
            after,
            super::collect_problem_evidence(&store, scope, &p, &part)
        );
        assert_eq!(after["dst_ip"], "500");
        assert_eq!(before["dst_ip"], "20");
        assert_eq!(
            redact_evidence_field_map(&after, true)["dst_ip"],
            "<redacted>"
        );
        assert_eq!(redact_evidence_field_map(&after, false), after);
    }

    #[test]
    fn redacts_catalog_pii_fields_in_strict_mode() {
        assert!(catalog_pii_field_names().contains("dst_ip"));
        let mut raw = BTreeMap::new();
        raw.insert("dst_ip".to_string(), "167772161".to_string());
        raw.insert("segment_size".to_string(), "1500".to_string());
        let strict = redact_evidence_field_map(&raw, true);
        assert_eq!(strict.get("dst_ip"), Some(&"<redacted>".to_string()));
        assert_eq!(strict.get("segment_size"), Some(&"1500".to_string()));
        let open = redact_evidence_field_map(&raw, false);
        assert_eq!(open.get("dst_ip"), Some(&"167772161".to_string()));
    }

    #[test]
    fn strict_mode_redacts_client_mac_and_bssid_before_lookup() {
        assert!(catalog_pii_field_names().contains("client_mac"));
        assert!(catalog_pii_field_names().contains("bssid"));
        let mut raw = BTreeMap::new();
        raw.insert("client_mac".to_string(), "aabbccddeeff".to_string());
        raw.insert("bssid".to_string(), "112233445566".to_string());
        raw.insert("segment_size".to_string(), "1500".to_string());
        let strict = redact_evidence_field_map(&raw, true);
        let text = format!("{strict:?}");
        assert!(!text.contains("aabbccddeeff"));
        assert!(!text.contains("112233445566"));
        assert_eq!(strict.get("client_mac"), Some(&"<redacted>".to_string()));
        assert_eq!(strict.get("bssid"), Some(&"<redacted>".to_string()));
        assert_eq!(strict.get("segment_size"), Some(&"1500".to_string()));
    }

    #[test]
    fn event_field_merge_includes_dst_ip() {
        let scope = ScopeId::session((1, 443), (2, 80));
        let dst_idx = resolve_metric_path(
            EventOrBindingType::Event(&EventType::new("tcp.retransmission_burst")),
            "dst_ip",
        )
        .expect("dst_ip")
        .0;
        let event = EventNode::new(
            EventId::new(1),
            EventType::new("tcp.retransmission_burst"),
            EventTime::from_millis(1),
            scope,
            vec![(dst_idx, 0x0a00_0001)],
            EventProvenance::default(),
        );
        let mut raw = BTreeMap::new();
        super::merge_event_fields(&mut raw, &event);
        assert_eq!(raw.get("dst_ip"), Some(&"167772161".to_string()));
    }

    #[test]
    fn int_list_evidence_is_rendered_and_privacy_redacted() {
        let scope = ScopeId::access_point(1);
        let list_idx = resolve_metric_path(
            EventOrBindingType::Event(&EventType::new("wifi.deauth_burst")),
            "client_macs",
        )
        .expect("client_macs")
        .0;
        let event = EventNode::new(
            EventId::new(2),
            EventType::new("wifi.deauth_burst"),
            EventTime::from_millis(1),
            scope,
            vec![],
            EventProvenance::default(),
        )
        .with_int_list_field(list_idx, vec![3, 1, 2, 2]);
        let mut raw = BTreeMap::new();
        super::merge_event_fields(&mut raw, &event);
        assert_eq!(raw.get("client_macs"), Some(&"[1,2,3]".to_string()));
        let strict = redact_evidence_field_map(&raw, true);
        assert_eq!(strict.get("client_macs"), Some(&"<redacted>".to_string()));
    }
}
