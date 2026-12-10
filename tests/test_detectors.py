from agent.config import load_config
from agent.detectors import (
    detect_brute_force,
    detect_burst,
    detect_campaign,
    detect_credential_stuffing,
    detect_novelty,
    detect_password_spraying,
    run_all_detectors,
)


def test_brute_force_medium(event_factory):
    events = [event_factory("203.0.113.10", username="root") for _ in range(25)]
    findings = detect_brute_force(events, load_config())
    assert len(findings) == 1
    finding = findings[0]
    assert finding.detector == "brute_force"
    assert finding.severidad == "medium"
    assert finding.entity_key == "203.0.113.10"
    assert finding.evidence == {"attempts": 25, "distinct_users": 1}
    assert finding.dedup_key.startswith("brute_force:203.0.113.10:")


def test_brute_force_requires_few_users(event_factory):
    events = [event_factory("203.0.113.11", username=f"user{i}") for i in range(10)]
    events += [event_factory("203.0.113.11", username=f"user{i}") for i in range(10, 25)]
    findings = detect_brute_force(events, load_config())
    assert findings == []


def test_password_spraying(event_factory):
    events = [
        event_factory("198.51.100.5", username=f"user{i}", password="Spring2026")
        for i in range(12)
    ]
    findings = detect_password_spraying(events, load_config())
    assert len(findings) == 1
    assert findings[0].detector == "password_spraying"
    assert findings[0].evidence["distinct_users"] == 12
    assert findings[0].evidence["dominant_password_ratio"] == 1.0


def test_credential_stuffing(event_factory):
    events = [
        event_factory("198.51.100.6", username=f"user{i}", password=f"pass{i}")
        for i in range(15)
    ]
    findings = detect_credential_stuffing(events, load_config())
    assert len(findings) == 1
    assert findings[0].evidence["unique_pairs"] == 15
    assert findings[0].evidence["unique_pair_ratio"] == 1.0


def test_campaign_detected_between_non_generic_ips(event_factory):
    shared = [f"svc{i}" for i in range(5)]
    events = []
    for ip in [f"203.0.113.{i}" for i in range(10, 15)]:
        for user in shared:
            events.append(event_factory(ip, username=user, password="pw-shared"))
    for i in range(20):
        events.append(
            event_factory(f"198.18.{i}.1", username=f"noise{i}", password=f"np{i}")
        )

    findings = detect_campaign(events, load_config())
    assert len(findings) == 1
    assert findings[0].entity_type == "campaign"
    assert findings[0].severidad == "high"
    assert findings[0].evidence["ip_count"] == 5
    assert len(findings[0].entity_key) == 64


def test_burst_detected_on_high_volume(event_factory):
    events = [
        event_factory(f"203.0.113.{i % 250}", username=f"u{i}", password=f"p{i}")
        for i in range(150)
    ]
    findings = detect_burst(events, load_config())
    assert len(findings) == 1
    assert findings[0].evidence["total_events"] == 150


def test_novelty_hashes_credential(event_factory):
    events = [event_factory("203.0.113.20", username="alice", password="secret") for _ in range(5)]
    findings = detect_novelty(events, load_config())
    assert len(findings) == 1
    finding = findings[0]
    assert finding.entity_type == "credential"
    assert "alice" not in finding.entity_key
    assert "secret" not in finding.entity_key
    assert len(finding.entity_key) == 64


def test_run_all_detectors_sorted_by_severity(event_factory):
    events = [event_factory("203.0.113.30") for _ in range(600)]
    findings = run_all_detectors(events, load_config())
    assert findings
    severities = [f.severidad for f in findings]
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    assert [order[s] for s in severities] == sorted(order[s] for s in severities)
