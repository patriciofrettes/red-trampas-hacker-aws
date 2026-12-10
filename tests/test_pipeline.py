import json

from agent.pipeline import analyze_events, write_report


def test_analyze_events_produces_report_offline(event_factory):
    events = [event_factory("203.0.113.10") for _ in range(25)]
    report = analyze_events(events)

    assert report.llm_enabled is False
    assert report.events_analyzed == 25
    assert report.summary["total"] >= 1

    brute_force = [f for f in report.findings if f["detector"] == "brute_force"]
    assert len(brute_force) == 1
    assert brute_force[0]["explanation"]["source"] == "template"
    assert brute_force[0]["explanation"]["reason"] == "disabled"


def test_write_report_creates_json(event_factory, tmp_path):
    report = analyze_events([event_factory("203.0.113.10") for _ in range(25)])
    path = write_report(report, out_dir=tmp_path)

    assert path.exists()
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["events_analyzed"] == 25
    assert data["llm_enabled"] is False
    assert data["findings"][0]["explanation"]["source"] == "template"


def test_no_findings_for_clean_traffic(event_factory):
    events = [
        event_factory("203.0.113.40", username=f"u{i}", password=f"p{i}")
        for i in range(3)
    ]
    report = analyze_events(events)
    assert report.summary["total"] == 0
