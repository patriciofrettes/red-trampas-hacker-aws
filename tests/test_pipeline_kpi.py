from agent.pipeline import analyze_events


def test_analyze_events_incluye_resumen_y_findings():
    events = []
    for i in range(25):
        events.append({
            "ts_utc": "2026-12-10T10:00:00Z",
            "src_ip": "1.2.3.4",
            "src_port": 1000 + i,
            "dst_port": 22,
            "protocol": "ssh",
            "username": f"user{i%2}",
            "password": "x",
            "auth_success": "false",
        })
    report = analyze_events(events)
    assert report.events_analyzed == 25
    assert isinstance(report.findings, list)
    # al menos brute force debe disparar con 25 intentos
    assert report.summary["total"] >= 1
