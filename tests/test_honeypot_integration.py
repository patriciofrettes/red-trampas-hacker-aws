import json

import agent.pipeline
import writer_uploader


def _configure_local(writer_uploader_module, tmp_path, monkeypatch):
    monkeypatch.setattr(writer_uploader_module, "BUFFER_FILE", tmp_path / "buffer.jsonl")
    monkeypatch.setattr(writer_uploader_module, "OUT_DIR", tmp_path / "out")
    monkeypatch.setattr(writer_uploader_module, "S3_BUCKET", "")
    monkeypatch.setenv("AGENT_REPORT_DIR", str(tmp_path / "reports"))


def test_flush_generates_csv_and_agent_report(tmp_path, monkeypatch):
    _configure_local(writer_uploader, tmp_path, monkeypatch)

    for _ in range(25):
        writer_uploader.record_event(
            src_ip="203.0.113.10",
            src_port=40000,
            dst_port=2222,
            protocol="ssh",
            username="root",
            password="123456",
        )

    key = writer_uploader.flush_to_csv_and_s3()

    assert key is not None and key.startswith("batches/v1/")
    assert (tmp_path / "buffer.jsonl").read_text(encoding="utf-8") == ""

    reports = list((tmp_path / "reports").glob("agent_report_*.json"))
    assert len(reports) == 1
    data = json.loads(reports[0].read_text(encoding="utf-8"))
    assert data["llm_enabled"] is False
    assert any(f["detector"] == "brute_force" for f in data["findings"])


def test_agent_failure_does_not_break_flush(tmp_path, monkeypatch):
    _configure_local(writer_uploader, tmp_path, monkeypatch)

    def _boom(*args, **kwargs):
        raise RuntimeError("agent caido")

    monkeypatch.setattr(agent.pipeline, "analyze_events", _boom)

    writer_uploader.record_event(
        src_ip="203.0.113.11",
        src_port=40001,
        dst_port=2222,
        protocol="ssh",
        username="admin",
        password="admin",
    )

    key = writer_uploader.flush_to_csv_and_s3()
    assert key is not None and key.startswith("batches/v1/")
