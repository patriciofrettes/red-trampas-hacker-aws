from agent.detectors import Finding
from agent.redact import build_llm_payload


def _finding(**overrides):
    base = {
        "detector": "brute_force",
        "tipo": "brute_force",
        "severidad": "medium",
        "score": 20,
        "entity_type": "ip",
        "entity_key": "45.33.32.156",
        "window_start": "2026-12-09T10:00:00Z",
        "window_end": "2026-12-09T10:30:00Z",
        "evidence": {"attempts": 20, "distinct_users": 1},
        "attack_technique": "T1110.001",
        "dedup_key": "brute_force:203.0.113.10:2026-12-09",
    }
    base.update(overrides)
    return Finding(**base)


def test_redact_sends_only_whitelisted_metadata():
    finding = _finding(
        evidence={
            "attempts": 20,
            "distinct_users": 1,
            "username": "root",
            "password": "hunter2",
            "client_banner": "SSH-2.0-OpenSSH",
        }
    )
    payload = build_llm_payload(finding)
    assert payload["entity_ip"] == "45.33.32.156"
    assert payload["evidence"] == {"attempts": 20, "distinct_users": 1}
    serialized = str(payload)
    assert "hunter2" not in serialized
    assert "root" not in serialized
    assert "OpenSSH" not in serialized


def test_redact_omits_private_ip():
    payload = build_llm_payload(_finding(entity_key="10.0.0.5"))
    assert "entity_ip" not in payload


def test_redact_never_sends_credential_entity_key():
    payload = build_llm_payload(
        _finding(entity_type="credential", entity_key="a" * 64, evidence={"attempts": 9})
    )
    assert "entity_key" not in payload
    assert "entity_ip" not in payload
