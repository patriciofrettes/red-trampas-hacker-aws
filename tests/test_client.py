from agent.client import LLMClient, RateLimitError
from agent.config import LLMConfig
from agent.detectors import Finding
from agent.template import render_template


def _finding(dedup_key="brute_force:203.0.113.10:2026-12-09"):
    return Finding(
        detector="brute_force",
        tipo="brute_force",
        severidad="medium",
        score=20,
        entity_type="ip",
        entity_key="203.0.113.10",
        window_start="2026-12-09T10:00:00Z",
        window_end="2026-12-09T10:30:00Z",
        evidence={"attempts": 20, "username": "root", "password": "hunter2"},
        attack_technique="T1110.001",
        dedup_key=dedup_key,
    )


class RecordingProvider:
    def __init__(self, text="Explicacion del proveedor", error=None):
        self.text = text
        self.error = error
        self.calls = 0
        self.payloads = []

    def explain(self, payload, *, timeout_s, model):
        self.calls += 1
        self.payloads.append(payload)
        if self.error is not None:
            raise self.error
        return self.text


def test_disabled_makes_no_call_and_uses_template():
    provider = RecordingProvider()
    client = LLMClient(LLMConfig(enabled=False), provider=provider)
    explanation = client.explain(_finding())
    assert explanation.source == "template"
    assert explanation.reason == "disabled"
    assert provider.calls == 0
    assert explanation.text == render_template(_finding())


def test_enabled_without_provider_config_falls_back():
    provider = RecordingProvider()
    client = LLMClient(LLMConfig(enabled=True), provider=provider)
    explanation = client.explain(_finding())
    assert explanation.source == "template"
    assert explanation.reason == "no_provider"
    assert provider.calls == 0


def test_enabled_uses_provider_and_caches_by_dedup_key():
    provider = RecordingProvider()
    config = LLMConfig(enabled=True, provider="demo", model="demo-model")
    client = LLMClient(config, provider=provider)

    first = client.explain(_finding())
    second = client.explain(_finding())

    assert first.source == "llm"
    assert first.text == "Explicacion del proveedor"
    assert provider.calls == 1
    assert second.text == first.text


def test_payload_sent_to_provider_has_no_credentials():
    provider = RecordingProvider()
    config = LLMConfig(enabled=True, provider="demo", model="demo-model")
    client = LLMClient(config, provider=provider)
    client.explain(_finding())

    sent = str(provider.payloads[0])
    assert "hunter2" not in sent
    assert "root" not in sent


def test_rate_limit_falls_back_and_logs_event():
    provider = RecordingProvider(error=RateLimitError("429"))
    config = LLMConfig(enabled=True, provider="demo", model="demo-model")
    client = LLMClient(config, provider=provider)

    explanation = client.explain(_finding())

    assert explanation.source == "template"
    assert explanation.reason == "rate_limited"
    assert client.fallback_events[0]["event"] == "llm_fallback"
    assert client.fallback_events[0]["reason"] == "rate_limited"


def test_timeout_falls_back():
    provider = RecordingProvider(error=TimeoutError("slow"))
    config = LLMConfig(enabled=True, provider="demo", model="demo-model")
    client = LLMClient(config, provider=provider)
    explanation = client.explain(_finding())
    assert explanation.reason == "timeout"


def test_max_calls_per_run_enforced():
    provider = RecordingProvider()
    config = LLMConfig(enabled=True, provider="demo", model="demo-model", max_calls_per_run=1)
    client = LLMClient(config, provider=provider)

    first = client.explain(_finding(dedup_key="k1"))
    second = client.explain(_finding(dedup_key="k2"))

    assert first.source == "llm"
    assert second.source == "template"
    assert second.reason == "max_calls_per_run"
    assert provider.calls == 1
