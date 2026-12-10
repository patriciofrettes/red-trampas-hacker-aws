"""Cliente de la capa LLM opcional (asesor, nunca decisorio).

Contrato (seccion 9.1):
- ``llm.enabled`` en ``False`` => cero llamadas de red y cero lecturas de clave.
- Una sola llamada por ``dedup_key``, con cache en memoria.
- Timeout corto y configurable.
- Ante ``429``, timeout, error o falta de proveedor => se usa ``template.py``
  y se registra un evento JSON ``llm_fallback`` con el motivo.
- Nunca modifica severidad, score, ``dedup_key`` ni dispara alertas.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from agent.config import LLMConfig
from agent.redact import build_llm_payload
from agent.template import render_template

logger = logging.getLogger("agent.llm")
if not logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(_handler)
    logger.setLevel(logging.INFO)


class RateLimitError(Exception):
    """El proveedor respondio ``429``."""


class ProviderError(Exception):
    """Error generico del proveedor LLM."""


@runtime_checkable
class LLMProvider(Protocol):
    """Contrato minimo de un proveedor LLM (inyectable, mockeable)."""

    def explain(self, payload: dict[str, Any], *, timeout_s: int, model: str) -> str:
        ...


@dataclass(frozen=True)
class Explanation:
    source: str  # "llm" | "template"
    text: str
    model: str = ""
    reason: str = ""


def _log_event(event: dict[str, Any]) -> None:
    logger.info(json.dumps(event, ensure_ascii=False, sort_keys=True))


class LLMClient:
    """Encapsula el uso del LLM con cache, limite de llamadas y fallback."""

    def __init__(
        self,
        config: LLMConfig,
        provider: LLMProvider | None = None,
    ) -> None:
        self.config = config
        self.provider = provider
        self.calls = 0
        self.fallback_events: list[dict[str, Any]] = []
        self._cache: dict[str, Explanation] = {}

    def explain(self, finding: Any) -> Explanation:
        dedup_key = (finding.get("dedup_key") if isinstance(finding, dict) else getattr(finding, "dedup_key", "")) or ""

        # Flag apagado: jamas se toca la red ni el proveedor.
        if not self.config.enabled:
            return Explanation(
                source="template",
                text=render_template(finding),
                reason="disabled",
            )

        if dedup_key and dedup_key in self._cache:
            return self._cache[dedup_key]

        reason = self._precondition_failure()
        if reason:
            return self._fallback(finding, dedup_key, reason)

        payload = build_llm_payload(finding)
        try:
            self.calls += 1
            text = self.provider.explain(  # type: ignore[union-attr]
                payload,
                timeout_s=self.config.timeout_s,
                model=self.config.model,
            )
        except RateLimitError:
            return self._fallback(finding, dedup_key, "rate_limited")
        except TimeoutError:
            return self._fallback(finding, dedup_key, "timeout")
        except Exception:  # noqa: BLE001 - cualquier error => fallback determinista
            return self._fallback(finding, dedup_key, "provider_error")

        if not text or not str(text).strip():
            return self._fallback(finding, dedup_key, "empty_response")

        explanation = Explanation(
            source="llm",
            text=str(text).strip(),
            model=self.config.model,
        )
        if dedup_key:
            self._cache[dedup_key] = explanation
        return explanation

    def _precondition_failure(self) -> str:
        if self.provider is None or not self.config.provider or not self.config.model:
            return "no_provider"
        if self.calls >= self.config.max_calls_per_run:
            return "max_calls_per_run"
        return ""

    def _fallback(self, finding: Any, dedup_key: str, reason: str) -> Explanation:
        event = {
            "event": "llm_fallback",
            "reason": reason,
            "dedup_key": dedup_key,
            "detector": finding.get("detector") if isinstance(finding, dict) else getattr(finding, "detector", None),
        }
        self.fallback_events.append(event)
        _log_event(event)
        explanation = Explanation(
            source="template",
            text=render_template(finding),
            reason=reason,
        )
        if dedup_key:
            self._cache[dedup_key] = explanation
        return explanation
