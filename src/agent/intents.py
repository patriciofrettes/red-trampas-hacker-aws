"""Asistente de consulta SOC: mapea lenguaje natural a un intent enumerated.

Regla dura (seccion 9.1): el LLM **nunca** genera SQL. Aqui solo se produce un
intent validado con ``pydantic`` con slots tipados; la ejecucion debe hacerse
siempre contra vistas parametrizadas ya existentes.
"""

from __future__ import annotations

import ipaddress
import re
from enum import StrEnum

from pydantic import BaseModel, Field, field_validator

_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_HOURS_RE = re.compile(r"(\d{1,3})\s*(?:h|hora|horas|hour|hours)\b", re.IGNORECASE)


class IntentName(StrEnum):
    TOP_IPS = "top_ips"
    CAMPAIGNS_24H = "campaigns_24h"
    COUNTRY_STATS = "country_stats"
    CREDENTIAL_LOOKUP = "credential_lookup"
    UNSUPPORTED = "unsupported"


class Intent(BaseModel):
    """Intent validado. ``ip`` solo puede ser una IP litera valida."""

    name: IntentName = IntentName.UNSUPPORTED
    hours: int = Field(default=24, ge=1, le=168)
    limit: int = Field(default=10, ge=1, le=100)
    ip: str | None = None

    @field_validator("ip")
    @classmethod
    def _validate_ip(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            return str(ipaddress.ip_address(value))
        except ValueError as exc:  # pragma: no cover - se cubre en tests
            raise ValueError("ip invalida") from exc


def parse_intent(question: str) -> Intent:
    """Convierte una pregunta en un intent determinista (sin SQL, sin LLM)."""
    text = (question or "").lower().strip()
    if not text:
        return Intent(name=IntentName.UNSUPPORTED)

    ip_match = _IP_RE.search(text)
    ip = ip_match.group(1) if ip_match else None
    try:
        intent_ip = Intent(ip=ip).ip
    except ValueError:
        intent_ip = None

    hours_match = _HOURS_RE.search(text)
    hours = int(hours_match.group(1)) if hours_match else 24
    hours = max(1, min(hours, 168))

    if ("campa" in text or "campaign" in text) and intent_ip is None:
        name = IntentName.CAMPAIGNS_24H
    elif "pais" in text or "país" in text or "country" in text or "isp" in text:
        name = IntentName.COUNTRY_STATS
    elif intent_ip is not None and (
        "credencial" in text or "credential" in text or "usuario" in text or "user" in text
    ):
        name = IntentName.CREDENTIAL_LOOKUP
    elif "top" in text and ("ip" in text or "atacante" in text):
        name = IntentName.TOP_IPS
    elif intent_ip is not None:
        name = IntentName.CREDENTIAL_LOOKUP
    else:
        name = IntentName.UNSUPPORTED

    try:
        return Intent(name=name, hours=hours, ip=intent_ip)
    except ValueError:
        return Intent(name=IntentName.UNSUPPORTED)


def query_assistant_available(config: object) -> bool:
    """El asistente queda detras de su propio flag, apagado por defecto."""
    llm = getattr(config, "llm", None)
    return bool(getattr(llm, "query_assistant_enabled", False))
