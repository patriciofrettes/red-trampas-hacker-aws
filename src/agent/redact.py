"""Redaccion por whitelist antes de construir cualquier prompt para el LLM.

Regla dura del plan (seccion 9.1): nunca se envian ``username``, ``password``,
``client_banner`` ni filas crudas del CSV a un proveedor externo. Solo se
permiten metadatos agregados y la regla disparada. Lo que no esta en la
whitelist se descarta.
"""

from __future__ import annotations

import ipaddress
from typing import Any

ALLOWED_FINDING_FIELDS = (
    "detector",
    "tipo",
    "severidad",
    "score",
    "attack_technique",
    "window_start",
    "window_end",
    "entity_type",
)

ALLOWED_EVIDENCE_FIELDS = (
    "attempts",
    "distinct_users",
    "distinct_passwords",
    "unique_pairs",
    "unique_pair_ratio",
    "dominant_password_ratio",
    "total_events",
    "ip_count",
    "credential_count",
    "active_ips",
    "campaign_id",
)

SENSITIVE_FIELDS = frozenset(
    {"username", "password", "client_banner", "src_ip", "src_port", "credential"}
)


def _is_public_ip(value: Any) -> bool:
    try:
        ip = ipaddress.ip_address(str(value))
    except (ValueError, TypeError):
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast)


def _safe_evidence(evidence: dict[str, Any] | None) -> dict[str, Any]:
    safe: dict[str, Any] = {}
    for key in ALLOWED_EVIDENCE_FIELDS:
        value = (evidence or {}).get(key)
        if isinstance(value, bool):
            continue
        if isinstance(value, (int, float)):
            safe[key] = value
        elif isinstance(value, str) and key == "campaign_id" and len(value) <= 64:
            safe[key] = value
    return safe


def build_llm_payload(finding: Any) -> dict[str, Any]:
    """Construye el unico payload permitido hacia el proveedor LLM.

    ``finding`` puede ser un objeto con atributos (``Finding``) o un mapeo.
    Se aplica una whitelist estricta; cualquier credencial se descarta.
    """

    def _get(key: str) -> Any:
        if isinstance(finding, dict):
            return finding.get(key)
        return getattr(finding, key, None)

    payload: dict[str, Any] = {}
    for key in ALLOWED_FINDING_FIELDS:
        payload[key] = _get(key)

    evidence = _get("evidence")
    payload["evidence"] = _safe_evidence(evidence if isinstance(evidence, dict) else {})

    # La IP solo se envia como entidad agregada y solo si es publica y valida.
    entity_type = payload.get("entity_type")
    entity_key = _get("entity_key")
    if entity_type == "ip" and _is_public_ip(entity_key):
        payload["entity_ip"] = str(entity_key)

    # Salvaguarda final: elimina cualquier campo sensible que se haya colado.
    for blocked in SENSITIVE_FIELDS:
        payload.pop(blocked, None)

    return payload
