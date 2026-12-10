"""Plantilla determinista de explicacion (``jinja2``) usada como fallback.

Es la fuente de verdad cuando el LLM esta apagado, no hay clave, hay ``429``,
timeout o cualquier error. Nunca incluye credenciales.
"""

from __future__ import annotations

from typing import Any

from jinja2 import Environment, StrictUndefined

_TEMPLATE = """\
Hallazgo de tipo {{ tipo }} ({{ detector }}) con severidad {{ severidad }} \
(score {{ score }}) sobre una entidad {{ entity_type }}.
Regla disparada: {{ attack_technique }}.
Ventana analizada: {{ window_start }} a {{ window_end }} (UTC).
Evidencia agregada: {{ evidence_text }}.
La severidad, el score y la deduplicacion los define el motor determinista; \
esta explicacion no altera la decision ni dispara alertas."""

_ENV = Environment(undefined=StrictUndefined, autoescape=False, trim_blocks=True)


def _render_evidence(evidence: dict[str, Any] | None) -> str:
    if not evidence:
        return "sin contadores disponibles"
    parts = [f"{key}={value}" for key, value in sorted(evidence.items())]
    return ", ".join(parts)


def render_template(finding: Any) -> str:
    """Renderiza la explicacion determinista en espanol para un finding."""

    def _get(key: str, default: Any = None) -> Any:
        if isinstance(finding, dict):
            return finding.get(key, default)
        return getattr(finding, key, default)

    evidence = _get("evidence") or {}
    return _ENV.from_string(_TEMPLATE).render(
        tipo=_get("tipo", "desconocido"),
        detector=_get("detector", "desconocido"),
        severidad=_get("severidad", "low"),
        score=_get("score", 0),
        entity_type=_get("entity_type", "ip"),
        attack_technique=_get("attack_technique", "n/a"),
        window_start=_get("window_start", "?"),
        window_end=_get("window_end", "?"),
        evidence_text=_render_evidence(evidence if isinstance(evidence, dict) else {}),
    )
