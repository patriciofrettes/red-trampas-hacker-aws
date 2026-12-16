"""Orquestacion del agente: detecta, explica y produce un reporte local."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agent.client import LLMClient, LLMProvider
from agent.config import AgentConfig, load_config
from agent.detectors import Finding, run_all_detectors


def hallazgos_kpi(report: AgentReport) -> list[dict[str, Any]]:
    """Convierte hallazgos a filas kpi_hallazgos (compatible con dashboard/export)."""
    rows: dict[tuple[str, str, str], int] = {}
    for f in report.findings:
        dt = str(f.get("window_end") or report.window_end)[:10]
        detector = str(f.get("detector", "unknown"))
        severity = str(f.get("severidad", "low"))
        key = (dt, detector, severity)
        rows[key] = rows.get(key, 0) + 1
    return [
        {"dt": dt, "detector_name": detector, "severity": severity, "hallazgos": count}
        for (dt, detector, severity), count in sorted(rows.items())
    ]


@dataclass
class AgentReport:
    generated_at: str
    window_start: str
    window_end: str
    llm_enabled: bool
    events_analyzed: int
    findings: list[dict[str, Any]] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _window(events: list[dict[str, Any]], findings: list[Finding]) -> tuple[str, str]:
    if findings:
        return findings[0].window_start, findings[0].window_end
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return now, now


def _summarize(findings: list[Finding]) -> dict[str, Any]:
    by_severity: dict[str, int] = {}
    by_detector: dict[str, int] = {}
    for finding in findings:
        by_severity[finding.severidad] = by_severity.get(finding.severidad, 0) + 1
        by_detector[finding.detector] = by_detector.get(finding.detector, 0) + 1
    return {
        "total": len(findings),
        "by_severity": by_severity,
        "by_detector": by_detector,
    }


def analyze_events(
    events: list[dict[str, Any]],
    config: AgentConfig | None = None,
    client: LLMClient | None = None,
    provider: LLMProvider | None = None,
) -> AgentReport:
    """Analiza un lote de eventos del honeypot con el agente.

    El motor de deteccion es determinista. La explicacion usa el LLM solo si
    ``llm.enabled`` esta activo; en cualquier otro caso usa la plantilla.
    """
    config = config or load_config()
    findings = run_all_detectors(events, config)
    client = client or LLMClient(config.llm, provider=provider)

    explained: list[dict[str, Any]] = []
    for finding in findings:
        explanation = client.explain(finding)
        payload = finding.to_dict()
        payload["explanation"] = {
            "source": explanation.source,
            "text": explanation.text,
            "model": explanation.model,
            "reason": explanation.reason,
        }
        explained.append(payload)

    window_start, window_end = _window(events, findings)
    return AgentReport(
        generated_at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        window_start=window_start,
        window_end=window_end,
        llm_enabled=config.llm.enabled,
        events_analyzed=len(events),
        findings=explained,
        summary=_summarize(findings),
    )


def write_report(report: AgentReport, out_dir: str | Path | None = None) -> Path:
    """Escribe el reporte JSON en ``out_dir`` (por defecto ``data/reports``)."""
    directory = Path(out_dir) if out_dir else load_config().report_dir
    directory.mkdir(parents=True, exist_ok=True)
    stamp = report.generated_at.replace(":", "").replace("-", "")
    path = directory / f"agent_report_{stamp}.json"
    path.write_text(
        json.dumps(report.to_dict(), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    # salida para capa analitica/dashboard (sin PII)
    kpi_path = directory / f"agent_kpi_hallazgos_{stamp}.json"
    kpi_path.write_text(
        json.dumps(hallazgos_kpi(report), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    latest = directory / "agent_kpi_hallazgos_latest.json"
    latest.write_text(kpi_path.read_text(encoding="utf-8"), encoding="utf-8")
    return path
