"""Demo en vivo del agente de detección (sin AWS, sin LLM, sin PII)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from agent.pipeline import analyze_events  # noqa: E402

MOCK = Path(__file__).parent / "mock_events.json"
OUT = Path(__file__).parent / "output"
OUT.mkdir(exist_ok=True)


def main():
    events = json.loads(MOCK.read_text())
    report = analyze_events(events)

    print("=" * 72)
    print("DEMO - Red Global de Trampas Hacker / Agente de Detección")
    print("=" * 72)
    print(f"Eventos analizados: {report.events_analyzed}")
    print(f"LLM habilitado:     {report.llm_enabled} (modo seguro/offline)")
    print(f"Ventana:            {report.window_start} -> {report.window_end}")
    print(f"Hallazgos totales:  {report.summary['total']}")
    print(f"Por severidad:      {report.summary['by_severity']}")
    print(f"Por detector:       {report.summary['by_detector']}")
    print("-" * 72)

    for i, f in enumerate(report.findings, 1):
        ev = f.get("evidencia", {})
        exp = (f.get("explanation") or {}).get("text", "")
        titulo = f.get('titulo') or f.get('title') or f.get('detector')
        entidad = f.get('entidad') or {}
        print(f"[{i}] {f.get('detector')} | sev={f.get('severidad')} score={f.get('score')} | {titulo}")
        print(f"    entidad: {entidad.get('type')}={entidad.get('value')}")
        print(f"    evidencia: {json.dumps(ev, ensure_ascii=False)}")
        print(f"    dedup_key: {f.get('dedup_key')}")
        print(f"    explicacion: {exp}")
        print()
    report_path = OUT / "agent_report_demo.json"
    report_path.write_text(json.dumps(report.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")

    # KPI para el dashboard (formato kpi_hallazgos.json)
    rows = {}
    for f in report.findings:
        dt = str(f.get("window_end") or report.window_end)[:10]
        key = (dt, f.get("detector", "unknown"), f.get("severidad", "low"))
        rows[key] = rows.get(key, 0) + 1
    kpi = [{"dt": k[0], "detector_name": k[1], "severity": k[2], "hallazgos": v}
           for k, v in sorted(rows.items())]
    kpi_path = OUT / "kpi_hallazgos.json"
    kpi_path.write_text(json.dumps(kpi, ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"Reporte guardado: {report_path}")
    print(f"KPI dashboard:    {kpi_path}")
    print()
    print("Mensaje clave: el motor determinista decide; el LLM (apagado) solo explicaría.")
    print("No se envían credenciales/banners; la evidencia es agregada.")


if __name__ == "__main__":
    main()
