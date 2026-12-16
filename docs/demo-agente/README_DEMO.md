# Demo en vivo — Agente de detección (Red Global de Trampas Hacker)

## Objetivo (qué mostrar)
El agente transforma eventos de honeypot en **hallazgos accionables** (severidad, score, evidencia, MITRE, dedup_key) de forma **determinista y segura**. El LLM es opcional y está **apagado** (solo explicaría, no decide).

## Setup (antes de presentar)
- Requisitos: Python 3 + venv del repo (`.venv` con dependencias instaladas).
- No requiere AWS, ni RDS, ni internet, ni API keys.

## Demo 1 — Motor del agente (2-3 min)
```bash
cd red-trampas-hacker-aws
.venv/bin/python docs/demo-agente/run_demo.py
```
Qué narrar mientras corre:
1. **Entrada**: 40 eventos mockeados (SSH/Telnet) en `docs/demo-agente/mock_events.json` (ataque fuerza bruta + password spraying + intentos telnet). Datos ficticios, sin credenciales reales.
2. **Salida**: hallazgos con `detector`, `severidad`, `score`, `entidad`, `evidencia` agregada, `dedup_key` y explicación plantilla.
3. **Seguridad**: “LLM habilitado: False” => cero llamadas externas. No se envían usuario/contraseña/banner; la evidencia es agregada (contadores). `dedup_key` evita duplicados.
4. **Detección**: se ven `brute_force` (T1110.001) y `password_spraying` (T1110.003) sobre IPs distintas.

Artefactos generados:
- `docs/demo-agente/output/agent_report_demo.json` (reporte completo)
- `docs/demo-agente/output/kpi_hallazgos.json` (formato que consume el dashboard)

## Demo 2 — Cómo se ve en el dashboard (2 min)
Opción A (live, con datos reales si existen): abrir https://red-trampas-hacker-aws.streamlit.app/ y mostrar tabs Evolución/Atacantes/Pipeline y agente (KPIs, fail2ban, top IPs descargables).
Opción B (local, mock): usar `kpi_hallazgos.json` generado como fuente de hallazgos.
```bash
# copiar KPI mock a una carpeta local de KPIs y levantar dashboard
mkdir -p docs/demo-agente/kpi_local
cp docs/demo-agente/output/kpi_hallazgos.json docs/demo-agente/kpi_local/
# (completar con otros kpi_*.json si se quiere vista completa) luego:
# KPI_DIR=docs/demo-agente/kpi_local .venv/bin/streamlit run dashboard/app.py
```
Narrar: el dashboard **solo lee kpi_*.json (S3/local), nunca RDS**; los hallazgos del agente llegan como `kpi_hallazgos.json`.

## Puntos fuertes a remarcar
- Datos reales de honeypots SSH/Telnet; pipeline a S3; dashboard read-only.
- Agente determinista + explicable (MITRE), deduplicado; LLM opcional apagado por defecto, sin PII.
- Accionable: top IPs/IOCs, campañas /24, impacto fail2ban medible.
- Resiliente: validación de esquema, stale-data warning, filtros, best-effort (no rompe captura).

## Plan B (si falla algo)
- Mostrar `docs/demo-agente/output/demo_console.txt` y el JSON generado.
- Mostrar la app desplegada (URL) para la parte visual.
