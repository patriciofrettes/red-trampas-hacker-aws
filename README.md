# Red Global de Trampas Hacker (AWS)

Proyecto del Bootcamp Data & Cloud 5.0. Una red de *honeypots* SSH y Telnet que captura
intentos de acceso, los sube a S3, los carga en una base de datos de inteligencia de
amenazas y los muestra en un dashboard de KPI. Un agente de detección analiza cada lote y
genera hallazgos mapeados a MITRE ATT&CK.

## Arquitectura

```text
Honeypot (SSH/Telnet) ─> CSV por lote ─> S3 raw/ ─> Lambda ETL (etl/) ─> RDS PostgreSQL (threat_intel)
                              │                              │ (falla)
                              └─> Agente de detección        └─> SQS lotes fallidos ─> scripts/reprocesar_lotes_fallidos.py
                                                             │
RDS ─> Lambda export (analytics/) ─> S3 analytics/ (Parquet + kpi_*.json) ─> Dashboard (dashboard/)
```

## Estructura del repositorio

| Carpeta / archivo | Contenido |
|---|---|
| `src/` | Sensor: servidores SSH (`honeypot_ssh.py`) y Telnet (`honeypot_telnet.py`), escritura y subida a S3 (`writer_uploader.py`), punto de entrada (`main.py`) |
| `src/agent/` | Agente de detección: reglas deterministas, redacción de datos sensibles y capa LLM opcional |
| `detector/config/default.yaml` | Reglas, umbrales y configuración del agente (el LLM nace apagado) |
| `etl/` | Lambda que carga los lotes de S3 en RDS, más scripts de enriquecimiento de IPs |
| `analytics/` | Lambda que exporta RDS a Parquet en S3 y calcula las tablas `kpi_*` con DuckDB |
| `dashboard/` | Dashboard Streamlit + Plotly que lee solo los `kpi_*.json` |
| `sql/` | Esquema `threat_intel`, vistas y hallazgos |
| `scripts/` | Utilidades operativas, como el reproceso de lotes fallidos |
| `docs/` | Integración del agente y cola de lotes fallidos |
| `tests/` | Suite de pruebas con pytest |

## Requisitos

- Python 3.12
- Docker y Docker Compose (para correr el sensor en contenedor)
- Credenciales de AWS y un bucket S3 de ingesta (solo si se quiere subir lotes)

## Configuración

Copiá `.env.example` a `.env` y ajustá los valores:

| Variable | Descripción | Valor por defecto |
|---|---|---|
| `EC2_INSTANCE_ID` | Identificador del sensor | `local-ec2-01` |
| `SSH_PORT` | Puerto del honeypot SSH | `2222` |
| `TELNET_PORT` | Puerto del honeypot Telnet | `2323` |
| `FLUSH_INTERVAL_SECONDS` | Cada cuántos segundos se genera y sube un lote | `1800` |
| `S3_INGEST_BUCKET` | Bucket S3 de ingesta | vacío |
| `S3_ENDPOINT_URL` | Endpoint S3 alternativo (por ejemplo, LocalStack) | vacío |

## Uso

### Con Docker

```bash
cp .env.example .env
docker compose up -d --build
```

El `docker-compose.yml` publica los puertos `22` y `23` del host hacia `2222` y `2323` del
contenedor, y guarda los datos en `./data`.

### En local

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env
python src/main.py
```

## Pruebas y calidad

```bash
pytest      # pruebas (configuradas en pyproject.toml)
ruff check  # lint
```

## Documentación adicional

- [Integración del agente de detección](docs/integracion-agente.md)
- [Cola SQS de lotes fallidos del ETL](docs/cola-lotes-fallidos.md)
- [Lambda de exportación analítica](analytics/README.md)
- [Dashboard](dashboard/README.md)

## Seguridad

Este proyecto expone servicios señuelo a Internet. Desplegá el sensor en una instancia
aislada, sin credenciales ni datos reales, y nunca subas el archivo `.env` al repositorio.
