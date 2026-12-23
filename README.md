# Red Global de Trampas Hacker (AWS)

Red de *honeypots* SSH y Telnet que registra intentos de acceso, los procesa en AWS y los
muestra en un dashboard de KPI. Un agente de detección analiza cada lote y genera hallazgos
mapeados a MITRE ATT&CK.

Proyecto del Bootcamp Data & Cloud 5.0.

**[Ver el dashboard](https://red-trampas-hacker-aws.streamlit.app/)** ·
**[Demo del agente (video)](docs/demo-agente/demo-agente-funcionalidad.mp4)**

## Qué hace

- **Captura** usuario, contraseña, IP, puerto y banner de cliente en SSH, y credenciales en Telnet. El SSH rechaza siempre la autenticación.
- **Procesa** los eventos en lotes CSV: validación, deduplicación y geolocalización de IPs.
- **Detecta** fuerza bruta, *password spraying*, *credential stuffing*, campañas, ráfagas y novedades con reglas deterministas. La capa LLM es opcional y viene apagada.
- **Visualiza** evolución, atacantes, origen, protocolos y estado del pipeline.

## Arquitectura

```mermaid
flowchart LR
    H[Honeypot SSH/Telnet] -->|CSV por lote| S3[(S3 batches/v1/)]
    H --> A[Agente de detección]
    S3 --> ETL[Lambda ETL]
    ETL --> RDS[(RDS PostgreSQL<br/>threat_intel)]
    ETL -.->|si falla| SQS[SQS lotes fallidos]
    SQS -.->|reproceso manual| ETL
    RDS --> EXP[Lambda export]
    EXP --> AN[(S3 analytics/<br/>Parquet + kpi_*.json)]
    AN --> D[Dashboard Streamlit]
```

## Inicio rápido

No hace falta una cuenta de AWS: con `S3_INGEST_BUCKET` vacío, los lotes quedan en `data/out/`.
Necesitás Python 3.12.

```bash
git clone https://github.com/patriciofrettes/red-trampas-hacker-aws.git
cd red-trampas-hacker-aws

python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
cp .env.example .env

python src/main.py
```

En otra terminal, generá un intento de acceso (cualquier contraseña):

```bash
ssh -p 2222 root@localhost
```

El intento aparece en la consola. El lote se genera cada 30 minutos o al cortar con `Ctrl+C`;
los reportes del agente quedan en `data/reports/`.

## Despliegue del sensor con Docker

```bash
cp .env.example .env     # completá S3_INGEST_BUCKET para subir a S3
docker compose up -d --build
docker compose logs -f
```

> [!WARNING]
> Docker publica los puertos **22 y 23** del host. Antes de levantarlo en una instancia, mové
> tu SSH de administración a otro puerto y habilitalo en el Security Group, o podés perder el acceso.

Los datos y las claves del host SSH se guardan en `./data`. Para subir lotes, el contenedor
necesita credenciales de AWS (por ejemplo, un rol IAM de la instancia).

## Configuración

| Variable | Descripción | Por defecto |
|---|---|---|
| `EC2_INSTANCE_ID` | Identificador del sensor | `local-ec2-01` |
| `SSH_PORT` | Puerto del honeypot SSH | `2222` |
| `TELNET_PORT` | Puerto del honeypot Telnet | `2323` |
| `FLUSH_INTERVAL_SECONDS` | Intervalo entre lotes | `1800` |
| `SSH_SESSION_TIMEOUT` | Segundos de espera de una sesión SSH | `60` |
| `TELNET_MAX_ATTEMPTS` | Intentos por conexión Telnet | `5` |
| `S3_INGEST_BUCKET` | Bucket de ingesta. Vacío = solo local | vacío |
| `S3_ENDPOINT_URL` | Endpoint S3 alternativo (ej. LocalStack) | vacío |

Con Docker, si cambiás `SSH_PORT` o `TELNET_PORT`, actualizá también `docker-compose.yml`.
Las reglas y umbrales del agente están en [`detector/config/default.yaml`](detector/config/default.yaml).

## Pipeline en AWS

1. **Base de datos:** ejecutá `sql/schema_threat_intel.sql` y después `sql/views_and_findings.sql` en PostgreSQL.
2. **ETL:** la Lambda de `etl/` carga cada lote en RDS. Usa `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD` y `DB_SSLMODE`. La geolocalización en línea consulta `ip-api.com` (requiere salida a internet; se apaga con `ENABLE_ONLINE_GEOIP=false`).
3. **Errores:** configurá la [cola de lotes fallidos](docs/cola-lotes-fallidos.md).
4. **Analítica:** desplegá la [Lambda export](analytics/README.md).
5. **Visualización:** publicá el [dashboard](dashboard/README.md).

## Estructura

| Ruta | Contenido |
|---|---|
| `src/` | Sensor SSH/Telnet y subida a S3 |
| `src/agent/` | Agente de detección |
| `detector/config/` | Reglas del agente |
| `etl/` | Lambda de carga a RDS |
| `analytics/` | Lambda de exportación y cálculo de KPI con DuckDB |
| `dashboard/` | Dashboard Streamlit + Plotly |
| `sql/` | Esquema, vistas y hallazgos |
| `scripts/` | Reproceso de lotes fallidos |
| `docs/` | Documentación y demo |
| `tests/` | Pruebas con pytest |

## Pruebas y calidad

```bash
pip install -r requirements-dev.txt -r dashboard/requirements-dev.txt
pytest
ruff check
```

## Documentación

- [Integración del agente de detección](docs/integracion-agente.md)
- [Demo del agente](docs/demo-agente/README_DEMO.md)
- [Cola SQS de lotes fallidos](docs/cola-lotes-fallidos.md)
- [Lambda de exportación analítica](analytics/README.md)
- [Dashboard](dashboard/README.md)

## Seguridad

- El proyecto expone servicios señuelo a Internet: usá una instancia aislada, sin datos reales y con permisos IAM mínimos.
- Los datos capturados incluyen IPs y contraseñas. No publiques lotes ni reportes sin revisarlos.
- Nunca subas el archivo `.env` ni claves al repositorio.
