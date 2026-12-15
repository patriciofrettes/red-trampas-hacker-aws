# Dashboard (Streamlit + Plotly)

Muestra los KPI de la red de trampas. Lee **solo** las tablas `kpi_*.json` que la Lambda
export (`analytics/`) publica en `s3://<bucket>/analytics/kpi/`; nunca se conecta a RDS.

```
RDS threat_intel ─> Lambda export ─> S3 analytics/kpi/kpi_*.json ─> dashboard (Streamlit Community Cloud)
```

## Qué muestra

| Sección | KPI | Tabla |
|---|---|---|
| Fila principal | Intentos, IPs atacantes, IPs nuevas por día, efecto de fail2ban (intentos por día e intentos por IP, antes y después), concentración en el 1 % de las IPs, campañas en redes /24 | `resumen`, `diario`, `diario_protocolo`, `concentracion` |
| Evolución | Intentos por día y por protocolo, IPs por día, intentos por IP por día (SSH), actividad por hora | `diario_protocolo`, `hora_utc` |
| Atacantes | Concentración, persistencia, redes /24, usuarios más probados, IPs más activas (descargables para el firewall) | `concentracion`, `persistencia`, `redes_24`, `usuarios`, `top_ips` |
| Origen | Mapa por país y ranking de ASN, cuando `dim_ips` tenga geolocalización | `paises`, `asn` |
| Protocolos | Intentos e IPs por protocolo (SSH y Telnet); credenciales y clientes SSH más usados | `protocolos`, `credenciales`, `clientes_ssh` |
| Pipeline y agente | Lotes, filas rechazadas, latencia de ingesta, accesos exitosos, hallazgos por técnica MITRE | `pipeline`, `resumen`, `hallazgos` |

## Correr en local

```bash
python -m venv dashboard/.venv
dashboard/.venv/bin/pip install -r dashboard/requirements-dev.txt

# KPI locales a partir de los lotes CSV (mismas consultas que la Lambda)
dashboard/.venv/bin/python dashboard/generar_kpi_local.py --lotes <carpeta con lote_ataques_*.csv>

dashboard/.venv/bin/streamlit run dashboard/app.py
```

Para leer los KPI reales de S3 en vez de los locales:
`ANALYTICS_BUCKET=<bucket> AWS_PROFILE=<perfil> dashboard/.venv/bin/streamlit run dashboard/app.py`.

## Publicar en Streamlit Community Cloud (gratis)

1. En <https://share.streamlit.io>, **New app**: este repositorio, rama `main` (o `develop` para probar),
   archivo `dashboard/app.py`. En **Advanced settings** elegir Python 3.12.
2. Crear en AWS un usuario IAM solo para el dashboard, con esta única política:

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [{
       "Effect": "Allow",
       "Action": "s3:GetObject",
       "Resource": "arn:aws:s3:::<bucket>/analytics/kpi/*"
     }]
   }
   ```

3. En **Secrets** de la app (las claves de primer nivel se exportan como variables de entorno):

   ```toml
   ANALYTICS_BUCKET = "<bucket>"
   AWS_ACCESS_KEY_ID = "..."
   AWS_SECRET_ACCESS_KEY = "..."
   AWS_DEFAULT_REGION = "us-east-1"
   FAIL2BAN_DESDE = "2026-10-23"
   ```

Sin permiso `s3:ListBucket`, una tabla que no existe da `AccessDenied` en vez de `NoSuchKey`.
Todas las tablas del dashboard las genera la Lambda, así que alcanza con `GetObject`.

## Variables

| Variable | Por defecto | Uso |
|---|---|---|
| `ANALYTICS_BUCKET` | vacío | Bucket de la capa analítica. Vacío = lee `KPI_DIR` |
| `ANALYTICS_PREFIX` | `analytics` | Prefijo de la Lambda export |
| `KPI_DIR` | `dashboard/kpi_local` | Carpeta local con los JSON |
| `FAIL2BAN_DESDE` | `2026-10-23` | Día en que se activó fail2ban en SSH; separa el antes y el después |

Las tablas se guardan 5 minutos en caché. El botón **Actualizar datos** de la barra lateral la vacía.
