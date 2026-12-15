# Lambda `export`: RDS (transaccional) → Parquet en S3 (analítica)

Pasa los datos de la base transaccional (RDS PostgreSQL, esquema `threat_intel` de `sql/`,
cargado por la Lambda de `etl/`) a la base analítica: Parquet en S3, con DuckDB como motor.
El dashboard lee solo las tablas `kpi_*` que genera esta Lambda, nunca RDS.

```text
S3 raw/ ─> Lambda ETL (etl/) ─> RDS threat_intel ─> Lambda export (analytics/) ─> S3 analytics/ ─> dashboard
```

`export_handler.lambda_handler` lee `threat_intel` en PostgreSQL y escribe:

```
s3://<ANALYTICS_BUCKET>/analytics/
  fact_attacks/dt=AAAA-MM-DD/part-0.parquet   un archivo por día UTC
  dim_ips/part-0.parquet                      dimensiones: copia completa en cada ejecución
  dim_credentials/part-0.parquet
  etl_batches/part-0.parquet
  findings/part-0.parquet                     solo si existe la tabla
  kpi/kpi_<nombre>.parquet + .json            KPI calculados con DuckDB
  kpi/_manifest.json                          qué se exportó en la última ejecución
```

En modo incremental (por defecto) reescribe los últimos `EXPORT_LOOKBACK_DAYS` días.
Para la carga inicial invocala una vez con el evento `{"full": true}`.

## Configuración

| Variable | Valor |
|---|---|
| `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_SSLMODE` | Las mismas que la Lambda ETL. Conviene un usuario de **solo lectura** (la conexión ya se abre en modo read-only) |
| `ANALYTICS_BUCKET` | Bucket destino. Vacío = escribe solo en disco (para pruebas locales) |
| `ANALYTICS_PREFIX` | `analytics` |
| `EXPORT_LOOKBACK_DAYS` | `2` |
| `EXCLUDE_IPS` | IPs de pruebas del equipo, separadas por coma |

- **Runtime:** Python 3.12, 1024 MB de memoria, 5 min de timeout, `/tmp` de 512 MB (el lake actual pesa pocos MB).
- **Disparador:** regla de EventBridge diaria, `cron(30 0 * * ? *)`. No exportar cada hora: la capa gratuita de S3 da 2.000 PUT por mes, los lotes horarios del honeypot usan 720 y cada exportación hace unos 38, así que una por día (~1.140 al mes, ~1.860 en total) entra y una por hora no.
- **Red:** en la VPC de RDS, con un **VPC endpoint gateway de S3** (gratuito). No hace falta NAT Gateway: no usa extensiones de DuckDB que se descarguen de internet.
- **IAM:** `s3:GetObject`, `s3:PutObject` y `s3:ListBucket` sobre `arn:aws:s3:::<bucket>/analytics/*`, más `AWSLambdaVPCAccessExecutionRole`.

## Prueba local

Con `ANALYTICS_BUCKET` vacío escribe el lake y los KPI en `WORK_DIR` (por defecto `/tmp/export`), sin S3:

```bash
DB_HOST=localhost DB_NAME=... DB_USER=... DB_PASSWORD=... DB_SSLMODE=disable \
    python analytics/export_handler.py --full
```

Necesita `duckdb` y `psycopg2-binary` (`analytics/requirements.txt`), que no están en el
`requirements.txt` del honeypot.

## Empaquetado

`duckdb` y `psycopg2-binary` tienen binarios nativos: hay que instalarlos para la arquitectura de la Lambda, no para la de la PC.

```bash
cd analytics
pip install -r requirements.txt --target build/python \
    --platform manylinux2014_x86_64 --python-version 3.12 --only-binary=:all:
cd build && zip -r ../layer_export.zip python
```

Subí `layer_export.zip` como Lambda Layer y `export_handler.py` como código de la función.
Si la Lambda es arm64 (Graviton), usá `manylinux2014_aarch64`.
