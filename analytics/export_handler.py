"""Lambda de exportación: RDS PostgreSQL (transaccional) -> Parquet en S3 (analítica) + tablas KPI.

Flujo de cada ejecución (disparada por EventBridge una vez por día):
1. Lee de threat_intel los eventos de los últimos EXPORT_LOOKBACK_DAYS días
     (o toda la historia con el evento {"full": true}) y las dimensiones completas.
2. Escribe Parquet particionado por día:
        <prefix>/fact_attacks/dt=AAAA-MM-DD/part-0.parquet
        <prefix>/dim_ips/part-0.parquet, dim_credentials/, etl_batches/, findings/
     Volver a exportar un día lo sobrescribe: la ejecución es idempotente.
3. Con DuckDB sobre todo el lake calcula las tablas KPI y las sube como
        <prefix>/kpi/kpi_<nombre>.parquet  (capa analítica)
        <prefix>/kpi/kpi_<nombre>.json     (para el dashboard estático)

No usa extensiones de DuckDB que se descarguen de internet (postgres, httpfs):
la Lambda corre en la VPC de RDS sin NAT Gateway. PostgreSQL se lee con psycopg2
(COPY a CSV) y S3 con boto3 a través del VPC endpoint gateway de S3 (gratuito).

Variables de entorno:
  DB_HOST, DB_PORT, DB_NAME, DB_USER, DB_PASSWORD, DB_SSLMODE   las mismas que la Lambda ETL
  ANALYTICS_BUCKET       bucket destino; vacío = solo disco local (pruebas)
  ANALYTICS_PREFIX       por defecto "analytics"
  EXPORT_LOOKBACK_DAYS   por defecto 2 (hoy y ayer)
  EXCLUDE_IPS            IPs excluidas de los KPI (pruebas del equipo), separadas por coma
  WORK_DIR               por defecto /tmp/export

Uso local (desde la raíz del repo):  python analytics/export_handler.py [--full]
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import duckdb
import psycopg2

BUCKET = os.environ.get("ANALYTICS_BUCKET", "").strip()
PREFIX = os.environ.get("ANALYTICS_PREFIX", "analytics").strip("/")
LOOKBACK_DAYS = int(os.environ.get("EXPORT_LOOKBACK_DAYS", "2"))
EXCLUDE_IPS = [ip.strip() for ip in os.environ.get("EXCLUDE_IPS", "").split(",") if ip.strip()]
WORK_DIR = Path(os.environ.get("WORK_DIR", "/tmp/export"))

# --- Extracción desde PostgreSQL ---------------------------------------------
# Los timestamps se pasan a UTC sin zona (AT TIME ZONE 'UTC') para no depender
# de la extensión ICU de DuckDB. Los booleanos salen como 'true'/'false'.

FACT_SQL = """
SELECT f.event_id,
       f.ts_utc AT TIME ZONE 'UTC'         AS ts_utc,
       f.created_at_utc AT TIME ZONE 'UTC' AS loaded_at_utc,
       f.batch_id, f.instance_id, upper(f.protocol) AS protocol,
       f.src_port, f.dst_port, f.auth_success::text AS auth_success,
       f.client_banner, f.ip_id, host(i.ip_address) AS src_ip, f.credential_id
FROM threat_intel.fact_attacks f
JOIN threat_intel.dim_ips i ON i.ip_id = f.ip_id
WHERE f.ts_utc >= %(desde)s AND f.ts_utc < %(hasta)s
"""
FACT_COLS = {
    "event_id": "VARCHAR", "ts_utc": "TIMESTAMP", "loaded_at_utc": "TIMESTAMP",
    "batch_id": "BIGINT", "instance_id": "VARCHAR", "protocol": "VARCHAR",
    "src_port": "INTEGER", "dst_port": "INTEGER", "auth_success": "BOOLEAN",
    "client_banner": "VARCHAR", "ip_id": "BIGINT", "src_ip": "VARCHAR",
    "credential_id": "BIGINT",
}

# tabla -> (consulta, columnas). Se exportan completas en cada ejecución (son chicas).
DIMENSIONES = {
    "dim_ips": (
        """SELECT ip_id, host(ip_address) AS ip, country_code, country_name, city, asn, org,
                  first_seen_utc AT TIME ZONE 'UTC' AS first_seen_utc,
                  last_seen_utc AT TIME ZONE 'UTC' AS last_seen_utc
           FROM threat_intel.dim_ips""",
        {"ip_id": "BIGINT", "ip": "VARCHAR", "country_code": "VARCHAR", "country_name": "VARCHAR",
         "city": "VARCHAR", "asn": "VARCHAR", "org": "VARCHAR",
         "first_seen_utc": "TIMESTAMP", "last_seen_utc": "TIMESTAMP"},
    ),
    "dim_credentials": (
        """SELECT credential_id, username, password, credential_hash,
                  first_seen_utc AT TIME ZONE 'UTC' AS first_seen_utc
           FROM threat_intel.dim_credentials""",
        {"credential_id": "BIGINT", "username": "VARCHAR", "password": "VARCHAR",
         "credential_hash": "VARCHAR", "first_seen_utc": "TIMESTAMP"},
    ),
    "etl_batches": (
        """SELECT batch_id, source_file, status, rows_read, rows_valid, rows_rejected,
                  started_at AT TIME ZONE 'UTC' AS started_at_utc,
                  finished_at AT TIME ZONE 'UTC' AS finished_at_utc, error_message
           FROM threat_intel.etl_batches""",
        {"batch_id": "BIGINT", "source_file": "VARCHAR", "status": "VARCHAR",
         "rows_read": "INTEGER", "rows_valid": "INTEGER", "rows_rejected": "INTEGER",
         "started_at_utc": "TIMESTAMP", "finished_at_utc": "TIMESTAMP", "error_message": "VARCHAR"},
    ),
    "findings": (
        """SELECT finding_id, external_finding_id, detector_name, severity,
                  host(src_ip) AS src_ip, protocol, title, event_count,
                  window_start_utc AT TIME ZONE 'UTC' AS window_start_utc,
                  window_end_utc AT TIME ZONE 'UTC' AS window_end_utc,
                  evidence::text AS evidence,
                  created_at_utc AT TIME ZONE 'UTC' AS created_at_utc
           FROM threat_intel.findings""",
        {"finding_id": "BIGINT", "external_finding_id": "VARCHAR", "detector_name": "VARCHAR",
         "severity": "VARCHAR", "src_ip": "VARCHAR", "protocol": "VARCHAR", "title": "VARCHAR",
         "event_count": "INTEGER", "window_start_utc": "TIMESTAMP", "window_end_utc": "TIMESTAMP",
         "evidence": "VARCHAR", "created_at_utc": "TIMESTAMP"},
    ),
}

# --- KPI (DuckDB sobre el lake) ----------------------------------------------
# Vistas disponibles: fact (con EXCLUDE_IPS aplicado), ips, creds, batches, findings.

RED_24 = r"regexp_replace(src_ip, '\.\d+$', '.0/24')"

KPIS: dict[str, str] = {
    "resumen": """
        SELECT count(*)                                   AS intentos,
               count(DISTINCT src_ip)                     AS ips_unicas,
               count(*) FILTER (WHERE auth_success)       AS accesos_exitosos,
               count(DISTINCT dt)                         AS dias_con_actividad,
               (SELECT median(n) FROM (SELECT count(*) AS n FROM fact GROUP BY dt))
                                                          AS mediana_intentos_dia,
               min(ts_utc)                                AS primer_evento_utc,
               max(ts_utc)                                AS ultimo_evento_utc,
               median(date_diff('second', ts_utc, loaded_at_utc)) AS latencia_ingesta_mediana_s,
               max(date_diff('second', ts_utc, loaded_at_utc))    AS latencia_ingesta_max_s
        FROM fact""",
    "diario": """
        WITH primera AS (SELECT src_ip, min(dt) AS dt FROM fact GROUP BY src_ip),
             nuevas  AS (SELECT dt, count(*) AS ips_nuevas FROM primera GROUP BY dt)
        SELECT f.dt,
               count(*)                                          AS intentos,
               count(*) FILTER (WHERE f.protocol = 'SSH')        AS intentos_ssh,
               count(*) FILTER (WHERE f.protocol = 'TELNET')     AS intentos_telnet,
               count(DISTINCT f.src_ip)                          AS ips_unicas,
               coalesce(any_value(n.ips_nuevas), 0)              AS ips_nuevas,
               round(count(*) / count(DISTINCT f.src_ip), 1)     AS intentos_por_ip,
               count(*) FILTER (WHERE f.auth_success)            AS accesos_exitosos
        FROM fact f LEFT JOIN nuevas n ON n.dt = f.dt
        GROUP BY f.dt ORDER BY f.dt""",
    "diario_protocolo": """
        SELECT dt, protocol, count(*) AS intentos, count(DISTINCT src_ip) AS ips_unicas
        FROM fact GROUP BY 1, 2 ORDER BY 1, 2""",
    "protocolos": """
        SELECT protocol, count(*) AS intentos, count(DISTINCT src_ip) AS ips,
               string_agg(DISTINCT CAST(dst_port AS VARCHAR), ', '
                          ORDER BY CAST(dst_port AS VARCHAR)) AS puertos
        FROM fact GROUP BY 1 ORDER BY intentos DESC, 1""",
    "hora_utc": """
        SELECT hour(ts_utc) AS hora_utc,
               count(*) AS intentos,
               count(*) FILTER (WHERE protocol = 'SSH')    AS intentos_ssh,
               count(*) FILTER (WHERE protocol = 'TELNET') AS intentos_telnet
        FROM fact GROUP BY 1 ORDER BY 1""",
    "concentracion": f"""
        WITH c AS (SELECT src_ip, count(*) AS n FROM fact GROUP BY src_ip),
             r AS (SELECT n, row_number() OVER (ORDER BY n DESC) AS rn,
                          count(*) OVER () AS tot_ips, sum(n) OVER () AS tot FROM c),
             redes AS (SELECT {RED_24} AS red, count(DISTINCT src_ip) AS ips, count(*) AS intentos
                       FROM fact WHERE src_ip NOT LIKE '%:%' GROUP BY 1)
        SELECT 'top_' || CAST(CAST(p.pct * 100 AS INTEGER) AS VARCHAR) || 'pct_ips' AS metrica,
               greatest(1, CAST(floor(any_value(r.tot_ips) * p.pct) AS BIGINT))   AS ips,
               round(sum(r.n) FILTER (WHERE r.rn <= greatest(1, floor(r.tot_ips * p.pct)))
                     / any_value(r.tot), 4)                                       AS share_intentos
        FROM r CROSS JOIN (VALUES (0.01), (0.05), (0.10)) AS p(pct)
        GROUP BY p.pct
        UNION ALL
        SELECT 'redes_24_con_5_o_mas_ips', count(*),
               round(coalesce(sum(intentos), 0) / (SELECT count(*) FROM fact), 4)
        FROM redes WHERE ips >= 5
        ORDER BY metrica""",
    "redes_24": f"""
        SELECT {RED_24} AS red, count(DISTINCT src_ip) AS ips, count(*) AS intentos,
               round(count(*) / (SELECT count(*) FROM fact), 4) AS share_intentos,
               count(DISTINCT dt) AS dias_activos
        FROM fact WHERE src_ip NOT LIKE '%:%'
        GROUP BY 1 ORDER BY intentos DESC, red LIMIT 50""",
    "top_ips": """
        SELECT f.src_ip,
               any_value(i.country_code) AS country_code, any_value(i.country_name) AS country_name,
               any_value(i.asn) AS asn, any_value(i.org) AS org,
               count(*) AS intentos, count(DISTINCT f.dt) AS dias_activos,
               count(DISTINCT f.credential_id) AS credenciales_distintas,
               string_agg(DISTINCT f.protocol, ',' ORDER BY f.protocol) AS protocolos,
               min(f.ts_utc) AS primer_evento_utc, max(f.ts_utc) AS ultimo_evento_utc
        FROM fact f LEFT JOIN ips i ON i.ip_id = f.ip_id
        GROUP BY f.src_ip ORDER BY intentos DESC, f.src_ip LIMIT 50""",
    "persistencia": """
        WITH d AS (SELECT src_ip, count(DISTINCT dt) AS dias FROM fact GROUP BY src_ip)
        SELECT CASE WHEN dias = 1 THEN '1 día' WHEN dias < 7 THEN '2-6 días'
                    WHEN dias < 30 THEN '7-29 días' ELSE '30+ días' END AS rango,
               count(*) AS ips, min(dias) AS orden
        FROM d GROUP BY 1 ORDER BY orden""",
    "paises": """
        SELECT coalesce(i.country_code, 'UNK') AS country_code,
               coalesce(any_value(i.country_name), 'Unknown') AS country_name,
               count(*) AS intentos, count(DISTINCT f.src_ip) AS ips
        FROM fact f LEFT JOIN ips i ON i.ip_id = f.ip_id
        GROUP BY 1 ORDER BY intentos DESC, 1 LIMIT 50""",
    "asn": """
        SELECT coalesce(i.asn, 'Unknown') AS asn, coalesce(any_value(i.org), 'Unknown') AS org,
               count(*) AS intentos, count(DISTINCT f.src_ip) AS ips
        FROM fact f LEFT JOIN ips i ON i.ip_id = f.ip_id
        GROUP BY 1 ORDER BY intentos DESC, 1 LIMIT 30""",
    "puertos": """
        SELECT dst_port, protocol, count(*) AS intentos, count(DISTINCT src_ip) AS ips
        FROM fact GROUP BY 1, 2 ORDER BY intentos DESC, 1, 2""",
    "usuarios": """
        SELECT c.username, count(*) AS intentos, count(DISTINCT f.src_ip) AS ips
        FROM fact f JOIN creds c ON c.credential_id = f.credential_id
        GROUP BY 1 ORDER BY intentos DESC, 1 LIMIT 30""",
    "credenciales": """
        SELECT c.username, c.password, count(*) AS intentos, count(DISTINCT f.src_ip) AS ips
        FROM fact f JOIN creds c ON c.credential_id = f.credential_id
        GROUP BY 1, 2 ORDER BY intentos DESC, 1, 2 LIMIT 30""",
    "clientes_ssh": """
        SELECT client_banner, count(*) AS intentos, count(DISTINCT src_ip) AS ips
        FROM fact WHERE protocol = 'SSH' AND coalesce(client_banner, '') <> ''
        GROUP BY 1 ORDER BY intentos DESC, 1 LIMIT 20""",
    "pipeline": """
        SELECT CAST(started_at_utc AS DATE) AS dt,
               count(*) AS lotes,
               count(*) FILTER (WHERE status = 'FAILED') AS lotes_fallidos,
               sum(rows_read) AS filas_leidas, sum(rows_valid) AS filas_validas,
               sum(rows_rejected) AS filas_rechazadas,
               median(date_diff('second', started_at_utc, finished_at_utc)) AS duracion_mediana_s
        FROM batches GROUP BY 1 ORDER BY 1""",
    "hallazgos": """
        SELECT CAST(created_at_utc AS DATE) AS dt, detector_name, severity,
               count(*) AS hallazgos, count(DISTINCT src_ip) AS ips, sum(event_count) AS eventos
        FROM findings GROUP BY 1, 2, 3 ORDER BY 1, 2, 3""",
}
# Vistas extra que necesita cada KPI (además de fact).
KPI_REQUIERE = {
    "top_ips": {"ips"}, "paises": {"ips"}, "asn": {"ips"},
    "usuarios": {"creds"}, "credenciales": {"creds"},
    "pipeline": {"batches"}, "hallazgos": {"findings"},
}


# --- utilidades ----------------------------------------------------------------

def _lit(texto: str) -> str:
    """Literal de texto SQL para DuckDB (rutas y valores generados por este script)."""
    return "'" + texto.replace("'", "''") + "'"


def _s3():
    import boto3  # incluido en el runtime de Lambda

    return boto3.client("s3")


def conectar_pg():
    return psycopg2.connect(
        host=os.environ["DB_HOST"],
        port=int(os.environ.get("DB_PORT", "5432")),
        dbname=os.environ["DB_NAME"],
        user=os.environ["DB_USER"],
        password=os.environ["DB_PASSWORD"],
        sslmode=os.environ.get("DB_SSLMODE", "require"),
        connect_timeout=10,
        options="-c default_transaction_read_only=on",
    )


def pg_a_parquet(cur, con, sql: str, params: dict | None, columnas: dict, destino: Path) -> int:
    """Ejecuta `sql` en PostgreSQL y guarda el resultado como Parquet. Devuelve filas."""
    destino.parent.mkdir(parents=True, exist_ok=True)
    csv_path = destino.with_suffix(".csv")
    consulta = cur.mogrify(sql, params).decode() if params else sql
    with csv_path.open("w", encoding="utf-8", newline="") as f:
        cur.copy_expert(f"COPY ({consulta}) TO STDOUT WITH (FORMAT csv, HEADER true)", f)
    tipos = "{" + ", ".join(f"{_lit(k)}: {_lit(v)}" for k, v in columnas.items()) + "}"
    con.execute(
        # Dialecto fijo (el de COPY ... FORMAT csv de PostgreSQL): sin autodetección,
        # porque usuarios y contraseñas los escriben los atacantes y pueden traer , " o saltos de línea.
        f"COPY (SELECT * FROM read_csv({_lit(str(csv_path))}, header = true, columns = {tipos},"
        f" delim = ',', quote = '\"', escape = '\"', auto_detect = false, strict_mode = true,"
        f" allow_quoted_nulls = false)) TO {_lit(str(destino))} (FORMAT parquet, COMPRESSION zstd)"
    )
    csv_path.unlink()
    return con.execute(f"SELECT count(*) FROM read_parquet({_lit(str(destino))})").fetchone()[0]


def existe_tabla(cur, nombre: str) -> bool:
    cur.execute("SELECT to_regclass(%s) IS NOT NULL", (f"threat_intel.{nombre}",))
    return cur.fetchone()[0]


# --- pasos -------------------------------------------------------------------

def exportar(con, lake: Path, full: bool) -> dict:
    """Paso 1 y 2: PostgreSQL -> Parquet local en `lake`. Devuelve qué se escribió."""
    escritos: dict[str, int] = {}
    pg = conectar_pg()
    try:
        with pg.cursor() as cur:
            hoy = datetime.now(UTC).date()
            if full:
                cur.execute("SELECT min(ts_utc) FROM threat_intel.fact_attacks")
                minimo = cur.fetchone()[0]
                desde = minimo.astimezone(UTC).date() if minimo else hoy
            else:
                desde = hoy - timedelta(days=LOOKBACK_DAYS - 1)
            hasta = hoy + timedelta(days=1)

            ventana = lake.parent / "ventana_fact.parquet"
            filas = pg_a_parquet(
                cur, con, FACT_SQL,
                {"desde": f"{desde} 00:00:00+00", "hasta": f"{hasta} 00:00:00+00"},
                FACT_COLS, ventana,
            )
            dias = [r[0] for r in con.execute(
                f"SELECT DISTINCT CAST(ts_utc AS DATE) FROM read_parquet({_lit(str(ventana))}) ORDER BY 1"
            ).fetchall()]
            for dia in dias:
                destino = lake / "fact_attacks" / f"dt={dia}" / "part-0.parquet"
                destino.parent.mkdir(parents=True, exist_ok=True)
                con.execute(
                    f"COPY (SELECT * FROM read_parquet({_lit(str(ventana))})"
                    f" WHERE CAST(ts_utc AS DATE) = DATE {_lit(str(dia))} ORDER BY ts_utc)"
                    f" TO {_lit(str(destino))} (FORMAT parquet, COMPRESSION zstd)"
                )
            ventana.unlink()
            escritos["fact_attacks"] = filas

            for tabla, (sql, columnas) in DIMENSIONES.items():
                if not existe_tabla(cur, tabla):
                    print(f"[EXPORT] threat_intel.{tabla} no existe; se omite")
                    continue
                destino = lake / tabla / "part-0.parquet"
                escritos[tabla] = pg_a_parquet(cur, con, sql, None, columnas, destino)
    finally:
        pg.close()
    return {"desde": str(desde), "hasta_excl": str(hasta), "dias": [str(d) for d in dias],
            "tablas": escritos}


def subir_lake(lake: Path, export: dict) -> None:
    s3 = _s3()
    rutas = [lake / "fact_attacks" / f"dt={d}" / "part-0.parquet" for d in export["dias"]]
    rutas += [p for t in DIMENSIONES if (p := lake / t / "part-0.parquet").exists()]
    for ruta in rutas:
        s3.upload_file(str(ruta), BUCKET, f"{PREFIX}/{ruta.relative_to(lake).as_posix()}")


def bajar_historia(lake: Path) -> int:
    """Trae de S3 las particiones de días que esta ejecución no reescribió."""
    s3 = _s3()
    bajados = 0
    for pagina in s3.get_paginator("list_objects_v2").paginate(
        Bucket=BUCKET, Prefix=f"{PREFIX}/fact_attacks/"
    ):
        for obj in pagina.get("Contents", []):
            local = lake / obj["Key"][len(PREFIX) + 1:]
            if obj["Key"].endswith(".parquet") and not local.exists():
                local.parent.mkdir(parents=True, exist_ok=True)
                s3.download_file(BUCKET, obj["Key"], str(local))
                bajados += 1
    return bajados


def calcular_kpis(con, lake: Path, salida: Path) -> dict[str, int]:
    """Paso 3: KPI con DuckDB sobre el lake completo."""
    if not any((lake / "fact_attacks").glob("dt=*/*.parquet")):
        print("[EXPORT] el lake no tiene eventos; no se calculan KPI")
        return {}

    filtro = ""
    if EXCLUDE_IPS:
        filtro = " WHERE src_ip NOT IN (" + ", ".join(_lit(ip) for ip in EXCLUDE_IPS) + ")"
    glob_fact = _lit(str(lake / "fact_attacks" / "*" / "*.parquet"))
    con.execute(
        f"CREATE OR REPLACE VIEW fact AS SELECT * FROM read_parquet({glob_fact},"
        f" hive_partitioning = true, hive_types = {{'dt': DATE}}){filtro}"
    )
    vistas = {"ips": "dim_ips", "creds": "dim_credentials", "batches": "etl_batches",
              "findings": "findings"}
    disponibles = set()
    for vista, tabla in vistas.items():
        archivo = lake / tabla / "part-0.parquet"
        if archivo.exists():
            con.execute(f"CREATE OR REPLACE VIEW {vista} AS SELECT * FROM read_parquet({_lit(str(archivo))})")
            disponibles.add(vista)

    salida.mkdir(parents=True, exist_ok=True)
    resultado = {}
    for nombre, sql in KPIS.items():
        faltan = KPI_REQUIERE.get(nombre, set()) - disponibles
        if faltan:
            print(f"[EXPORT] KPI {nombre} omitido: faltan {sorted(faltan)}")
            continue
        con.execute(
            f"COPY ({sql}) TO {_lit(str(salida / f'kpi_{nombre}.parquet'))} (FORMAT parquet)"
        )
        cursor = con.execute(sql)
        columnas = [d[0] for d in cursor.description]
        filas = [dict(zip(columnas, fila)) for fila in cursor.fetchall()]
        (salida / f"kpi_{nombre}.json").write_text(
            json.dumps(filas, ensure_ascii=False, default=str), encoding="utf-8"
        )
        resultado[nombre] = len(filas)
    return resultado


def subir_kpis(salida: Path) -> None:
    s3 = _s3()
    for archivo in sorted(salida.iterdir()):
        tipo = "application/json" if archivo.suffix == ".json" else "application/vnd.apache.parquet"
        s3.upload_file(
            str(archivo), BUCKET, f"{PREFIX}/kpi/{archivo.name}",
            ExtraArgs={"ContentType": tipo, "CacheControl": "max-age=300"},
        )


def lambda_handler(event, context):
    event = event or {}
    full = bool(event.get("full", False))
    inicio = datetime.now(UTC)

    shutil.rmtree(WORK_DIR, ignore_errors=True)
    lake, salida = WORK_DIR / "lake", WORK_DIR / "kpi"
    lake.mkdir(parents=True)

    con = duckdb.connect()
    try:
        con.execute(f"SET home_directory = {_lit(str(WORK_DIR))}")
        con.execute("SET autoinstall_known_extensions = false")
        export = exportar(con, lake, full)
        bajados = 0
        if BUCKET:
            subir_lake(lake, export)
            bajados = bajar_historia(lake)
        kpis = calcular_kpis(con, lake, salida)
        manifiesto = {
            "generado_utc": inicio.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "modo": "full" if full else f"incremental_{LOOKBACK_DAYS}d",
            "ventana_utc": [export["desde"], export["hasta_excl"]],
            "particiones_reescritas": export["dias"],
            "particiones_historicas_leidas": bajados,
            "tablas": export["tablas"],
            "kpis": kpis,
            "ips_excluidas": EXCLUDE_IPS,
            "duracion_s": round((datetime.now(UTC) - inicio).total_seconds(), 1),
        }
        salida.mkdir(parents=True, exist_ok=True)
        (salida / "_manifest.json").write_text(json.dumps(manifiesto, ensure_ascii=False, indent=2),
                                               encoding="utf-8")
        if BUCKET:
            subir_kpis(salida)
        else:
            print(f"[LOCAL-ONLY] ANALYTICS_BUCKET vacío. Lake en {lake}, KPI en {salida}")
        print(f"[EXPORT] {json.dumps(manifiesto, ensure_ascii=False)}")
        return {"statusCode": 200, **manifiesto}
    finally:
        con.close()


if __name__ == "__main__":
    lambda_handler({"full": "--full" in sys.argv}, None)