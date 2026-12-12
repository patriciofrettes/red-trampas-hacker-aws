"""Genera tablas KPI locales a partir de lotes CSV, sin RDS ni S3.

Arma un lake Parquet con la misma forma que escribe la Lambda export
(fact_attacks/dt=..., dim_ips, dim_credentials, etl_batches) y calcula los KPI
con las MISMAS consultas de analytics/export_handler.py. Sirve para desarrollar
el dashboard en local.

Aproximaciones respecto de producción (el manifiesto queda marcado como "local"):
  - loaded_at_utc y started/finished del lote = timestamp del nombre del archivo;
  - un lote por archivo, todos SUCCESS y sin filas rechazadas;
  - sin geolocalización ni hallazgos del agente.

Uso (desde la raíz del repo):
  python dashboard/generar_kpi_local.py --lotes ../../data-s3-aws [--salida dashboard/kpi_local]
Requiere duckdb (dashboard/requirements-dev.txt). Los CSV traen texto de atacantes:
se leen solo como datos.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
import types
from datetime import UTC, datetime
from pathlib import Path

import duckdb

RAIZ = Path(__file__).resolve().parent.parent
# IP de pruebas del equipo, la misma que excluye graficos/generar_graficos.py (sin confirmar).
EXCLUIR_POR_DEFECTO = "190.183.23.46"

COLUMNAS_LOTE = {
    "event_id": "VARCHAR", "ts_utc": "VARCHAR", "instance_id": "VARCHAR", "src_ip": "VARCHAR",
    "src_port": "INTEGER", "dst_port": "INTEGER", "protocol": "VARCHAR", "username": "VARCHAR",
    "password": "VARCHAR", "auth_success": "BOOLEAN", "client_banner": "VARCHAR",
}


def cargar_export_handler(excluir: str):
    """Importa analytics/export_handler.py sin necesitar psycopg2 (no se conecta a RDS)."""
    os.environ["EXCLUDE_IPS"] = excluir
    sys.modules.setdefault("psycopg2", types.ModuleType("psycopg2"))
    sys.path.insert(0, str(RAIZ / "analytics"))
    import export_handler

    return export_handler


def lit(texto: str) -> str:
    return "'" + texto.replace("'", "''") + "'"


def armar_lake(con, lotes: Path, lake: Path) -> int:
    columnas = "{" + ", ".join(f"{lit(k)}: {lit(v)}" for k, v in COLUMNAS_LOTE.items()) + "}"
    con.execute(f"""
        CREATE TABLE crudo AS
        SELECT *, regexp_extract(filename, 'lote_ataques_([0-9]{{8}}T[0-9]{{6}})Z', 1) AS ts_lote
        FROM read_csv({lit(str(lotes / 'lote_ataques_*.csv'))}, header = true,
                      columns = {columnas}, filename = true, quote = '"', escape = '"')
        -- el ETL es idempotente por event_id: un evento repetido en dos lotes cuenta una vez
        QUALIFY row_number() OVER (PARTITION BY event_id ORDER BY filename) = 1
    """)
    con.execute("""
        CREATE TABLE eventos AS
        SELECT event_id,
               strptime(ts_utc, '%Y-%m-%dT%H:%M:%SZ')        AS ts_utc,
               strptime(ts_lote, '%Y%m%dT%H%M%S')             AS loaded_at_utc,
               dense_rank() OVER (ORDER BY filename)          AS batch_id,
               filename, instance_id, upper(protocol) AS protocol, src_port, dst_port,
               coalesce(auth_success, false) AS auth_success, client_banner, src_ip,
               username, password
        FROM crudo
    """)
    con.execute("""
        CREATE TABLE dim_ips AS
        SELECT row_number() OVER (ORDER BY src_ip) AS ip_id, src_ip AS ip,
               NULL::VARCHAR AS country_code, NULL::VARCHAR AS country_name, NULL::VARCHAR AS city,
               NULL::VARCHAR AS asn, NULL::VARCHAR AS org,
               min(ts_utc) AS first_seen_utc, max(ts_utc) AS last_seen_utc
        FROM eventos GROUP BY src_ip
    """)
    con.execute("""
        CREATE TABLE dim_credentials AS
        SELECT row_number() OVER (ORDER BY username, password) AS credential_id,
               username, password, NULL::VARCHAR AS credential_hash, min(ts_utc) AS first_seen_utc
        FROM eventos WHERE username IS NOT NULL OR password IS NOT NULL
        GROUP BY username, password
    """)
    con.execute("""
        CREATE TABLE etl_batches AS
        SELECT batch_id, any_value(filename) AS source_file, 'SUCCESS' AS status,
               count(*)::INTEGER AS rows_read, count(*)::INTEGER AS rows_valid, 0 AS rows_rejected,
               any_value(loaded_at_utc) AS started_at_utc, any_value(loaded_at_utc) AS finished_at_utc,
               NULL::VARCHAR AS error_message
        FROM eventos GROUP BY batch_id
    """)
    con.execute(f"""
        COPY (
            SELECT e.event_id, e.ts_utc, e.loaded_at_utc, e.batch_id, e.instance_id, e.protocol,
                   e.src_port, e.dst_port, e.auth_success, e.client_banner, i.ip_id,
                   e.src_ip, c.credential_id, CAST(e.ts_utc AS DATE) AS dt
            FROM eventos e
            JOIN dim_ips i ON i.ip = e.src_ip
            LEFT JOIN dim_credentials c
                   ON c.username IS NOT DISTINCT FROM e.username
                  AND c.password IS NOT DISTINCT FROM e.password
        ) TO {lit(str(lake / 'fact_attacks'))} (FORMAT parquet, PARTITION_BY (dt))
    """)
    for tabla in ("dim_ips", "dim_credentials", "etl_batches"):
        (lake / tabla).mkdir(parents=True)
        con.execute(f"COPY {tabla} TO {lit(str(lake / tabla / 'part-0.parquet'))} (FORMAT parquet)")
    return con.execute("SELECT count(*) FROM eventos").fetchone()[0]


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--lotes", type=Path, required=True, help="carpeta con lote_ataques_*.csv")
    ap.add_argument("--salida", type=Path, default=Path(__file__).resolve().parent / "kpi_local")
    ap.add_argument("--excluir", default=EXCLUIR_POR_DEFECTO,
                    help="IPs del equipo separadas por coma (vacío = ninguna)")
    args = ap.parse_args()

    eh = cargar_export_handler(args.excluir)
    inicio = datetime.now(UTC)
    with tempfile.TemporaryDirectory() as tmp:
        lake = Path(tmp) / "lake"
        lake.mkdir()
        con = duckdb.connect()
        eventos = armar_lake(con, args.lotes, lake)
        shutil.rmtree(args.salida, ignore_errors=True)
        kpis = eh.calcular_kpis(con, lake, args.salida)
        con.close()

    for parquet in args.salida.glob("*.parquet"):
        parquet.unlink()  # el dashboard usa los JSON
    manifiesto = {
        "generado_utc": inicio.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "modo": "local",
        "origen": str(args.lotes),
        "eventos": eventos,
        "kpis": kpis,
        "ips_excluidas": eh.EXCLUDE_IPS,
    }
    (args.salida / "_manifest.json").write_text(json.dumps(manifiesto, ensure_ascii=False, indent=2),
                                                encoding="utf-8")
    print(json.dumps(manifiesto, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
