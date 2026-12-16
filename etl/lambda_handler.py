import os
from pathlib import Path
from urllib.parse import unquote_plus

import psycopg2
from enrich_ips import enrich_missing_ips
from etl_local import load_batch_to_postgres, upsert_findings, validate_and_transform
from geoip_local import enrich_dim_ips, load_local_geoip


def get_db_connection():
    return psycopg2.connect(
        host=os.environ["DB_HOST"],
        port=int(os.environ.get("DB_PORT", "5432")),
        dbname=os.environ["DB_NAME"],
        user=os.environ["DB_USER"],
        password=os.environ["DB_PASSWORD"],
        sslmode=os.environ.get("DB_SSLMODE", "require"),
        connect_timeout=10,
    )


def _download_from_s3_if_present(event: dict, local_csv: Path) -> str:
    records = event.get("Records") or []
    if not records:
        return event.get("key", local_csv.name)

    import boto3

    s3_info = records[0].get("s3", {})
    bucket = s3_info.get("bucket", {}).get("name")
    raw_key = s3_info.get("object", {}).get("key")
    if not bucket or not raw_key:
        raise ValueError("Evento S3 incompleto: falta bucket u object.key")

    key = unquote_plus(raw_key)
    local_csv.parent.mkdir(parents=True, exist_ok=True)
    s3_client = boto3.client("s3")
    s3_client.download_file(bucket, key, str(local_csv))
    return key


def _upload_rejects_to_s3_if_present(event: dict, rejects_dir: Path, source_key: str):
    records = event.get("Records") or []
    if not records:
        return

    reject_file = rejects_dir / f"rejects_{Path(source_key).name}"
    if not reject_file.exists():
        return

    import boto3

    bucket = records[0].get("s3", {}).get("bucket", {}).get("name")
    rejects_prefix = os.environ.get("S3_REJECTS_PREFIX", "rejects").strip("/")
    if bucket:
        s3_client = boto3.client("s3")
        s3_client.upload_file(str(reject_file), bucket, f"{rejects_prefix}/{reject_file.name}")


def lambda_handler(event, context):
    records = event.get("Records") or []
    s3_key = None
    if records:
        raw_s3_key = records[0].get("s3", {}).get("object", {}).get("key")
        if raw_s3_key:
            s3_key = unquote_plus(raw_s3_key)

    key = s3_key or event.get("key", "lote_local.csv")
    default_local = f"/tmp/{Path(key).name}" if records else f"data/{Path(key).name}"
    local_csv = Path(event.get("local_path", default_local))
    rejects_dir = Path(os.environ.get("REJECTS_DIR", "/tmp/rejects" if records else "rejects"))
    geoip_path = Path(os.environ.get("GEOIP_JSON_PATH", "data/geoip_sample.json"))

    key = _download_from_s3_if_present(event, local_csv)
    parsed = validate_and_transform(local_csv, rejects_dir)
    _upload_rejects_to_s3_if_present(event, rejects_dir, key)

    conn = get_db_connection()
    try:
        batch_id = load_batch_to_postgres(conn, key, parsed)
        geoip_map = load_local_geoip(geoip_path)
        enrich_dim_ips(conn, geoip_map)

        ips_enriched = 0
        if os.environ.get("ENABLE_ONLINE_GEOIP", "true").lower() == "true":
            ips_enriched = enrich_missing_ips(conn, timeout=4)

        # agente: analiza lote y persiste hallazgos (best-effort, sin PII)
        findings_count = 0
        try:
            from agent.pipeline import analyze_events

            report = analyze_events(parsed["valid_rows"])
            findings_count = upsert_findings(conn, report.findings)
        except Exception as e:
            print(f"[AGENT-ERROR] {e}")

        return {
            "statusCode": 200,
            "batch_id": batch_id,
            "rows_read": parsed["rows_read"],
            "rows_valid": len(parsed["valid_rows"]),
            "rows_rejected": len(parsed["rejected_rows"]),
            "ips_enriched": ips_enriched,
            "findings": findings_count,
        }
    finally:
        conn.close()
