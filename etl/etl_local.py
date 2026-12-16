import csv
import hashlib
import ipaddress
import json
from datetime import UTC, datetime
from pathlib import Path

CONTRACT_COLUMNS = [
    "event_id",
    "ts_utc",
    "instance_id",
    "src_ip",
    "src_port",
    "dst_port",
    "protocol",
    "username",
    "password",
    "auth_success",
    "client_banner",
]

BOOL_MAP = {
    "true": True, "1": True, "yes": True, "t": True,
    "false": False, "0": False, "no": False, "f": False,
}


def parse_utc_timestamp(raw_ts: str) -> datetime:
    val = (raw_ts or "").strip()
    if not val:
        raise ValueError("ts_utc vacío")
    if val.endswith("Z"):
        val = val[:-1] + "+00:00"
    dt = datetime.fromisoformat(val)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def parse_port(raw_port: str, field_name: str) -> int:
    val = (raw_port or "").strip()
    if not val.isdigit():
        raise ValueError(f"{field_name} no numérico: {raw_port!r}")
    port = int(val)
    if not (1 <= port <= 65535):
        raise ValueError(f"{field_name} fuera de rango (1..65535): {port}")
    return port


def parse_bool(raw_val: str) -> bool:
    key = (raw_val or "").strip().lower()
    if key not in BOOL_MAP:
        raise ValueError(f"auth_success inválido: {raw_val!r}")
    return BOOL_MAP[key]


def build_event_id(
    ts_utc: datetime,
    instance_id: str,
    src_ip: str,
    src_port: int,
    dst_port: int,
    protocol: str,
    username: str,
    password: str,
    auth_success: bool,
) -> str:
    canonical = "|".join([
        ts_utc.isoformat(),
        instance_id,
        src_ip,
        str(src_port),
        str(dst_port),
        protocol,
        username,
        password,
        str(auth_success).lower(),
    ])
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def validate_and_transform(input_csv: Path, rejects_dir: Path):
    rejects_dir.mkdir(parents=True, exist_ok=True)
    valid_rows = []
    rejected_rows = []
    total_read = 0

    with input_csv.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames != CONTRACT_COLUMNS:
            raise ValueError(
                f"Header inválido. Esperado: {CONTRACT_COLUMNS}, recibido: {reader.fieldnames}"
            )

        for line_num, row in enumerate(reader, start=2):
            total_read += 1
            try:
                ts_utc = parse_utc_timestamp(row.get("ts_utc", ""))
                instance_id = (row.get("instance_id") or "").strip()
                if not instance_id:
                    raise ValueError("instance_id vacío")

                src_ip = str(ipaddress.ip_address((row.get("src_ip") or "").strip()))
                src_port = parse_port(row.get("src_port", ""), "src_port")
                dst_port = parse_port(row.get("dst_port", ""), "dst_port")

                protocol = (row.get("protocol") or "").strip().upper()
                if not protocol:
                    raise ValueError("protocol vacío")

                auth_success = parse_bool(row.get("auth_success", ""))
                username = row.get("username") or ""
                password = row.get("password") or ""
                client_banner = (row.get("client_banner") or "").strip()

                event_id = build_event_id(
                    ts_utc=ts_utc,
                    instance_id=instance_id,
                    src_ip=src_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    protocol=protocol,
                    username=username,
                    password=password,
                    auth_success=auth_success,
                )

                valid_rows.append({
                    "event_id": event_id,
                    "ts_utc": ts_utc,
                    "instance_id": instance_id,
                    "src_ip": src_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "protocol": protocol,
                    "username": username,
                    "password": password,
                    "auth_success": auth_success,
                    "client_banner": client_banner,
                })
            except Exception as exc:
                bad = dict(row)
                bad["line_number"] = line_num
                bad["reject_reason"] = str(exc)
                rejected_rows.append(bad)

    if rejected_rows:
        reject_path = rejects_dir / f"rejects_{input_csv.name}"
        with reject_path.open("w", encoding="utf-8", newline="") as rf:
            writer = csv.DictWriter(rf, fieldnames=list(rejected_rows[0].keys()))
            writer.writeheader()
            writer.writerows(rejected_rows)

    return {
        "rows_read": total_read,
        "valid_rows": valid_rows,
        "rejected_rows": rejected_rows,
    }


def upsert_findings(conn, findings: list[dict]) -> int:
    """Inserta hallazgos del agente de forma idempotente (por external_finding_id)."""
    if not findings:
        return 0
    with conn.cursor() as cur:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS threat_intel.findings (
                finding_id          BIGSERIAL PRIMARY KEY,
                external_finding_id TEXT NOT NULL UNIQUE,
                detector_name       TEXT NOT NULL,
                severity            TEXT NOT NULL,
                src_ip              INET,
                protocol            TEXT,
                title               TEXT,
                event_count         INTEGER NOT NULL DEFAULT 0,
                window_start_utc    TIMESTAMPTZ,
                window_end_utc      TIMESTAMPTZ,
                evidence            JSONB NOT NULL DEFAULT '{}'::jsonb,
                explanation         TEXT,
                created_at_utc      TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        """)
        rows = []
        for f in findings:
            entidad = f.get("entidad") or {}
            src_ip = entidad.get("value") if entidad.get("type") == "ip" else None
            rows.append((
                f.get("finding_id") or f.get("dedup_key"),
                f.get("detector"),
                f.get("severidad") or f.get("severity", "low"),
                src_ip,
                f.get("protocolo"),
                f.get("titulo") or f.get("detector"),
                int((f.get("evidencia") or {}).get("count") or f.get("event_count") or 0),
                f.get("window_start"),
                f.get("window_end"),
                json.dumps(f.get("evidencia") or f.get("evidence") or {}, ensure_ascii=False),
                ((f.get("explanation") or {}).get("text")),
                f.get("window_end") or None,
            ))
        cur.executemany("""
            INSERT INTO threat_intel.findings (
                external_finding_id, detector_name, severity, src_ip, protocol, title,
                event_count, window_start_utc, window_end_utc, evidence, explanation, created_at_utc
            ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s,COALESCE(%s::timestamptz, NOW()))
            ON CONFLICT (external_finding_id) DO UPDATE SET
                severity = EXCLUDED.severity,
                event_count = EXCLUDED.event_count,
                window_end_utc = EXCLUDED.window_end_utc,
                evidence = EXCLUDED.evidence,
                explanation = COALESCE(EXCLUDED.explanation, threat_intel.findings.explanation)
        """, rows)
    conn.commit()
    return len(rows)


def load_batch_to_postgres(conn, source_file: str, parsed: dict):
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO threat_intel.etl_batches (source_file, status, rows_read, rows_rejected)
            VALUES (%s, 'RUNNING', %s, %s)
            RETURNING batch_id
            """,
            (source_file, parsed["rows_read"], len(parsed["rejected_rows"])),
        )
        batch_id = cur.fetchone()[0]

        try:
            valid_rows = parsed["valid_rows"]

            unique_ips = sorted({r["src_ip"] for r in valid_rows})
            for ip in unique_ips:
                cur.execute(
                    """
                    INSERT INTO threat_intel.dim_ips (ip_address)
                    VALUES (%s::inet)
                    ON CONFLICT (ip_address) DO NOTHING
                    """,
                    (ip,),
                )

            unique_creds = sorted({(r["username"], r["password"]) for r in valid_rows})
            for user, pwd in unique_creds:
                cur.execute(
                    """
                    INSERT INTO threat_intel.dim_credentials (username, password)
                    VALUES (%s, %s)
                    ON CONFLICT (username, password) DO NOTHING
                    """,
                    (user, pwd),
                )

            ip_map = {}
            if unique_ips:
                cur.execute(
                    "SELECT host(ip_address), ip_id FROM threat_intel.dim_ips WHERE host(ip_address) = ANY(%s)",
                    (unique_ips,),
                )
                ip_map = dict(cur.fetchall())

            cred_map = {}
            if unique_creds:
                cur.execute(
                    """
                    SELECT username, password, credential_id
                    FROM threat_intel.dim_credentials
                    WHERE (username, password) IN (
                        SELECT * FROM unnest(%s::text[], %s::text[])
                    )
                    """,
                    ([u for u, _ in unique_creds], [p for _, p in unique_creds]),
                )
                cred_map = {(u, p): cid for u, p, cid in cur.fetchall()}

            fact_values = [
                (
                    r["event_id"],
                    batch_id,
                    ip_map[r["src_ip"]],
                    cred_map.get((r["username"], r["password"])),
                    r["ts_utc"],
                    r["instance_id"],
                    r["src_port"],
                    r["dst_port"],
                    r["protocol"],
                    r["auth_success"],
                    r["client_banner"],
                )
                for r in valid_rows
            ]

            cur.executemany(
                """
                INSERT INTO threat_intel.fact_attacks (
                    event_id, batch_id, ip_id, credential_id,
                    ts_utc, instance_id, src_port, dst_port,
                    protocol, auth_success, client_banner
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (event_id) DO NOTHING
                """,
                fact_values,
            )

            cur.execute(
                """
                UPDATE threat_intel.etl_batches
                SET status = 'SUCCESS',
                    rows_valid = %s,
                    finished_at = NOW()
                WHERE batch_id = %s
                """,
                (len(valid_rows), batch_id),
            )
            conn.commit()
            return batch_id
        except Exception as exc:
            conn.rollback()
            cur.execute(
                """
                UPDATE threat_intel.etl_batches
                SET status = 'FAILED',
                    error_message = %s,
                    finished_at = NOW()
                WHERE batch_id = %s
                """,
                (str(exc), batch_id),
            )
            conn.commit()
            raise
