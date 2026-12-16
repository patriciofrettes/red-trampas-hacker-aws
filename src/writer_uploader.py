import csv
import hashlib
import json
import os
import threading
from datetime import UTC, datetime
from pathlib import Path

import boto3
from dotenv import load_dotenv

load_dotenv()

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

BUFFER_FILE = Path(os.getenv("JSONL_BUFFER_PATH", "data/events_buffer.jsonl"))
OUT_DIR = Path(os.getenv("CSV_OUT_DIR", "data/out"))
INSTANCE_ID = os.getenv("EC2_INSTANCE_ID", "local-ec2-01")
S3_BUCKET = os.getenv("S3_INGEST_BUCKET", "")
S3_ENDPOINT_URL = os.getenv("S3_ENDPOINT_URL", "")
ANALYTICS_PREFIX = os.getenv("ANALYTICS_PREFIX", "analytics").strip("/")

_lock = threading.Lock()


def compute_event_id(event: dict) -> str:
    raw = "|".join([
        str(event["ts_utc"]),
        str(event["src_ip"]),
        str(event["src_port"]),
        str(event["dst_port"]),
        str(event["protocol"]),
        str(event["username"]),
        str(event["password"]),
        str(event["client_banner"]),
    ])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def record_event(
    src_ip: str,
    src_port: int,
    dst_port: int,
    protocol: str,
    username: str,
    password: str,
    auth_success: bool = False,
    client_banner: str = "",
) -> dict:
    event = {
        "ts_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "instance_id": INSTANCE_ID,
        "src_ip": src_ip,
        "src_port": int(src_port),
        "dst_port": int(dst_port),
        "protocol": protocol.lower(),
        "username": username[:128],
        "password": password[:128],
        "auth_success": str(bool(auth_success)).lower(),
        "client_banner": client_banner[:200],
    }
    event["event_id"] = compute_event_id(event)

    BUFFER_FILE.parent.mkdir(parents=True, exist_ok=True)
    with _lock:
        with BUFFER_FILE.open("a", encoding="utf-8") as f:
            f.write(json.dumps(event, ensure_ascii=False) + "\n")
    return event


def _upload_agent_findings(report_path: Path, ts_str: str) -> None:
    """Sube kpi_hallazgos del agente a la capa analítica (opcional)."""
    if not S3_BUCKET:
        return
    kpi_path = report_path.with_name(report_path.name.replace("agent_report_", "agent_kpi_hallazgos_"))
    if not kpi_path.exists():
        return
    kwargs = {"endpoint_url": S3_ENDPOINT_URL} if S3_ENDPOINT_URL else {}
    s3 = boto3.client("s3", **kwargs)
    base = f"{ANALYTICS_PREFIX}/kpi"
    for key in (f"{base}/kpi_hallazgos.json", f"{base}/agent_kpi_hallazgos_{ts_str}.json"):
        s3.upload_file(str(kpi_path), S3_BUCKET, key,
                       ExtraArgs={"ContentType": "application/json", "CacheControl": "max-age=300"})
    print(f"[S3-OK] hallazgos agente -> s3://{S3_BUCKET}/{base}/kpi_hallazgos.json")


def _analyze_batch(events: list[dict], ts_str: str) -> None:
    """Ejecuta el agente (detector + explicacion opcional) sobre el lote.

    Es asesor: si falla, nunca interrumpe la captura ni la subida a S3.
    """
    try:
        from agent.pipeline import analyze_events, write_report

        report = analyze_events(events)
        path = write_report(report)
        summary = report.summary
        print(
            f"[AGENT] {summary['total']} hallazgos sobre {report.events_analyzed} "
            f"eventos (LLM {'on' if report.llm_enabled else 'off'}) -> {path}"
        )
        try:
            _upload_agent_findings(path, ts_str)
        except Exception as e:  # noqa: BLE001
            print(f"[AGENT-S3-ERROR] {e}")
    except Exception as e:  # noqa: BLE001 - el agente no rompe el camino critico
        print(f"[AGENT-ERROR] {e}")


def flush_to_csv_and_s3() -> str | None:
    with _lock:
        if not BUFFER_FILE.exists() or BUFFER_FILE.stat().st_size == 0:
            return None
        lines = BUFFER_FILE.read_text(encoding="utf-8").splitlines()
        BUFFER_FILE.write_text("", encoding="utf-8")

    events = [json.loads(line) for line in lines if line.strip()]
    if not events:
        return None

    now = datetime.now(UTC)
    ts_str = now.strftime("%Y%m%dT%H%M%SZ")
    filename = f"lote_ataques_{ts_str}_{INSTANCE_ID}.csv"
    s3_key = f"batches/v1/{now.strftime('%Y/%m/%d')}/{filename}"

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    local_csv = OUT_DIR / filename

    with local_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CONTRACT_COLUMNS)
        writer.writeheader()
        writer.writerows(events)

    print(f"[BATCH] CSV generado ({len(events)} eventos): {local_csv}")

    _analyze_batch(events, ts_str)

    if S3_BUCKET:
        kwargs = {"endpoint_url": S3_ENDPOINT_URL} if S3_ENDPOINT_URL else {}
        s3 = boto3.client("s3", **kwargs)
        s3.upload_file(str(local_csv), S3_BUCKET, s3_key)
        print(f"[S3-OK] Subido a s3://{S3_BUCKET}/{s3_key}")
        local_csv.unlink(missing_ok=True)
    else:
        print(f"[LOCAL-ONLY] S3_INGEST_BUCKET vacio. Key destino en AWS: {s3_key}")

    return s3_key


if __name__ == "__main__":
    sample_data = [
        ("185.220.101.1", 51234, 2222, "ssh", "root", "123456", False, "SSH-2.0-OpenSSH_8.9"),
        ("45.33.32.156", 44120, 2222, "ssh", "admin", "admin", True, "SSH-2.0-libssh_0.9.6"),
        ("177.54.144.1", 39811, 2323, "telnet", "ubnt", "ubnt", False, ""),
        ("88.198.48.20", 60122, 2222, "ssh", "postgres", "postgres", False, "SSH-2.0-Go"),
        ("14.139.220.1", 52001, 2222, "ssh", "pi", "raspberry", False, "SSH-2.0-PuTTY"),
    ]
    for row in sample_data:
        record_event(*row)
    flush_to_csv_and_s3()
