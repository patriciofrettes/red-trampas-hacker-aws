import json
import os
import urllib.error
import urllib.request
from typing import Dict, List, Tuple

IP_API_BATCH_URL = (
    "http://ip-api.com/batch"
    "?fields=status,message,query,countryCode,country,city,as,org,isp"
)


def fetch_geoip_batch(ips: List[str], timeout: int = 5) -> List[Dict]:
    """Consulta hasta 100 IPs en una sola llamada a ip-api.com."""
    if not ips:
        return []

    payload = json.dumps(ips[:100]).encode("utf-8")
    req = urllib.request.Request(
        IP_API_BATCH_URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        print(f"[enrich_ips] Aviso: fallo consulta GeoIP (se omite sin romper ETL): {exc}")
        return []


def enrich_missing_ips(conn, limit: int = 100, timeout: int = 5, commit: bool = True) -> int:
    """Completa país, ciudad, ASN y org en threat_intel.dim_ips para IPs pendientes."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT ip_id, host(ip_address) AS ip_str
            FROM threat_intel.dim_ips
            WHERE country_code IS NULL OR asn IS NULL
            ORDER BY ip_id
            LIMIT %s;
            """,
            (limit,),
        )
        pending: List[Tuple[int, str]] = cur.fetchall()

    if not pending:
        return 0

    ip_to_id = {ip_str: ip_id for ip_id, ip_str in pending}
    results = fetch_geoip_batch(list(ip_to_id.keys()), timeout=timeout)

    updated = 0
    with conn.cursor() as cur:
        for item in results:
            if item.get("status") != "success":
                continue

            ip_str = item.get("query")
            ip_id = ip_to_id.get(ip_str)
            if ip_id is None:
                continue

            raw_as = (item.get("as") or "").strip()
            asn = raw_as.split()[0] if raw_as else None
            org = (item.get("org") or item.get("isp") or raw_as or None)

            cur.execute(
                """
                UPDATE threat_intel.dim_ips
                SET
                    country_code = COALESCE(country_code, %s),
                    country_name = COALESCE(country_name, %s),
                    city         = COALESCE(city, %s),
                    asn          = COALESCE(asn, %s),
                    org          = COALESCE(org, %s)
                WHERE ip_id = %s;
                """,
                (
                    item.get("countryCode"),
                    item.get("country"),
                    item.get("city") or None,
                    asn,
                    org,
                    ip_id,
                ),
            )
            updated += 1

    if commit:
        conn.commit()

    return updated


if __name__ == "__main__":
    import psycopg2

    conn = psycopg2.connect(
        host=os.environ["DB_HOST"],
        port=int(os.getenv("DB_PORT", "5432")),
        dbname=os.getenv("DB_NAME", "honeypot_db"),
        user=os.getenv("DB_USER", "postgres"),
        password=os.environ["DB_PASSWORD"],
        sslmode=os.getenv("DB_SSLMODE", "require"),
    )
    try:
        count = enrich_missing_ips(conn)
        print(f"IPs enriquecidas: {count}")
    finally:
        conn.close()