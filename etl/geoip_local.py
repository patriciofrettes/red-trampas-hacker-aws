import json
from pathlib import Path


def load_local_geoip(geoip_json_path: Path) -> dict:
    if not geoip_json_path.exists():
        return {}
    return json.loads(geoip_json_path.read_text(encoding="utf-8"))


def enrich_dim_ips(conn, geoip_map: dict):
    with conn.cursor() as cur:
        cur.execute("SELECT ip_id, host(ip_address) FROM threat_intel.dim_ips")
        rows = cur.fetchall()

        updates = []
        for ip_id, ip_str in rows:
            info = geoip_map.get(ip_str, {})
            updates.append((
                info.get("country_code"),
                info.get("country_name"),
                info.get("city"),
                info.get("asn"),
                info.get("org"),
                ip_id,
            ))

        if updates:
            cur.executemany(
                """
                UPDATE threat_intel.dim_ips
                SET country_code = COALESCE(%s, country_code),
                    country_name = COALESCE(%s, country_name),
                    city         = COALESCE(%s, city),
                    asn          = COALESCE(%s, asn),
                    org          = COALESCE(%s, org)
                WHERE ip_id = %s
                """,
                updates,
            )
        conn.commit()
