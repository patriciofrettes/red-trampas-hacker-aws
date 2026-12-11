CREATE OR REPLACE VIEW threat_intel.v_attacks AS
SELECT
    f.attack_id,
    f.event_id,
    f.batch_id,
    f.ts_utc,
    f.instance_id,
    f.protocol,
    f.dst_port,
    f.src_port,
    f.auth_success,
    f.client_banner,
    host(ip.ip_address) AS src_ip,
    COALESCE(ip.country_code, 'UNK') AS country_code,
    COALESCE(ip.country_name, 'Unknown') AS country_name,
    ip.city,
    COALESCE(ip.asn, 'Unknown') AS asn,
    COALESCE(ip.org, 'Unknown') AS org,
    c.username,
    c.password,
    c.credential_hash
FROM threat_intel.fact_attacks f
JOIN threat_intel.dim_ips ip
    ON f.ip_id = ip.ip_id
LEFT JOIN threat_intel.dim_credentials c
    ON f.credential_id = c.credential_id;

CREATE OR REPLACE VIEW threat_intel.v_hourly_attacks AS
SELECT
    date_trunc('hour', ts_utc) AS hour_utc,
    protocol,
    instance_id,
    COUNT(*) AS total_attacks,
    COUNT(DISTINCT ip_id) AS unique_ips,
    COUNT(*) FILTER (WHERE auth_success) AS successful_auths
FROM threat_intel.fact_attacks
GROUP BY 1, 2, 3
ORDER BY hour_utc DESC, total_attacks DESC;

CREATE OR REPLACE VIEW threat_intel.v_top_credentials AS
SELECT
    c.credential_id,
    c.username,
    c.password,
    c.credential_hash,
    COUNT(*) AS attempts,
    COUNT(DISTINCT f.ip_id) AS unique_ips,
    MIN(f.ts_utc) AS first_seen_utc,
    MAX(f.ts_utc) AS last_seen_utc
FROM threat_intel.fact_attacks f
JOIN threat_intel.dim_credentials c
    ON f.credential_id = c.credential_id
GROUP BY c.credential_id, c.username, c.password, c.credential_hash
ORDER BY attempts DESC;

CREATE OR REPLACE VIEW threat_intel.v_country_stats AS
SELECT
    COALESCE(ip.country_code, 'UNK') AS country_code,
    COALESCE(ip.country_name, 'Unknown') AS country_name,
    COUNT(*) AS total_attacks,
    COUNT(DISTINCT f.ip_id) AS unique_ips,
    COUNT(*) FILTER (WHERE f.protocol = 'SSH') AS ssh_attacks,
    COUNT(*) FILTER (WHERE f.protocol = 'TELNET') AS telnet_attacks,
    MAX(f.ts_utc) AS last_seen_utc
FROM threat_intel.fact_attacks f
JOIN threat_intel.dim_ips ip
    ON f.ip_id = ip.ip_id
GROUP BY 1, 2
ORDER BY total_attacks DESC;

-- 5. Vista agregada por ASN / Proveedor (ISP)
CREATE OR REPLACE VIEW threat_intel.v_isp_stats AS
SELECT
    COALESCE(ip.asn, 'Unknown') AS asn,
    COALESCE(ip.org, 'Unknown') AS org,
    COALESCE(ip.country_code, 'UNK') AS country_code,
    COUNT(*) AS total_attacks,
    COUNT(DISTINCT f.ip_id) AS unique_ips,
    MAX(f.ts_utc) AS last_seen_utc
FROM threat_intel.fact_attacks f
JOIN threat_intel.dim_ips ip
    ON f.ip_id = ip.ip_id
GROUP BY 1, 2, 3
ORDER BY total_attacks DESC;

CREATE TABLE IF NOT EXISTS threat_intel.findings (
    finding_id          BIGSERIAL PRIMARY KEY,
    external_finding_id TEXT UNIQUE,
    detector_name       TEXT NOT NULL,
    severity            TEXT NOT NULL DEFAULT 'MEDIUM',
    src_ip              INET,
    protocol            TEXT,
    title               TEXT NOT NULL,
    event_count         INTEGER NOT NULL DEFAULT 1,
    window_start_utc    TIMESTAMPTZ,
    window_end_utc      TIMESTAMPTZ,
    evidence            JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at_utc      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_findings_created_at
    ON threat_intel.findings (created_at_utc DESC);

CREATE INDEX IF NOT EXISTS idx_findings_src_ip
    ON threat_intel.findings (src_ip);

CREATE TABLE IF NOT EXISTS threat_intel.finding_explanations (
    explanation_id   BIGSERIAL PRIMARY KEY,
    finding_id       BIGINT NOT NULL REFERENCES threat_intel.findings(finding_id) ON DELETE CASCADE,
    provider         TEXT NOT NULL,
    model_name       TEXT NOT NULL,
    explanation_text TEXT NOT NULL,
    is_fallback      BOOLEAN NOT NULL DEFAULT FALSE,
    latency_ms       INTEGER,
    created_at_utc   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE OR REPLACE VIEW threat_intel.v_findings_summary AS
SELECT
    f.finding_id,
    f.external_finding_id,
    f.detector_name,
    f.severity,
    host(f.src_ip) AS src_ip,
    f.protocol,
    f.title,
    f.event_count,
    f.window_start_utc,
    f.window_end_utc,
    f.evidence,
    f.created_at_utc,
    fe.provider AS llm_provider,
    fe.model_name AS llm_model,
    fe.explanation_text,
    fe.is_fallback,
    fe.latency_ms
FROM threat_intel.findings f
LEFT JOIN LATERAL (
    SELECT
        provider,
        model_name,
        explanation_text,
        is_fallback,
        latency_ms
    FROM threat_intel.finding_explanations
    WHERE finding_id = f.finding_id
    ORDER BY created_at_utc DESC
    LIMIT 1
) fe ON TRUE
ORDER BY f.created_at_utc DESC;