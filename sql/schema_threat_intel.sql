CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE SCHEMA IF NOT EXISTS threat_intel;

CREATE TABLE IF NOT EXISTS threat_intel.etl_batches (
    batch_id       BIGSERIAL PRIMARY KEY,
    source_file    TEXT NOT NULL,
    started_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at    TIMESTAMPTZ,
    status         TEXT NOT NULL DEFAULT 'RUNNING',
    rows_read      INTEGER NOT NULL DEFAULT 0,
    rows_valid     INTEGER NOT NULL DEFAULT 0,
    rows_rejected  INTEGER NOT NULL DEFAULT 0,
    error_message  TEXT
);

CREATE TABLE IF NOT EXISTS threat_intel.dim_ips (
    ip_id          BIGSERIAL PRIMARY KEY,
    ip_address     INET NOT NULL UNIQUE,
    country_code   VARCHAR(8),
    country_name   TEXT,
    city           TEXT,
    asn            TEXT,
    org            TEXT,
    first_seen_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS threat_intel.dim_credentials (
    credential_id   BIGSERIAL PRIMARY KEY,
    username        TEXT NOT NULL,
    password        TEXT NOT NULL,
    credential_hash TEXT GENERATED ALWAYS AS (encode(digest(username || ':' || password, 'sha256'), 'hex')) STORED,
    first_seen_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (credential_hash),
    UNIQUE (username, password)
);

CREATE TABLE IF NOT EXISTS threat_intel.fact_attacks (
    attack_id      BIGSERIAL PRIMARY KEY,
    event_id       TEXT NOT NULL UNIQUE,
    batch_id       BIGINT NOT NULL REFERENCES threat_intel.etl_batches(batch_id),
    ip_id          BIGINT NOT NULL REFERENCES threat_intel.dim_ips(ip_id),
    credential_id  BIGINT REFERENCES threat_intel.dim_credentials(credential_id),
    ts_utc         TIMESTAMPTZ NOT NULL,
    instance_id    TEXT NOT NULL,
    src_port       INTEGER NOT NULL,
    dst_port       INTEGER NOT NULL,
    protocol       TEXT NOT NULL,
    auth_success   BOOLEAN NOT NULL,
    client_banner  TEXT,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);