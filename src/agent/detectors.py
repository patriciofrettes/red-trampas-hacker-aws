"""Detectores deterministas del motor de deteccion.

Cada detector aplica una regla explicita y produce un ``Finding`` con evidencia
reproducible (contadores, no filas crudas). Los umbrales viven en la
configuracion (``detector/config/default.yaml``). Esta capa decide; el LLM no.
"""

from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from itertools import combinations
from typing import Any

from agent.config import AgentConfig


@dataclass(frozen=True)
class Finding:
    detector: str
    tipo: str
    severidad: str
    score: int
    entity_type: str
    entity_key: str
    window_start: str
    window_end: str
    evidence: dict[str, Any] = field(default_factory=dict)
    attack_technique: str = "n/a"
    dedup_key: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _parse_ts(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _window(events: list[dict[str, Any]]) -> tuple[str, str, str]:
    stamps = [stamp for stamp in (_parse_ts(e.get("ts_utc")) for e in events) if stamp]
    if not stamps:
        now = datetime.now(UTC)
        iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        return iso, iso, now.strftime("%Y-%m-%d")
    start = min(stamps).strftime("%Y-%m-%dT%H:%M:%SZ")
    end = max(stamps).strftime("%Y-%m-%dT%H:%M:%SZ")
    day = max(stamps).strftime("%Y-%m-%d")
    return start, end, day


def _dedup(detector: str, entity_key: str, day: str) -> str:
    return f"{detector}:{entity_key}:{day}"


def _severity_for(value: int, medium: int, high: int, critical: int | None = None) -> str | None:
    if critical is not None and value >= critical:
        return "critical"
    if value >= high:
        return "high"
    if value >= medium:
        return "medium"
    return None


def _group(events: Iterable[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        grouped[str(event.get("src_ip", ""))].append(event)
    return {ip: rows for ip, rows in grouped.items() if ip}


def detect_brute_force(events: list[dict[str, Any]], config: AgentConfig) -> list[Finding]:
    rule = config.rule("brute_force")
    start, end, day = _window(events)
    findings: list[Finding] = []
    for ip, rows in _group(events).items():
        attempts = len(rows)
        distinct_users = len({str(r.get("username", "")) for r in rows})
        if attempts < rule["min_attempts"] or distinct_users > rule["max_distinct_users"]:
            continue
        severity = _severity_for(
            attempts, rule["sev_medium"], rule["sev_high"], rule["sev_critical"]
        )
        if not severity:
            continue
        findings.append(
            Finding(
                detector="brute_force",
                tipo="brute_force",
                severidad=severity,
                score=min(attempts, 100),
                entity_type="ip",
                entity_key=ip,
                window_start=start,
                window_end=end,
                evidence={"attempts": attempts, "distinct_users": distinct_users},
                attack_technique=rule["attack_technique"],
                dedup_key=_dedup("brute_force", ip, day),
            )
        )
    return findings


def detect_password_spraying(events: list[dict[str, Any]], config: AgentConfig) -> list[Finding]:
    rule = config.rule("password_spraying")
    start, end, day = _window(events)
    findings: list[Finding] = []
    for ip, rows in _group(events).items():
        attempts = len(rows)
        if attempts == 0:
            continue
        distinct_users = len({str(r.get("username", "")) for r in rows})
        password_counts = Counter(str(r.get("password", "")) for r in rows)
        distinct_passwords = len(password_counts)
        dominant_ratio = max(password_counts.values()) / attempts
        spraying = distinct_users >= rule["min_users"] and (
            distinct_passwords <= rule["max_distinct_passwords"]
            or dominant_ratio >= rule["dominant_password_ratio"]
        )
        if not spraying:
            continue
        severity = _severity_for(distinct_users, rule["sev_medium"], rule["sev_high"])
        if not severity:
            continue
        findings.append(
            Finding(
                detector="password_spraying",
                tipo="password_spraying",
                severidad=severity,
                score=min(distinct_users * 2, 100),
                entity_type="ip",
                entity_key=ip,
                window_start=start,
                window_end=end,
                evidence={
                    "attempts": attempts,
                    "distinct_users": distinct_users,
                    "distinct_passwords": distinct_passwords,
                    "dominant_password_ratio": round(dominant_ratio, 2),
                },
                attack_technique=rule["attack_technique"],
                dedup_key=_dedup("password_spraying", ip, day),
            )
        )
    return findings


def detect_credential_stuffing(events: list[dict[str, Any]], config: AgentConfig) -> list[Finding]:
    rule = config.rule("credential_stuffing")
    start, end, day = _window(events)
    findings: list[Finding] = []
    for ip, rows in _group(events).items():
        attempts = len(rows)
        if attempts == 0:
            continue
        pairs = {(str(r.get("username", "")), str(r.get("password", ""))) for r in rows}
        unique_pairs = len(pairs)
        ratio = unique_pairs / attempts
        if unique_pairs < rule["min_pairs"] or ratio < rule["unique_pair_ratio"]:
            continue
        severity = _severity_for(unique_pairs, rule["sev_medium"], rule["sev_high"])
        if not severity:
            continue
        findings.append(
            Finding(
                detector="credential_stuffing",
                tipo="credential_stuffing",
                severidad=severity,
                score=min(unique_pairs, 100),
                entity_type="ip",
                entity_key=ip,
                window_start=start,
                window_end=end,
                evidence={
                    "attempts": attempts,
                    "unique_pairs": unique_pairs,
                    "unique_pair_ratio": round(ratio, 2),
                },
                attack_technique=rule["attack_technique"],
                dedup_key=_dedup("credential_stuffing", ip, day),
            )
        )
    return findings


def detect_campaign(events: list[dict[str, Any]], config: AgentConfig) -> list[Finding]:
    rule = config.rule("campaign")
    start, end, day = _window(events)
    grouped = _group(events)
    if len(grouped) < 2:
        return []

    cred_sets = {
        ip: {(str(r.get("username", "")), str(r.get("password", ""))) for r in rows}
        for ip, rows in grouped.items()
    }

    # Ignora credenciales genericas presentes en demasiadas IPs (evita unir todo).
    credential_frequency: Counter[tuple[str, str]] = Counter()
    for creds in cred_sets.values():
        for cred in creds:
            credential_frequency[cred] += 1
    active_ips = len(cred_sets)
    generic = {
        cred
        for cred, count in credential_frequency.items()
        if active_ips and count / active_ips > rule["generic_ratio"]
    }
    filtered = {ip: creds - generic for ip, creds in cred_sets.items()}

    neighbors: dict[str, set[str]] = defaultdict(set)
    ips = list(filtered)
    for left, right in combinations(ips, 2):
        a, b = filtered[left], filtered[right]
        if len(a) < rule["min_credentials"] or len(b) < rule["min_credentials"]:
            continue
        union = len(a | b)
        if union == 0:
            continue
        jaccard = len(a & b) / union
        if jaccard >= rule["jaccard_threshold"]:
            neighbors[left].add(right)
            neighbors[right].add(left)

    findings: list[Finding] = []
    visited: set[str] = set()
    for ip in ips:
        if ip in visited or not neighbors[ip]:
            continue
        component: set[str] = set()
        stack = [ip]
        while stack:
            current = stack.pop()
            if current in component:
                continue
            component.add(current)
            stack.extend(neighbors[current] - component)
        visited |= component
        if len(component) < rule["min_ips"]:
            continue
        shared = set.intersection(*(filtered[node] for node in component))
        distinctive = sorted(shared)[:5] if shared else sorted(filtered[ip])[:5]
        campaign_id = hashlib.sha256(
            "|".join(f"{user}:{pwd}" for user, pwd in distinctive).encode("utf-8")
        ).hexdigest()
        ip_count = len(component)
        severity = "critical" if ip_count >= rule["sev_critical_ips"] else "high"
        findings.append(
            Finding(
                detector="campaign",
                tipo="campaign",
                severidad=severity,
                score=min(ip_count * 5, 100),
                entity_type="campaign",
                entity_key=campaign_id,
                window_start=start,
                window_end=end,
                evidence={
                    "ip_count": ip_count,
                    "credential_count": len(shared),
                    "campaign_id": campaign_id,
                },
                attack_technique=rule["attack_technique"],
                dedup_key=_dedup("campaign", campaign_id, day),
            )
        )
    return findings


def detect_burst(events: list[dict[str, Any]], config: AgentConfig) -> list[Finding]:
    rule = config.rule("burst")
    start, end, day = _window(events)
    total = len(events)
    severity = _severity_for(total, rule["sev_medium"], rule["sev_high"])
    if not severity:
        return []
    return [
        Finding(
            detector="burst",
            tipo="burst",
            severidad=severity,
            score=min(total // 10, 100),
            entity_type="campaign",
            entity_key="global",
            window_start=start,
            window_end=end,
            evidence={"total_events": total},
            attack_technique=rule["attack_technique"],
            dedup_key=_dedup("burst", "global", day),
        )
    ]


def detect_novelty(events: list[dict[str, Any]], config: AgentConfig) -> list[Finding]:
    rule = config.rule("novelty")
    start, end, day = _window(events)
    credential_counts = Counter(
        (str(r.get("username", "")), str(r.get("password", ""))) for r in events
    )
    findings: list[Finding] = []
    for (username, password), count in credential_counts.items():
        if count < rule["min_attempts_credential"]:
            continue
        # El entity_key se guarda hasheado para no exponer la credencial.
        entity_key = hashlib.sha256(f"{username}:{password}".encode()).hexdigest()
        findings.append(
            Finding(
                detector="novelty",
                tipo="novelty",
                severidad="low",
                score=min(count, 100),
                entity_type="credential",
                entity_key=entity_key,
                window_start=start,
                window_end=end,
                evidence={"attempts": count},
                attack_technique=rule["attack_technique"],
                dedup_key=_dedup("novelty", entity_key, day),
            )
        )
    return findings


DETECTORS = (
    detect_brute_force,
    detect_password_spraying,
    detect_credential_stuffing,
    detect_campaign,
    detect_burst,
    detect_novelty,
)


def run_all_detectors(events: list[dict[str, Any]], config: AgentConfig) -> list[Finding]:
    """Ejecuta todos los detectores y devuelve hallazgos ordenados por severidad."""
    findings: list[Finding] = []
    for detector in DETECTORS:
        findings.extend(detector(events, config))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (order.get(f.severidad, 9), -f.score))
    return findings
