"""Carga de configuracion del agente (``detector/config/default.yaml``)."""

from __future__ import annotations

import copy
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG_PATH = REPO_ROOT / "detector" / "config" / "default.yaml"
DEFAULT_REPORT_DIR = REPO_ROOT / "data" / "reports"

DEFAULT_RULES: dict[str, dict[str, Any]] = {
    "brute_force": {
        "min_attempts": 20,
        "max_distinct_users": 3,
        "sev_medium": 20,
        "sev_high": 100,
        "sev_critical": 500,
        "attack_technique": "T1110.001",
    },
    "password_spraying": {
        "min_users": 10,
        "max_distinct_passwords": 3,
        "dominant_password_ratio": 0.7,
        "sev_medium": 10,
        "sev_high": 30,
        "attack_technique": "T1110.003",
    },
    "credential_stuffing": {
        "min_pairs": 10,
        "unique_pair_ratio": 0.9,
        "sev_medium": 10,
        "sev_high": 50,
        "attack_technique": "T1110.004",
    },
    "campaign": {
        "jaccard_threshold": 0.5,
        "min_credentials": 5,
        "min_ips": 5,
        "generic_ratio": 0.3,
        "sev_high_ips": 5,
        "sev_critical_ips": 20,
        "attack_technique": "T1110",
    },
    "burst": {
        "min_events": 100,
        "sev_medium": 100,
        "sev_high": 300,
        "attack_technique": "n/a",
    },
    "novelty": {
        "min_attempts_credential": 5,
        "min_attempts_asn": 20,
        "attack_technique": "n/a",
    },
}

DEFAULT_LLM: dict[str, Any] = {
    "enabled": False,
    "provider": "",  # TODO(humano): proveedor elegido y verificado
    "model": "",  # TODO(humano): modelo vigente del free tier
    "timeout_s": 8,
    "max_calls_per_run": 10,
    "use_cases": ["explain_finding", "daily_summary"],
    "query_assistant_enabled": False,
}


@dataclass(frozen=True)
class LLMConfig:
    """Configuracion de la capa LLM. ``enabled`` es ``False`` por defecto."""

    enabled: bool = False
    provider: str = ""
    model: str = ""
    timeout_s: int = 8
    max_calls_per_run: int = 10
    use_cases: tuple[str, ...] = ("explain_finding", "daily_summary")
    query_assistant_enabled: bool = False

    @classmethod
    def from_mapping(cls, data: dict[str, Any] | None) -> LLMConfig:
        merged = {**DEFAULT_LLM, **(data or {})}
        return cls(
            enabled=bool(merged.get("enabled", False)),
            provider=str(merged.get("provider", "") or ""),
            model=str(merged.get("model", "") or ""),
            timeout_s=int(merged.get("timeout_s", 8)),
            max_calls_per_run=int(merged.get("max_calls_per_run", 10)),
            use_cases=tuple(merged.get("use_cases") or ()),
            query_assistant_enabled=bool(merged.get("query_assistant_enabled", False)),
        )


@dataclass(frozen=True)
class AgentConfig:
    """Configuracion completa del agente."""

    llm: LLMConfig = field(default_factory=LLMConfig)
    window_min: int = 60
    rules: dict[str, dict[str, Any]] = field(
        default_factory=lambda: copy.deepcopy(DEFAULT_RULES)
    )
    report_dir: Path = DEFAULT_REPORT_DIR

    def rule(self, name: str) -> dict[str, Any]:
        """Devuelve los umbrales de una regla combinando defaults y override."""
        base = copy.deepcopy(DEFAULT_RULES.get(name, {}))
        base.update(self.rules.get(name, {}) or {})
        return base


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def load_config(path: str | os.PathLike[str] | None = None) -> AgentConfig:
    """Carga la configuracion desde YAML, aplicando defaults ante ausencia.

    Nunca falla si el archivo no existe: devuelve la configuracion por defecto
    (LLM apagado).
    """
    resolved = Path(path or os.getenv("AGENT_CONFIG_PATH") or DEFAULT_CONFIG_PATH)
    data: dict[str, Any] = {}
    if resolved.is_file():
        with resolved.open("r", encoding="utf-8") as handle:
            loaded = yaml.safe_load(handle) or {}
            if isinstance(loaded, dict):
                data = loaded

    raw_rules = data.get("rules") or data.get("detector") or {}
    rules = _deep_merge(DEFAULT_RULES, raw_rules if isinstance(raw_rules, dict) else {})

    report_dir_raw = data.get("report_dir") or os.getenv("AGENT_REPORT_DIR") or DEFAULT_REPORT_DIR
    report_dir = Path(str(report_dir_raw))
    if not report_dir.is_absolute():
        report_dir = REPO_ROOT / report_dir

    try:
        window_min = int(data.get("window_min", 60))
    except (TypeError, ValueError):
        window_min = 60

    return AgentConfig(
        llm=LLMConfig.from_mapping(data.get("llm") if isinstance(data.get("llm"), dict) else {}),
        window_min=window_min,
        rules=rules,
        report_dir=report_dir,
    )
