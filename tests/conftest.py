"""Fixtures y helpers para los tests del agente."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest


def _event(
    src_ip: str,
    username: str = "root",
    password: str = "123456",
    ts_utc: str = "2026-12-09T10:00:00Z",
    protocol: str = "ssh",
) -> dict[str, Any]:
    return {
        "event_id": f"{src_ip}-{username}-{password}-{ts_utc}",
        "ts_utc": ts_utc,
        "instance_id": "test-instance",
        "src_ip": src_ip,
        "src_port": 40000,
        "dst_port": 2222,
        "protocol": protocol,
        "username": username,
        "password": password,
        "auth_success": "false",
        "client_banner": "SSH-2.0-OpenSSH_8.9",
    }


@pytest.fixture
def event_factory() -> Callable[..., dict[str, Any]]:
    return _event
