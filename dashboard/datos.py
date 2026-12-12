"""Lectura de las tablas kpi_*.json que publica la Lambda export (analytics/).

El dashboard nunca se conecta a RDS: solo lee la capa analítica.

Variables de entorno (en Streamlit Community Cloud, las claves de primer nivel
de los secretos se exportan como variables de entorno):
  ANALYTICS_BUCKET        bucket de la capa analítica; vacío = lee KPI_DIR
  ANALYTICS_PREFIX        por defecto "analytics"
  AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_DEFAULT_REGION
                          usuario IAM con solo s3:GetObject sobre <prefix>/kpi/*
  KPI_DIR                 carpeta local con los JSON (desarrollo); por defecto dashboard/kpi_local
  FAIL2BAN_DESDE          día en que se activó fail2ban en SSH (AAAA-MM-DD)
"""
from __future__ import annotations

import json
import os
from datetime import date
from pathlib import Path

import pandas as pd
import streamlit as st

BUCKET = os.environ.get("ANALYTICS_BUCKET", "").strip()
PREFIX = os.environ.get("ANALYTICS_PREFIX", "analytics").strip("/")
KPI_DIR = Path(os.environ.get("KPI_DIR", Path(__file__).resolve().parent / "kpi_local"))
FAIL2BAN_DESDE = date.fromisoformat(os.environ.get("FAIL2BAN_DESDE", "2026-10-23"))

# La Lambda corre una vez por día: 5 minutos de caché alcanzan y ahorran lecturas de S3.
TTL_S = 300

PROTOCOLOS = {"SSH": "SSH", "TELNET": "Telnet"}


def origen() -> str:
    return f"s3://{BUCKET}/{PREFIX}/kpi/" if BUCKET else str(KPI_DIR)


def nombre_protocolo(protocolo: str) -> str:
    return PROTOCOLOS.get(str(protocolo).upper(), str(protocolo))


@st.cache_resource
def _s3():
    import boto3

    return boto3.client("s3")


@st.cache_data(ttl=TTL_S, show_spinner=False)
def leer(nombre: str):
    """Contenido de kpi/<nombre>.json, o None si la Lambda no lo generó."""
    archivo = f"{nombre}.json"
    if BUCKET:
        from botocore.exceptions import ClientError

        try:
            obj = _s3().get_object(Bucket=BUCKET, Key=f"{PREFIX}/kpi/{archivo}")
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") in ("NoSuchKey", "404"):
                return None
            raise
        return json.loads(obj["Body"].read())
    ruta = KPI_DIR / archivo
    return json.loads(ruta.read_text(encoding="utf-8")) if ruta.exists() else None


def tabla(nombre: str, fechas: tuple[str, ...] = ()) -> pd.DataFrame:
    df = pd.DataFrame(leer(f"kpi_{nombre}") or [])
    for col in fechas:
        if col in df:
            df[col] = pd.to_datetime(df[col])
    return df


def comparar_fail2ban(diario_protocolo: pd.DataFrame, diario: pd.DataFrame) -> dict | None:
    """Promedios por día antes y después de activar fail2ban.

    Usa solo SSH si existe kpi_diario_protocolo; si no, todos los protocolos.
    El día de la activación queda afuera porque mezcla los dos regímenes.
    """
    if not diario_protocolo.empty:
        base = diario_protocolo[diario_protocolo["protocol"] == "SSH"]
        alcance = "SSH"
    else:
        base = diario
        alcance = "todos los protocolos"
    if base.empty:
        return None

    hito = pd.Timestamp(FAIL2BAN_DESDE)
    tramos = {"antes": base[base["dt"] < hito], "despues": base[base["dt"] > hito]}
    if any(t.empty for t in tramos.values()):
        return None

    resultado = {"alcance": alcance, "hito": hito}
    for clave, t in tramos.items():
        resultado[clave] = {
            "desde": t["dt"].min(),
            "hasta": t["dt"].max(),
            "intentos_dia": t["intentos"].mean(),
            "ips_dia": t["ips_unicas"].mean(),
            # intentos por IP y por día: total de intentos sobre total de pares (IP, día)
            "intentos_ip": t["intentos"].sum() / t["ips_unicas"].sum(),
        }
    a, d = resultado["antes"], resultado["despues"]
    resultado["cambio_intentos"] = d["intentos_dia"] / a["intentos_dia"] - 1
    resultado["cambio_ips"] = d["ips_dia"] / a["ips_dia"] - 1
    resultado["cambio_intentos_ip"] = d["intentos_ip"] / a["intentos_ip"] - 1
    return resultado


# --- formato es-AR ---------------------------------------------------------------

def entero(n) -> str:
    if n is None or pd.isna(n):
        return "—"
    return f"{round(n):,}".replace(",", ".")


def decimal(n, dig: int = 1) -> str:
    if n is None or pd.isna(n):
        return "—"
    return f"{n:,.{dig}f}".replace(",", "X").replace(".", ",").replace("X", ".")


def pct(x, dig: int = 0, signo: bool = False) -> str:
    if x is None or pd.isna(x):
        return "—"
    texto = decimal(abs(x) * 100, dig) + " %"
    if signo:
        texto = ("−" if x < 0 else "+") + texto
    return texto


def compacto(n) -> str:
    if n is None or pd.isna(n):
        return "—"
    if n >= 1_000_000:
        return decimal(n / 1_000_000, 2) + " M"
    if n >= 10_000:
        return decimal(n / 1_000, 0) + " mil"
    return entero(n)


def duracion(segundos) -> str:
    if segundos is None or pd.isna(segundos):
        return "—"
    s = float(segundos)
    if s < 60:
        return f"{decimal(s, 0)} s"
    if s < 3600:
        return f"{decimal(s / 60, 0)} min"
    return f"{decimal(s / 3600, 1)} h"


def fecha(ts) -> str:
    if ts is None or pd.isna(ts):
        return "—"
    return pd.Timestamp(ts).strftime("%d/%m/%Y")
