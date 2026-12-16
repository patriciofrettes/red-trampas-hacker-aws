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
from datetime import UTC, date, datetime
from pathlib import Path

import pandas as pd

try:
    import streamlit as st
except Exception:  # permite ejecutar tests/utilidades sin Streamlit
    st = None


BUCKET = os.environ.get("ANALYTICS_BUCKET", "").strip()
PREFIX = os.environ.get("ANALYTICS_PREFIX", "analytics").strip("/")
KPI_DIR = Path(os.environ.get("KPI_DIR", Path(__file__).resolve().parent / "kpi_local"))
FAIL2BAN_DESDE = date.fromisoformat(os.environ.get("FAIL2BAN_DESDE", "2026-10-23"))
STALE_HOURS = int(os.environ.get("ANALYTICS_STALE_HOURS", "36"))

# La Lambda corre una vez por día: 5 minutos de caché alcanzan y ahorran lecturas de S3.
TTL_S = 300

PROTOCOLOS = {"SSH": "SSH", "TELNET": "Telnet"}

COLUMNAS_ESPERADAS: dict[str, list[str]] = {
    "kpi_resumen": ["intentos", "ips_unicas", "mediana_intentos_dia", "dias_con_actividad",
                    "primer_evento_utc", "ultimo_evento_utc", "latencia_ingesta_mediana_s",
                    "latencia_ingesta_max_s", "accesos_exitosos"],
    "kpi_diario": ["dt", "intentos", "ips_unicas", "ips_nuevas"],
    "kpi_diario_protocolo": ["dt", "protocol", "intentos", "ips_unicas"],
    "kpi_hora_utc": ["hora_utc", "intentos"],
    "kpi_concentracion": ["metrica", "ips", "share_intentos"],
    "kpi_redes_24": ["red", "intentos", "ips", "dias_activos", "share_intentos"],
    "kpi_top_ips": ["src_ip", "intentos", "dias_activos", "protocolos",
                    "primer_evento_utc", "ultimo_evento_utc", "country_code"],
    "kpi_persistencia": ["rango", "ips"],
    "kpi_paises": ["country_code", "country_name", "intentos", "ips"],
    "kpi_asn": ["asn", "org", "intentos", "ips"],
    "kpi_protocolos": ["protocol", "intentos", "ips", "puertos"],
    "kpi_usuarios": ["username", "intentos", "ips"],
    "kpi_credenciales": ["username", "password", "intentos", "ips"],
    "kpi_clientes_ssh": ["client_banner", "intentos", "ips"],
    "kpi_pipeline": ["dt", "lotes", "lotes_fallidos", "filas_leidas", "filas_validas", "filas_rechazadas"],
    "kpi_hallazgos": ["dt", "detector_name", "severity", "hallazgos"],
}


def origen() -> str:
    return f"s3://{BUCKET}/{PREFIX}/kpi/" if BUCKET else str(KPI_DIR)


def nombre_protocolo(protocolo: str) -> str:
    return PROTOCOLOS.get(str(protocolo).upper(), str(protocolo))


def _cache_data(**kwargs):
    def deco(fn):
        if st is None:
            return fn
        return st.cache_data(**kwargs)(fn)
    return deco


def _cache_resource(fn):
    if st is None:
        return fn
    return st.cache_resource(fn)


@_cache_resource
def _s3():
    import boto3

    return boto3.client("s3")


@_cache_data(ttl=TTL_S, show_spinner=False)
def _leer_s3(archivo: str):
    from botocore.exceptions import BotoCoreError, ClientError

    try:
        obj = _s3().get_object(Bucket=BUCKET, Key=f"{PREFIX}/kpi/{archivo}")
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code")
        if code in ("NoSuchKey", "404", "AccessDenied"):
            return None
        raise
    except BotoCoreError:
        return None
    return json.loads(obj["Body"].read())


def _leer_local_fallback(nombre: str):
    # fallback local: permite ver hallazgos generados por el agente sin export a S3/RDS
    candidatos = [
        KPI_DIR / f"{nombre}.json",
        Path(__file__).resolve().parent.parent / "data" / "reports" / "agent_kpi_hallazgos_latest.json",
        Path.cwd() / "data" / "reports" / "agent_kpi_hallazgos_latest.json",
    ]
    if nombre == "kpi_hallazgos":
        for ruta in candidatos:
            try:
                if ruta.exists():
                    data = json.loads(ruta.read_text(encoding="utf-8"))
                    if isinstance(data, dict) and "findings" in data:
                        # reporte completo -> convertir a filas KPI
                        filas = {}
                        for f in data.get("findings", []):
                            dt = str(f.get("window_end") or data.get("window_end") or "")[:10]
                            key = (dt, str(f.get("detector", "unknown")), str(f.get("severidad", "low")))
                            filas[key] = filas.get(key, 0) + 1
                        return [{"dt": k[0], "detector_name": k[1], "severity": k[2], "hallazgos": v}
                                for k, v in sorted(filas.items())]
                    return data
            except Exception:
                continue
    return None


def leer(nombre: str):
    """Contenido de kpi/<nombre>.json, o None si no existe/no es legible."""
    archivo = f"{nombre}.json"
    try:
        if BUCKET:
            data = _leer_s3(archivo)
            return data if data is not None else _leer_local_fallback(nombre)
        ruta = KPI_DIR / archivo
        if ruta.exists():
            return json.loads(ruta.read_text(encoding="utf-8"))
        return _leer_local_fallback(nombre)
    except Exception:
        return _leer_local_fallback(nombre)


def asegurar_columnas(df: pd.DataFrame, nombre: str) -> pd.DataFrame:
    esperadas = COLUMNAS_ESPERADAS.get(f"kpi_{nombre}", [])
    for col in esperadas:
        if col not in df.columns:
            df[col] = pd.NA
    return df


def tabla(nombre: str, fechas: tuple[str, ...] = ()) -> pd.DataFrame:
    datos = leer(f"kpi_{nombre}") or []
    if isinstance(datos, dict):
        datos = datos.get("data", [])
    if not isinstance(datos, list):
        datos = []
    df = pd.DataFrame(datos)
    df = asegurar_columnas(df, nombre)
    for col in fechas:
        if col in df.columns:
            df[col] = pd.to_datetime(df[col], errors="coerce")
    return df


def estado_datos(manifiesto: dict) -> dict:
    generado = manifiesto.get("generado_utc")
    ts = pd.to_datetime(generado, errors="coerce", utc=True)
    edad_h = None
    if pd.notna(ts):
        edad_h = (datetime.now(UTC) - ts.to_pydatetime()).total_seconds() / 3600
    return {
        "generado_utc": ts,
        "edad_horas": edad_h,
        "stale": edad_h is None or edad_h > STALE_HOURS,
        "umbral_horas": STALE_HOURS,
    }


def filtrar_por_fechas(df: pd.DataFrame, desde: date | None, hasta: date | None, col: str = "dt") -> pd.DataFrame:
    if df.empty or col not in df.columns:
        return df
    out = df.copy()
    serie = pd.to_datetime(out[col], errors="coerce")
    if desde:
        out = out[serie >= pd.Timestamp(desde)]
        serie = pd.to_datetime(out[col], errors="coerce")
    if hasta:
        out = out[serie <= pd.Timestamp(hasta) + pd.Timedelta(days=1) - pd.Timedelta(seconds=1)]
    return out


def filtrar_protocolo(df: pd.DataFrame, protocolos: list[str], col: str = "protocol") -> pd.DataFrame:
    if df.empty or not protocolos or col not in df.columns:
        return df
    return df[df[col].isin(protocolos)]


def comparar_fail2ban(diario_protocolo: pd.DataFrame, diario: pd.DataFrame) -> dict | None:
    """Promedios por día antes y después de activar fail2ban.

    Usa solo SSH si existe kpi_diario_protocolo; si no, todos los protocolos.
    El día de la activación queda afuera porque mezcla los dos regímenes.
    """
    if not diario_protocolo.empty and "protocol" in diario_protocolo.columns:
        base = diario_protocolo[diario_protocolo["protocol"] == "SSH"]
        alcance = "SSH"
    else:
        base = diario
        alcance = "todos los protocolos"
    if base.empty or "dt" not in base.columns:
        return None

    hito = pd.Timestamp(FAIL2BAN_DESDE)
    base = base.copy()
    base["dt"] = pd.to_datetime(base["dt"], errors="coerce")
    base["intentos"] = pd.to_numeric(base.get("intentos"), errors="coerce")
    base["ips_unicas"] = pd.to_numeric(base.get("ips_unicas"), errors="coerce")
    base = base.dropna(subset=["dt", "intentos", "ips_unicas"])
    tramos = {"antes": base[base["dt"] < hito], "despues": base[base["dt"] > hito]}
    if any(t.empty for t in tramos.values()):
        return None

    resultado = {"alcance": alcance, "hito": hito}
    for clave, t in tramos.items():
        ips_total = t["ips_unicas"].sum()
        resultado[clave] = {
            "desde": t["dt"].min(),
            "hasta": t["dt"].max(),
            "intentos_dia": t["intentos"].mean(),
            "ips_dia": t["ips_unicas"].mean(),
            # intentos por IP y por día: total de intentos sobre total de pares (IP, día)
            "intentos_ip": (t["intentos"].sum() / ips_total) if ips_total else float("nan"),
        }
    a, d = resultado["antes"], resultado["despues"]
    resultado["cambio_intentos"] = (d["intentos_dia"] / a["intentos_dia"] - 1) if a["intentos_dia"] else None
    resultado["cambio_ips"] = (d["ips_dia"] / a["ips_dia"] - 1) if a["ips_dia"] else None
    resultado["cambio_intentos_ip"] = (d["intentos_ip"] / a["intentos_ip"] - 1) if a["intentos_ip"] else None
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
