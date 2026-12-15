import importlib
import sys
from pathlib import Path

import pandas as pd


def cargar_datos(monkeypatch, tmp_path):
    monkeypatch.setenv("ANALYTICS_BUCKET", "")
    monkeypatch.setenv("KPI_DIR", str(tmp_path))
    monkeypatch.setenv("FAIL2BAN_DESDE", "2026-10-23")
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "dashboard"))
    sys.modules.pop("datos", None)
    return importlib.import_module("datos")


def test_tabla_faltante_da_dataframe_vacio(monkeypatch, tmp_path):
    d = cargar_datos(monkeypatch, tmp_path)
    df = d.tabla("diario", ("dt",))
    assert df.empty
    assert "dt" in df.columns
    assert "intentos" in df.columns


def test_estado_datos_stale(monkeypatch, tmp_path):
    d = cargar_datos(monkeypatch, tmp_path)
    estado = d.estado_datos({"generado_utc": "2020-01-01T00:00:00Z"})
    assert estado["stale"] is True
    assert estado["edad_horas"] > 1000


def test_comparar_fail2ban(monkeypatch, tmp_path):
    d = cargar_datos(monkeypatch, tmp_path)
    diario = pd.DataFrame({
        "dt": pd.to_datetime(["2026-10-20", "2026-10-21", "2026-10-24", "2026-10-25"]),
        "protocol": ["SSH", "SSH", "SSH", "SSH"],
        "intentos": [100, 100, 20, 20],
        "ips_unicas": [10, 10, 10, 10],
    })
    comp = d.comparar_fail2ban(diario, pd.DataFrame())
    assert comp is not None
    assert comp["antes"]["intentos_ip"] == 10
    assert comp["despues"]["intentos_ip"] == 2
    assert comp["cambio_intentos_ip"] < 0


def test_formatos_seguro(monkeypatch, tmp_path):
    d = cargar_datos(monkeypatch, tmp_path)
    assert d.entero(None) == "—"
    assert d.pct(None) == "—"
    assert "M" in d.compacto(2_400_000)
