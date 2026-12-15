"""Colores, plantilla de Plotly y CSS del dashboard.

Paleta oscura de referencia validada para daltonismo (azul, naranja y aqua
pasan todas las comprobaciones de a pares sobre la superficie #191919).
Cada color identifica siempre al mismo sensor, en todos los gráficos.
"""
from __future__ import annotations

import plotly.graph_objects as go
import plotly.io as pio

PAGINA = "#0b0b0b"
SUPERFICIE = "#191919"
SUPERFICIE_2 = "#222222"
TINTA = "#efefef"
TINTA_2 = "#9c9c9c"
GRILLA = "#303030"
EJE = "#474747"
BORDE = "rgba(255,255,255,0.10)"

AZUL = "#338ced"      # serie principal / servidor real
NARANJA = "#e76624"   # honeypot Telnet
AQUA = "#00a888"      # honeypot SSH
GRIS = "#5a5a5a"      # resto, sin énfasis

# Estados reservados: solo para severidad, siempre acompañados de la etiqueta.
SEVERIDAD = {"critical": "#dc3c3d", "high": "#f18a59", "medium": "#fbb315", "low": "#0aac23"}
SEVERIDAD_ES = {"critical": "Crítica", "high": "Alta", "medium": "Media", "low": "Baja"}

FUENTE = 'system-ui, -apple-system, "Segoe UI", Roboto, sans-serif'

pio.templates["trampas"] = go.layout.Template(
    layout=dict(
        paper_bgcolor=SUPERFICIE,
        plot_bgcolor=SUPERFICIE,
        font=dict(family=FUENTE, color=TINTA_2, size=13),
        title=dict(font=dict(color=TINTA, size=15), x=0.01, xanchor="left", y=0.97),
        xaxis=dict(showgrid=False, linecolor=EJE, ticks="", zeroline=False, title=None),
        yaxis=dict(gridcolor=GRILLA, showline=False, zeroline=False, title=None),
        legend=dict(orientation="h", yanchor="bottom", y=1.0, xanchor="left", x=0,
                    bgcolor="rgba(0,0,0,0)", font=dict(color=TINTA_2), title=None),
        hoverlabel=dict(bgcolor=SUPERFICIE_2, bordercolor=EJE,
                        font=dict(color=TINTA, family=FUENTE, size=13)),
        margin=dict(l=12, r=20, t=56, b=12),
        separators=",.",
        colorway=[AZUL, NARANJA, AQUA],
        barcornerradius=4,
        bargap=0.3,
    )
)
pio.templates.default = "trampas"

CONFIG_PLOTLY = {"displayModeBar": False, "locale": "es"}

CSS = f"""
<style>
.block-container {{ padding-top: 2.2rem; max-width: 1400px; }}
h1, h2, h3 {{ letter-spacing: -0.01em; }}
.encabezado {{ display: flex; flex-wrap: wrap; align-items: baseline; gap: .4rem 1rem;
              margin-bottom: .2rem; }}
.encabezado h1 {{ font-size: 1.9rem; margin: 0; padding: 0; }}
.etiqueta {{ font-size: .75rem; font-weight: 600; letter-spacing: .06em; text-transform: uppercase;
            color: {AZUL}; border: 1px solid {AZUL}55; border-radius: 999px; padding: .1rem .6rem; }}
.subtitulo {{ color: {TINTA_2}; margin: 0 0 1.4rem 0; font-size: .95rem; }}

.kpi-fila {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
            gap: 12px; margin-bottom: 1.6rem; }}
.kpi {{ background: {SUPERFICIE}; border: 1px solid {BORDE}; border-radius: 12px;
       padding: 16px 18px 14px; }}
.kpi-acento {{ border-top: 3px solid {AZUL}; padding-top: 14px; }}
.kpi-titulo {{ color: {TINTA_2}; font-size: .8rem; font-weight: 600; letter-spacing: .04em;
              text-transform: uppercase; }}
.kpi-valor {{ color: {TINTA}; font-size: 2.1rem; font-weight: 700; line-height: 1.15;
             margin: .35rem 0 .3rem; }}
.kpi-valor small {{ font-size: 1.1rem; font-weight: 600; color: {TINTA_2}; }}
.kpi-detalle {{ color: {TINTA_2}; font-size: .85rem; line-height: 1.35; }}

.historia {{ background: {SUPERFICIE}; border: 1px solid {BORDE}; border-left: 3px solid {AZUL};
            border-radius: 10px; padding: 14px 18px; margin: .2rem 0 1.2rem; color: {TINTA};
            line-height: 1.5; }}
.historia b {{ color: #ffffff; }}
.nota {{ color: {TINTA_2}; font-size: .85rem; margin-top: -.4rem; }}

div[data-testid="stTabs"] button p {{ font-size: .95rem; font-weight: 600; }}
</style>
"""
