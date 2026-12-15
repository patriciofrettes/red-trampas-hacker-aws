"""Dashboard de la Red Global de Trampas Hacker (Streamlit + Plotly).

Lee solo las tablas kpi_*.json que publica la Lambda export (analytics/) en S3,
o una carpeta local para desarrollo. Nunca se conecta a RDS. Ver dashboard/README.md.

Los valores de las tablas (IPs, redes, usuarios, contraseñas, banners) los escriben
los atacantes: se escapan antes de usarlos en HTML o en etiquetas de Plotly.
"""
from __future__ import annotations

import html

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

import datos as d
import estilo as e

st.set_page_config(page_title="Red Global de Trampas Hacker", layout="wide")
st.markdown(e.CSS, unsafe_allow_html=True)

COLOR_PROTOCOLO = {"SSH": e.AZUL, "Telnet": e.NARANJA}
DETECTORES = {
    "brute_force": "Fuerza bruta · T1110.001",
    "password_spraying": "Password spraying · T1110.003",
    "credential_stuffing": "Credential stuffing · T1110.004",
    "campaign": "Campaña coordinada",
    "burst": "Ráfaga",
    "novelty": "IP nueva",
}


def esc(valor) -> str:
    return html.escape(str(valor))


def grafico(fig: go.Figure, alto: int = 360) -> None:
    fig.update_layout(height=alto)
    st.plotly_chart(fig, width="stretch", config=e.CONFIG_PLOTLY)


def ver_datos(df: pd.DataFrame, etiqueta: str = "Ver datos en tabla") -> None:
    with st.expander(etiqueta):
        st.dataframe(df, hide_index=True, width="stretch")


def tarjeta(titulo: str, valor: str, detalle: str, acento: bool = False) -> str:
    clase = "kpi kpi-acento" if acento else "kpi"
    return (f'<div class="{clase}"><div class="kpi-titulo">{titulo}</div>'
            f'<div class="kpi-valor">{valor}</div><div class="kpi-detalle">{detalle}</div></div>')


def fila_tarjetas(tarjetas: list[str]) -> None:
    st.markdown('<div class="kpi-fila">' + "".join(tarjetas) + "</div>", unsafe_allow_html=True)


def marcar_fail2ban(fig: go.Figure) -> None:
    """Línea vertical en el día en que se activó fail2ban."""
    x = pd.Timestamp(d.FAIL2BAN_DESDE)
    fig.add_shape(type="line", x0=x, x1=x, y0=0, y1=1, yref="paper",
                  line=dict(color=e.TINTA_2, width=1))
    fig.add_annotation(x=x, y=1, yref="paper", text="fail2ban activado", showarrow=False,
                       xanchor="left", yanchor="top", xshift=6,
                       bgcolor="rgba(25,25,25,0.85)", font=dict(color=e.TINTA, size=12))
    fig.update_xaxes(tickformat="%d/%m", hoverformat="%d/%m/%Y")


def promedio_tramo(fig: go.Figure, tramo: dict, clave: str, texto: str) -> None:
    """Segmento horizontal con el promedio de un tramo (antes o después)."""
    y = tramo[clave]
    fig.add_shape(type="line", x0=tramo["desde"], x1=tramo["hasta"], y0=y, y1=y,
                  line=dict(color=e.TINTA, width=1.5))
    fig.add_annotation(x=tramo["hasta"], y=y, text=texto, showarrow=False,
                       xanchor="right", yanchor="bottom", yshift=2, bgcolor="rgba(25,25,25,0.85)",
                       borderpad=2, font=dict(color=e.TINTA, size=12))


# --- datos ---------------------------------------------------------------------

manifiesto = d.leer("_manifest") or {}
resumen = d.leer("kpi_resumen")
if not resumen:
    st.error(f"No se encontraron tablas KPI en `{d.origen()}`. "
             "Revisá ANALYTICS_BUCKET o generá los datos locales (ver dashboard/README.md).")
    st.stop()
r = resumen[0] if isinstance(resumen, list) else resumen
estado = d.estado_datos(manifiesto)

diario = d.tabla("diario", ("dt",))
diario_protocolo = d.tabla("diario_protocolo", ("dt",))
if not diario_protocolo.empty:
    diario_protocolo["protocolo"] = diario_protocolo["protocol"].map(d.nombre_protocolo)
hora = d.tabla("hora_utc")
concentracion = d.tabla("concentracion")
redes = d.tabla("redes_24")
top_ips = d.tabla("top_ips", ("primer_evento_utc", "ultimo_evento_utc"))
persistencia = d.tabla("persistencia")
paises = d.tabla("paises")
asn = d.tabla("asn")
protocolos = d.tabla("protocolos")
usuarios = d.tabla("usuarios")
credenciales = d.tabla("credenciales")
clientes = d.tabla("clientes_ssh")
pipeline = d.tabla("pipeline", ("dt",))
hallazgos = d.tabla("hallazgos", ("dt",))


# --- barra lateral -------------------------------------------------------------

with st.sidebar:
    st.markdown("### Fuente de datos")
    st.caption(f"`{d.origen()}`")
    if pd.notna(estado["generado_utc"]):
        st.markdown(f"**Última exportación:** {estado['generado_utc']:%d/%m/%Y %H:%M} UTC")
    if estado["stale"]:
        horas = d.decimal(estado["edad_horas"], 1) if estado["edad_horas"] is not None else "—"
        st.warning(f"Datos desactualizados ({horas} h). Umbral: {estado['umbral_horas']} h.")
    excluidas = manifiesto.get("ips_excluidas") or []
    if excluidas:
        st.markdown(f"**IPs del equipo excluidas:** {len(excluidas)}")
    st.markdown(f"**fail2ban activado:** {d.FAIL2BAN_DESDE:%d/%m/%Y}")

    st.divider()
    st.markdown("### Filtros")
    fechas = pd.concat([diario.get("dt", pd.Series(dtype='datetime64[ns]')),
                        diario_protocolo.get("dt", pd.Series(dtype='datetime64[ns]'))]).dropna()
    if not fechas.empty:
        dmin, dmax = fechas.min().date(), fechas.max().date()
        rango = st.date_input("Rango de fechas", value=(dmin, dmax), min_value=dmin, max_value=dmax)
    else:
        rango = ()
    desde = rango[0] if isinstance(rango, (list, tuple)) and len(rango) >= 1 else None
    hasta = rango[1] if isinstance(rango, (list, tuple)) and len(rango) >= 2 else desde

    opciones_proto = sorted({p for p in diario_protocolo.get("protocol", pd.Series(dtype=str)).dropna().unique()} |
                            {p for p in protocolos.get("protocol", pd.Series(dtype=str)).dropna().unique()})
    proto_sel = st.multiselect("Protocolos", opciones_proto, default=opciones_proto, format_func=d.nombre_protocolo)

    if st.button("Actualizar datos", width="stretch"):
        st.cache_data.clear()
        st.rerun()
    st.divider()
    st.caption("El dashboard lee solo la capa analítica (Parquet/JSON en S3) que genera la "
               "Lambda export a partir de RDS. Las tablas se recalculan una vez por día.")

# aplicar filtros
proto_sel_norm = proto_sel or opciones_proto
diario_f = d.filtrar_por_fechas(diario, desde, hasta)
diario_protocolo_f = d.filtrar_protocolo(d.filtrar_por_fechas(diario_protocolo, desde, hasta), proto_sel_norm)
pipeline_f = d.filtrar_por_fechas(pipeline, desde, hasta)
hallazgos_f = d.filtrar_por_fechas(hallazgos, desde, hasta)
if "protocolos" in top_ips.columns and proto_sel_norm and set(proto_sel_norm) != set(opciones_proto):
    mask = top_ips["protocolos"].fillna("").apply(lambda s: any(p in str(s) for p in proto_sel_norm))
    top_ips_f = top_ips[mask]
else:
    top_ips_f = top_ips
# rearmar diario agregado si hay filtro de protocolo
if not diario_protocolo_f.empty and proto_sel_norm != opciones_proto:
    diario_f = (diario_protocolo_f.groupby("dt", as_index=False)
                .agg(intentos=("intentos", "sum"), ips_unicas=("ips_unicas", "sum")))
    if not diario.empty and "ips_nuevas" in diario.columns:
        diario_f = diario_f.merge(diario[["dt", "ips_nuevas"]], on="dt", how="left")

comp = d.comparar_fail2ban(diario_protocolo_f, diario_f)
conc = {fila["metrica"]: fila for fila in concentracion.to_dict("records")} if not concentracion.empty else {}


# --- encabezado ----------------------------------------------------------------

periodo = f"{d.fecha(r['primer_evento_utc'])} – {d.fecha(r['ultimo_evento_utc'])}"
st.markdown(
    '<div class="encabezado"><h1>Red Global de Trampas Hacker</h1>'
    '<span class="etiqueta">Threat intelligence</span></div>'
    f'<p class="subtitulo">Intentos de acceso por SSH y Telnet · {periodo}</p>',
    unsafe_allow_html=True,
)

# --- fila principal ------------------------------------------------------------

nuevas_dia = diario["ips_nuevas"].iloc[1:].median() if len(diario) > 1 else None
top1 = conc.get("top_1pct_ips")
campanas = conc.get("redes_24_con_5_o_mas_ips")

tarjetas = [
    tarjeta("Intentos de acceso", d.compacto(r["intentos"]),
            f"mediana de {d.entero(r['mediana_intentos_dia'])} por día · "
            f"{d.entero(r['dias_con_actividad'])} días"),
    tarjeta("IPs atacantes", d.entero(r["ips_unicas"]),
            f"enviaron al menos una contraseña · {d.entero(nuevas_dia)} nuevas por día (mediana)"),
]
if comp:
    a, p = comp["antes"], comp["despues"]
    tarjetas += [
        tarjeta("Efecto de fail2ban", d.pct(comp["cambio_intentos"], signo=True),
                f"intentos por día en {comp['alcance']}", acento=True),
        tarjeta("Intentos por IP y día",
                f"{d.decimal(a['intentos_ip'], 0)} <small>→</small> {d.decimal(p['intentos_ip'], 0)}",
                "antes y después de fail2ban", acento=True),
    ]
else:
    tarjetas.append(tarjeta("Efecto de fail2ban", "—", "faltan datos antes o después de la activación"))
if top1:
    tarjetas.append(tarjeta("Concentración", d.pct(top1["share_intentos"]),
                            f"de los intentos los hace el 1 % de las IPs ({d.entero(top1['ips'])})"))
if campanas and campanas["ips"]:
    tarjetas.append(tarjeta("Campañas coordinadas", d.pct(campanas["share_intentos"]),
                            f"de los intentos viene de {d.entero(campanas['ips'])} redes /24 "
                            "con 5 o más IPs atacantes"))
fila_tarjetas(tarjetas)

if comp:
    st.markdown(
        f'<div class="historia">Desde que se activó fail2ban el {d.fecha(comp["hito"])}, las IPs '
        f'atacantes por día variaron <b>{d.pct(comp["cambio_ips"], signo=True)}</b>, pero cada una pasó '
        f'de <b>{d.decimal(a["intentos_ip"], 0)}</b> a <b>{d.decimal(p["intentos_ip"], 0)}</b> intentos '
        f'diarios. La amenaza sigue llegando; la defensa la frena.</div>',
        unsafe_allow_html=True,
    )

tab_evol, tab_atac, tab_origen, tab_sens, tab_pipe = st.tabs(
    ["Evolución", "Atacantes", "Origen", "Protocolos", "Pipeline y agente"])


# --- Evolución -----------------------------------------------------------------

with tab_evol:
    log = st.toggle("Escala logarítmica", help="Hace visibles los protocolos con pocos eventos, "
                    "como Telnet, al lado de SSH.")
    fig = go.Figure()
    if not diario_protocolo.empty:
        for protocolo, grupo in diario_protocolo.groupby("protocolo", sort=False):
            fig.add_trace(go.Scatter(
                x=grupo["dt"], y=grupo["intentos"], name=protocolo, mode="lines",
                line=dict(width=2, color=COLOR_PROTOCOLO.get(protocolo, e.GRIS)),
                hovertemplate="%{y:,.0f} intentos<extra>" + esc(protocolo) + "</extra>"))
    else:
        fig.add_trace(go.Scatter(x=diario["dt"], y=diario["intentos"], name="Intentos",
                                 mode="lines", line=dict(width=2, color=e.AZUL),
                                 hovertemplate="%{y:,.0f} intentos<extra></extra>"))
    marcar_fail2ban(fig)
    fig.update_layout(title="Intentos de acceso por día", hovermode="x unified",
                      yaxis_type="log" if log else "linear",
                      showlegend=not diario_protocolo.empty)
    grafico(fig, 400)

    if comp and not diario_protocolo.empty:
        srv = diario_protocolo[diario_protocolo["protocol"] == "SSH"].copy()
        srv["intentos_ip"] = srv["intentos"] / srv["ips_unicas"]
        c1, c2 = st.columns(2)
        with c1:
            fig = go.Figure(go.Bar(x=srv["dt"], y=srv["ips_unicas"], marker_color=e.AZUL,
                                   hovertemplate="%{x|%d/%m/%Y}<br>%{y:,.0f} IPs<extra></extra>"))
            marcar_fail2ban(fig)
            promedio_tramo(fig, a, "ips_dia", f"promedio {d.decimal(a['ips_dia'], 0)}")
            promedio_tramo(fig, p, "ips_dia", f"promedio {d.decimal(p['ips_dia'], 0)}")
            fig.update_layout(title="IPs atacantes por día · SSH", bargap=0.15)
            grafico(fig, 320)
        with c2:
            fig = go.Figure(go.Bar(x=srv["dt"], y=srv["intentos_ip"], marker_color=e.AZUL,
                                   hovertemplate="%{x|%d/%m/%Y}<br>%{y:,.1f} intentos por IP"
                                                 "<extra></extra>"))
            marcar_fail2ban(fig)
            promedio_tramo(fig, a, "intentos_ip", f"promedio {d.decimal(a['intentos_ip'], 0)}")
            promedio_tramo(fig, p, "intentos_ip", f"promedio {d.decimal(p['intentos_ip'], 0)}")
            fig.update_layout(title="Intentos por IP y día · SSH", bargap=0.15)
            grafico(fig, 320)
        st.markdown('<p class="nota">Llegan más IPs que antes, pero cada una hace muchos menos '
                    'intentos: fail2ban las bloquea antes de que avancen.</p>',
                    unsafe_allow_html=True)

    if not hora.empty:
        fig = go.Figure(go.Bar(x=hora["hora_utc"], y=hora["intentos"], marker_color=e.AZUL,
                               hovertemplate="%{x}:00 UTC<br>%{y:,.0f} intentos<extra></extra>"))
        fig.update_layout(title="Actividad por hora del día (UTC)", bargap=0.45)
        fig.update_xaxes(tickmode="array", tickvals=list(range(0, 24, 3)),
                         ticktext=[f"{h:02d}:00" for h in range(0, 24, 3)])
        grafico(fig, 300)
        ratio = hora["intentos"].min() / hora["intentos"].max()
        st.markdown(f'<p class="nota">La hora más tranquila tiene el {d.pct(ratio)} de la actividad '
                    'de la más intensa: ataques las 24 horas, típicos de bots.</p>',
                    unsafe_allow_html=True)

    ver_datos(diario_protocolo if not diario_protocolo.empty else diario, "Ver datos diarios en tabla")


# --- Atacantes -----------------------------------------------------------------

with tab_atac:
    c1, c2 = st.columns(2)
    with c1:
        filas = [conc[k] for k in ("top_1pct_ips", "top_5pct_ips", "top_10pct_ips") if k in conc]
        if filas:
            etiquetas = [f"{k[4:-7]} % de las IPs ({d.entero(f['ips'])})"
                         for k, f in zip(("top_1pct_ips", "top_5pct_ips", "top_10pct_ips"), filas)]
            valores = [f["share_intentos"] for f in filas]
            fig = go.Figure(go.Bar(
                x=valores, y=etiquetas, orientation="h", marker_color=e.AZUL,
                text=[d.pct(v) for v in valores], textposition="outside",
                textfont=dict(color=e.TINTA), cliponaxis=False,
                hovertemplate="%{y}: %{x:.0%} de los intentos<extra></extra>"))
            fig.update_layout(title="Qué parte de los intentos hacen las IPs más activas")
            fig.update_xaxes(range=[0, 1.12], tickformat=".0%", showgrid=True, gridcolor=e.GRILLA)
            fig.update_yaxes(autorange="reversed", gridcolor="rgba(0,0,0,0)")
            grafico(fig, 300)
            st.markdown('<p class="nota">Bloquear unas pocas IPs tiene un impacto enorme.</p>',
                        unsafe_allow_html=True)
    with c2:
        if not persistencia.empty:
            fig = go.Figure(go.Bar(
                x=persistencia["rango"], y=persistencia["ips"], marker_color=e.AZUL,
                text=[d.entero(v) for v in persistencia["ips"]], textposition="outside",
                textfont=dict(color=e.TINTA), cliponaxis=False,
                hovertemplate="%{x}: %{y:,.0f} IPs<extra></extra>"))
            fig.update_layout(title="Persistencia: días con actividad por IP", bargap=0.5)
            grafico(fig, 300)
            st.markdown('<p class="nota">Separa a los atacantes persistentes del ruido de paso.</p>',
                        unsafe_allow_html=True)

    if not redes.empty:
        top_redes = redes.head(15).iloc[::-1]
        coordinada = top_redes["ips"] >= 5
        fig = go.Figure()
        for es, nombre, color in ((True, "Campaña coordinada (5 o más IPs)", e.AZUL),
                                  (False, "Otras redes", e.GRIS)):
            sub = top_redes[coordinada == es]
            if sub.empty:
                continue
            fig.add_trace(go.Bar(
                x=sub["intentos"], y=[esc(x) for x in sub["red"]], orientation="h", name=nombre,
                marker_color=color, customdata=sub[["ips", "dias_activos", "share_intentos"]],
                hovertemplate="<b>%{y}</b><br>%{x:,.0f} intentos (%{customdata[2]:.1%})"
                              "<br>%{customdata[0]} IPs · %{customdata[1]} días<extra></extra>"))
        fig.update_layout(title="Redes /24 con más intentos", barmode="overlay", bargap=0.25)
        fig.update_xaxes(showgrid=True, gridcolor=e.GRILLA)
        fig.update_yaxes(categoryorder="array", categoryarray=[esc(x) for x in top_redes["red"]],
                         gridcolor="rgba(0,0,0,0)")
        grafico(fig, 480)
        st.markdown('<p class="nota">Muchas IPs de una misma red atacando a la vez reparten los '
                    'intentos para esquivar los bloqueos por IP. Conviene bloquear el rango o el ASN '
                    'completo.</p>', unsafe_allow_html=True)

    c1, c2 = st.columns([2, 3])
    with c1:
        if not usuarios.empty:
            top_u = usuarios.head(15).iloc[::-1]
            fig = go.Figure(go.Bar(
                x=top_u["intentos"], y=[esc(u) for u in top_u["username"]], orientation="h",
                marker_color=e.AZUL, customdata=top_u[["ips"]],
                hovertemplate="<b>%{y}</b><br>%{x:,.0f} intentos · %{customdata[0]:,.0f} IPs"
                              "<extra></extra>"))
            fig.update_layout(title="Usuarios más probados")
            fig.update_xaxes(showgrid=True, gridcolor=e.GRILLA)
            fig.update_yaxes(gridcolor="rgba(0,0,0,0)")
            grafico(fig, 460)
            principal = usuarios.iloc[0]
            st.markdown(f'<p class="nota">{esc(principal["username"])} recibe el '
                        f'{d.pct(principal["intentos"] / r["intentos"])} de los intentos: diccionarios '
                        'genéricos, no ataques dirigidos.</p>', unsafe_allow_html=True)
    with c2:
        if not top_ips.empty:
            st.markdown("##### IPs más activas")
            columnas = ["src_ip", "intentos", "dias_activos", "protocolos",
                        "primer_evento_utc", "ultimo_evento_utc"]
            if top_ips["country_code"].notna().any():
                columnas.append("country_code")
            vista = top_ips[columnas]
            st.dataframe(
                vista, hide_index=True, width="stretch", height=420,
                column_config={
                    "src_ip": "IP",
                    "intentos": st.column_config.ProgressColumn(
                        "Intentos", format="%d", min_value=0, max_value=int(vista["intentos"].max())),
                    "dias_activos": st.column_config.NumberColumn("Días activa"),
                    "protocolos": "Protocolos",
                    "primer_evento_utc": st.column_config.DatetimeColumn("Primer intento",
                                                                         format="DD/MM/YYYY HH:mm"),
                    "ultimo_evento_utc": st.column_config.DatetimeColumn("Último intento",
                                                                         format="DD/MM/YYYY HH:mm"),
                    "country_code": "País",
                })
            st.download_button("Descargar IPs para el firewall (CSV)",
                               top_ips[["src_ip", "intentos"]].to_csv(index=False).encode(),
                               "ips_atacantes.csv", "text/csv")


# --- Origen --------------------------------------------------------------------

with tab_origen:
    conocidos = paises[paises["country_code"] != "UNK"] if not paises.empty else paises
    if conocidos.empty:
        st.info("La geolocalización todavía no está cargada: `dim_ips.country_code`, `asn` y `org` "
                "están vacíos en RDS. Cuando el ETL los complete (por ejemplo con la base GeoLite2), "
                "acá aparecen el mapa de países y el ranking de ASN.")
    else:
        total = paises["intentos"].sum()
        fig = px.choropleth(conocidos, locations="country_name", locationmode="country names",
                            color="intentos", hover_name="country_name",
                            hover_data={"country_name": False, "intentos": ":,.0f", "ips": ":,.0f"},
                            color_continuous_scale=["#b6d5f8", "#519ced", "#1b64be", "#0e3d7e"])
        fig.update_geos(bgcolor=e.SUPERFICIE, showframe=False, showcoastlines=False,
                        landcolor="#262626", showcountries=True, countrycolor=e.GRILLA,
                        projection_type="natural earth")
        fig.update_layout(title="Intentos por país de origen", coloraxis_colorbar=dict(title=None))
        grafico(fig, 460)
        desconocido = paises.loc[paises["country_code"] == "UNK", "intentos"].sum()
        if desconocido:
            st.markdown(f'<p class="nota">Sin geolocalizar: {d.pct(desconocido / total)} de los '
                        'intentos.</p>', unsafe_allow_html=True)
        if not asn.empty and (asn["asn"] != "Unknown").any():
            top_a = asn[asn["asn"] != "Unknown"].head(15).iloc[::-1]
            etiquetas = [esc(f"{o} ({a})") for a, o in zip(top_a["asn"], top_a["org"])]
            fig = go.Figure(go.Bar(x=top_a["intentos"], y=etiquetas, orientation="h",
                                   marker_color=e.AZUL, customdata=top_a[["ips"]],
                                   hovertemplate="<b>%{y}</b><br>%{x:,.0f} intentos · "
                                                 "%{customdata[0]:,.0f} IPs<extra></extra>"))
            fig.update_layout(title="Organizaciones (ASN) con más intentos")
            fig.update_xaxes(showgrid=True, gridcolor=e.GRILLA)
            grafico(fig, 460)


# --- Protocolos ----------------------------------------------------------------

with tab_sens:
    if not protocolos.empty:
        tarjetas = []
        for f in protocolos.to_dict("records"):
            puertos_txt = esc(f["puertos"]).replace(", ", " y ")
            etiqueta = "puertos" if "," in str(f["puertos"]) else "puerto"
            tarjetas.append(tarjeta(esc(d.nombre_protocolo(f["protocol"])), d.compacto(f["intentos"]),
                                    f"intentos · {d.entero(f['ips'])} IPs · {etiqueta} {puertos_txt}"))
        fila_tarjetas(tarjetas)

    st.markdown("##### Credenciales y clientes SSH")
    c1, c2 = st.columns(2)
    with c1:
        if not credenciales.empty:
            st.dataframe(credenciales, hide_index=True, width="stretch",
                         column_config={"username": "Usuario", "password": "Contraseña",
                                        "intentos": "Intentos", "ips": "IPs"})
    with c2:
        if not clientes.empty:
            st.dataframe(clientes, hide_index=True, width="stretch",
                         column_config={"client_banner": "Cliente SSH",
                                        "intentos": "Intentos", "ips": "IPs"})


# --- Pipeline y agente ---------------------------------------------------------

with tab_pipe:
    tarjetas = []
    if not pipeline.empty:
        leidas = pipeline["filas_leidas"].sum()
        rechazadas = pipeline["filas_rechazadas"].sum()
        tarjetas += [
            tarjeta("Lotes procesados", d.entero(pipeline["lotes"].sum()),
                    f"{d.entero(pipeline['lotes_fallidos'].sum())} fallidos"),
            tarjeta("Filas rechazadas por el ETL", d.entero(rechazadas),
                    f"{d.pct(rechazadas / leidas, 2) if leidas else '—'} de {d.entero(leidas)} leídas"),
        ]
    tarjetas += [
        tarjeta("Latencia de ingesta", d.duracion(r["latencia_ingesta_mediana_s"]),
                f"mediana del evento a RDS · máximo {d.duracion(r['latencia_ingesta_max_s'])}"),
        tarjeta("Accesos exitosos", d.entero(r["accesos_exitosos"]),
                "logins aceptados registrados"),
    ]
    fila_tarjetas(tarjetas)

    if not pipeline_f.empty:
        cols = [c for c in ["lotes", "filas_rechazadas"] if c in pipeline_f.columns]
        fig = go.Figure(go.Bar(x=pipeline_f["dt"], y=pipeline_f.get("filas_validas"), marker_color=e.AZUL,
                               customdata=pipeline_f[cols] if cols else None,
                               hovertemplate="%{x|%d/%m/%Y}<br>%{y:,.0f} filas válidas<br>"
                                             "%{customdata[0]} lotes · %{customdata[1]} rechazadas"
                                             "<extra></extra>"))
        fig.update_layout(title="Filas cargadas en RDS por día", bargap=0.15)
        fig.update_xaxes(tickformat="%d/%m")
        grafico(fig, 300)

    if hallazgos.empty:
        st.info("El agente todavía no tiene hallazgos en RDS (tabla `findings`). Cuando los "
                "registre, acá aparecen por detector y severidad.")
    else:
        h = (hallazgos.groupby(["detector_name", "severity"], as_index=False)["hallazgos"].sum())
        h["detector"] = [DETECTORES.get(x, x) for x in h["detector_name"]]
        fig = go.Figure()
        for sev in ("critical", "high", "medium", "low"):
            sub = h[h["severity"] == sev]
            if sub.empty:
                continue
            fig.add_trace(go.Bar(x=sub["hallazgos"], y=[esc(x) for x in sub["detector"]],
                                 orientation="h", name=f"Severidad {e.SEVERIDAD_ES[sev].lower()}",
                                 marker=dict(color=e.SEVERIDAD[sev], line=dict(color=e.SUPERFICIE,
                                                                               width=2)),
                                 hovertemplate="%{y}<br>%{x:,.0f} hallazgos<extra>"
                                               + e.SEVERIDAD_ES[sev] + "</extra>"))
        fig.update_layout(title="Hallazgos del agente por técnica (MITRE ATT&CK) y severidad",
                          barmode="stack")
        fig.update_xaxes(showgrid=True, gridcolor=e.GRILLA)
        grafico(fig, 360)
        ver_datos(hallazgos, "Ver hallazgos en tabla")

st.caption("IPs, usuarios, contraseñas y banners los escriben los atacantes: se muestran solo como texto.")
