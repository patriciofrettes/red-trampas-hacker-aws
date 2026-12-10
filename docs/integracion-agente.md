# Integración del agente de detección al honeypot

Documento para el equipo · Red Global de Trampas Hacker · Bootcamp Data & Cloud 5.0

Referencia: `Plan_de_implementacion_Red_Global_de_Trampas_Hacker_v1.1`, secciones 9 y 9.1.

---

## 1. Resumen ejecutivo

Se integró al repo `red-trampas-hacker-aws` el **agente de detección** definido en la
documentación del proyecto. El agente tiene dos capas:

1. **Motor determinista** (reglas + umbrales): es el que decide severidad, score y
   `dedup_key`, y el que produce la evidencia reproducible.
2. **Capa de explicación LLM opcional**: solo redacta en lenguaje natural lo que el
   motor ya decidió. Nace **apagada** (`llm.enabled: false`), por lo que no hace ninguna
   llamada de red ni consume APIs pagas.

La integración quedó conectada al **flush del honeypot**: cada vez que se genera el CSV
de un lote, el agente analiza los eventos, calcula hallazgos y escribe un reporte local.
El agente es **asesor y no bloqueante**: si falla, la captura y la subida a S3 siguen
funcionando igual.

Resultado de las pruebas: **32 tests en verde**, `ruff` limpio y una prueba de humo real
que genera CSV + reporte con el LLM apagado.

---

## 2. Alcance de la integración

**Se agregó**

- Paquete `src/agent/` con motor de detección, redacción, plantilla, cliente LLM,
  intents y orquestación.
- Configuración versionada en `detector/config/default.yaml`.
- Punto de integración en `src/writer_uploader.py` (tras generar el CSV de cada lote).
- Suite de tests en `tests/` y configuración de `pytest`/`ruff` en `pyproject.toml`.

**No se tocó**

- No se creó ni modificó ningún recurso AWS.
- No se agregaron credenciales ni secretos: `provider` y `model` quedan vacíos con
  `TODO(humano)`.
- No hay llamadas a proveedores externos con el flag apagado.
- No se modificó el contrato CSV v1 del honeypot.

---

## 3. Flujo antes y después

**Antes**

```text
Ataque -> Honeypot SSH/Telnet -> writer JSONL -> flush -> CSV v1 -> S3
```

**Después**

```text
Ataque -> Honeypot SSH/Telnet -> writer JSONL -> flush -> CSV v1 -> S3
                                                   |
                                                   +-> agente: detectores -> hallazgos
                                                         -> explicación (plantilla o LLM)
                                                         -> data/reports/agent_report_<ts>.json
```

El agente corre **después** de generar el CSV y **antes** de la subida a S3, pero
envuelto en `try/except`: un error del agente nunca interrumpe el camino crítico
(`src/writer_uploader.py:82` y `src/writer_uploader.py:127`).

---

## 4. Estructura de archivos nueva

```text
red-trampas-hacker-aws/
├─ detector/
│  └─ config/default.yaml          # flag LLM + umbrales de reglas
├─ src/
│  ├─ agent/
│  │  ├─ __init__.py
│  │  ├─ config.py                 # carga y default de configuración
│  │  ├─ detectors.py              # reglas deterministas -> Finding
│  │  ├─ redact.py                 # whitelist antes de cualquier prompt
│  │  ├─ template.py               # explicación jinja2 (fallback)
│  │  ├─ client.py                 # cliente LLM opcional (cache/fallback)
│  │  ├─ intents.py                # asistente de consulta (enumerado, sin SQL)
│  │  └─ pipeline.py               # orquesta detectar + explicar + reporte
│  └─ writer_uploader.py           # (modificado) invoca al agente en el flush
├─ tests/                          # 32 tests
├─ pyproject.toml                  # config pytest + ruff
├─ requirements.txt                # + jinja2, pyyaml, pydantic
└─ requirements-dev.txt            # pytest, ruff
```

---

## 5. Cómo se hizo

### 5.1 Configuración (`src/agent/config.py`)

- `load_config()` lee `detector/config/default.yaml` (o la ruta en `AGENT_CONFIG_PATH`).
- Ante archivo ausente o parcial, aplica **defaults seguros** (LLM apagado).
- Los umbrales de cada regla se combinan con `_deep_merge`, así un YAML parcial no rompe
  el resto de la configuración.

### 5.2 Motor determinista (`src/agent/detectors.py`)

Cada detector recibe los eventos del lote y devuelve objetos `Finding` con severidad,
score, evidencia (contadores, no credenciales) y `dedup_key` con formato
`detector:entity_key:<día>`. Detectors implementados y sus umbrales por defecto:

| Detector | Regla | Severidad | ATT&CK |
| --- | --- | --- | --- |
| `brute_force` | misma IP, ≥20 intentos y ≤3 usuarios distintos | 20 medium · 100 high · 500 critical | T1110.001 |
| `password_spraying` | misma IP, ≥10 usuarios y (≤3 claves o una clave ≥70 %) | 10 medium · 30 high | T1110.003 |
| `credential_stuffing` | misma IP, ≥10 pares y ≥90 % de pares únicos | 10 medium · 50 high | T1110.004 |
| `campaign` | grafo IP↔credencial, Jaccard ≥0.5, ≥5 credenciales, ≥5 IPs | 5 IPs high · 20 critical | T1110 |
| `burst` | volumen del lote ≥100 eventos (proxy sin historial) | 100 medium · 300 high | n/a |
| `novelty` | una misma credencial con ≥5 intentos en la ventana | low | n/a |

Detalles de seguridad de datos:

- La evidencia solo guarda **contadores** (`attempts`, `distinct_users`, `ip_count`, etc.).
- En `novelty`, el `entity_key` es el **sha256** de la credencial: nunca se persiste el
  usuario/clave en claro.
- En `campaign`, la credencial genérica (>30 % de IPs activas) se descarta para evitar
  que `root/root` una a todo el mundo; el `campaign_id` es un hash.

### 5.3 Redacción por whitelist (`src/agent/redact.py`)

`build_llm_payload()` es el **único** punto que arma datos para un proveedor externo.
Aplica una whitelist estricta de campos y de evidencia numérica. Nunca se envían
`username`, `password` ni `client_banner`; la IP solo se incluye como entidad agregada y
únicamente si es pública y válida. Una salvaguarda final elimina cualquier campo sensible
que se haya colado.

### 5.4 Plantilla determinista (`src/agent/template.py`)

`render_template()` produce en español una explicación a partir de regla, severidad,
score, ventana y evidencia agregada. Es la **fuente de verdad** cuando el LLM está
apagado, no hay proveedor/clave, hay `429`, timeout o cualquier error.

### 5.5 Cliente LLM opcional (`src/agent/client.py`)

`LLMClient.explain()` cumple el contrato de la sección 9.1:

- Con `llm.enabled = false`: devuelve plantilla, **cero llamadas de red**.
- Una sola llamada por `dedup_key`, con caché en memoria.
- Límite `max_calls_per_run` y `timeout_s` configurables.
- Ante `RateLimitError` (429), `TimeoutError`, error del proveedor o respuesta vacía:
  cae a plantilla y registra un evento JSON `llm_fallback` con el motivo.
- El proveedor es inyectable (`LLMProvider`), lo que permite mockearlo en tests sin
  llamar a ninguna API real.

### 5.6 Asistente de consulta (`src/agent/intents.py`)

`parse_intent()` convierte una pregunta en un intent **enumerado** con slots validados por
`pydantic` (`top_ips`, `campaigns_24h`, `country_stats`, `credential_lookup`,
`unsupported`). Nunca genera SQL: la ejecución debe hacerse contra vistas parametrizadas.
Queda detrás de su propio flag, `llm.query_assistant_enabled`, apagado por defecto.

### 5.7 Orquestación y reporte (`src/agent/pipeline.py`)

`analyze_events()` ejecuta todos los detectores, ordena por severidad, pide la explicación
a `LLMClient` y devuelve un `AgentReport` con `findings`, `summary` y `llm_enabled`.
`write_report()` lo escribe en `data/reports/agent_report_<timestamp>.json` (ruta
configurable con `AGENT_REPORT_DIR`).

---

## 6. Punto de integración en el honeypot

En `src/writer_uploader.py` se agregó `_analyze_batch()` y se invoca dentro de
`flush_to_csv_and_s3()`:

```python
def _analyze_batch(events: list[dict]) -> None:
    try:
        from agent.pipeline import analyze_events, write_report

        report = analyze_events(events)
        path = write_report(report)
        print(
            f"[AGENT] {report.summary['total']} hallazgos sobre "
            f"{report.events_analyzed} eventos "
            f"(LLM {'on' if report.llm_enabled else 'off'}) -> {path}"
        )
    except Exception as e:  # el agente no rompe el camino crítico
        print(f"[AGENT-ERROR] {e}")
```

La importación es perezosa (`inside` de la función) para que el honeypot siga funcionando
aunque la capa del agente no esté disponible.

---

## 7. Checklist del contrato (sección 9.1)

| Requisito | Estado |
| --- | --- |
| `llm.enabled` default `false` y sin llamadas de red | Cumplido (`config.py` + `client.py`) |
| Una llamada por `dedup_key` con caché | Cumplido (`LLMClient._cache`) |
| Timeout configurable | Cumplido (`timeout_s`) |
| `429`/error/timeout → plantilla + log `llm_fallback` | Cumplido (`_fallback`) |
| Nunca enviar usuario/clave/banner | Cumplido (`redact.py`) |
| No cambia severidad/score/`dedup_key` ni alertas | Cumplido (solo explica) |
| Asistente de consulta con flag propio y sin SQL generado | Cumplido (`intents.py`) |
| Provider/model como `TODO(humano)` | Cumplido (`default.yaml`) |

---

## 8. Configuración y cómo habilitar el LLM (puerta humana)

`detector/config/default.yaml`:

```yaml
llm:
  enabled: false
  provider: ""        # TODO(humano): proveedor elegido y verificado
  model: ""           # TODO(humano): modelo vigente del free tier
  timeout_s: 8
  max_calls_per_run: 10
  use_cases: [explain_finding, daily_summary]
  query_assistant_enabled: false
```

Variables de entorno soportadas:

- `AGENT_CONFIG_PATH`: ruta alternativa al YAML.
- `AGENT_REPORT_DIR`: carpeta de reportes (por defecto `data/reports`).

Para habilitar el LLM hay que, **con confirmación humana**: elegir proveedor/modelo,
implementar/inyectar el `LLMProvider` real, guardar la API key como SecureString en
`/thp/llm_api_key` y recién entonces poner `enabled: true`. Con el flag apagado el sistema
funciona igual usando la plantilla.

---

## 9. Pruebas realizadas

| Archivo | Qué valida |
| --- | --- |
| `tests/test_config.py` | default apagado, merge parcial, fallback si falta el YAML |
| `tests/test_detectors.py` | reglas, severidades, `dedup_key`, hash de credencial, orden por severidad |
| `tests/test_redact.py` | whitelist: no salen credenciales; IP privada se omite |
| `tests/test_client.py` | flag off sin llamada, caché por `dedup_key`, 429/timeout, `max_calls_per_run` |
| `tests/test_template.py` | (cubierto vía `test_client`/`test_pipeline`) contenido de la plantilla |
| `tests/test_intents.py` | mapeo de intents, validación de IP/horas, flag apagado |
| `tests/test_pipeline.py` | reporte offline, escritura JSON, lote limpio sin hallazgos |
| `tests/test_honeypot_integration.py` | el flush genera CSV + reporte; un fallo del agente no rompe el flush |

Comandos:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest      # 32 passed
.venv/bin/ruff check .          # All checks passed
```

Prueba de humo real por el flujo del honeypot (25 eventos, mismo origen):

```text
[BATCH] CSV generado (25 eventos)
[AGENT] 2 hallazgos sobre 25 eventos (LLM off) -> data/reports/agent_report_<ts>.json
[LOCAL-ONLY] S3_INGEST_BUCKET vacio. Key destino: batches/v1/2026/12/09/...
```

Hallazgos obtenidos: `brute_force` (medium) y `novelty` (low), ambos con explicación
`source=template`, `reason=disabled`.

---

## 10. Decisiones y limitaciones

- **El LLM está integrado en el honeypot pero apagado por defecto.** La sección 9.1
  prefiere ejecutar la capa LLM solo en la EC2 app; aquí se dejó disponible en el
  honeypot con el flag en `false` para respetar la restricción de costo y seguridad. Con
  el flag activo, la recomendación sigue siendo mover el cliente a la EC2 app.
- **`burst` y `novelty` son aproximaciones** sin historial persistido: `burst` usa el
  volumen del lote y `novelty` usa frecuencia de credencial, no una línea base temporal.
- **`campaign` usa un grafo Jaccard simplificado**; cubre el caso base, no todas las
  optimizaciones del plan.
- **No hay proveedor LLM real implementado**: `LLMProvider` es un contrato inyectable
  para mockear en tests. Falta la implementación concreta (TODO humano).
- **No hay persistencia en PostgreSQL** ni tabla `finding_explanations`: el reporte es
  local (JSON). Esa parte corresponde a los roles 3 y 4 según el plan.
- El logging del agente usa `print`/`logging` simple; migrar a logging JSON estructurado
  es una mejora pendiente.

---

## 11. Próximos pasos sugeridos

1. Definir proveedor/modelo y política de retención (TODO humano) antes de habilitar el LLM.
2. Implementar el `LLMProvider` real sobre la EC2 app (IGW + SSM `/thp/llm_api_key`).
3. Persistir hallazgos y explicaciones en `findings` / `finding_explanations`.
4. Alinear los umbrales de `burst`/`novelty` con historial real de 24 h / 7 días.
5. Integrar `tools/evaluate.py` y `ground_truth.json` para medir recall/precision.
6. Agregar CI que corra `pytest` y `ruff` en cada PR.
