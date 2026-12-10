"""Motor de deteccion deterministico + capa de consulta LLM opcional (v1.1).

Este paquete implementa el "agente de IA" descrito en el plan de la Red Global
de Trampas Hacker (seccion 9 y 9.1). El motor de deteccion decide (reglas
deterministas); la capa LLM solo redacta explicaciones y nunca fija severidad,
score, ``dedup_key``, umbrales ni alertas. El flag ``llm.enabled`` nace en
``False`` para no generar llamadas de red ni costos.
"""

from agent.config import AgentConfig, LLMConfig, load_config
from agent.pipeline import AgentReport, analyze_events, write_report

__all__ = [
    "AgentConfig",
    "LLMConfig",
    "load_config",
    "AgentReport",
    "analyze_events",
    "write_report",
]
