from agent.config import load_config
from agent.intents import IntentName, parse_intent, query_assistant_available


def test_top_ips_intent():
    assert parse_intent("mostrame el top de IPs atacantes").name == IntentName.TOP_IPS


def test_country_stats_intent():
    assert parse_intent("estadisticas por pais").name == IntentName.COUNTRY_STATS


def test_credential_lookup_intent_extracts_and_validates_ip():
    intent = parse_intent("credenciales usadas por 203.0.113.9 en las ultimas 48 horas")
    assert intent.name == IntentName.CREDENTIAL_LOOKUP
    assert intent.ip == "203.0.113.9"
    assert intent.hours == 48


def test_invalid_ip_is_dropped():
    intent = parse_intent("credenciales de 999.1.1.1 usuario")
    assert intent.ip is None


def test_unsupported_intent():
    assert parse_intent("contame un chiste").name == IntentName.UNSUPPORTED


def test_query_assistant_off_by_default():
    assert query_assistant_available(load_config()) is False
