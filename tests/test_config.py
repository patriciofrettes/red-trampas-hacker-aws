from agent.config import load_config


def test_default_config_disables_llm():
    config = load_config()
    assert config.llm.enabled is False
    assert config.llm.provider == ""
    assert config.llm.model == ""
    assert config.llm.query_assistant_enabled is False


def test_missing_file_falls_back_to_defaults(tmp_path):
    config = load_config(tmp_path / "does_not_exist.yaml")
    assert config.llm.enabled is False
    assert config.rule("brute_force")["min_attempts"] == 20


def test_partial_yaml_deep_merges(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text(
        "llm:\n  enabled: true\n  provider: demo\nrules:\n  brute_force:\n    min_attempts: 3\n",
        encoding="utf-8",
    )
    config = load_config(path)
    assert config.llm.enabled is True
    assert config.llm.provider == "demo"
    assert config.rule("brute_force")["min_attempts"] == 3
    assert config.rule("brute_force")["max_distinct_users"] == 3
