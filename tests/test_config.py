import pytest

from netdiag.config import ConfigError, load_config


def test_load_minimal(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("targets:\n  - https://example.com\n")
    cfg = load_config(str(p))
    assert cfg.targets == ["https://example.com"]
    assert cfg.settings.timeout_ms == 5000
    assert cfg.settings.dns_resolvers == ["system", "1.1.1.1", "8.8.8.8"]
    assert cfg.thresholds.dns_ms == 100


def test_overrides(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text(
        "targets: [https://a]\n"
        "settings: {timeout_ms: 1000, dns_resolvers: [system]}\n"
        "thresholds: {dns_ms: 50}\n"
    )
    cfg = load_config(str(p))
    assert cfg.settings.timeout_ms == 1000
    assert cfg.settings.dns_resolvers == ["system"]
    assert cfg.thresholds.dns_ms == 50


def test_missing_targets_raises(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("settings: {}\n")
    with pytest.raises(ConfigError):
        load_config(str(p))


def test_db_path_expands_user(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    p = tmp_path / "c.yaml"
    p.write_text("targets: [https://a]\nsettings: {db_path: ~/db.sqlite}\n")
    cfg = load_config(str(p))
    assert cfg.settings.db_path == str(tmp_path / "db.sqlite")


def test_non_dict_root_raises_configerror(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("- just\n- a\n- list\n")
    with pytest.raises(ConfigError):
        load_config(str(p))


def test_non_dict_section_raises_configerror(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("targets: [https://a]\nsettings: 42\n")
    with pytest.raises(ConfigError):
        load_config(str(p))


def test_unknown_section_key_raises_configerror(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("targets: [https://a]\nsettings: {bogus: 1}\n")
    with pytest.raises(ConfigError):
        load_config(str(p))
