from __future__ import annotations

import os
from dataclasses import dataclass, field

import yaml

DEFAULT_DB = "~/.local/share/netdiag/history.db"


class ConfigError(Exception):
    pass


@dataclass
class Thresholds:
    dns_ms: float = 100
    packet_loss_pct: float = 2
    tls_cert_min_days: int = 14


@dataclass
class Settings:
    timeout_ms: int = 5000
    dns_resolvers: list[str] = field(
        default_factory=lambda: ["system", "1.1.1.1", "8.8.8.8"]
    )
    traceroute_max_hops: int = 30
    retention_days: int = 30
    db_path: str = DEFAULT_DB


@dataclass
class Config:
    targets: list[str]
    settings: Settings
    thresholds: Thresholds


def _expand(path: str) -> str:
    return os.path.expanduser(os.path.expandvars(path))


def load_config(path: str) -> Config:
    try:
        with open(path) as f:
            raw = yaml.safe_load(f) or {}
    except FileNotFoundError as e:
        raise ConfigError(f"config not found: {path}") from e
    except yaml.YAMLError as e:
        raise ConfigError(f"invalid YAML in {path}: {e}") from e

    targets = raw.get("targets")
    if not targets or not isinstance(targets, list):
        raise ConfigError("config must define a non-empty 'targets' list")

    settings = Settings(**(raw.get("settings") or {}))
    settings.db_path = _expand(settings.db_path)
    thresholds = Thresholds(**(raw.get("thresholds") or {}))
    return Config(targets=list(targets), settings=settings, thresholds=thresholds)


def default_config_yaml() -> str:
    return (
        "targets:\n"
        "  - https://example.com\n"
        "  - https://google.com\n"
        "settings:\n"
        "  timeout_ms: 5000\n"
        "  dns_resolvers: [system, 1.1.1.1, 8.8.8.8]\n"
        "  traceroute_max_hops: 30\n"
        "  retention_days: 30\n"
        f"  db_path: {DEFAULT_DB}\n"
        "thresholds:\n"
        "  dns_ms: 100\n"
        "  packet_loss_pct: 2\n"
        "  tls_cert_min_days: 14\n"
    )
