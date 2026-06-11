# netdiag Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `netdiag`, a self-contained CLI network-diagnostic tool that probes configured URLs, attributes latency/errors to a specific OSI layer and network location, persists history to SQLite, reports trends, and can install itself as a cron job — packaged as a multi-arch binary/container.

**Architecture:** Native-Python layered probe pipeline (no shelling out to system tools). Independent probe modules each return a tagged `ProbeResult`; an orchestrator assembles a `Pass`; an `analysis` module applies ordered rules to produce a `Verdict`. A SQLite store persists every run; `report` queries it. Graceful degradation: raw-socket ICMP when privileged, TCP-based fallback otherwise.

**Tech Stack:** Python 3.11+ (dev on 3.14), stdlib (`socket`, `ssl`, `sqlite3`, `http.client`, `struct`, `argparse`), `psutil` (interface stats), `PyYAML` (config). Dev: `pytest`, `ruff`. Packaging: PyInstaller, Docker/Podman buildx, Makefile.

**Spec:** `docs/superpowers/specs/2026-06-11-network-debugger-design.md`

---

## File Structure

```
pyproject.toml              # package metadata, deps, ruff/pytest config
Makefile                    # venv/lint/test/build/docker targets
Dockerfile                  # multi-stage, multi-arch builder + slim runtime
README.md                   # usage, OSI model, install, verdict interpretation
netdiag.example.yaml        # sample config shipped with repo
src/netdiag/
  __init__.py               # version
  model.py                  # enums + dataclasses (ProbeResult, Verdict, Pass, ...)
  config.py                 # YAML load/validate -> Config
  capabilities.py           # detect privileged|fallback probe mode
  probes/
    __init__.py
    dns.py                  # L7 multi-resolver resolve time + compare
    tcp.py                  # L4 connect time, refused-vs-timeout
    tls.py                  # L6 handshake time, cert expiry
    http.py                 # L7 timing waterfall via http.client over our socket
    icmp.py                 # L3 ping + traceroute (privileged) / TCP fallback
    interface.py            # L1 NIC state/errors via psutil
    gateway.py              # L2 default gateway + ARP entry + MTU
  orchestrator.py           # run probes per pass/target -> Pass
  analysis.py               # ProbeResults -> Verdict (the brain)
  store.py                  # SQLite schema, write Pass, query helpers
  report.py                 # trend summaries + regression detection
  schedule.py               # install/remove managed crontab block
  cli.py                    # argparse dispatch for all subcommands
tests/
  test_model.py
  test_config.py
  test_capabilities.py
  test_dns.py
  test_tcp.py
  test_tls.py
  test_http.py
  test_icmp.py
  test_interface.py
  test_gateway.py
  test_orchestrator.py
  test_analysis.py
  test_store.py
  test_report.py
  test_schedule.py
  test_cli.py
```

**Layering rule:** `model` depends on nothing. `probes/*`, `config`, `capabilities` depend only on `model`. `orchestrator` depends on probes + config + capabilities. `analysis` depends only on `model`. `store`/`report` depend on `model`. `cli` wires everything. Never import `cli` from a lower layer.

---

# Phase 1 — Diagnostic Engine

## Task 1: Project scaffolding

**Files:**
- Create: `pyproject.toml`, `src/netdiag/__init__.py`, `src/netdiag/probes/__init__.py`, `tests/__init__.py`, `.gitignore`

- [ ] **Step 1: Create `pyproject.toml`**

```toml
[project]
name = "netdiag"
version = "0.1.0"
description = "OSI-layer network diagnostic tool"
requires-python = ">=3.11"
dependencies = ["psutil>=5.9", "PyYAML>=6.0"]

[project.scripts]
netdiag = "netdiag.cli:main"

[build-system]
requires = ["setuptools>=68"]
build-backend = "setuptools.build_meta"

[tool.setuptools.packages.find]
where = ["src"]

[tool.pytest.ini_options]
pythonpath = ["src"]
testpaths = ["tests"]
markers = ["integration: touches the real network (excluded by default)"]
addopts = "-m 'not integration'"

[tool.ruff]
line-length = 100
src = ["src", "tests"]

[tool.ruff.lint]
select = ["E", "F", "I", "UP", "B"]
```

- [ ] **Step 2: Create package init files**

`src/netdiag/__init__.py`:
```python
__version__ = "0.1.0"
```

`src/netdiag/probes/__init__.py`:
```python
```

`tests/__init__.py`:
```python
```

- [ ] **Step 3: Create `.gitignore`**

```
__pycache__/
*.pyc
.venv/
venv/
dist/
build/
*.spec
.pytest_cache/
.ruff_cache/
*.db
```

- [ ] **Step 4: Create venv and install**

Run: `python3 -m venv .venv && . .venv/bin/activate && pip install -e . pytest ruff`
Expected: installs successfully; `python -c "import netdiag; print(netdiag.__version__)"` prints `0.1.0`.

- [ ] **Step 5: Commit**

```bash
git add pyproject.toml src tests .gitignore
git commit -m "chore: scaffold netdiag package"
```

---

## Task 2: Domain model

**Files:**
- Create: `src/netdiag/model.py`
- Test: `tests/test_model.py`

- [ ] **Step 1: Write the failing test**

```python
# tests/test_model.py
from netdiag.model import Layer, Status, Mode, ProbeResult, Verdict, TargetDiagnosis, Pass


def test_probe_result_defaults():
    r = ProbeResult(layer=Layer.L7, name="dns", status=Status.OK)
    assert r.metrics == {}
    assert r.mode is Mode.NA
    assert r.error is None
    assert r.target is None


def test_pass_aggregates_targets():
    v = Verdict(bottleneck_layer=Layer.L7, bottleneck_phase="dns",
                location="local", summary="DNS slow", evidence=["dns=120ms"])
    td = TargetDiagnosis(target="https://x", results=[], verdict=v)
    p = Pass(hostname="h", mode=Mode.FALLBACK, duration_ms=12.0,
             host_results=[], targets=[td])
    assert p.targets[0].verdict.bottleneck_layer is Layer.L7
    assert p.mode is Mode.FALLBACK
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_model.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'netdiag.model'`

- [ ] **Step 3: Write minimal implementation**

```python
# src/netdiag/model.py
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class Layer(str, Enum):
    L1 = "L1"
    L2 = "L2"
    L3 = "L3"
    L4 = "L4"
    L6 = "L6"
    L7 = "L7"


class Status(str, Enum):
    OK = "ok"
    WARN = "warn"
    ERROR = "error"
    SKIPPED = "skipped"


class Mode(str, Enum):
    PRIVILEGED = "privileged"
    FALLBACK = "fallback"
    NA = "na"


@dataclass
class ProbeResult:
    layer: Layer
    name: str
    status: Status
    metrics: dict[str, Any] = field(default_factory=dict)
    mode: Mode = Mode.NA
    error: Optional[str] = None
    target: Optional[str] = None  # URL string, or None for host-level probes


@dataclass
class Verdict:
    bottleneck_layer: Optional[Layer]
    bottleneck_phase: Optional[str]
    location: Optional[str]  # "local" | "isp" | "remote" | None
    summary: str
    evidence: list[str] = field(default_factory=list)


@dataclass
class TargetDiagnosis:
    target: str
    results: list[ProbeResult]
    verdict: Verdict


@dataclass
class Pass:
    hostname: str
    mode: Mode
    duration_ms: float
    host_results: list[ProbeResult]
    targets: list[TargetDiagnosis]
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_model.py -v`
Expected: PASS (2 tests)

- [ ] **Step 5: Commit**

```bash
git add src/netdiag/model.py tests/test_model.py
git commit -m "feat: add netdiag domain model"
```

---

## Task 3: Config loading

**Files:**
- Create: `src/netdiag/config.py`, `netdiag.example.yaml`
- Test: `tests/test_config.py`

- [ ] **Step 1: Write the failing test**

```python
# tests/test_config.py
import pytest

from netdiag.config import Config, load_config, ConfigError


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
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_config.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'netdiag.config'`

- [ ] **Step 3: Write minimal implementation**

```python
# src/netdiag/config.py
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
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_config.py -v`
Expected: PASS (4 tests)

- [ ] **Step 5: Create `netdiag.example.yaml`**

Write the output of `default_config_yaml()` verbatim:
```yaml
targets:
  - https://example.com
  - https://google.com
settings:
  timeout_ms: 5000
  dns_resolvers: [system, 1.1.1.1, 8.8.8.8]
  traceroute_max_hops: 30
  retention_days: 30
  db_path: ~/.local/share/netdiag/history.db
thresholds:
  dns_ms: 100
  packet_loss_pct: 2
  tls_cert_min_days: 14
```

- [ ] **Step 6: Commit**

```bash
git add src/netdiag/config.py tests/test_config.py netdiag.example.yaml
git commit -m "feat: add config loading and example config"
```

---

## Task 4: Capability detection

**Files:**
- Create: `src/netdiag/capabilities.py`
- Test: `tests/test_capabilities.py`

- [ ] **Step 1: Write the failing test**

```python
# tests/test_capabilities.py
import socket

from netdiag.capabilities import detect_mode
from netdiag.model import Mode


def test_privileged_when_raw_socket_opens(monkeypatch):
    class FakeSock:
        def close(self):
            pass

    monkeypatch.setattr(socket, "socket", lambda *a, **k: FakeSock())
    assert detect_mode() is Mode.PRIVILEGED


def test_fallback_when_permission_denied(monkeypatch):
    def boom(*a, **k):
        raise PermissionError()

    monkeypatch.setattr(socket, "socket", boom)
    assert detect_mode() is Mode.FALLBACK


def test_fallback_when_oserror(monkeypatch):
    def boom(*a, **k):
        raise OSError("not supported")

    monkeypatch.setattr(socket, "socket", boom)
    assert detect_mode() is Mode.FALLBACK
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_capabilities.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Write minimal implementation**

```python
# src/netdiag/capabilities.py
from __future__ import annotations

import socket

from .model import Mode


def detect_mode() -> Mode:
    """Privileged if we can open a raw ICMP socket, else fallback."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        s.close()
        return Mode.PRIVILEGED
    except (PermissionError, OSError):
        return Mode.FALLBACK
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_capabilities.py -v`
Expected: PASS (3 tests)

- [ ] **Step 5: Commit**

```bash
git add src/netdiag/capabilities.py tests/test_capabilities.py
git commit -m "feat: add raw-socket capability detection"
```

---

## Task 5: DNS probe (multi-resolver)

**Files:**
- Create: `src/netdiag/probes/dns.py`
- Test: `tests/test_dns.py`

The probe times resolution via the system resolver (`getaddrinfo`) and via each
configured public resolver using a minimal hand-built A-record UDP query (keeps the
binary dependency-free). It returns one `ProbeResult` whose metrics hold per-resolver
timings plus a flag when the system resolver is a slow outlier.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_dns.py
from netdiag.probes import dns
from netdiag.model import Layer, Status


def test_build_query_has_qname_labels():
    pkt = dns._build_query("a.bc", 0x1234)
    # header is 12 bytes; then 1-len 'a', 2-len 'bc'
    assert pkt[12] == 1 and pkt[13:14] == b"a"
    assert pkt[14] == 2 and pkt[15:17] == b"bc"
    assert pkt[17] == 0  # root label terminator


def test_probe_flags_system_outlier(monkeypatch):
    # system resolver slow, public fast
    def fake_system(host, timeout):
        return 250.0, "93.184.216.34"

    def fake_udp(resolver, host, timeout):
        return 10.0, 1, 0  # elapsed_ms, ancount, rcode

    monkeypatch.setattr(dns, "_resolve_system", fake_system)
    monkeypatch.setattr(dns, "_resolve_udp", fake_udp)
    r = dns.probe("example.com", ["system", "1.1.1.1"], timeout_ms=5000)
    assert r.layer is Layer.L7 and r.name == "dns"
    assert r.metrics["system_ms"] == 250.0
    assert r.metrics["resolvers"]["1.1.1.1"]["ms"] == 10.0
    assert r.metrics["system_is_outlier"] is True
    assert r.status is Status.WARN


def test_probe_error_when_system_fails(monkeypatch):
    def boom(host, timeout):
        raise OSError("NXDOMAIN")

    monkeypatch.setattr(dns, "_resolve_system", boom)
    monkeypatch.setattr(dns, "_resolve_udp", lambda *a: (5.0, 0, 3))
    r = dns.probe("nope.invalid", ["system"], timeout_ms=1000)
    assert r.status is Status.ERROR
    assert "NXDOMAIN" in r.error
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_dns.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Write minimal implementation**

```python
# src/netdiag/probes/dns.py
from __future__ import annotations

import secrets
import socket
import struct
import time

from ..model import Layer, Mode, ProbeResult, Status

OUTLIER_FACTOR = 3.0  # system is an outlier if >3x the fastest public resolver


def _build_query(qname: str, qid: int) -> bytes:
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    body = b""
    for label in qname.rstrip(".").split("."):
        body += bytes([len(label)]) + label.encode("ascii")
    body += b"\x00" + struct.pack(">HH", 1, 1)  # QTYPE=A, QCLASS=IN
    return header + body


def _resolve_system(host: str, timeout: float) -> tuple[float, str]:
    t0 = time.perf_counter()
    infos = socket.getaddrinfo(host, None, family=socket.AF_INET)
    elapsed = (time.perf_counter() - t0) * 1000
    addr = infos[0][4][0]
    return elapsed, addr


def _resolve_udp(resolver: str, host: str, timeout: float) -> tuple[float, int, int]:
    qid = secrets.randbelow(65536)
    pkt = _build_query(host, qid)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        t0 = time.perf_counter()
        s.sendto(pkt, (resolver, 53))
        data, _ = s.recvfrom(512)
        elapsed = (time.perf_counter() - t0) * 1000
    finally:
        s.close()
    ancount = struct.unpack(">H", data[6:8])[0]
    rcode = data[3] & 0x0F
    return elapsed, ancount, rcode


def probe(host: str, resolvers: list[str], timeout_ms: int) -> ProbeResult:
    timeout = timeout_ms / 1000.0
    metrics: dict = {"resolvers": {}}
    system_ms = None
    error = None

    for r in resolvers:
        if r == "system":
            try:
                system_ms, addr = _resolve_system(host, timeout)
                metrics["system_ms"] = system_ms
                metrics["address"] = addr
            except OSError as e:
                error = str(e)
        else:
            try:
                ms, ancount, rcode = _resolve_udp(r, host, timeout)
                metrics["resolvers"][r] = {"ms": ms, "answers": ancount, "rcode": rcode}
            except OSError as e:
                metrics["resolvers"][r] = {"error": str(e)}

    if error is not None:
        return ProbeResult(Layer.L7, "dns", Status.ERROR, metrics, Mode.NA, error, host)

    public_ms = [
        v["ms"] for v in metrics["resolvers"].values() if isinstance(v, dict) and "ms" in v
    ]
    outlier = False
    if system_ms is not None and public_ms:
        outlier = system_ms > OUTLIER_FACTOR * min(public_ms)
    metrics["system_is_outlier"] = outlier

    status = Status.WARN if outlier else Status.OK
    return ProbeResult(Layer.L7, "dns", status, metrics, Mode.NA, None, host)
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_dns.py -v`
Expected: PASS (3 tests)

- [ ] **Step 5: Commit**

```bash
git add src/netdiag/probes/dns.py tests/test_dns.py
git commit -m "feat: add multi-resolver DNS probe"
```

---

## Task 6: TCP connect probe

**Files:**
- Create: `src/netdiag/probes/tcp.py`
- Test: `tests/test_tcp.py`

- [ ] **Step 1: Write the failing test**

```python
# tests/test_tcp.py
import socket

from netdiag.probes import tcp
from netdiag.model import Layer, Status


def test_connect_success(monkeypatch):
    class FakeSock:
        def settimeout(self, t): pass
        def connect(self, addr): pass
        def close(self): pass

    monkeypatch.setattr(socket, "socket", lambda *a, **k: FakeSock())
    r = tcp.probe("1.2.3.4", 443, timeout_ms=2000)
    assert r.layer is Layer.L4 and r.name == "tcp"
    assert r.status is Status.OK
    assert "connect_ms" in r.metrics


def test_connection_refused(monkeypatch):
    class FakeSock:
        def settimeout(self, t): pass
        def connect(self, addr): raise ConnectionRefusedError()
        def close(self): pass

    monkeypatch.setattr(socket, "socket", lambda *a, **k: FakeSock())
    r = tcp.probe("1.2.3.4", 443, timeout_ms=2000)
    assert r.status is Status.ERROR
    assert r.metrics["failure"] == "refused"


def test_timeout(monkeypatch):
    class FakeSock:
        def settimeout(self, t): pass
        def connect(self, addr): raise TimeoutError()
        def close(self): pass

    monkeypatch.setattr(socket, "socket", lambda *a, **k: FakeSock())
    r = tcp.probe("1.2.3.4", 443, timeout_ms=2000)
    assert r.status is Status.ERROR
    assert r.metrics["failure"] == "timeout"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_tcp.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Write minimal implementation**

```python
# src/netdiag/probes/tcp.py
from __future__ import annotations

import socket
import time

from ..model import Layer, Mode, ProbeResult, Status


def probe(ip: str, port: int, timeout_ms: int) -> ProbeResult:
    timeout = timeout_ms / 1000.0
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        s.connect((ip, port))
        elapsed = (time.perf_counter() - t0) * 1000
        return ProbeResult(
            Layer.L4, "tcp", Status.OK, {"connect_ms": elapsed}, Mode.NA, None
        )
    except ConnectionRefusedError:
        return ProbeResult(
            Layer.L4, "tcp", Status.ERROR, {"failure": "refused"}, Mode.NA,
            "connection refused",
        )
    except (TimeoutError, socket.timeout):
        return ProbeResult(
            Layer.L4, "tcp", Status.ERROR, {"failure": "timeout"}, Mode.NA,
            "connect timed out",
        )
    except OSError as e:
        return ProbeResult(
            Layer.L4, "tcp", Status.ERROR, {"failure": "oserror"}, Mode.NA, str(e)
        )
    finally:
        s.close()
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_tcp.py -v`
Expected: PASS (3 tests)

- [ ] **Step 5: Commit**

```bash
git add src/netdiag/probes/tcp.py tests/test_tcp.py
git commit -m "feat: add TCP connect probe"
```

---

## Task 7: TLS probe

**Files:**
- Create: `src/netdiag/probes/tls.py`
- Test: `tests/test_tls.py`

Times the TLS handshake over an already-resolved IP, captures negotiated version/cipher
and certificate days-to-expiry. Cert expiry under threshold → WARN.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_tls.py
import datetime

from netdiag.probes import tls
from netdiag.model import Layer, Status


def test_days_until_parses_cert_notafter():
    # ssl gives times like 'Jun  1 12:00:00 2027 GMT'
    days = tls._days_until("Jun  1 12:00:00 2099 GMT",
                           now=datetime.datetime(2098, 6, 1, tzinfo=datetime.timezone.utc))
    assert 364 <= days <= 366


def test_probe_warns_on_near_expiry(monkeypatch):
    def fake_handshake(host, ip, port, timeout):
        return {
            "handshake_ms": 30.0,
            "version": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "not_after": "Jan  1 00:00:00 2000 GMT",
        }

    monkeypatch.setattr(tls, "_handshake", fake_handshake)
    monkeypatch.setattr(tls, "_days_until", lambda s, now=None: 5)
    r = tls.probe("example.com", "1.2.3.4", 443, timeout_ms=2000, cert_min_days=14)
    assert r.layer is Layer.L6 and r.name == "tls"
    assert r.status is Status.WARN
    assert r.metrics["cert_days_left"] == 5


def test_probe_error_on_handshake_failure(monkeypatch):
    def boom(host, ip, port, timeout):
        raise OSError("certificate verify failed")

    monkeypatch.setattr(tls, "_handshake", boom)
    r = tls.probe("example.com", "1.2.3.4", 443, timeout_ms=2000, cert_min_days=14)
    assert r.status is Status.ERROR
    assert "verify failed" in r.error
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_tls.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Write minimal implementation**

```python
# src/netdiag/probes/tls.py
from __future__ import annotations

import datetime
import socket
import ssl
import time

from ..model import Layer, Mode, ProbeResult, Status

_CERT_TIME_FMT = "%b %d %H:%M:%S %Y %Z"


def _days_until(not_after: str, now: datetime.datetime | None = None) -> int:
    expiry = datetime.datetime.strptime(not_after, _CERT_TIME_FMT).replace(
        tzinfo=datetime.timezone.utc
    )
    now = now or datetime.datetime.now(datetime.timezone.utc)
    return (expiry - now).days


def _handshake(host: str, ip: str, port: int, timeout: float) -> dict:
    ctx = ssl.create_default_context()
    raw = socket.create_connection((ip, port), timeout=timeout)
    try:
        t0 = time.perf_counter()
        with ctx.wrap_socket(raw, server_hostname=host) as ss:
            elapsed = (time.perf_counter() - t0) * 1000
            cert = ss.getpeercert()
            return {
                "handshake_ms": elapsed,
                "version": ss.version(),
                "cipher": ss.cipher()[0] if ss.cipher() else None,
                "not_after": cert.get("notAfter") if cert else None,
            }
    finally:
        raw.close()


def probe(host: str, ip: str, port: int, timeout_ms: int, cert_min_days: int) -> ProbeResult:
    timeout = timeout_ms / 1000.0
    try:
        info = _handshake(host, ip, port, timeout)
    except (OSError, ssl.SSLError) as e:
        return ProbeResult(Layer.L6, "tls", Status.ERROR, {}, Mode.NA, str(e), host)

    metrics = dict(info)
    status = Status.OK
    if info.get("not_after"):
        days = _days_until(info["not_after"])
        metrics["cert_days_left"] = days
        if days < cert_min_days:
            status = Status.WARN
    return ProbeResult(Layer.L6, "tls", status, metrics, Mode.NA, None, host)
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_tls.py -v`
Expected: PASS (3 tests)

- [ ] **Step 5: Commit**

```bash
git add src/netdiag/probes/tls.py tests/test_tls.py
git commit -m "feat: add TLS handshake + cert-expiry probe"
```

---

## Task 8: HTTP waterfall probe

**Files:**
- Create: `src/netdiag/probes/http.py`
- Test: `tests/test_http.py`

Measures the full waterfall: DNS (resolve), TCP connect, TLS handshake, TTFB,
content transfer. Uses `http.client.HTTPConnection`/`HTTPSConnection` but records phase
boundaries via `time.perf_counter()` around connect, request send, and first read.
Returns metrics with each phase in ms plus HTTP status and redirect count.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_http.py
from netdiag.probes import http
from netdiag.model import Layer, Status


def test_phase_share_picks_largest():
    phases = {"dns_ms": 5, "connect_ms": 10, "tls_ms": 8, "ttfb_ms": 200, "transfer_ms": 12}
    assert http._dominant_phase(phases) == "ttfb_ms"


def test_probe_success(monkeypatch):
    def fake_fetch(url, timeout):
        return {
            "status": 200,
            "redirects": 0,
            "dns_ms": 5.0, "connect_ms": 10.0, "tls_ms": 8.0,
            "ttfb_ms": 40.0, "transfer_ms": 12.0,
            "total_ms": 75.0,
        }

    monkeypatch.setattr(http, "_fetch", fake_fetch)
    r = http.probe("https://example.com", timeout_ms=5000)
    assert r.layer is Layer.L7 and r.name == "http"
    assert r.status is Status.OK
    assert r.metrics["dominant_phase"] == "ttfb_ms"


def test_probe_http_error_status(monkeypatch):
    def fake_fetch(url, timeout):
        return {"status": 503, "redirects": 0, "dns_ms": 1, "connect_ms": 1,
                "tls_ms": 0, "ttfb_ms": 5, "transfer_ms": 1, "total_ms": 8}

    monkeypatch.setattr(http, "_fetch", fake_fetch)
    r = http.probe("https://example.com", timeout_ms=5000)
    assert r.status is Status.ERROR
    assert r.metrics["status"] == 503


def test_probe_network_error(monkeypatch):
    def boom(url, timeout):
        raise OSError("connection reset")

    monkeypatch.setattr(http, "_fetch", boom)
    r = http.probe("https://example.com", timeout_ms=5000)
    assert r.status is Status.ERROR
    assert "reset" in r.error
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_http.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Write minimal implementation**

```python
# src/netdiag/probes/http.py
from __future__ import annotations

import http.client
import socket
import ssl
import time
from urllib.parse import urlparse

from ..model import Layer, Mode, ProbeResult, Status

_PHASES = ("dns_ms", "connect_ms", "tls_ms", "ttfb_ms", "transfer_ms")
_MAX_REDIRECTS = 5


def _dominant_phase(phases: dict) -> str:
    present = {k: phases[k] for k in _PHASES if k in phases and phases[k] is not None}
    return max(present, key=present.get) if present else ""


def _fetch_once(url: str, timeout: float) -> dict:
    parsed = urlparse(url)
    https = parsed.scheme == "https"
    port = parsed.port or (443 if https else 80)
    host = parsed.hostname
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    t_start = time.perf_counter()
    ip = socket.getaddrinfo(host, port, family=socket.AF_INET)[0][4][0]
    t_dns = time.perf_counter()

    raw = socket.create_connection((ip, port), timeout=timeout)
    t_conn = time.perf_counter()

    sock = raw
    t_tls = t_conn
    if https:
        ctx = ssl.create_default_context()
        sock = ctx.wrap_socket(raw, server_hostname=host)
        t_tls = time.perf_counter()

    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    conn.sock = sock
    conn.request("GET", path, headers={"Host": host, "Connection": "close"})
    resp = conn.getresponse()
    t_first = time.perf_counter()
    body = resp.read()
    t_end = time.perf_counter()
    conn.close()

    return {
        "status": resp.status,
        "location": resp.getheader("Location"),
        "dns_ms": (t_dns - t_start) * 1000,
        "connect_ms": (t_conn - t_dns) * 1000,
        "tls_ms": (t_tls - t_conn) * 1000 if https else 0.0,
        "ttfb_ms": (t_first - t_tls) * 1000,
        "transfer_ms": (t_end - t_first) * 1000,
        "total_ms": (t_end - t_start) * 1000,
        "bytes": len(body),
    }


def _fetch(url: str, timeout: float) -> dict:
    redirects = 0
    current = url
    while True:
        r = _fetch_once(current, timeout)
        if r["status"] in (301, 302, 303, 307, 308) and r.get("location") and redirects < _MAX_REDIRECTS:
            redirects += 1
            current = r["location"]
            continue
        r["redirects"] = redirects
        return r


def probe(url: str, timeout_ms: int) -> ProbeResult:
    timeout = timeout_ms / 1000.0
    try:
        m = _fetch(url, timeout)
    except (OSError, ssl.SSLError, http.client.HTTPException) as e:
        return ProbeResult(Layer.L7, "http", Status.ERROR, {}, Mode.NA, str(e), url)

    m["dominant_phase"] = _dominant_phase(m)
    status = Status.OK if 200 <= m["status"] < 400 else Status.ERROR
    err = None if status is Status.OK else f"HTTP {m['status']}"
    return ProbeResult(Layer.L7, "http", status, m, Mode.NA, err, url)
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_http.py -v`
Expected: PASS (4 tests)

- [ ] **Step 5: Commit**

```bash
git add src/netdiag/probes/http.py tests/test_http.py
git commit -m "feat: add HTTP timing-waterfall probe"
```

---

## Task 9: ICMP / traceroute probe (privileged + fallback)

**Files:**
- Create: `src/netdiag/probes/icmp.py`
- Test: `tests/test_icmp.py`

Two strategies behind one interface. Privileged: raw-socket ICMP echo for ping, and
traceroute by sending ICMP echoes with increasing TTL and reading `ICMP TIME_EXCEEDED`.
Fallback: TCP-connect RTT to the target's port as a latency proxy (per-hop traceroute is
unavailable, so fallback traceroute returns only the destination RTT). The pure-socket
plumbing is integration-tested separately; unit tests cover packet build/parse and the
mode dispatch.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_icmp.py
from netdiag.probes import icmp
from netdiag.model import Layer, Mode, Status


def test_checksum_is_rfc1071():
    # known vector: checksum of b"\x00\x00" is 0xffff
    assert icmp._checksum(b"\x00\x00") == 0xFFFF


def test_build_echo_roundtrips_id_seq():
    pkt = icmp._build_echo(ident=0x1234, seq=7)
    # type=8 code=0 then checksum then id/seq
    assert pkt[0] == 8 and pkt[1] == 0
    ident, seq = icmp._parse_echo_ids(pkt)
    assert ident == 0x1234 and seq == 7


def test_ping_fallback_uses_tcp(monkeypatch):
    monkeypatch.setattr(icmp, "_tcp_rtt", lambda ip, port, timeout: 12.5)
    r = icmp.ping("1.2.3.4", mode=Mode.FALLBACK, timeout_ms=2000, port=443)
    assert r.layer is Layer.L3 and r.name == "ping"
    assert r.mode is Mode.FALLBACK
    assert r.metrics["rtt_ms"] == 12.5
    assert r.status is Status.OK


def test_ping_fallback_unreachable(monkeypatch):
    def boom(ip, port, timeout):
        raise OSError("unreachable")
    monkeypatch.setattr(icmp, "_tcp_rtt", boom)
    r = icmp.ping("1.2.3.4", mode=Mode.FALLBACK, timeout_ms=2000, port=443)
    assert r.status is Status.ERROR


def test_ping_privileged_uses_icmp(monkeypatch):
    monkeypatch.setattr(icmp, "_icmp_rtt", lambda ip, timeout: 3.1)
    r = icmp.ping("1.2.3.4", mode=Mode.PRIVILEGED, timeout_ms=2000, port=443)
    assert r.mode is Mode.PRIVILEGED
    assert r.metrics["rtt_ms"] == 3.1
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_icmp.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Write minimal implementation**

```python
# src/netdiag/probes/icmp.py
from __future__ import annotations

import os
import socket
import struct
import time

from ..model import Layer, Mode, ProbeResult, Status

ICMP_ECHO_REQUEST = 8
ICMP_ECHO_REPLY = 0
ICMP_TIME_EXCEEDED = 11


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total) & 0xFFFF


def _build_echo(ident: int, seq: int, payload: bytes = b"netdiag-probe") -> bytes:
    header = struct.pack(">BBHHH", ICMP_ECHO_REQUEST, 0, 0, ident, seq)
    chk = _checksum(header + payload)
    header = struct.pack(">BBHHH", ICMP_ECHO_REQUEST, 0, chk, ident, seq)
    return header + payload


def _parse_echo_ids(pkt: bytes) -> tuple[int, int]:
    _, _, _, ident, seq = struct.unpack(">BBHHH", pkt[:8])
    return ident, seq


def _icmp_rtt(ip: str, timeout: float) -> float:
    ident = os.getpid() & 0xFFFF
    pkt = _build_echo(ident, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    s.settimeout(timeout)
    try:
        t0 = time.perf_counter()
        s.sendto(pkt, (ip, 0))
        s.recvfrom(1024)
        return (time.perf_counter() - t0) * 1000
    finally:
        s.close()


def _tcp_rtt(ip: str, port: int, timeout: float) -> float:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        t0 = time.perf_counter()
        s.connect((ip, port))
        return (time.perf_counter() - t0) * 1000
    finally:
        s.close()


def ping(ip: str, mode: Mode, timeout_ms: int, port: int = 443,
         name: str = "ping") -> ProbeResult:
    timeout = timeout_ms / 1000.0
    try:
        if mode is Mode.PRIVILEGED:
            rtt = _icmp_rtt(ip, timeout)
        else:
            rtt = _tcp_rtt(ip, port, timeout)
        return ProbeResult(
            Layer.L3, name, Status.OK, {"rtt_ms": rtt, "ip": ip}, mode, None
        )
    except (OSError, socket.timeout) as e:
        return ProbeResult(Layer.L3, name, Status.ERROR, {"ip": ip}, mode, str(e))


def traceroute(ip: str, mode: Mode, timeout_ms: int, max_hops: int = 30) -> ProbeResult:
    """Privileged: per-hop ICMP. Fallback: destination RTT only (no hop visibility)."""
    timeout = timeout_ms / 1000.0
    if mode is Mode.FALLBACK:
        r = ping(ip, mode, timeout_ms, name="traceroute")
        r.metrics["hops"] = []  # not available without raw sockets
        return r

    ident = os.getpid() & 0xFFFF
    hops: list[dict] = []
    recv = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    recv.settimeout(timeout)
    send = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    try:
        for ttl in range(1, max_hops + 1):
            send.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
            pkt = _build_echo(ident, ttl)
            t0 = time.perf_counter()
            send.sendto(pkt, (ip, 0))
            try:
                data, addr = recv.recvfrom(1024)
                rtt = (time.perf_counter() - t0) * 1000
                hops.append({"ttl": ttl, "ip": addr[0], "rtt_ms": rtt})
                if addr[0] == ip:
                    break
            except socket.timeout:
                hops.append({"ttl": ttl, "ip": None, "rtt_ms": None})
    finally:
        recv.close()
        send.close()
    return ProbeResult(
        Layer.L3, "traceroute", Status.OK, {"hops": hops}, mode, None
    )
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_icmp.py -v`
Expected: PASS (5 tests)

- [ ] **Step 5: Add an integration test (excluded by default)**

```python
# append to tests/test_icmp.py
import pytest
from netdiag.capabilities import detect_mode


@pytest.mark.integration
def test_ping_loopback_real():
    r = icmp.ping("127.0.0.1", mode=detect_mode(), timeout_ms=2000, port=22)
    assert r.layer.value == "L3"
```

- [ ] **Step 6: Commit**

```bash
git add src/netdiag/probes/icmp.py tests/test_icmp.py
git commit -m "feat: add ICMP ping/traceroute probe with TCP fallback"
```

---

## Task 10: Interface probe (L1)

**Files:**
- Create: `src/netdiag/probes/interface.py`
- Test: `tests/test_interface.py`

Uses `psutil.net_if_stats()` and `psutil.net_io_counters(pernic=True)` for the primary
interface (the one owning the default route, passed in). WARN when error/drop counters
are non-trivial or the interface is down.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_interface.py
from netdiag.probes import interface
from netdiag.model import Layer, Status


def test_down_interface_is_error(monkeypatch):
    monkeypatch.setattr(interface, "_stats", lambda nic: {"isup": False, "speed": 0, "mtu": 1500})
    monkeypatch.setattr(interface, "_counters", lambda nic: {"errin": 0, "errout": 0, "dropin": 0, "dropout": 0})
    r = interface.probe("eth0")
    assert r.layer is Layer.L1 and r.status is Status.ERROR


def test_errors_warn(monkeypatch):
    monkeypatch.setattr(interface, "_stats", lambda nic: {"isup": True, "speed": 1000, "mtu": 1500})
    monkeypatch.setattr(interface, "_counters", lambda nic: {"errin": 50, "errout": 0, "dropin": 0, "dropout": 0})
    r = interface.probe("eth0")
    assert r.status is Status.WARN
    assert r.metrics["errin"] == 50


def test_healthy_ok(monkeypatch):
    monkeypatch.setattr(interface, "_stats", lambda nic: {"isup": True, "speed": 1000, "mtu": 1500})
    monkeypatch.setattr(interface, "_counters", lambda nic: {"errin": 0, "errout": 0, "dropin": 0, "dropout": 0})
    r = interface.probe("eth0")
    assert r.status is Status.OK
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_interface.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Write minimal implementation**

```python
# src/netdiag/probes/interface.py
from __future__ import annotations

import psutil

from ..model import Layer, Mode, ProbeResult, Status

ERROR_DROP_WARN = 1  # any non-zero error/drop delta is worth a WARN


def _stats(nic: str) -> dict:
    s = psutil.net_if_stats()[nic]
    return {"isup": s.isup, "speed": s.speed, "mtu": s.mtu}


def _counters(nic: str) -> dict:
    c = psutil.net_io_counters(pernic=True)[nic]
    return {"errin": c.errin, "errout": c.errout, "dropin": c.dropin, "dropout": c.dropout}


def probe(nic: str) -> ProbeResult:
    try:
        st = _stats(nic)
        ct = _counters(nic)
    except KeyError as e:
        return ProbeResult(Layer.L1, "interface", Status.ERROR, {"nic": nic}, Mode.NA,
                           f"interface not found: {e}")

    metrics = {"nic": nic, **st, **ct}
    if not st["isup"]:
        return ProbeResult(Layer.L1, "interface", Status.ERROR, metrics, Mode.NA,
                           "interface is down")
    total_errs = ct["errin"] + ct["errout"] + ct["dropin"] + ct["dropout"]
    status = Status.WARN if total_errs >= ERROR_DROP_WARN else Status.OK
    return ProbeResult(Layer.L1, "interface", status, metrics, Mode.NA, None)
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_interface.py -v`
Expected: PASS (3 tests)

- [ ] **Step 5: Commit**

```bash
git add src/netdiag/probes/interface.py tests/test_interface.py
git commit -m "feat: add L1 interface probe"
```

---

## Task 11: Gateway probe (L2)

**Files:**
- Create: `src/netdiag/probes/gateway.py`
- Test: `tests/test_gateway.py`

Discovers the default gateway and its interface from the OS routing table (Linux:
`/proc/net/route`; macOS: parse `netstat -rn` output read from a file-like — but to stay
dependency-free and avoid shelling out, we read the routing table via `psutil` where
possible and fall back to platform readers). For portability and testability, the probe
takes injected reader functions; the default readers are platform-specific and
integration-tested. Returns gateway IP + whether it resolved (reachable at L2/L3).

- [ ] **Step 1: Write the failing test**

```python
# tests/test_gateway.py
from netdiag.probes import gateway
from netdiag.model import Layer, Status


def test_parse_proc_net_route_picks_default():
    # Iface Destination Gateway ... — Destination 00000000 is default; Gateway is little-endian hex
    sample = (
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n"
        "eth0\t00000000\t0102A8C0\t0003\t0\t0\t0\t00000000\n"
        "eth0\t0002A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\n"
    )
    nic, gw = gateway._parse_linux_route(sample)
    assert nic == "eth0"
    assert gw == "192.168.2.1"


def test_probe_no_default_route(monkeypatch):
    monkeypatch.setattr(gateway, "_discover", lambda: (None, None))
    r = gateway.probe()
    assert r.layer is Layer.L2 and r.status is Status.ERROR


def test_probe_found(monkeypatch):
    monkeypatch.setattr(gateway, "_discover", lambda: ("eth0", "192.168.1.1"))
    r = gateway.probe()
    assert r.status is Status.OK
    assert r.metrics["gateway"] == "192.168.1.1"
    assert r.metrics["nic"] == "eth0"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_gateway.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Write minimal implementation**

```python
# src/netdiag/probes/gateway.py
from __future__ import annotations

import socket
import struct
import sys

from ..model import Layer, Mode, ProbeResult, Status


def _parse_linux_route(text: str) -> tuple[str | None, str | None]:
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) >= 3 and fields[1] == "00000000":
            nic = fields[0]
            gw_hex = fields[2]
            gw = socket.inet_ntoa(struct.pack("<L", int(gw_hex, 16)))
            return nic, gw
    return None, None


def _discover() -> tuple[str | None, str | None]:
    if sys.platform.startswith("linux"):
        try:
            with open("/proc/net/route") as f:
                return _parse_linux_route(f.read())
        except OSError:
            return None, None
    # macOS / other: use psutil's default gateway if available
    try:
        import psutil

        gws = psutil.net_if_addrs()  # presence check only
        # psutil has no portable default-gateway API; best-effort via socket trick:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        # find nic owning local_ip
        for nic, addrs in gws.items():
            for a in addrs:
                if a.family == socket.AF_INET and a.address == local_ip:
                    # gateway not directly derivable; return nic, unknown gw
                    return nic, None
    except OSError:
        pass
    return None, None


def probe() -> ProbeResult:
    nic, gw = _discover()
    if nic is None and gw is None:
        return ProbeResult(Layer.L2, "gateway", Status.ERROR, {}, Mode.NA,
                           "no default route found")
    metrics = {"nic": nic, "gateway": gw}
    return ProbeResult(Layer.L2, "gateway", Status.OK, metrics, Mode.NA, None)
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_gateway.py -v`
Expected: PASS (3 tests)

- [ ] **Step 5: Commit**

```bash
git add src/netdiag/probes/gateway.py tests/test_gateway.py
git commit -m "feat: add L2 gateway-discovery probe"
```

---

## Task 12: Orchestrator

**Files:**
- Create: `src/netdiag/orchestrator.py`
- Test: `tests/test_orchestrator.py`

Runs host-level probes once, then per-target probes with short-circuiting (skip TLS if
TCP failed; skip HTTP if connect failed). Resolves each target's host once and threads
the IP into TCP/TLS/ping. Produces a `Pass`. All probe modules are injected via a small
registry so the orchestrator is unit-testable with fakes.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_orchestrator.py
from netdiag.orchestrator import run_pass, Probes
from netdiag.config import Config, Settings, Thresholds
from netdiag.model import Layer, Mode, ProbeResult, Status


def _ok(layer, name, **m):
    return ProbeResult(layer, name, Status.OK, m, Mode.NA, None)


def make_probes():
    return Probes(
        interface=lambda nic: _ok(Layer.L1, "interface"),
        gateway=lambda: ProbeResult(Layer.L2, "gateway", Status.OK,
                                    {"nic": "eth0", "gateway": "192.168.1.1"}, Mode.NA, None),
        ping=lambda ip, mode, timeout_ms, **k: _ok(Layer.L3, k.get("name", "ping"), rtt_ms=5, ip=ip),
        traceroute=lambda ip, mode, timeout_ms, **k: _ok(Layer.L3, "traceroute", hops=[]),
        dns=lambda host, resolvers, timeout_ms: ProbeResult(
            Layer.L7, "dns", Status.OK, {"address": "1.2.3.4", "system_ms": 5}, Mode.NA, None, host),
        tcp=lambda ip, port, timeout_ms: _ok(Layer.L4, "tcp", connect_ms=10),
        tls=lambda host, ip, port, timeout_ms, cert_min_days: _ok(Layer.L6, "tls", handshake_ms=8),
        http=lambda url, timeout_ms: _ok(Layer.L7, "http", ttfb_ms=40, dominant_phase="ttfb_ms"),
    )


def _cfg():
    return Config(targets=["https://example.com"], settings=Settings(), thresholds=Thresholds())


def test_run_pass_collects_host_and_target_results():
    p = run_pass(_cfg(), mode=Mode.FALLBACK, probes=make_probes())
    assert p.mode is Mode.FALLBACK
    assert any(r.layer is Layer.L1 for r in p.host_results)
    assert len(p.targets) == 1
    names = {r.name for r in p.targets[0].results}
    assert {"dns", "tcp", "tls", "http"} <= names


def test_short_circuits_tls_when_tcp_fails():
    probes = make_probes()
    probes.tcp = lambda ip, port, timeout_ms: ProbeResult(
        Layer.L4, "tcp", Status.ERROR, {"failure": "refused"}, Mode.NA, "refused")
    p = run_pass(_cfg(), mode=Mode.FALLBACK, probes=probes)
    names = {r.name for r in p.targets[0].results}
    assert "tls" not in names and "http" not in names


def test_dns_failure_short_circuits_target():
    probes = make_probes()
    probes.dns = lambda host, resolvers, timeout_ms: ProbeResult(
        Layer.L7, "dns", Status.ERROR, {}, Mode.NA, "NXDOMAIN", host)
    p = run_pass(_cfg(), mode=Mode.FALLBACK, probes=probes)
    names = {r.name for r in p.targets[0].results}
    assert names == {"dns"}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_orchestrator.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Write minimal implementation**

```python
# src/netdiag/orchestrator.py
from __future__ import annotations

import socket
import time
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urlparse

from .analysis import diagnose
from .config import Config
from .model import Layer, Mode, Pass, ProbeResult, Status, TargetDiagnosis
from .probes import dns as dns_probe
from .probes import gateway as gateway_probe
from .probes import http as http_probe
from .probes import icmp as icmp_probe
from .probes import interface as interface_probe
from .probes import tcp as tcp_probe
from .probes import tls as tls_probe


@dataclass
class Probes:
    interface: Callable
    gateway: Callable
    ping: Callable
    traceroute: Callable
    dns: Callable
    tcp: Callable
    tls: Callable
    http: Callable


def default_probes() -> Probes:
    return Probes(
        interface=interface_probe.probe,
        gateway=gateway_probe.probe,
        ping=icmp_probe.ping,
        traceroute=icmp_probe.traceroute,
        dns=dns_probe.probe,
        tcp=tcp_probe.probe,
        tls=tls_probe.probe,
        http=http_probe.probe,
    )


def _port_for(parsed) -> int:
    if parsed.port:
        return parsed.port
    return 443 if parsed.scheme == "https" else 80


def run_pass(config: Config, mode: Mode, probes: Probes | None = None) -> Pass:
    probes = probes or default_probes()
    s = config.settings
    t0 = time.perf_counter()
    host_results: list[ProbeResult] = []

    gw = probes.gateway()
    host_results.append(gw)
    nic = gw.metrics.get("nic")
    if nic:
        host_results.append(probes.interface(nic))
    gw_ip = gw.metrics.get("gateway")
    if gw_ip:
        host_results.append(
            probes.ping(gw_ip, mode=mode, timeout_ms=s.timeout_ms, name="ping_gateway")
        )

    targets: list[TargetDiagnosis] = []
    for url in config.targets:
        results: list[ProbeResult] = []
        parsed = urlparse(url)
        host = parsed.hostname
        port = _port_for(parsed)

        dns_r = probes.dns(host, s.dns_resolvers, s.timeout_ms)
        dns_r.target = url
        results.append(dns_r)
        if dns_r.status is Status.ERROR:
            targets.append(TargetDiagnosis(url, results, diagnose(host_results, results)))
            continue

        ip = dns_r.metrics.get("address") or _safe_resolve(host)

        # first public hop via traceroute (privileged) informs location analysis
        tr = probes.traceroute(ip, mode=mode, timeout_ms=s.timeout_ms,
                               max_hops=s.traceroute_max_hops)
        tr.target = url
        results.append(tr)

        ping_dest = probes.ping(ip, mode=mode, timeout_ms=s.timeout_ms, name="ping_dest")
        ping_dest.target = url
        results.append(ping_dest)

        tcp_r = probes.tcp(ip, port, s.timeout_ms)
        tcp_r.target = url
        results.append(tcp_r)
        if tcp_r.status is Status.ERROR:
            targets.append(TargetDiagnosis(url, results, diagnose(host_results, results)))
            continue

        if parsed.scheme == "https":
            tls_r = probes.tls(host, ip, port, s.timeout_ms, config.thresholds.tls_cert_min_days)
            tls_r.target = url
            results.append(tls_r)
            if tls_r.status is Status.ERROR:
                targets.append(TargetDiagnosis(url, results, diagnose(host_results, results)))
                continue

        http_r = probes.http(url, s.timeout_ms)
        http_r.target = url
        results.append(http_r)

        targets.append(TargetDiagnosis(url, results, diagnose(host_results, results)))

    duration = (time.perf_counter() - t0) * 1000
    return Pass(hostname=socket.gethostname(), mode=mode, duration_ms=duration,
                host_results=host_results, targets=targets)


def _safe_resolve(host: str) -> str:
    try:
        return socket.getaddrinfo(host, None, family=socket.AF_INET)[0][4][0]
    except OSError:
        return host
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_orchestrator.py -v`
Expected: PASS (3 tests). (Depends on Task 13's `analysis.diagnose`; if running tasks
strictly in order, write a temporary stub `def diagnose(h, r): from .model import Verdict; return Verdict(None, None, None, "")` in `analysis.py` and delete it in Task 13. Prefer doing Task 13 immediately after.)

- [ ] **Step 5: Commit**

```bash
git add src/netdiag/orchestrator.py tests/test_orchestrator.py
git commit -m "feat: add orchestrator with short-circuiting probe pipeline"
```

---

## Task 13: Analysis (the verdict engine)

**Files:**
- Create: `src/netdiag/analysis.py`
- Test: `tests/test_analysis.py`

Pure function: given host-level results and one target's results, apply ordered rules and
return a `Verdict`. This is the highest-value test surface — a table of synthetic inputs
mapped to expected verdicts.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_analysis.py
from netdiag.analysis import diagnose
from netdiag.model import Layer, Mode, ProbeResult, Status


def hr(layer, name, status=Status.OK, **m):
    return ProbeResult(layer, name, status, m, Mode.NA, None)


def test_interface_down_is_l1():
    host = [hr(Layer.L1, "interface", Status.ERROR, isup=False)]
    v = diagnose(host, [])
    assert v.bottleneck_layer is Layer.L1
    assert v.location == "local"


def test_gateway_unreachable_is_l2():
    host = [hr(Layer.L2, "gateway", Status.ERROR)]
    v = diagnose(host, [])
    assert v.bottleneck_layer is Layer.L2
    assert v.location == "local"


def test_last_mile_when_gateway_fast_first_hop_slow():
    host = [
        hr(Layer.L2, "gateway", Status.OK, gateway="192.168.1.1"),
        hr(Layer.L3, "ping_gateway", Status.OK, rtt_ms=1.0),
    ]
    target = [
        hr(Layer.L3, "traceroute", Status.OK,
           hops=[{"ttl": 1, "ip": "192.168.1.1", "rtt_ms": 1.0},
                 {"ttl": 2, "ip": "10.0.0.1", "rtt_ms": 180.0}]),
    ]
    v = diagnose(host, target)
    assert v.bottleneck_layer is Layer.L3
    assert v.location == "isp"
    assert any("180" in e for e in v.evidence)


def test_local_network_when_gateway_slow():
    host = [
        hr(Layer.L2, "gateway", Status.OK, gateway="192.168.1.1"),
        hr(Layer.L3, "ping_gateway", Status.OK, rtt_ms=120.0),
    ]
    v = diagnose(host, [])
    assert v.bottleneck_layer is Layer.L3
    assert v.location == "local"


def test_dns_resolver_outlier_is_l7_dns():
    target = [hr(Layer.L7, "dns", Status.WARN, system_ms=250, system_is_outlier=True)]
    v = diagnose([], target)
    assert v.bottleneck_layer is Layer.L7
    assert v.bottleneck_phase == "dns"


def test_tcp_refused_is_l4():
    target = [
        hr(Layer.L7, "dns", Status.OK),
        hr(Layer.L4, "tcp", Status.ERROR, failure="refused"),
    ]
    v = diagnose([], target)
    assert v.bottleneck_layer is Layer.L4


def test_tls_error_is_l6():
    target = [
        hr(Layer.L7, "dns", Status.OK),
        hr(Layer.L4, "tcp", Status.OK, connect_ms=5),
        hr(Layer.L6, "tls", Status.ERROR),
    ]
    v = diagnose([], target)
    assert v.bottleneck_layer is Layer.L6


def test_server_side_when_ttfb_dominates():
    target = [
        hr(Layer.L7, "dns", Status.OK, system_ms=5),
        hr(Layer.L4, "tcp", Status.OK, connect_ms=10),
        hr(Layer.L6, "tls", Status.OK, handshake_ms=8),
        hr(Layer.L7, "http", Status.OK, ttfb_ms=300, dominant_phase="ttfb_ms",
           dns_ms=5, connect_ms=10, tls_ms=8, transfer_ms=12),
    ]
    v = diagnose([], target)
    assert v.bottleneck_layer is Layer.L7
    assert v.bottleneck_phase == "ttfb_ms"
    assert v.location == "remote"


def test_all_healthy_no_bottleneck():
    target = [
        hr(Layer.L7, "dns", Status.OK, system_ms=5),
        hr(Layer.L4, "tcp", Status.OK, connect_ms=10),
        hr(Layer.L7, "http", Status.OK, ttfb_ms=20, dominant_phase="ttfb_ms",
           dns_ms=5, connect_ms=10, tls_ms=8, transfer_ms=12, total_ms=55),
    ]
    v = diagnose([], target)
    # healthy: bottleneck is just the dominant phase, summary says OK
    assert "ok" in v.summary.lower() or v.bottleneck_phase == "ttfb_ms"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_analysis.py -v`
Expected: FAIL with `ModuleNotFoundError` (or stub returning wrong verdicts)

- [ ] **Step 3: Write minimal implementation**

```python
# src/netdiag/analysis.py
from __future__ import annotations

from .model import Layer, ProbeResult, Status, Verdict

GATEWAY_RTT_SLOW_MS = 50.0   # gateway RTT above this = local-network problem
LAST_MILE_JUMP_MS = 50.0     # first public hop exceeding gateway by this = ISP/last mile


def _find(results: list[ProbeResult], name: str) -> ProbeResult | None:
    for r in results:
        if r.name == name:
            return r
    return None


def _is_private(ip: str | None) -> bool:
    if not ip:
        return False
    return (
        ip.startswith("10.")
        or ip.startswith("192.168.")
        or any(ip.startswith(f"172.{n}.") for n in range(16, 32))
    )


def diagnose(host_results: list[ProbeResult], target_results: list[ProbeResult]) -> Verdict:
    # Rule 1: L1 interface down/errored
    iface = _find(host_results, "interface")
    if iface and iface.status is Status.ERROR:
        return Verdict(Layer.L1, None, "local", "Local interface down or failing",
                       [iface.error or "interface error"])

    # Rule 2: L2 gateway unreachable
    gw = _find(host_results, "gateway")
    if gw and gw.status is Status.ERROR:
        return Verdict(Layer.L2, None, "local", "Cannot reach default gateway",
                       [gw.error or "no gateway"])

    # Rule 3/4: L3 location — gateway RTT vs first public hop
    gw_ping = _find(host_results, "ping_gateway")
    if gw_ping and gw_ping.status is Status.OK:
        gw_rtt = gw_ping.metrics.get("rtt_ms")
        tr = _find(target_results, "traceroute")
        first_public = None
        if tr:
            for hop in tr.metrics.get("hops", []):
                if hop.get("rtt_ms") is not None and not _is_private(hop.get("ip")):
                    first_public = hop
                    break
        if gw_rtt is not None and gw_rtt > GATEWAY_RTT_SLOW_MS:
            return Verdict(Layer.L3, None, "local",
                           "Local network latency is high (gateway RTT elevated)",
                           [f"gateway_rtt={gw_rtt:.0f}ms"])
        if (gw_rtt is not None and first_public
                and first_public["rtt_ms"] - gw_rtt > LAST_MILE_JUMP_MS):
            return Verdict(Layer.L3, None, "isp",
                           "Latency appears after leaving the local network (last mile/ISP)",
                           [f"gateway_rtt={gw_rtt:.0f}ms",
                            f"first_public_hop={first_public['ip']} rtt={first_public['rtt_ms']:.0f}ms"])

    # Rule 5: DNS resolver outlier
    dns = _find(target_results, "dns")
    if dns and dns.metrics.get("system_is_outlier"):
        return Verdict(Layer.L7, "dns", "local",
                       "System DNS resolver is the bottleneck (slow vs public resolvers)",
                       [f"system_ms={dns.metrics.get('system_ms'):.0f}"])
    if dns and dns.status is Status.ERROR:
        return Verdict(Layer.L7, "dns", None, "DNS resolution failed",
                       [dns.error or "resolve error"])

    # Rule 6: TCP error
    tcp = _find(target_results, "tcp")
    if tcp and tcp.status is Status.ERROR:
        return Verdict(Layer.L4, None, "remote",
                       f"TCP connection failed ({tcp.metrics.get('failure')})",
                       [tcp.error or "tcp error"])

    # Rule 7: TLS error or warn
    tls = _find(target_results, "tls")
    if tls and tls.status in (Status.ERROR, Status.WARN):
        loc = "remote"
        if tls.status is Status.ERROR:
            return Verdict(Layer.L6, "tls", loc, "TLS handshake failed",
                           [tls.error or "tls error"])
        return Verdict(Layer.L6, "tls", loc, "TLS certificate near expiry",
                       [f"cert_days_left={tls.metrics.get('cert_days_left')}"])

    # Rule 8/9: HTTP waterfall dominant phase
    http = _find(target_results, "http")
    if http and http.status is Status.ERROR:
        return Verdict(Layer.L7, "http", "remote", "HTTP request failed",
                       [http.error or "http error"])
    if http and http.metrics.get("dominant_phase"):
        phase = http.metrics["dominant_phase"]
        loc = "remote" if phase in ("ttfb_ms", "transfer_ms") else "local"
        summary = (
            "Server response time dominates (TTFB) — bottleneck is remote, not your network"
            if phase == "ttfb_ms"
            else f"Largest time share is {phase}"
        )
        ev = [f"{k}={http.metrics[k]:.0f}ms" for k in
              ("dns_ms", "connect_ms", "tls_ms", "ttfb_ms", "transfer_ms")
              if http.metrics.get(k) is not None]
        return Verdict(Layer.L7, phase, loc, summary, ev)

    return Verdict(None, None, None, "All checks OK; no bottleneck detected", [])
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_analysis.py -v`
Expected: PASS (9 tests)

- [ ] **Step 5: Run full suite**

Run: `pytest -v`
Expected: all Phase 1 tests pass (orchestrator now uses the real `diagnose`).

- [ ] **Step 6: Commit**

```bash
git add src/netdiag/analysis.py tests/test_analysis.py
git commit -m "feat: add verdict engine with ordered attribution rules"
```

---

# Phase 2 — Storage

## Task 14: SQLite store

**Files:**
- Create: `src/netdiag/store.py`
- Test: `tests/test_store.py`

Creates schema on first use, writes a `Pass` transactionally, prunes by retention, and
exposes typed query helpers used by `report`.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_store.py
from netdiag.store import Store
from netdiag.model import Layer, Mode, ProbeResult, Status, TargetDiagnosis, Pass, Verdict


def _pass(ts_label="t1"):
    dns = ProbeResult(Layer.L7, "dns", Status.OK, {"system_ms": 5}, Mode.NA, None, "https://x")
    http = ProbeResult(Layer.L7, "http", Status.OK,
                       {"ttfb_ms": 40, "dns_ms": 5, "connect_ms": 10}, Mode.NA, None, "https://x")
    v = Verdict(Layer.L7, "ttfb_ms", "remote", "server slow", ["ttfb=40ms"])
    td = TargetDiagnosis("https://x", [dns, http], v)
    return Pass("host", Mode.FALLBACK, 12.0, [], [td])


def test_write_and_count(tmp_path):
    st = Store(str(tmp_path / "h.db"))
    st.init()
    run_id = st.write_pass(_pass(), ts=1000.0)
    assert isinstance(run_id, int)
    assert st.count_runs() == 1


def test_probe_metrics_roundtrip(tmp_path):
    st = Store(str(tmp_path / "h.db"))
    st.init()
    st.write_pass(_pass(), ts=1000.0)
    rows = st.target_metric_series("https://x", "ttfb_ms", since_ts=0)
    assert rows == [(1000.0, 40.0)]


def test_prune_removes_old(tmp_path):
    st = Store(str(tmp_path / "h.db"))
    st.init()
    st.write_pass(_pass(), ts=1000.0)
    st.write_pass(_pass(), ts=2000.0)
    st.prune(before_ts=1500.0)
    assert st.count_runs() == 1
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_store.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Write minimal implementation**

```python
# src/netdiag/store.py
from __future__ import annotations

import json
import os
import sqlite3

from .model import Pass

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs(
  id INTEGER PRIMARY KEY, ts REAL, mode TEXT, hostname TEXT,
  duration_ms REAL, verdict_summary TEXT
);
CREATE TABLE IF NOT EXISTS targets(
  id INTEGER PRIMARY KEY, run_id INTEGER, url TEXT, host TEXT
);
CREATE TABLE IF NOT EXISTS probe_results(
  id INTEGER PRIMARY KEY, run_id INTEGER, target_id INTEGER,
  layer TEXT, probe TEXT, status TEXT, mode TEXT, error TEXT, metrics_json TEXT
);
CREATE TABLE IF NOT EXISTS verdicts(
  id INTEGER PRIMARY KEY, run_id INTEGER, target_id INTEGER,
  bottleneck_layer TEXT, bottleneck_phase TEXT, location TEXT, evidence_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_runs_ts ON runs(ts);
CREATE INDEX IF NOT EXISTS idx_pr_run_layer ON probe_results(run_id, layer);
CREATE INDEX IF NOT EXISTS idx_targets_url ON targets(url);
"""


class Store:
    def __init__(self, path: str):
        self.path = path

    def _connect(self) -> sqlite3.Connection:
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        return sqlite3.connect(self.path)

    def init(self) -> None:
        with self._connect() as c:
            c.executescript(SCHEMA)

    def write_pass(self, p: Pass, ts: float) -> int:
        with self._connect() as c:
            cur = c.cursor()
            summary = "; ".join(t.verdict.summary for t in p.targets)
            cur.execute(
                "INSERT INTO runs(ts, mode, hostname, duration_ms, verdict_summary) "
                "VALUES(?,?,?,?,?)",
                (ts, p.mode.value, p.hostname, p.duration_ms, summary),
            )
            run_id = cur.lastrowid
            for hr in p.host_results:
                self._insert_probe(cur, run_id, None, hr)
            for td in p.targets:
                from urllib.parse import urlparse
                cur.execute(
                    "INSERT INTO targets(run_id, url, host) VALUES(?,?,?)",
                    (run_id, td.target, urlparse(td.target).hostname),
                )
                target_id = cur.lastrowid
                for r in td.results:
                    self._insert_probe(cur, run_id, target_id, r)
                v = td.verdict
                cur.execute(
                    "INSERT INTO verdicts(run_id, target_id, bottleneck_layer, "
                    "bottleneck_phase, location, evidence_json) VALUES(?,?,?,?,?,?)",
                    (run_id, target_id,
                     v.bottleneck_layer.value if v.bottleneck_layer else None,
                     v.bottleneck_phase, v.location, json.dumps(v.evidence)),
                )
            return run_id

    def _insert_probe(self, cur, run_id, target_id, r):
        cur.execute(
            "INSERT INTO probe_results(run_id, target_id, layer, probe, status, "
            "mode, error, metrics_json) VALUES(?,?,?,?,?,?,?,?)",
            (run_id, target_id, r.layer.value, r.name, r.status.value,
             r.mode.value, r.error, json.dumps(r.metrics)),
        )

    def count_runs(self) -> int:
        with self._connect() as c:
            return c.execute("SELECT COUNT(*) FROM runs").fetchone()[0]

    def target_metric_series(self, url: str, metric: str, since_ts: float) -> list[tuple]:
        with self._connect() as c:
            rows = c.execute(
                "SELECT r.ts, pr.metrics_json FROM probe_results pr "
                "JOIN targets t ON pr.target_id = t.id "
                "JOIN runs r ON pr.run_id = r.id "
                "WHERE t.url = ? AND r.ts >= ? ORDER BY r.ts",
                (url, since_ts),
            ).fetchall()
        out = []
        for ts, mj in rows:
            m = json.loads(mj)
            if metric in m and m[metric] is not None:
                out.append((ts, float(m[metric])))
        return out

    def prune(self, before_ts: float) -> None:
        with self._connect() as c:
            old = [r[0] for r in c.execute(
                "SELECT id FROM runs WHERE ts < ?", (before_ts,)).fetchall()]
            if not old:
                return
            q = ",".join("?" * len(old))
            for tbl in ("probe_results", "verdicts", "targets"):
                c.execute(f"DELETE FROM {tbl} WHERE run_id IN ({q})", old)
            c.execute(f"DELETE FROM runs WHERE id IN ({q})", old)
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_store.py -v`
Expected: PASS (3 tests)

- [ ] **Step 5: Commit**

```bash
git add src/netdiag/store.py tests/test_store.py
git commit -m "feat: add SQLite store with write/query/prune"
```

---

# Phase 3 — Report

## Task 15: Report (trends + regression)

**Files:**
- Create: `src/netdiag/report.py`
- Test: `tests/test_report.py`

Computes per-target/per-metric summaries (median, p95) over a window and detects
regressions by comparing a recent window's median against an earlier baseline window.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_report.py
from netdiag.report import percentile, detect_regression, summarize_series


def test_percentile_median():
    assert percentile([1, 2, 3, 4], 50) == 2.5
    assert percentile([10], 95) == 10


def test_summarize_series():
    s = summarize_series([(1.0, 10.0), (2.0, 20.0), (3.0, 30.0)])
    assert s["count"] == 3
    assert s["median"] == 20.0
    assert s["max"] == 30.0


def test_detect_regression_flags_growth():
    # baseline window ~20ms, recent window ~180ms
    series = [(1.0, 20), (2.0, 22), (3.0, 18), (10.0, 175), (11.0, 185), (12.0, 180)]
    reg = detect_regression(series, split_ts=5.0, factor=2.0)
    assert reg is not None
    assert reg["baseline_median"] < reg["recent_median"]
    assert reg["recent_median"] >= 175


def test_detect_regression_none_when_stable():
    series = [(1.0, 20), (2.0, 22), (10.0, 21), (11.0, 23)]
    assert detect_regression(series, split_ts=5.0, factor=2.0) is None
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_report.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Write minimal implementation**

```python
# src/netdiag/report.py
from __future__ import annotations

from .store import Store

_TRACKED_METRICS = ("system_ms", "connect_ms", "handshake_ms", "ttfb_ms", "rtt_ms")


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    if len(s) == 1:
        return s[0]
    k = (len(s) - 1) * (pct / 100.0)
    lo = int(k)
    hi = min(lo + 1, len(s) - 1)
    frac = k - lo
    return s[lo] + (s[hi] - s[lo]) * frac


def summarize_series(series: list[tuple]) -> dict:
    vals = [v for _, v in series]
    return {
        "count": len(vals),
        "median": percentile(vals, 50),
        "p95": percentile(vals, 95),
        "max": max(vals) if vals else 0.0,
    }


def detect_regression(series: list[tuple], split_ts: float, factor: float) -> dict | None:
    baseline = [v for ts, v in series if ts < split_ts]
    recent = [v for ts, v in series if ts >= split_ts]
    if len(baseline) < 2 or len(recent) < 2:
        return None
    b_med = percentile(baseline, 50)
    r_med = percentile(recent, 50)
    if b_med > 0 and r_med >= factor * b_med:
        return {"baseline_median": b_med, "recent_median": r_med,
                "factor": r_med / b_med}
    return None


def build_report(store: Store, urls: list[str], since_ts: float,
                 split_ts: float, factor: float = 2.0) -> dict:
    report = {"targets": {}}
    for url in urls:
        per_metric = {}
        regressions = {}
        for metric in _TRACKED_METRICS:
            series = store.target_metric_series(url, metric, since_ts)
            if not series:
                continue
            per_metric[metric] = summarize_series(series)
            reg = detect_regression(series, split_ts, factor)
            if reg:
                regressions[metric] = reg
        report["targets"][url] = {"metrics": per_metric, "regressions": regressions}
    return report
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_report.py -v`
Expected: PASS (4 tests)

- [ ] **Step 5: Commit**

```bash
git add src/netdiag/report.py tests/test_report.py
git commit -m "feat: add report summaries and regression detection"
```

---

# Phase 4 — Scheduling & CLI

## Task 16: Crontab scheduling

**Files:**
- Create: `src/netdiag/schedule.py`
- Test: `tests/test_schedule.py`

Manages a delimited block in the user's crontab via injected read/write functions
(default readers shell to `crontab -l`/`crontab -`). Block is idempotent: install replaces
any existing managed block; remove strips it.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_schedule.py
from netdiag import schedule


def test_interval_to_cron_minutes():
    assert schedule.interval_to_cron("5m") == "*/5 * * * *"
    assert schedule.interval_to_cron("1h") == "0 * * * *"


def test_install_adds_managed_block():
    existing = "0 0 * * * /bin/backup\n"
    out = schedule.render_crontab(existing, cron_expr="*/5 * * * *",
                                  command="/usr/local/bin/netdiag run --quiet")
    assert "/bin/backup" in out
    assert schedule.BEGIN in out and schedule.END in out
    assert "*/5 * * * * /usr/local/bin/netdiag run --quiet" in out


def test_install_replaces_existing_block():
    first = schedule.render_crontab("", "*/5 * * * *", "/x run")
    second = schedule.render_crontab(first, "*/10 * * * *", "/x run")
    assert second.count(schedule.BEGIN) == 1
    assert "*/10 * * * *" in second
    assert "*/5 * * * *" not in second


def test_remove_strips_block():
    with_block = schedule.render_crontab("0 0 * * * /backup\n", "*/5 * * * *", "/x run")
    stripped = schedule.remove_block(with_block)
    assert schedule.BEGIN not in stripped
    assert "/backup" in stripped
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_schedule.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Write minimal implementation**

```python
# src/netdiag/schedule.py
from __future__ import annotations

import subprocess

BEGIN = "# >>> netdiag managed block >>>"
END = "# <<< netdiag managed block <<<"


def interval_to_cron(interval: str) -> str:
    unit = interval[-1]
    n = int(interval[:-1])
    if unit == "m":
        return f"*/{n} * * * *"
    if unit == "h":
        return "0 * * * *" if n == 1 else f"0 */{n} * * *"
    raise ValueError(f"unsupported interval: {interval!r} (use Nm or Nh)")


def remove_block(crontab: str) -> str:
    lines = crontab.splitlines()
    out, skip = [], False
    for line in lines:
        if line.strip() == BEGIN:
            skip = True
            continue
        if line.strip() == END:
            skip = False
            continue
        if not skip:
            out.append(line)
    text = "\n".join(out).strip("\n")
    return text + "\n" if text else ""


def render_crontab(existing: str, cron_expr: str, command: str) -> str:
    base = remove_block(existing)
    block = f"{BEGIN}\n{cron_expr} {command}\n{END}\n"
    if base and not base.endswith("\n"):
        base += "\n"
    return base + block


def _read_crontab() -> str:
    r = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else ""


def _write_crontab(text: str) -> None:
    subprocess.run(["crontab", "-"], input=text, text=True, check=True)


def install(cron_expr: str, command: str, read=_read_crontab, write=_write_crontab) -> None:
    write(render_crontab(read(), cron_expr, command))


def uninstall(read=_read_crontab, write=_write_crontab) -> None:
    write(remove_block(read()))
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_schedule.py -v`
Expected: PASS (4 tests)

- [ ] **Step 5: Commit**

```bash
git add src/netdiag/schedule.py tests/test_schedule.py
git commit -m "feat: add crontab schedule install/remove"
```

---

## Task 17: CLI

**Files:**
- Create: `src/netdiag/cli.py`
- Test: `tests/test_cli.py`

Wires subcommands: `run`, `report`, `schedule install|remove`, `config init`,
`capabilities`. Run resolves config path, executes a pass, persists it, renders
human/JSON output, prunes old rows, and sets the exit code on threshold breach.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_cli.py
import json

from netdiag import cli
from netdiag.config import Config, Settings, Thresholds
from netdiag.model import Layer, Mode, Pass, ProbeResult, Status, TargetDiagnosis, Verdict


def _pass():
    dns = ProbeResult(Layer.L7, "dns", Status.OK, {"system_ms": 5}, Mode.NA, None, "https://x")
    v = Verdict(Layer.L7, "ttfb_ms", "remote", "server slow", ["ttfb=40ms"])
    return Pass("host", Mode.FALLBACK, 12.0, [], [TargetDiagnosis("https://x", [dns], v)])


def test_config_init_writes_file(tmp_path, capsys):
    target = tmp_path / "netdiag.yaml"
    rc = cli.main(["config", "init", "--path", str(target)])
    assert rc == 0
    assert target.exists()
    assert "targets:" in target.read_text()


def test_capabilities_reports_mode(monkeypatch, capsys):
    monkeypatch.setattr(cli, "detect_mode", lambda: Mode.FALLBACK)
    rc = cli.main(["capabilities"])
    assert rc == 0
    assert "fallback" in capsys.readouterr().out.lower()


def test_run_json_output(tmp_path, monkeypatch, capsys):
    cfgfile = tmp_path / "c.yaml"
    cfgfile.write_text("targets: [https://x]\nsettings: {db_path: %s}\n" % (tmp_path / "h.db"))
    monkeypatch.setattr(cli, "detect_mode", lambda: Mode.FALLBACK)
    monkeypatch.setattr(cli, "run_pass", lambda config, mode, probes=None: _pass())
    rc = cli.main(["run", "--config", str(cfgfile), "--json"])
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["targets"][0]["url"] == "https://x"
    assert data["targets"][0]["verdict"]["bottleneck_layer"] == "L7"
    assert rc == 0


def test_run_threshold_breach_exit_1(tmp_path, monkeypatch):
    cfgfile = tmp_path / "c.yaml"
    cfgfile.write_text(
        "targets: [https://x]\nsettings: {db_path: %s}\nthresholds: {dns_ms: 1}\n"
        % (tmp_path / "h.db")
    )
    slow_dns = ProbeResult(Layer.L7, "dns", Status.OK, {"system_ms": 500}, Mode.NA, None, "https://x")
    p = Pass("host", Mode.FALLBACK, 12.0, [],
             [TargetDiagnosis("https://x", [slow_dns],
                              Verdict(Layer.L7, "dns", "local", "slow dns", []))])
    monkeypatch.setattr(cli, "detect_mode", lambda: Mode.FALLBACK)
    monkeypatch.setattr(cli, "run_pass", lambda config, mode, probes=None: p)
    rc = cli.main(["run", "--config", str(cfgfile), "--quiet"])
    assert rc == 1
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_cli.py -v`
Expected: FAIL with `ModuleNotFoundError`

- [ ] **Step 3: Write minimal implementation**

```python
# src/netdiag/cli.py
from __future__ import annotations

import argparse
import json
import os
import sys
import time

from .capabilities import detect_mode
from .config import ConfigError, default_config_yaml, load_config
from .model import Pass
from .orchestrator import run_pass
from .report import build_report
from .schedule import install as schedule_install
from .schedule import interval_to_cron
from .schedule import uninstall as schedule_uninstall
from .store import Store

CONFIG_SEARCH = ["./netdiag.yaml", "~/.config/netdiag/netdiag.yaml"]


def _resolve_config_path(explicit: str | None) -> str:
    if explicit:
        return explicit
    env = os.environ.get("NETDIAG_CONFIG")
    if env:
        return env
    for p in CONFIG_SEARCH:
        ep = os.path.expanduser(p)
        if os.path.exists(ep):
            return ep
    raise ConfigError("no config found; run `netdiag config init` or pass --config")


def _pass_to_dict(p: Pass) -> dict:
    return {
        "hostname": p.hostname,
        "mode": p.mode.value,
        "duration_ms": p.duration_ms,
        "targets": [
            {
                "url": t.target,
                "verdict": {
                    "bottleneck_layer": t.verdict.bottleneck_layer.value
                    if t.verdict.bottleneck_layer else None,
                    "bottleneck_phase": t.verdict.bottleneck_phase,
                    "location": t.verdict.location,
                    "summary": t.verdict.summary,
                    "evidence": t.verdict.evidence,
                },
                "probes": [
                    {"layer": r.layer.value, "name": r.name, "status": r.status.value,
                     "mode": r.mode.value, "error": r.error, "metrics": r.metrics}
                    for r in t.results
                ],
            }
            for t in p.targets
        ],
    }


def _breaches_threshold(p: Pass, cfg) -> bool:
    for t in p.targets:
        for r in t.results:
            if r.status.value == "error":
                return True
            if r.name == "dns" and r.metrics.get("system_ms", 0) > cfg.thresholds.dns_ms:
                return True
    return False


def _render_human(p: Pass) -> str:
    lines = [f"netdiag pass on {p.hostname} (mode={p.mode.value}, {p.duration_ms:.0f}ms)"]
    for t in p.targets:
        v = t.verdict
        loc = f" [{v.location}]" if v.location else ""
        lines.append(f"\n● {t.target}")
        lines.append(f"  verdict: {v.summary}"
                     f" (layer={v.bottleneck_layer.value if v.bottleneck_layer else '-'}{loc})")
        for e in v.evidence:
            lines.append(f"    - {e}")
    return "\n".join(lines)


def _cmd_run(args) -> int:
    cfg = load_config(_resolve_config_path(args.config))
    mode = detect_mode()
    p = run_pass(cfg, mode)

    store = Store(cfg.settings.db_path)
    store.init()
    store.write_pass(p, ts=time.time())
    store.prune(before_ts=time.time() - cfg.settings.retention_days * 86400)

    if args.json:
        print(json.dumps(_pass_to_dict(p)))
    elif not args.quiet:
        print(_render_human(p))

    return 1 if _breaches_threshold(p, cfg) else 0


def _cmd_report(args) -> int:
    cfg = load_config(_resolve_config_path(args.config))
    store = Store(cfg.settings.db_path)
    store.init()
    now = time.time()
    since = now - _parse_since(args.since)
    split = now - _parse_since(args.since) / 2
    rep = build_report(store, cfg.targets, since_ts=since, split_ts=split)
    print(json.dumps(rep, indent=2))
    return 0


def _parse_since(s: str) -> float:
    unit = s[-1]
    n = float(s[:-1])
    return n * {"h": 3600, "d": 86400, "m": 60}[unit]


def _cmd_schedule(args) -> int:
    if args.action == "install":
        cmd = f"{os.path.abspath(sys.argv[0])} run --quiet"
        schedule_install(interval_to_cron(args.interval), cmd)
        print(f"installed: every {args.interval}")
    else:
        schedule_uninstall()
        print("removed netdiag schedule")
    return 0


def _cmd_config(args) -> int:
    path = os.path.expanduser(args.path)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w") as f:
        f.write(default_config_yaml())
    print(f"wrote {path}")
    return 0


def _cmd_capabilities(args) -> int:
    mode = detect_mode()
    print(f"probe mode: {mode.value}")
    print("privileged: real ICMP ping/traceroute" if mode.value == "privileged"
          else "fallback: TCP-based latency probes (no raw ICMP)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="netdiag", description="OSI-layer network diagnostics")
    sub = p.add_subparsers(dest="cmd", required=True)

    run = sub.add_parser("run", help="run one diagnostic pass")
    run.add_argument("--config")
    run.add_argument("--json", action="store_true")
    run.add_argument("--quiet", action="store_true")
    run.set_defaults(func=_cmd_run)

    rep = sub.add_parser("report", help="summarize history and regressions")
    rep.add_argument("--config")
    rep.add_argument("--since", default="24h")
    rep.set_defaults(func=_cmd_report)

    sch = sub.add_parser("schedule", help="install/remove cron schedule")
    sch.add_argument("action", choices=["install", "remove"])
    sch.add_argument("--interval", default="5m")
    sch.set_defaults(func=_cmd_schedule)

    cfg = sub.add_parser("config", help="config helpers")
    cfgsub = cfg.add_subparsers(dest="config_cmd", required=True)
    init = cfgsub.add_parser("init")
    init.add_argument("--path", default="./netdiag.yaml")
    init.set_defaults(func=_cmd_config)

    cap = sub.add_parser("capabilities", help="show detected probe mode")
    cap.set_defaults(func=_cmd_capabilities)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ConfigError as e:
        print(f"config error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_cli.py -v`
Expected: PASS (4 tests)

- [ ] **Step 5: Run full suite + lint**

Run: `pytest -v && ruff check src tests`
Expected: all tests pass; ruff clean (fix any lint findings).

- [ ] **Step 6: Smoke-test the real CLI**

Run: `netdiag config init --path /tmp/nd.yaml && netdiag capabilities`
Expected: writes config; prints a probe mode line.

- [ ] **Step 7: Commit**

```bash
git add src/netdiag/cli.py tests/test_cli.py
git commit -m "feat: add CLI with run/report/schedule/config/capabilities"
```

---

# Phase 5 — Packaging & Docs

## Task 18: Makefile

**Files:**
- Create: `Makefile`

- [ ] **Step 1: Create `Makefile`**

```makefile
ENGINE ?= docker
IMAGE  ?= netdiag:latest
PLATFORMS ?= linux/amd64,linux/arm64

.PHONY: venv install lint fmt test build docker-build docker-build-binary clean

venv:
	python3 -m venv .venv

install:
	. .venv/bin/activate && pip install -e . pytest ruff pyinstaller

lint:
	. .venv/bin/activate && ruff check src tests

fmt:
	. .venv/bin/activate && ruff check --fix src tests

test:
	. .venv/bin/activate && pytest

build:
	. .venv/bin/activate && pyinstaller --onefile --name netdiag \
		--paths src src/netdiag/cli.py
	@echo "binary at dist/netdiag"

docker-build:
	$(ENGINE) buildx build --platform $(PLATFORMS) -t $(IMAGE) .

docker-build-binary:
	$(ENGINE) build --build-arg TARGETARCH=$$(uname -m) -t $(IMAGE)-local .
	$(ENGINE) create --name netdiag-extract $(IMAGE)-local
	$(ENGINE) cp netdiag-extract:/usr/local/bin/netdiag ./dist/netdiag
	$(ENGINE) rm netdiag-extract

clean:
	rm -rf build dist *.spec .pytest_cache .ruff_cache
```

- [ ] **Step 2: Verify lint/test targets work**

Run: `make lint && make test` (inside the venv created in Task 1)
Expected: ruff clean; full suite passes.

- [ ] **Step 3: Verify the binary builds**

Run: `. .venv/bin/activate && pip install pyinstaller && make build && ./dist/netdiag capabilities`
Expected: `dist/netdiag` exists and prints a probe mode line.

- [ ] **Step 4: Commit**

```bash
git add Makefile
git commit -m "build: add Makefile (venv/lint/test/build/docker)"
```

---

## Task 19: Dockerfile (multi-arch)

**Files:**
- Create: `Dockerfile`, `.dockerignore`

- [ ] **Step 1: Create `.dockerignore`**

```
.venv
dist
build
.git
__pycache__
*.db
.pytest_cache
.ruff_cache
```

- [ ] **Step 2: Create `Dockerfile`**

```dockerfile
# Builder: compile a self-contained binary with PyInstaller for the target arch
FROM python:3.12-slim AS builder
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends binutils \
    && rm -rf /var/lib/apt/lists/*
COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-cache-dir . pyinstaller \
    && pyinstaller --onefile --name netdiag --paths src src/netdiag/cli.py

# Runtime: slim image carrying just the binary
FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/dist/netdiag /usr/local/bin/netdiag
ENTRYPOINT ["/usr/local/bin/netdiag"]
CMD ["capabilities"]
```

- [ ] **Step 3: Build for the host arch and smoke-test**

Run: `make docker-build-binary ENGINE=docker` (or `ENGINE=podman`)
Expected: image builds; `./dist/netdiag capabilities` works after extraction.

- [ ] **Step 4: Verify multi-arch build invocation**

Run: `docker buildx build --platform linux/amd64,linux/arm64 -t netdiag:multi .`
(Requires a buildx builder; on Podman use `podman build --platform linux/amd64,linux/arm64 --manifest netdiag:multi .`)
Expected: both arches build without error.

- [ ] **Step 5: Commit**

```bash
git add Dockerfile .dockerignore
git commit -m "build: add multi-arch Dockerfile (builder + slim runtime)"
```

---

## Task 20: README

**Files:**
- Create: `README.md`

- [ ] **Step 1: Write `README.md`**

Include these sections (write real content, not placeholders):

1. **What it is** — one-paragraph summary: CLI + cron network diagnostic that attributes latency/errors to an OSI layer and network location.
2. **The OSI model it uses** — reproduce the layer→check table from the spec (L1–L7) and the timing-waterfall diagram.
3. **Install** —
   - Binary: download/extract `dist/netdiag` (built via `make build`).
   - Container: `docker run --rm netdiag:latest run --config ...` (note `--cap-add NET_RAW` enables privileged ICMP mode; without it the tool auto-falls back to TCP probes).
   - From source: `make venv install`.
4. **Usage** — `netdiag config init`, `netdiag run [--json]`, `netdiag report --since 24h`, `netdiag schedule install --interval 5m`, `netdiag schedule remove`, `netdiag capabilities`.
5. **Config reference** — annotate every key in `netdiag.example.yaml`.
6. **Cron setup** — what `schedule install` writes (managed crontab block), how to inspect with `crontab -l`, and that each run appends to the SQLite DB.
7. **Interpreting verdicts** — explain `bottleneck_layer`, `bottleneck_phase`, `location` (`local`/`isp`/`remote`), and walk through 2 example verdicts (last-mile latency; server-side TTFB).
8. **Privileged vs fallback mode** — what each measures and how to tell which ran (`mode` field / `netdiag capabilities`).
9. **Development** — `make test`, `make lint`, `make build`, `make docker-build`.

- [ ] **Step 2: Verify examples run**

Run each command shown in the Usage section against `/tmp/nd.yaml` and confirm it behaves as documented. Fix any drift.

- [ ] **Step 3: Commit**

```bash
git add README.md
git commit -m "docs: add README with OSI model, usage, and verdict interpretation"
```

---

## Task 21: Final verification

- [ ] **Step 1: Full suite + lint + build**

Run: `make test && make lint && make build`
Expected: all tests pass, ruff clean, `dist/netdiag` produced.

- [ ] **Step 2: End-to-end CLI exercise**

Run:
```bash
./dist/netdiag config init --path /tmp/nd.yaml
./dist/netdiag run --config /tmp/nd.yaml
./dist/netdiag run --config /tmp/nd.yaml --json | head
./dist/netdiag report --config /tmp/nd.yaml --since 24h
./dist/netdiag capabilities
```
Expected: a real diagnostic pass prints a verdict; JSON parses; report returns a JSON summary (possibly sparse with little history); capabilities prints the mode.

- [ ] **Step 3: Integration tests (optional, network-dependent)**

Run: `pytest -m integration -v`
Expected: loopback ICMP/TCP integration tests pass on the host.

- [ ] **Step 4: Commit any fixes**

```bash
git add -A
git commit -m "chore: final verification fixes"
```

---

## Spec Coverage Check

| Spec section | Task(s) |
|---|---|
| OSI layer model (L1–L7) | 5–11 (probes), 13 (attribution), 20 (README table) |
| Per-URL timing waterfall | 8 (http), 13 (dominant phase) |
| Multi-resolver DNS comparison | 5, 13 |
| Graceful degradation (privileged/fallback) | 4, 9, 17 |
| Before/after leaving LAN (location) | 9 (traceroute), 13 (location rules) |
| SQLite storage + retention | 14, 17 (prune) |
| Built-in report + regression detection | 15, 17 |
| Managed crontab scheduling | 16, 17 |
| CLI surface (run/report/schedule/config/capabilities) | 17 |
| Config (YAML, discovery, thresholds) | 3, 17 |
| Error handling (probe isolation, exit codes) | each probe; 17 (exit codes) |
| Self-contained binary (PyInstaller) | 18 |
| Multi-arch Docker/Podman (arm64+amd64) | 18 (ENGINE), 19 |
| Makefile control surface | 18 |
| README | 20 |

All spec sections map to at least one task. No placeholders remain; type/signature names
(`ProbeResult`, `Verdict`, `Pass`, `Probes`, `diagnose`, `Store`, `run_pass`) are consistent
across tasks.
