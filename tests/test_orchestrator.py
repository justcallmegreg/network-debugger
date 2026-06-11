from netdiag.config import Config, Settings, Thresholds
from netdiag.model import Layer, Mode, ProbeResult, Status
from netdiag.orchestrator import Probes, run_pass


def _ok(layer, name, **m):
    return ProbeResult(layer, name, Status.OK, m, Mode.NA, None)


def make_probes():
    return Probes(
        interface=lambda nic: _ok(Layer.L1, "interface"),
        gateway=lambda: ProbeResult(Layer.L2, "gateway", Status.OK,
                                    {"nic": "eth0", "gateway": "192.168.1.1"}, Mode.NA, None),
        ping=lambda ip, mode, timeout_ms, **k: _ok(
            Layer.L3, k.get("name", "ping"), rtt_ms=5, ip=ip),
        traceroute=lambda ip, mode, timeout_ms, **k: _ok(Layer.L3, "traceroute", hops=[]),
        dns=lambda host, resolvers, timeout_ms: ProbeResult(
            Layer.L7, "dns", Status.OK, {"address": "1.2.3.4", "system_ms": 5},
            Mode.NA, None, host),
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
