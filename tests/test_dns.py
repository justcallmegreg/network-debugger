from netdiag.model import Layer, Status
from netdiag.probes import dns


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


def test_probe_malformed_udp_reply_captured(monkeypatch):
    # A resolver returning a truncated (<12 byte) reply must not crash probe();
    # the malformed reply should be converted to an OSError and recorded per-resolver.
    class FakeSock:
        def settimeout(self, t):
            pass

        def sendto(self, pkt, addr):
            pass

        def recvfrom(self, n):
            return b"\x00\x00\x00", ("1.1.1.1", 53)

        def close(self):
            pass

    monkeypatch.setattr(dns.socket, "socket", lambda *a, **k: FakeSock())
    r = dns.probe("example.com", ["1.1.1.1"], timeout_ms=500)
    assert "error" in r.metrics["resolvers"]["1.1.1.1"]


def test_probe_error_when_system_fails(monkeypatch):
    def boom(host, timeout):
        raise OSError("NXDOMAIN")

    monkeypatch.setattr(dns, "_resolve_system", boom)
    monkeypatch.setattr(dns, "_resolve_udp", lambda *a: (5.0, 0, 3))
    r = dns.probe("nope.invalid", ["system"], timeout_ms=1000)
    assert r.status is Status.ERROR
    assert "NXDOMAIN" in r.error
