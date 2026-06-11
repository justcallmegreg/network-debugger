import pytest

from netdiag.capabilities import detect_mode
from netdiag.model import Layer, Mode, Status
from netdiag.probes import icmp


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


@pytest.mark.integration
def test_ping_loopback_real():
    r = icmp.ping("127.0.0.1", mode=detect_mode(), timeout_ms=2000, port=22)
    assert r.layer.value == "L3"
