import datetime

from netdiag.model import Layer, Status
from netdiag.probes import tls


def test_days_until_parses_cert_notafter():
    # ssl gives times like 'Jun  1 12:00:00 2027 GMT'
    days = tls._days_until("Jun  1 12:00:00 2099 GMT",
                           now=datetime.datetime(2098, 6, 1, tzinfo=datetime.UTC))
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
