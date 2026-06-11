from netdiag.model import Layer, Status
from netdiag.probes import http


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
