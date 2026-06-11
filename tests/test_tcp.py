import socket

from netdiag.model import Layer, Status
from netdiag.probes import tcp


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
