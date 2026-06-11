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
