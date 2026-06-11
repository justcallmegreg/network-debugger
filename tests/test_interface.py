from netdiag.model import Layer, Status
from netdiag.probes import interface


def test_down_interface_is_error(monkeypatch):
    monkeypatch.setattr(interface, "_stats", lambda nic: {"isup": False, "speed": 0, "mtu": 1500})
    monkeypatch.setattr(
        interface,
        "_counters",
        lambda nic: {"errin": 0, "errout": 0, "dropin": 0, "dropout": 0},
    )
    r = interface.probe("eth0")
    assert r.layer is Layer.L1 and r.status is Status.ERROR


def test_errors_warn(monkeypatch):
    monkeypatch.setattr(interface, "_stats", lambda nic: {"isup": True, "speed": 1000, "mtu": 1500})
    monkeypatch.setattr(
        interface,
        "_counters",
        lambda nic: {"errin": 50, "errout": 0, "dropin": 0, "dropout": 0},
    )
    r = interface.probe("eth0")
    assert r.status is Status.WARN
    assert r.metrics["errin"] == 50


def test_healthy_ok(monkeypatch):
    monkeypatch.setattr(interface, "_stats", lambda nic: {"isup": True, "speed": 1000, "mtu": 1500})
    monkeypatch.setattr(
        interface,
        "_counters",
        lambda nic: {"errin": 0, "errout": 0, "dropin": 0, "dropout": 0},
    )
    r = interface.probe("eth0")
    assert r.status is Status.OK
