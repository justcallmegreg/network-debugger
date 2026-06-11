from netdiag.model import Layer, Status
from netdiag.probes import gateway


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
