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
