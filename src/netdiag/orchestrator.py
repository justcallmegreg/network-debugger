from __future__ import annotations

import socket
import time
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlparse

from .analysis import diagnose
from .config import Config
from .model import Mode, Pass, ProbeResult, Status, TargetDiagnosis
from .probes import dns as dns_probe
from .probes import gateway as gateway_probe
from .probes import http as http_probe
from .probes import icmp as icmp_probe
from .probes import interface as interface_probe
from .probes import tcp as tcp_probe
from .probes import tls as tls_probe


@dataclass
class Probes:
    interface: Callable
    gateway: Callable
    ping: Callable
    traceroute: Callable
    dns: Callable
    tcp: Callable
    tls: Callable
    http: Callable


def default_probes() -> Probes:
    return Probes(
        interface=interface_probe.probe,
        gateway=gateway_probe.probe,
        ping=icmp_probe.ping,
        traceroute=icmp_probe.traceroute,
        dns=dns_probe.probe,
        tcp=tcp_probe.probe,
        tls=tls_probe.probe,
        http=http_probe.probe,
    )


def _port_for(parsed) -> int:
    if parsed.port:
        return parsed.port
    return 443 if parsed.scheme == "https" else 80


def run_pass(config: Config, mode: Mode, probes: Probes | None = None) -> Pass:
    probes = probes or default_probes()
    s = config.settings
    t0 = time.perf_counter()
    host_results: list[ProbeResult] = []

    gw = probes.gateway()
    host_results.append(gw)
    nic = gw.metrics.get("nic")
    if nic:
        host_results.append(probes.interface(nic))
    gw_ip = gw.metrics.get("gateway")
    if gw_ip:
        host_results.append(
            probes.ping(gw_ip, mode=mode, timeout_ms=s.timeout_ms, name="ping_gateway")
        )

    targets: list[TargetDiagnosis] = []
    for url in config.targets:
        results: list[ProbeResult] = []
        parsed = urlparse(url)
        host = parsed.hostname
        port = _port_for(parsed)

        dns_r = probes.dns(host, s.dns_resolvers, s.timeout_ms)
        dns_r.target = url
        results.append(dns_r)
        if dns_r.status is Status.ERROR:
            targets.append(TargetDiagnosis(url, results, diagnose(host_results, results)))
            continue

        ip = dns_r.metrics.get("address") or _safe_resolve(host)

        tr = probes.traceroute(ip, mode=mode, timeout_ms=s.timeout_ms,
                               max_hops=s.traceroute_max_hops)
        tr.target = url
        results.append(tr)

        ping_dest = probes.ping(ip, mode=mode, timeout_ms=s.timeout_ms, name="ping_dest")
        ping_dest.target = url
        results.append(ping_dest)

        tcp_r = probes.tcp(ip, port, s.timeout_ms)
        tcp_r.target = url
        results.append(tcp_r)
        if tcp_r.status is Status.ERROR:
            targets.append(TargetDiagnosis(url, results, diagnose(host_results, results)))
            continue

        if parsed.scheme == "https":
            tls_r = probes.tls(host, ip, port, s.timeout_ms, config.thresholds.tls_cert_min_days)
            tls_r.target = url
            results.append(tls_r)
            if tls_r.status is Status.ERROR:
                targets.append(TargetDiagnosis(url, results, diagnose(host_results, results)))
                continue

        http_r = probes.http(url, s.timeout_ms)
        http_r.target = url
        results.append(http_r)

        targets.append(TargetDiagnosis(url, results, diagnose(host_results, results)))

    duration = (time.perf_counter() - t0) * 1000
    return Pass(hostname=socket.gethostname(), mode=mode, duration_ms=duration,
                host_results=host_results, targets=targets)


def _safe_resolve(host: str) -> str:
    try:
        return socket.getaddrinfo(host, None, family=socket.AF_INET)[0][4][0]
    except OSError:
        return host
