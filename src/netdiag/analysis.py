from __future__ import annotations

from .model import Layer, ProbeResult, Status, Verdict

GATEWAY_RTT_SLOW_MS = 50.0   # gateway RTT above this = local-network problem
LAST_MILE_JUMP_MS = 50.0     # first public hop exceeding gateway by this = ISP/last mile


def _find(results: list[ProbeResult], name: str) -> ProbeResult | None:
    for r in results:
        if r.name == name:
            return r
    return None


def _is_private(ip: str | None) -> bool:
    if not ip:
        return False
    return (
        ip.startswith("10.")
        or ip.startswith("192.168.")
        or any(ip.startswith(f"172.{n}.") for n in range(16, 32))
    )


def diagnose(host_results: list[ProbeResult], target_results: list[ProbeResult]) -> Verdict:
    # Rule 1: L1 interface down/errored
    iface = _find(host_results, "interface")
    if iface and iface.status is Status.ERROR:
        return Verdict(Layer.L1, None, "local", "Local interface down or failing",
                       [iface.error or "interface error"])

    # Rule 2: L2 gateway unreachable
    gw = _find(host_results, "gateway")
    if gw and gw.status is Status.ERROR:
        return Verdict(Layer.L2, None, "local", "Cannot reach default gateway",
                       [gw.error or "no gateway"])

    # Rule 3/4: L3 location — gateway RTT vs first public hop
    gw_ping = _find(host_results, "ping_gateway")
    if gw_ping and gw_ping.status is Status.OK:
        gw_rtt = gw_ping.metrics.get("rtt_ms")
        gw_ip = gw.metrics.get("gateway") if gw else None
        tr = _find(target_results, "traceroute")
        first_public = None
        if tr:
            for hop in tr.metrics.get("hops", []):
                ip = hop.get("ip")
                if hop.get("rtt_ms") is None or ip == gw_ip:
                    continue
                # First hop beyond the local gateway marks the network boundary
                # (last mile / ISP); _is_private only annotates whether that hop
                # is still inside RFC1918 space.
                first_public = hop
                break
        if gw_rtt is not None and gw_rtt > GATEWAY_RTT_SLOW_MS:
            return Verdict(Layer.L3, None, "local",
                           "Local network latency is high (gateway RTT elevated)",
                           [f"gateway_rtt={gw_rtt:.0f}ms"])
        if (gw_rtt is not None and first_public
                and first_public["rtt_ms"] - gw_rtt > LAST_MILE_JUMP_MS):
            scope = "private" if _is_private(first_public.get("ip")) else "public"
            return Verdict(Layer.L3, None, "isp",
                           "Latency appears after leaving the local network (last mile/ISP)",
                           [f"gateway_rtt={gw_rtt:.0f}ms",
                            f"first_hop_beyond_gateway={first_public['ip']} "
                            f"({scope}) rtt={first_public['rtt_ms']:.0f}ms"])

    # Rule 5: DNS resolver outlier
    dns = _find(target_results, "dns")
    if dns and dns.metrics.get("system_is_outlier"):
        return Verdict(Layer.L7, "dns", "local",
                       "System DNS resolver is the bottleneck (slow vs public resolvers)",
                       [f"system_ms={dns.metrics.get('system_ms'):.0f}"])
    if dns and dns.status is Status.ERROR:
        return Verdict(Layer.L7, "dns", None, "DNS resolution failed",
                       [dns.error or "resolve error"])

    # Rule 6: TCP error
    tcp = _find(target_results, "tcp")
    if tcp and tcp.status is Status.ERROR:
        return Verdict(Layer.L4, None, "remote",
                       f"TCP connection failed ({tcp.metrics.get('failure')})",
                       [tcp.error or "tcp error"])

    # Rule 7: TLS error or warn
    tls = _find(target_results, "tls")
    if tls and tls.status in (Status.ERROR, Status.WARN):
        loc = "remote"
        if tls.status is Status.ERROR:
            return Verdict(Layer.L6, "tls", loc, "TLS handshake failed",
                           [tls.error or "tls error"])
        return Verdict(Layer.L6, "tls", loc, "TLS certificate near expiry",
                       [f"cert_days_left={tls.metrics.get('cert_days_left')}"])

    # Rule 8/9: HTTP waterfall dominant phase
    http = _find(target_results, "http")
    if http and http.status is Status.ERROR:
        return Verdict(Layer.L7, "http", "remote", "HTTP request failed",
                       [http.error or "http error"])
    if http and http.metrics.get("dominant_phase"):
        phase = http.metrics["dominant_phase"]
        loc = "remote" if phase in ("ttfb_ms", "transfer_ms") else "local"
        summary = (
            "Server response time dominates (TTFB) — bottleneck is remote, not your network"
            if phase == "ttfb_ms"
            else f"Largest time share is {phase}"
        )
        ev = [f"{k}={http.metrics[k]:.0f}ms" for k in
              ("dns_ms", "connect_ms", "tls_ms", "ttfb_ms", "transfer_ms")
              if http.metrics.get(k) is not None]
        return Verdict(Layer.L7, phase, loc, summary, ev)

    return Verdict(None, None, None, "All checks OK; no bottleneck detected", [])
