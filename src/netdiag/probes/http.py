from __future__ import annotations

import http.client
import socket
import ssl
import time
from urllib.parse import urlparse

from ..model import Layer, Mode, ProbeResult, Status

_PHASES = ("dns_ms", "connect_ms", "tls_ms", "ttfb_ms", "transfer_ms")
_MAX_REDIRECTS = 5


def _dominant_phase(phases: dict) -> str:
    present = {k: phases[k] for k in _PHASES if k in phases and phases[k] is not None}
    return max(present, key=present.get) if present else ""


def _fetch_once(url: str, timeout: float) -> dict:
    parsed = urlparse(url)
    https = parsed.scheme == "https"
    port = parsed.port or (443 if https else 80)
    host = parsed.hostname
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    t_start = time.perf_counter()
    ip = socket.getaddrinfo(host, port, family=socket.AF_INET)[0][4][0]
    t_dns = time.perf_counter()

    raw = socket.create_connection((ip, port), timeout=timeout)
    t_conn = time.perf_counter()

    sock = raw
    t_tls = t_conn
    if https:
        ctx = ssl.create_default_context()
        sock = ctx.wrap_socket(raw, server_hostname=host)
        t_tls = time.perf_counter()

    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    conn.sock = sock
    conn.request("GET", path, headers={"Host": host, "Connection": "close"})
    resp = conn.getresponse()
    t_first = time.perf_counter()
    body = resp.read()
    t_end = time.perf_counter()
    conn.close()

    return {
        "status": resp.status,
        "location": resp.getheader("Location"),
        "dns_ms": (t_dns - t_start) * 1000,
        "connect_ms": (t_conn - t_dns) * 1000,
        "tls_ms": (t_tls - t_conn) * 1000 if https else 0.0,
        "ttfb_ms": (t_first - t_tls) * 1000,
        "transfer_ms": (t_end - t_first) * 1000,
        "total_ms": (t_end - t_start) * 1000,
        "bytes": len(body),
    }


def _fetch(url: str, timeout: float) -> dict:
    redirects = 0
    current = url
    while True:
        r = _fetch_once(current, timeout)
        redirect_status = r["status"] in (301, 302, 303, 307, 308)
        if redirect_status and r.get("location") and redirects < _MAX_REDIRECTS:
            redirects += 1
            current = r["location"]
            continue
        r["redirects"] = redirects
        return r


def probe(url: str, timeout_ms: int) -> ProbeResult:
    timeout = timeout_ms / 1000.0
    try:
        m = _fetch(url, timeout)
    except (OSError, ssl.SSLError, http.client.HTTPException) as e:
        return ProbeResult(Layer.L7, "http", Status.ERROR, {}, Mode.NA, str(e), url)

    m["dominant_phase"] = _dominant_phase(m)
    status = Status.OK if 200 <= m["status"] < 400 else Status.ERROR
    err = None if status is Status.OK else f"HTTP {m['status']}"
    return ProbeResult(Layer.L7, "http", status, m, Mode.NA, err, url)
