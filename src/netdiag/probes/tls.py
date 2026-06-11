from __future__ import annotations

import datetime
import socket
import ssl
import time

from ..model import Layer, Mode, ProbeResult, Status

_CERT_TIME_FMT = "%b %d %H:%M:%S %Y %Z"


def _days_until(not_after: str, now: datetime.datetime | None = None) -> int:
    expiry = datetime.datetime.strptime(not_after, _CERT_TIME_FMT).replace(
        tzinfo=datetime.UTC
    )
    now = now or datetime.datetime.now(datetime.UTC)
    return (expiry - now).days


def _handshake(host: str, ip: str, port: int, timeout: float) -> dict:
    ctx = ssl.create_default_context()
    raw = socket.create_connection((ip, port), timeout=timeout)
    try:
        t0 = time.perf_counter()
        with ctx.wrap_socket(raw, server_hostname=host) as ss:
            elapsed = (time.perf_counter() - t0) * 1000
            cert = ss.getpeercert()
            return {
                "handshake_ms": elapsed,
                "version": ss.version(),
                "cipher": ss.cipher()[0] if ss.cipher() else None,
                "not_after": cert.get("notAfter") if cert else None,
            }
    finally:
        raw.close()


def probe(host: str, ip: str, port: int, timeout_ms: int, cert_min_days: int) -> ProbeResult:
    timeout = timeout_ms / 1000.0
    try:
        info = _handshake(host, ip, port, timeout)
    except (OSError, ssl.SSLError) as e:
        return ProbeResult(Layer.L6, "tls", Status.ERROR, {}, Mode.NA, str(e), host)

    metrics = dict(info)
    status = Status.OK
    if info.get("not_after"):
        days = _days_until(info["not_after"])
        metrics["cert_days_left"] = days
        if days < cert_min_days:
            status = Status.WARN
    return ProbeResult(Layer.L6, "tls", status, metrics, Mode.NA, None, host)
