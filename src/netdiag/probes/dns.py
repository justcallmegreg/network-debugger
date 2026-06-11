from __future__ import annotations

import secrets
import socket
import struct
import time

from ..model import Layer, Mode, ProbeResult, Status

OUTLIER_FACTOR = 3.0  # system is an outlier if >3x the fastest public resolver


def _build_query(qname: str, qid: int) -> bytes:
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    body = b""
    for label in qname.rstrip(".").split("."):
        body += bytes([len(label)]) + label.encode("ascii")
    body += b"\x00" + struct.pack(">HH", 1, 1)  # QTYPE=A, QCLASS=IN
    return header + body


def _resolve_system(host: str, timeout: float) -> tuple[float, str]:
    t0 = time.perf_counter()
    infos = socket.getaddrinfo(host, None, family=socket.AF_INET)
    elapsed = (time.perf_counter() - t0) * 1000
    addr = infos[0][4][0]
    return elapsed, addr


def _resolve_udp(resolver: str, host: str, timeout: float) -> tuple[float, int, int]:
    qid = secrets.randbelow(65536)
    pkt = _build_query(host, qid)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        t0 = time.perf_counter()
        s.sendto(pkt, (resolver, 53))
        data, _ = s.recvfrom(512)
        elapsed = (time.perf_counter() - t0) * 1000
    finally:
        s.close()
    if len(data) < 12:
        raise OSError("short DNS response")
    try:
        ancount = struct.unpack(">H", data[6:8])[0]
    except struct.error as e:
        raise OSError(f"malformed DNS response: {e}") from e
    rcode = data[3] & 0x0F
    return elapsed, ancount, rcode


def probe(host: str, resolvers: list[str], timeout_ms: int) -> ProbeResult:
    timeout = timeout_ms / 1000.0
    metrics: dict = {"resolvers": {}}
    system_ms = None
    error = None

    for r in resolvers:
        if r == "system":
            try:
                system_ms, addr = _resolve_system(host, timeout)
                metrics["system_ms"] = system_ms
                metrics["address"] = addr
            except OSError as e:
                error = str(e)
        else:
            try:
                ms, ancount, rcode = _resolve_udp(r, host, timeout)
                metrics["resolvers"][r] = {"ms": ms, "answers": ancount, "rcode": rcode}
            except OSError as e:
                metrics["resolvers"][r] = {"error": str(e)}

    if error is not None:
        return ProbeResult(Layer.L7, "dns", Status.ERROR, metrics, Mode.NA, error, host)

    public_ms = [
        v["ms"] for v in metrics["resolvers"].values() if isinstance(v, dict) and "ms" in v
    ]
    outlier = False
    if system_ms is not None and public_ms:
        outlier = system_ms > OUTLIER_FACTOR * min(public_ms)
    metrics["system_is_outlier"] = outlier

    status = Status.WARN if outlier else Status.OK
    return ProbeResult(Layer.L7, "dns", status, metrics, Mode.NA, None, host)
