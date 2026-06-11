from __future__ import annotations

import os
import socket
import struct
import time

from ..model import Layer, Mode, ProbeResult, Status

ICMP_ECHO_REQUEST = 8
ICMP_ECHO_REPLY = 0
ICMP_TIME_EXCEEDED = 11


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total) & 0xFFFF


def _build_echo(ident: int, seq: int, payload: bytes = b"netdiag-probe") -> bytes:
    header = struct.pack(">BBHHH", ICMP_ECHO_REQUEST, 0, 0, ident, seq)
    chk = _checksum(header + payload)
    header = struct.pack(">BBHHH", ICMP_ECHO_REQUEST, 0, chk, ident, seq)
    return header + payload


def _parse_echo_ids(pkt: bytes) -> tuple[int, int]:
    _, _, _, ident, seq = struct.unpack(">BBHHH", pkt[:8])
    return ident, seq


def _icmp_rtt(ip: str, timeout: float) -> float:
    ident = os.getpid() & 0xFFFF
    pkt = _build_echo(ident, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    s.settimeout(timeout)
    try:
        t0 = time.perf_counter()
        s.sendto(pkt, (ip, 0))
        s.recvfrom(1024)
        return (time.perf_counter() - t0) * 1000
    finally:
        s.close()


def _tcp_rtt(ip: str, port: int, timeout: float) -> float:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        t0 = time.perf_counter()
        s.connect((ip, port))
        return (time.perf_counter() - t0) * 1000
    finally:
        s.close()


def ping(ip: str, mode: Mode, timeout_ms: int, port: int = 443,
         name: str = "ping") -> ProbeResult:
    timeout = timeout_ms / 1000.0
    try:
        if mode is Mode.PRIVILEGED:
            rtt = _icmp_rtt(ip, timeout)
        else:
            rtt = _tcp_rtt(ip, port, timeout)
        return ProbeResult(
            Layer.L3, name, Status.OK, {"rtt_ms": rtt, "ip": ip}, mode, None
        )
    except (TimeoutError, OSError) as e:
        return ProbeResult(Layer.L3, name, Status.ERROR, {"ip": ip}, mode, str(e))


def traceroute(ip: str, mode: Mode, timeout_ms: int, max_hops: int = 30) -> ProbeResult:
    """Privileged: per-hop ICMP. Fallback: destination RTT only (no hop visibility)."""
    timeout = timeout_ms / 1000.0
    if mode is Mode.FALLBACK:
        r = ping(ip, mode, timeout_ms, name="traceroute")
        r.metrics["hops"] = []  # not available without raw sockets
        return r

    ident = os.getpid() & 0xFFFF
    hops: list[dict] = []
    try:
        recv = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        try:
            recv.settimeout(timeout)
            send = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        except OSError:
            recv.close()
            raise
        try:
            for ttl in range(1, max_hops + 1):
                send.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
                pkt = _build_echo(ident, ttl)
                t0 = time.perf_counter()
                send.sendto(pkt, (ip, 0))
                try:
                    data, addr = recv.recvfrom(1024)
                    rtt = (time.perf_counter() - t0) * 1000
                    hops.append({"ttl": ttl, "ip": addr[0], "rtt_ms": rtt})
                    if addr[0] == ip:
                        break
                except TimeoutError:
                    hops.append({"ttl": ttl, "ip": None, "rtt_ms": None})
        finally:
            recv.close()
            send.close()
    except OSError as e:
        return ProbeResult(
            Layer.L3, "traceroute", Status.ERROR, {"hops": []}, mode, str(e)
        )
    return ProbeResult(
        Layer.L3, "traceroute", Status.OK, {"hops": hops}, mode, None
    )
