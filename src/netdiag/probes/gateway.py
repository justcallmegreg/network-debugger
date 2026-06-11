from __future__ import annotations

import socket
import struct
import sys

from ..model import Layer, Mode, ProbeResult, Status


def _parse_linux_route(text: str) -> tuple[str | None, str | None]:
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) >= 3 and fields[1] == "00000000":
            nic = fields[0]
            gw_hex = fields[2]
            gw = socket.inet_ntoa(struct.pack("<L", int(gw_hex, 16)))
            return nic, gw
    return None, None


def _discover() -> tuple[str | None, str | None]:
    if sys.platform.startswith("linux"):
        try:
            with open("/proc/net/route") as f:
                return _parse_linux_route(f.read())
        except OSError:
            return None, None
    # macOS / other: use psutil's default gateway if available
    try:
        import psutil

        gws = psutil.net_if_addrs()  # presence check only
        # psutil has no portable default-gateway API; best-effort via socket trick:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
        # find nic owning local_ip
        for nic, addrs in gws.items():
            for a in addrs:
                if a.family == socket.AF_INET and a.address == local_ip:
                    # gateway not directly derivable; return nic, unknown gw
                    return nic, None
    except (OSError, ImportError):
        pass
    return None, None


def probe() -> ProbeResult:
    nic, gw = _discover()
    if nic is None and gw is None:
        return ProbeResult(Layer.L2, "gateway", Status.ERROR, {}, Mode.NA,
                           "no default route found")
    metrics = {"nic": nic, "gateway": gw}
    return ProbeResult(Layer.L2, "gateway", Status.OK, metrics, Mode.NA, None)
