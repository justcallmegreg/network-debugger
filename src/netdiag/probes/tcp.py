from __future__ import annotations

import socket
import time

from ..model import Layer, Mode, ProbeResult, Status


def probe(ip: str, port: int, timeout_ms: int) -> ProbeResult:
    timeout = timeout_ms / 1000.0
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        s.connect((ip, port))
        elapsed = (time.perf_counter() - t0) * 1000
        return ProbeResult(
            Layer.L4, "tcp", Status.OK, {"connect_ms": elapsed}, Mode.NA, None
        )
    except ConnectionRefusedError:
        return ProbeResult(
            Layer.L4, "tcp", Status.ERROR, {"failure": "refused"}, Mode.NA,
            "connection refused",
        )
    except TimeoutError:
        return ProbeResult(
            Layer.L4, "tcp", Status.ERROR, {"failure": "timeout"}, Mode.NA,
            "connect timed out",
        )
    except OSError as e:
        return ProbeResult(
            Layer.L4, "tcp", Status.ERROR, {"failure": "oserror"}, Mode.NA, str(e)
        )
    finally:
        s.close()
