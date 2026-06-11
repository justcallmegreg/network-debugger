from __future__ import annotations

import psutil

from ..model import Layer, Mode, ProbeResult, Status

ERROR_DROP_WARN = 1  # any non-zero error/drop delta is worth a WARN


def _stats(nic: str) -> dict:
    s = psutil.net_if_stats()[nic]
    return {"isup": s.isup, "speed": s.speed, "mtu": s.mtu}


def _counters(nic: str) -> dict:
    c = psutil.net_io_counters(pernic=True)[nic]
    return {"errin": c.errin, "errout": c.errout, "dropin": c.dropin, "dropout": c.dropout}


def probe(nic: str) -> ProbeResult:
    try:
        st = _stats(nic)
        ct = _counters(nic)
    except KeyError as e:
        return ProbeResult(Layer.L1, "interface", Status.ERROR, {"nic": nic}, Mode.NA,
                           f"interface not found: {e}")

    metrics = {"nic": nic, **st, **ct}
    if not st["isup"]:
        return ProbeResult(Layer.L1, "interface", Status.ERROR, metrics, Mode.NA,
                           "interface is down")
    total_errs = ct["errin"] + ct["errout"] + ct["dropin"] + ct["dropout"]
    status = Status.WARN if total_errs >= ERROR_DROP_WARN else Status.OK
    return ProbeResult(Layer.L1, "interface", status, metrics, Mode.NA, None)
