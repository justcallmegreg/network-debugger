from __future__ import annotations

from .store import Store

_TRACKED_METRICS = ("system_ms", "connect_ms", "handshake_ms", "ttfb_ms", "rtt_ms")


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    if len(s) == 1:
        return s[0]
    k = (len(s) - 1) * (pct / 100.0)
    lo = int(k)
    hi = min(lo + 1, len(s) - 1)
    frac = k - lo
    return s[lo] + (s[hi] - s[lo]) * frac


def summarize_series(series: list[tuple]) -> dict:
    vals = [v for _, v in series]
    return {
        "count": len(vals),
        "median": percentile(vals, 50),
        "p95": percentile(vals, 95),
        "max": max(vals) if vals else 0.0,
    }


def detect_regression(series: list[tuple], split_ts: float, factor: float) -> dict | None:
    baseline = [v for ts, v in series if ts < split_ts]
    recent = [v for ts, v in series if ts >= split_ts]
    if len(baseline) < 2 or len(recent) < 2:
        return None
    b_med = percentile(baseline, 50)
    r_med = percentile(recent, 50)
    if b_med > 0 and r_med >= factor * b_med:
        return {"baseline_median": b_med, "recent_median": r_med,
                "factor": r_med / b_med}
    return None


def build_report(store: Store, urls: list[str], since_ts: float,
                 split_ts: float, factor: float = 2.0) -> dict:
    report = {"targets": {}}
    for url in urls:
        per_metric = {}
        regressions = {}
        for metric in _TRACKED_METRICS:
            series = store.target_metric_series(url, metric, since_ts)
            if not series:
                continue
            per_metric[metric] = summarize_series(series)
            reg = detect_regression(series, split_ts, factor)
            if reg:
                regressions[metric] = reg
        report["targets"][url] = {"metrics": per_metric, "regressions": regressions}
    return report
