from netdiag.report import detect_regression, percentile, summarize_series


def test_percentile_median():
    assert percentile([1, 2, 3, 4], 50) == 2.5
    assert percentile([10], 95) == 10


def test_summarize_series():
    s = summarize_series([(1.0, 10.0), (2.0, 20.0), (3.0, 30.0)])
    assert s["count"] == 3
    assert s["median"] == 20.0
    assert s["max"] == 30.0


def test_detect_regression_flags_growth():
    # baseline window ~20ms, recent window ~180ms
    series = [(1.0, 20), (2.0, 22), (3.0, 18), (10.0, 175), (11.0, 185), (12.0, 180)]
    reg = detect_regression(series, split_ts=5.0, factor=2.0)
    assert reg is not None
    assert reg["baseline_median"] < reg["recent_median"]
    assert reg["recent_median"] >= 175


def test_detect_regression_none_when_stable():
    series = [(1.0, 20), (2.0, 22), (10.0, 21), (11.0, 23)]
    assert detect_regression(series, split_ts=5.0, factor=2.0) is None
