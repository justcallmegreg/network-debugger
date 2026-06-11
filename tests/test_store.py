from netdiag.model import Layer, Mode, Pass, ProbeResult, Status, TargetDiagnosis, Verdict
from netdiag.store import Store


def _pass(ts_label="t1"):
    dns = ProbeResult(Layer.L7, "dns", Status.OK, {"system_ms": 5}, Mode.NA, None, "https://x")
    http = ProbeResult(Layer.L7, "http", Status.OK,
                       {"ttfb_ms": 40, "dns_ms": 5, "connect_ms": 10}, Mode.NA, None, "https://x")
    v = Verdict(Layer.L7, "ttfb_ms", "remote", "server slow", ["ttfb=40ms"])
    td = TargetDiagnosis("https://x", [dns, http], v)
    return Pass("host", Mode.FALLBACK, 12.0, [], [td])


def test_write_and_count(tmp_path):
    st = Store(str(tmp_path / "h.db"))
    st.init()
    run_id = st.write_pass(_pass(), ts=1000.0)
    assert isinstance(run_id, int)
    assert st.count_runs() == 1


def test_probe_metrics_roundtrip(tmp_path):
    st = Store(str(tmp_path / "h.db"))
    st.init()
    st.write_pass(_pass(), ts=1000.0)
    rows = st.target_metric_series("https://x", "ttfb_ms", since_ts=0)
    assert rows == [(1000.0, 40.0)]


def test_prune_removes_old(tmp_path):
    st = Store(str(tmp_path / "h.db"))
    st.init()
    st.write_pass(_pass(), ts=1000.0)
    st.write_pass(_pass(), ts=2000.0)
    st.prune(before_ts=1500.0)
    assert st.count_runs() == 1
