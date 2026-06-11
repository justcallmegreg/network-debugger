from netdiag.model import Layer, Mode, Pass, ProbeResult, Status, TargetDiagnosis, Verdict


def test_probe_result_defaults():
    r = ProbeResult(layer=Layer.L7, name="dns", status=Status.OK)
    assert r.metrics == {}
    assert r.mode is Mode.NA
    assert r.error is None
    assert r.target is None


def test_pass_aggregates_targets():
    v = Verdict(bottleneck_layer=Layer.L7, bottleneck_phase="dns",
                location="local", summary="DNS slow", evidence=["dns=120ms"])
    td = TargetDiagnosis(target="https://x", results=[], verdict=v)
    p = Pass(hostname="h", mode=Mode.FALLBACK, duration_ms=12.0,
             host_results=[], targets=[td])
    assert p.targets[0].verdict.bottleneck_layer is Layer.L7
    assert p.mode is Mode.FALLBACK
