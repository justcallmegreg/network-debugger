import json

from netdiag import cli
from netdiag.model import Layer, Mode, Pass, ProbeResult, Status, TargetDiagnosis, Verdict


def _pass():
    dns = ProbeResult(Layer.L7, "dns", Status.OK, {"system_ms": 5}, Mode.NA, None, "https://x")
    v = Verdict(Layer.L7, "ttfb_ms", "remote", "server slow", ["ttfb=40ms"])
    return Pass("host", Mode.FALLBACK, 12.0, [], [TargetDiagnosis("https://x", [dns], v)])


def test_config_init_writes_file(tmp_path, capsys):
    target = tmp_path / "netdiag.yaml"
    rc = cli.main(["config", "init", "--path", str(target)])
    assert rc == 0
    assert target.exists()
    assert "targets:" in target.read_text()


def test_capabilities_reports_mode(monkeypatch, capsys):
    monkeypatch.setattr(cli, "detect_mode", lambda: Mode.FALLBACK)
    rc = cli.main(["capabilities"])
    assert rc == 0
    assert "fallback" in capsys.readouterr().out.lower()


def test_run_json_output(tmp_path, monkeypatch, capsys):
    cfgfile = tmp_path / "c.yaml"
    cfgfile.write_text("targets: [https://x]\nsettings: {db_path: %s}\n" % (tmp_path / "h.db"))
    monkeypatch.setattr(cli, "detect_mode", lambda: Mode.FALLBACK)
    monkeypatch.setattr(cli, "run_pass", lambda config, mode, probes=None: _pass())
    rc = cli.main(["run", "--config", str(cfgfile), "--json"])
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["targets"][0]["url"] == "https://x"
    assert data["targets"][0]["verdict"]["bottleneck_layer"] == "L7"
    assert rc == 0


def test_run_threshold_breach_exit_1(tmp_path, monkeypatch):
    cfgfile = tmp_path / "c.yaml"
    cfgfile.write_text(
        "targets: [https://x]\nsettings: {db_path: %s}\nthresholds: {dns_ms: 1}\n"
        % (tmp_path / "h.db")
    )
    slow_dns = ProbeResult(Layer.L7, "dns", Status.OK, {"system_ms": 500}, Mode.NA, None, "https://x")
    p = Pass("host", Mode.FALLBACK, 12.0, [],
             [TargetDiagnosis("https://x", [slow_dns],
                              Verdict(Layer.L7, "dns", "local", "slow dns", []))])
    monkeypatch.setattr(cli, "detect_mode", lambda: Mode.FALLBACK)
    monkeypatch.setattr(cli, "run_pass", lambda config, mode, probes=None: p)
    rc = cli.main(["run", "--config", str(cfgfile), "--quiet"])
    assert rc == 1
