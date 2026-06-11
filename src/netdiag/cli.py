from __future__ import annotations

import argparse
import json
import os
import sys
import time

from .capabilities import detect_mode
from .config import ConfigError, default_config_yaml, load_config
from .model import Pass
from .orchestrator import run_pass
from .report import build_report
from .schedule import install as schedule_install
from .schedule import interval_to_cron
from .schedule import uninstall as schedule_uninstall
from .store import Store

CONFIG_SEARCH = ["./netdiag.yaml", "~/.config/netdiag/netdiag.yaml"]


def _resolve_config_path(explicit: str | None) -> str:
    if explicit:
        return explicit
    env = os.environ.get("NETDIAG_CONFIG")
    if env:
        return env
    for p in CONFIG_SEARCH:
        ep = os.path.expanduser(p)
        if os.path.exists(ep):
            return ep
    raise ConfigError("no config found; run `netdiag config init` or pass --config")


def _pass_to_dict(p: Pass) -> dict:
    return {
        "hostname": p.hostname,
        "mode": p.mode.value,
        "duration_ms": p.duration_ms,
        "targets": [
            {
                "url": t.target,
                "verdict": {
                    "bottleneck_layer": t.verdict.bottleneck_layer.value
                    if t.verdict.bottleneck_layer else None,
                    "bottleneck_phase": t.verdict.bottleneck_phase,
                    "location": t.verdict.location,
                    "summary": t.verdict.summary,
                    "evidence": t.verdict.evidence,
                },
                "probes": [
                    {"layer": r.layer.value, "name": r.name, "status": r.status.value,
                     "mode": r.mode.value, "error": r.error, "metrics": r.metrics}
                    for r in t.results
                ],
            }
            for t in p.targets
        ],
    }


def _breaches_threshold(p: Pass, cfg) -> bool:
    for t in p.targets:
        for r in t.results:
            if r.status.value == "error":
                return True
            if r.name == "dns" and r.metrics.get("system_ms", 0) > cfg.thresholds.dns_ms:
                return True
    return False


def _render_human(p: Pass) -> str:
    lines = [f"netdiag pass on {p.hostname} (mode={p.mode.value}, {p.duration_ms:.0f}ms)"]
    for t in p.targets:
        v = t.verdict
        loc = f" [{v.location}]" if v.location else ""
        lines.append(f"\n● {t.target}")
        lines.append(f"  verdict: {v.summary}"
                     f" (layer={v.bottleneck_layer.value if v.bottleneck_layer else '-'}{loc})")
        for e in v.evidence:
            lines.append(f"    - {e}")
    return "\n".join(lines)


def _cmd_run(args) -> int:
    cfg = load_config(_resolve_config_path(args.config))
    mode = detect_mode()
    p = run_pass(cfg, mode)

    store = Store(cfg.settings.db_path)
    store.init()
    store.write_pass(p, ts=time.time())
    store.prune(before_ts=time.time() - cfg.settings.retention_days * 86400)

    if args.json:
        print(json.dumps(_pass_to_dict(p)))
    elif not args.quiet:
        print(_render_human(p))

    return 1 if _breaches_threshold(p, cfg) else 0


def _cmd_report(args) -> int:
    cfg = load_config(_resolve_config_path(args.config))
    store = Store(cfg.settings.db_path)
    store.init()
    now = time.time()
    since = now - _parse_since(args.since)
    split = now - _parse_since(args.since) / 2
    rep = build_report(store, cfg.targets, since_ts=since, split_ts=split)
    print(json.dumps(rep, indent=2))
    return 0


def _parse_since(s: str) -> float:
    unit = s[-1]
    n = float(s[:-1])
    return n * {"h": 3600, "d": 86400, "m": 60}[unit]


def _cmd_schedule(args) -> int:
    if args.action == "install":
        cmd = f"{os.path.abspath(sys.argv[0])} run --quiet"
        schedule_install(interval_to_cron(args.interval), cmd)
        print(f"installed: every {args.interval}")
    else:
        schedule_uninstall()
        print("removed netdiag schedule")
    return 0


def _cmd_config(args) -> int:
    path = os.path.expanduser(args.path)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w") as f:
        f.write(default_config_yaml())
    print(f"wrote {path}")
    return 0


def _cmd_capabilities(args) -> int:
    mode = detect_mode()
    print(f"probe mode: {mode.value}")
    print("privileged: real ICMP ping/traceroute" if mode.value == "privileged"
          else "fallback: TCP-based latency probes (no raw ICMP)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="netdiag", description="OSI-layer network diagnostics")
    sub = p.add_subparsers(dest="cmd", required=True)

    run = sub.add_parser("run", help="run one diagnostic pass")
    run.add_argument("--config")
    run.add_argument("--json", action="store_true")
    run.add_argument("--quiet", action="store_true")
    run.set_defaults(func=_cmd_run)

    rep = sub.add_parser("report", help="summarize history and regressions")
    rep.add_argument("--config")
    rep.add_argument("--since", default="24h")
    rep.set_defaults(func=_cmd_report)

    sch = sub.add_parser("schedule", help="install/remove cron schedule")
    sch.add_argument("action", choices=["install", "remove"])
    sch.add_argument("--interval", default="5m")
    sch.set_defaults(func=_cmd_schedule)

    cfg = sub.add_parser("config", help="config helpers")
    cfgsub = cfg.add_subparsers(dest="config_cmd", required=True)
    init = cfgsub.add_parser("init")
    init.add_argument("--path", default="./netdiag.yaml")
    init.set_defaults(func=_cmd_config)

    cap = sub.add_parser("capabilities", help="show detected probe mode")
    cap.set_defaults(func=_cmd_capabilities)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ConfigError as e:
        print(f"config error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
