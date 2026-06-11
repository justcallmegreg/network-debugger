from __future__ import annotations

import json
import os
import sqlite3

from .model import Pass

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs(
  id INTEGER PRIMARY KEY, ts REAL, mode TEXT, hostname TEXT,
  duration_ms REAL, verdict_summary TEXT
);
CREATE TABLE IF NOT EXISTS targets(
  id INTEGER PRIMARY KEY, run_id INTEGER, url TEXT, host TEXT
);
CREATE TABLE IF NOT EXISTS probe_results(
  id INTEGER PRIMARY KEY, run_id INTEGER, target_id INTEGER,
  layer TEXT, probe TEXT, status TEXT, mode TEXT, error TEXT, metrics_json TEXT
);
CREATE TABLE IF NOT EXISTS verdicts(
  id INTEGER PRIMARY KEY, run_id INTEGER, target_id INTEGER,
  bottleneck_layer TEXT, bottleneck_phase TEXT, location TEXT, evidence_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_runs_ts ON runs(ts);
CREATE INDEX IF NOT EXISTS idx_pr_run_layer ON probe_results(run_id, layer);
CREATE INDEX IF NOT EXISTS idx_targets_url ON targets(url);
"""


class Store:
    def __init__(self, path: str):
        self.path = path

    def _connect(self) -> sqlite3.Connection:
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        return sqlite3.connect(self.path)

    def init(self) -> None:
        with self._connect() as c:
            c.executescript(SCHEMA)

    def write_pass(self, p: Pass, ts: float) -> int:
        with self._connect() as c:
            cur = c.cursor()
            summary = "; ".join(t.verdict.summary for t in p.targets)
            cur.execute(
                "INSERT INTO runs(ts, mode, hostname, duration_ms, verdict_summary) "
                "VALUES(?,?,?,?,?)",
                (ts, p.mode.value, p.hostname, p.duration_ms, summary),
            )
            run_id = cur.lastrowid
            for hr in p.host_results:
                self._insert_probe(cur, run_id, None, hr)
            for td in p.targets:
                from urllib.parse import urlparse
                cur.execute(
                    "INSERT INTO targets(run_id, url, host) VALUES(?,?,?)",
                    (run_id, td.target, urlparse(td.target).hostname),
                )
                target_id = cur.lastrowid
                for r in td.results:
                    self._insert_probe(cur, run_id, target_id, r)
                v = td.verdict
                cur.execute(
                    "INSERT INTO verdicts(run_id, target_id, bottleneck_layer, "
                    "bottleneck_phase, location, evidence_json) VALUES(?,?,?,?,?,?)",
                    (run_id, target_id,
                     v.bottleneck_layer.value if v.bottleneck_layer else None,
                     v.bottleneck_phase, v.location, json.dumps(v.evidence)),
                )
            return run_id

    def _insert_probe(self, cur, run_id, target_id, r):
        cur.execute(
            "INSERT INTO probe_results(run_id, target_id, layer, probe, status, "
            "mode, error, metrics_json) VALUES(?,?,?,?,?,?,?,?)",
            (run_id, target_id, r.layer.value, r.name, r.status.value,
             r.mode.value, r.error, json.dumps(r.metrics)),
        )

    def count_runs(self) -> int:
        with self._connect() as c:
            return c.execute("SELECT COUNT(*) FROM runs").fetchone()[0]

    def target_metric_series(self, url: str, metric: str, since_ts: float) -> list[tuple]:
        with self._connect() as c:
            rows = c.execute(
                "SELECT r.ts, pr.metrics_json FROM probe_results pr "
                "JOIN targets t ON pr.target_id = t.id "
                "JOIN runs r ON pr.run_id = r.id "
                "WHERE t.url = ? AND r.ts >= ? ORDER BY r.ts",
                (url, since_ts),
            ).fetchall()
        out = []
        for ts, mj in rows:
            m = json.loads(mj)
            if metric in m and m[metric] is not None:
                out.append((ts, float(m[metric])))
        return out

    def prune(self, before_ts: float) -> None:
        with self._connect() as c:
            old = [r[0] for r in c.execute(
                "SELECT id FROM runs WHERE ts < ?", (before_ts,)).fetchall()]
            if not old:
                return
            q = ",".join("?" * len(old))
            for tbl in ("probe_results", "verdicts", "targets"):
                c.execute(f"DELETE FROM {tbl} WHERE run_id IN ({q})", old)
            c.execute(f"DELETE FROM runs WHERE id IN ({q})", old)
