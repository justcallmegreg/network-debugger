# netdiag — Network Debugging Tool: Design

**Date:** 2026-06-11
**Status:** Approved design, pending implementation plan

## 1. Purpose

`netdiag` is a CLI network-diagnostic tool that reaches out to a configured set of
target URLs and **attributes** latency or failure to a specific OSI layer and network
location — answering questions like *"is it DNS, the last mile, or the server?"* and
*"is the problem before or after leaving the local network?"*

It runs two ways:

- **Interactively** as a CLI command for ad-hoc debugging.
- **Periodically** via a managed crontab entry it can install itself, appending
  structured history to a local database so trends and regressions can be detected
  over time.

## 2. Goals & Non-Goals

**Goals**

- Per-layer attribution of latency/errors using a per-URL timing waterfall plus an
  L3 path comparison (gateway vs first public hop vs destination).
- Multi-resolver DNS comparison to isolate "my resolver" from "the network."
- Self-contained binary (no reliance on system tools like `dig`/`mtr`/`curl`), so it
  works in minimal containers.
- Graceful degradation: deep probes when privileged, TCP-based fallbacks when not.
- Persistent history + a built-in `report` command for trends and regression detection.
- Multi-arch (arm64 + amd64) container builds via Docker or Podman; Makefile-driven.

**Non-Goals (v1)**

- No packet-level inspection framework (scapy) / retransmit accounting.
- No remote/distributed agents or central server.
- No alerting transports beyond exit codes/stderr (webhooks are a possible phase 2).
- systemd timer scheduling (v1 uses user crontab only; can extend later).

## 3. Decisions (from brainstorming)

| Decision | Choice | Rationale |
|---|---|---|
| Target environment | Mixed; degrade gracefully | Must work on Linux servers, non-root containers, and macOS laptops. |
| Cron output | Append to local SQLite DB | Enables trend/regression analysis over time. |
| Analysis | Built-in `report` command | First-class value, not just raw export. |
| DNS | Multi-resolver comparison | Isolates resolver-specific issues from network issues. |
| Scheduling | Managed user crontab block | Works on macOS + Linux, no root required. |
| Architecture | Native-Python layered probe pipeline (Approach A) | Self-contained binary; testable; no fragile CLI-tool parsing. |
| Storage | SQLite (stdlib) | Single-file, indexed time-series queries for `report`. |
| Binary | PyInstaller `--onefile` | Simple, handles pure-Python deps; built per-arch in container. |

## 4. OSI Layer Model (what we check, and why)

The core technique: one URL fetch descends the stack outbound and climbs it inbound.
A failure/delay at each layer has a characteristic signature; the tool instruments the
stack to **attribute** problems to a layer rather than reporting "the internet is slow."

| Layer | Failure modes | What we measure | Tells us |
|---|---|---|---|
| L1 Physical | NIC down, bad link, Wi-Fi signal, flapping | Interface state, link speed, RX/TX errors & drops, RSSI | Problem below IP — local hardware/link |
| L2 Data Link | Can't reach gateway, ARP failure, MTU mismatch | ARP entry for default gateway, local MTU, frame errors | Are we talking to the first hop? |
| L3 Network | Routing, packet loss, latency, where it leaves the LAN | ICMP ping to gateway vs first public hop vs destination; traceroute (per-hop RTT + loss); TTL; routes | **Before vs after leaving local network** |
| L4 Transport | Port blocked, refused/reset, slow handshake | TCP connect time, SYN→SYN-ACK RTT, refused-vs-timeout | Is the service reachable on its port? |
| L5 Session | (thin in IP) | TLS session resumption hit/miss | Folded into L6/L7 |
| L6 Presentation | TLS handshake slow, cert expired/invalid, cipher mismatch | TLS handshake time, version/cipher, cert chain validity & days-to-expiry | Crypto-layer failures |
| L7 Application | DNS, HTTP errors, redirects, slow server | Multi-resolver DNS time + result, HTTP status, redirects, TTFB, transfer time, optional body check | Is it DNS? Is the server the bottleneck? |

**Per-URL timing waterfall** (maps phases to layers):

```
DNS lookup → TCP connect → TLS handshake → Time-To-First-Byte → content transfer
   (L7)         (L4)           (L6)              (server)           (L7)
```

Whichever phase dominates is the bottleneck. Combined with the L3 gateway-vs-first-
public-hop comparison, the tool can state e.g.: *"DNS fine (8ms), LAN fine (gateway 1ms),
but first ISP hop jumped to 180ms — bottleneck is the last mile, not the server."*

## 5. Architecture

Approach A — native-Python layered probe pipeline. No shelling out to system binaries.

```
netdiag/
  cli.py            # argparse subcommand dispatch
  config.py         # load/validate YAML config
  capabilities.py   # detect privileges -> probe mode (privileged | fallback)
  orchestrator.py   # run probes per target, assemble a Diagnosis
  probes/
    interface.py    # L1: NIC state, errors/drops, link speed (psutil)
    gateway.py      # L2: default gateway, ARP entry, local MTU
    icmp.py         # L3: ping gateway/first-public-hop/dest; traceroute
    tcp.py          # L4: connect time, refused-vs-timeout, SYN-ACK RTT
    tls.py          # L6: handshake time, version/cipher, cert expiry
    dns.py          # L7: multi-resolver resolve time + compare
    http.py         # L7: full timing waterfall, status, redirects, TTFB (stdlib http.client over our own socket/ssl for phase timing)
  analysis.py       # ProbeResults -> Verdict (bottleneck layer/phase/location)
  store.py          # SQLite: write runs, query for report
  report.py         # trend/regression summaries from history
  schedule.py       # install/remove managed crontab block
  model.py          # dataclasses: ProbeResult, Diagnosis, Verdict
```

**Isolation contract:** each probe returns a `ProbeResult(layer, name, status, metrics,
mode, error)`. The orchestrator never reads probe internals; the analyzer consumes only
`ProbeResult`s. New probes can be added without touching the orchestrator or analyzer.

### Dependencies

Pure-Python only (keeps the binary self-contained): `psutil` (interface stats),
stdlib `http.client` (HTTP waterfall — chosen over `httpx` to keep the binary
dependency-free; we drive `socket`/`ssl` directly for precise phase timing),
stdlib `socket`/`ssl`/`sqlite3`.
ICMP/traceroute implemented natively over raw sockets (privileged) with TCP fallback.
`PyYAML` for config. `ruff` + `pytest` for dev.

## 6. CLI Surface

```
netdiag run [--json] [--quiet] [--config PATH]   # one diagnostic pass; always stores to DB
netdiag report [--since 24h] [--target URL] [--export json|csv]
netdiag schedule install --interval 5m           # add managed crontab block
netdiag schedule remove
netdiag config init                              # write starter config
netdiag capabilities                             # show detected probe mode
```

Cron uses the same `run` path with `--quiet`/`--json`.

## 7. Data Flow & Attribution

Per pass, host-level probes run once (interface L1, gateway/ARP L2, L3 path baseline).
Per target, probes run bottom-up with short-circuiting (skip TLS if TCP connect failed):

```
dns (L7) -> tcp connect (L4) -> tls handshake (L6) -> http waterfall (L7)
   -> each emits ProbeResult -> analysis.py -> Verdict
```

**Attribution rules** (`analysis.py`, ordered):

1. Interface down / high error rate → **L1 local hardware**, stop.
2. Gateway unreachable / ARP missing → **L2, can't reach first hop**, stop.
3. Gateway RTT low **but** first-public-hop RTT high → **L3, last-mile/ISP** ("after leaving LAN").
4. Gateway RTT itself high → **L3, local network** ("before leaving LAN").
5. System-resolver DNS slow but public-resolver DNS fast → **L7 DNS / resolver**.
6. TCP connect refused/timeout → **L4, port/firewall**.
7. TLS handshake dominates, or cert near expiry/invalid → **L6 TLS**.
8. TTFB dominates, everything else fast → **L7 server-side** (not your network).
9. Else → largest-share waterfall phase is the bottleneck.

Every `Verdict` carries `evidence[]` (the specific numbers) — never a black box.
The `location` field (before/after leaving local network) derives from the
gateway-vs-first-public-hop comparison.

## 8. Storage Schema (SQLite)

Default path `~/.local/share/netdiag/history.db` (configurable).

```sql
runs(          id, ts, mode, hostname, duration_ms, verdict_summary )
targets(       id, run_id, url, host )
probe_results( id, run_id, target_id NULL,        -- NULL = host-level probe
               layer, probe, status, mode, error, metrics_json )
verdicts(      id, run_id, target_id, bottleneck_layer, bottleneck_phase,
               location, evidence_json )
-- indexes: runs(ts), probe_results(run_id, layer), verdicts(target_id)
```

Flexible per-probe metrics live in `metrics_json`; queried trend columns are first-class.
Retention via configurable `retention_days` + row cap, pruned on write so cron runs
don't grow the DB unbounded.

## 9. `report` Command

- `report` → last-N-runs summary per target: success rate; median/p95 for DNS, connect,
  TLS, TTFB; most common bottleneck layer.
- `report --since 24h` / `--target URL` → filtered.
- **Regression detection:** compare a recent window's median per phase/hop against an
  earlier baseline window; flag phases that grew beyond a threshold —
  *"first-public-hop RTT p50 went 20ms→180ms since ~Tue 15:00."*
- `report --export json|csv` for external tooling.

## 10. Configuration

`netdiag.yaml`, discovered via `--config`, `$NETDIAG_CONFIG`, `./netdiag.yaml`,
then `~/.config/netdiag/`.

```yaml
targets:
  - https://api.example.com/health
  - https://google.com
settings:
  timeout_ms: 5000
  dns_resolvers: [system, 1.1.1.1, 8.8.8.8]
  traceroute_max_hops: 30
  retention_days: 30
  db_path: ~/.local/share/netdiag/history.db
thresholds:
  dns_ms: 100
  packet_loss_pct: 2
  tls_cert_min_days: 14
```

## 11. Capability Detection & Degradation

At startup, attempt to open a raw ICMP socket:

- Success → `mode=privileged`: real ICMP ping/traceroute.
- Failure (no `CAP_NET_RAW`/not root) → `mode=fallback`: TCP-connect latency as the
  L3/L4 proxy, TCP-SYN traceroute to a known-open port.

`mode` is recorded on every `ProbeResult` and shown by `netdiag capabilities`, so
results are always interpretable.

## 12. Error Handling

- A single probe failing is **data, not a crash**: probes catch their own exceptions and
  return `status=error` with a reason; the orchestrator always produces a `Diagnosis`.
- Per-probe bounded timeouts so one dead target can't hang a cron run.
- Exit codes: `0` healthy, `1` threshold breach (for cron/monitoring), `2` tool/config error.

## 13. Packaging

**Binary:** PyInstaller `--onefile` → single self-contained binary, built inside the
matching-arch container.

**Makefile** (project control surface):

```
make venv / install        # dev environment
make lint / fmt / test      # ruff + pytest (+ coverage)
make build                  # PyInstaller binary for host arch -> dist/
make docker-build           # multi-arch image (buildx/podman), arm64 + amd64
make docker-build-binary    # extract per-arch binaries from the image
make clean
ENGINE ?= docker            # `make docker-build ENGINE=podman` to switch
```

**Containers (arm64 + amd64):** multi-stage `Dockerfile` (builder compiles the
PyInstaller binary; final slim stage ships just the binary). `ENGINE` var drives
`docker buildx build --platform linux/amd64,linux/arm64` or the Podman equivalent
(`--platform` / `--manifest`). Produces runnable images and extractable per-arch binaries.

## 14. Testing

- Unit tests per probe with sockets/resolvers mocked → deterministic.
- `analysis.py`: a table of synthetic `ProbeResult` sets → asserted verdicts
  (highest-value surface — it is the brain).
- `store.py`/`report.py` against a temp SQLite DB.
- `--dry-run`/offline mode for tests that must not touch the network.
- Marked integration tests (real loopback) excluded from default CI.

## 15. README.md (deliverable)

Covers: what it is; the OSI-layer model; install (binary / container / pip);
`run`/`report`/`schedule` usage; config reference; cron setup; and how to interpret
verdicts.

## 16. Phasing

1. **Core probes + model + orchestrator + analysis** (the diagnostic engine).
2. **Storage + `run` persistence**.
3. **`report` command** (trends + regression detection).
4. **`schedule` (crontab) + `config init` + `capabilities`**.
5. **Packaging:** Makefile, PyInstaller, multi-arch Docker/Podman, README.
