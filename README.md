# netdiag

`netdiag` is a self-contained CLI network-diagnostic tool. It probes a configured
set of target URLs and **attributes** latency or errors to a specific OSI layer
*and* a network location — local, ISP/last-mile, or the remote server — so it can
answer the question "is it DNS, my LAN, the last mile, or the server?" rather than
just reporting "the internet is slow." It runs interactively for ad-hoc debugging,
or as a cron job that appends structured history to a local SQLite database for
trend and regression analysis over time.

## How it works: the OSI-layer model

A single URL fetch descends the network stack on the way out and climbs it on the
way back. A delay or failure at each layer has a characteristic signature, and
`netdiag` instruments the stack to attribute the problem to a layer instead of
guessing.

| Layer | What's checked | What it tells you |
|---|---|---|
| **L1 Physical** | Interface state, link speed, RX/TX errors & drops | Local hardware / link problem below IP |
| **L2 Data Link** | Default gateway discovery + reachability | Can we reach the first hop? |
| **L3 Network** | ICMP ping to gateway vs. first hop past the gateway vs. destination; traceroute | **Before vs. after leaving the local network** |
| **L4 Transport** | TCP connect time, refused-vs-timeout | Is the service reachable on its port? |
| **L6 Presentation** | TLS handshake time, version/cipher, cert days-to-expiry | Crypto-layer issues |
| **L7 Application** | Multi-resolver DNS (system vs. 1.1.1.1 / 8.8.8.8), HTTP status, redirects, TTFB | Is it DNS, or is it the server? |

### Per-URL timing waterfall

For each target, the fetch is broken into phases that map onto the layers above:

```
DNS lookup  →  TCP connect  →  TLS handshake  →  TTFB  →  content transfer
   (L7)           (L4)            (L6)         (server)        (L7)
```

Whichever phase **dominates** is the bottleneck. Combined with the L3 comparison of
the gateway against the first hop past the gateway, `netdiag` can say, for example:
"DNS is fine, the LAN is fine (gateway 1ms), but the first hop past the gateway
jumped to 180ms — the bottleneck is the last mile, not the server."

## Install

### From source

```bash
make venv install   # creates .venv and installs the package (editable) + pytest, ruff, pyinstaller
netdiag --help
```

### Self-contained binary

```bash
make build          # produces dist/netdiag
```

`make build` runs PyInstaller in `--onefile` mode and emits a single executable at
`dist/netdiag`. It bundles `psutil` and the `ssl`/`socket` stack, so the target
machine needs no Python installed. The frozen binary runs a full diagnostic pass on
its own.

### Container (Docker or Podman)

```bash
make docker-build                 # multi-arch image (linux/amd64 + linux/arm64) via Docker buildx
make docker-build ENGINE=podman   # build with Podman instead
```

Run it:

```bash
docker run --rm netdiag:latest run --config /path/to/netdiag.yaml
```

> **Privileged probes in a container:** by default a container has no raw-socket
> access, so `netdiag` auto-falls back to TCP-based latency probes. To enable real
> ICMP ping and per-hop traceroute, add `--cap-add NET_RAW`:
>
> ```bash
> docker run --rm --cap-add NET_RAW netdiag:latest run --config /path/to/netdiag.yaml
> ```

The runtime image is pinned to `debian:trixie-slim` so its glibc matches the
builder stage's, keeping the PyInstaller binary linkable.

## Usage

```text
netdiag config init [--path ./netdiag.yaml]    # write a starter config
netdiag run [--config PATH] [--json] [--quiet]  # one diagnostic pass; always stores to the DB
netdiag report [--config PATH] [--since 24h]    # JSON summary of history + regression detection
netdiag schedule install [--interval 5m]        # add a managed block to your crontab (idempotent)
netdiag schedule remove                         # strip the managed block
netdiag capabilities                            # show the detected probe mode (privileged vs. fallback)
```

### `netdiag run`

Runs one diagnostic pass across all configured targets and **always** writes the
result to the SQLite history DB. Output is human-readable by default, JSON with
`--json`, or suppressed with `--quiet`.

Exit codes (useful for cron and monitoring):

| Code | Meaning |
|---|---|
| `0` | Healthy |
| `1` | Threshold breach (e.g. a probe errored, or DNS exceeded `thresholds.dns_ms`) |
| `2` | Config error |

For cron/monitoring use `run --quiet` (rely on the exit code) or `run --json`
(machine-readable output).

Example human output:

```text
netdiag pass on host (mode=fallback, 494ms)

● https://example.com
  verdict: Server response time dominates (TTFB) — bottleneck is remote, not your network (layer=L7 [remote])
    - dns_ms=1ms
    - connect_ms=41ms
    - tls_ms=55ms
    - ttfb_ms=79ms
    - transfer_ms=0ms
```

### `netdiag report`

Prints a JSON summary of recorded history: per-metric **median / p95 / max** plus
**regression detection** that compares a recent window against an earlier baseline
window. `--since` accepts values like `30m`, `24h`, or `7d` (default `24h`).

### `netdiag schedule`

`schedule install` adds an idempotent managed block to your user crontab;
`schedule remove` strips it. Inspect the result with `crontab -l`. See
[Cron setup](#cron-setup) below.

### `netdiag capabilities`

Reports whether `netdiag` detected raw-ICMP capability (`privileged`) or fell back
to TCP-based latency probes (`fallback`). See
[Privileged vs. fallback mode](#privileged-vs-fallback-mode).

## Configuration reference

`netdiag config init` writes a starter `netdiag.yaml`. Every key:

```yaml
targets:                                  # list of URLs to probe each pass
  - https://example.com
  - https://google.com
settings:
  timeout_ms: 5000                        # per-probe timeout in milliseconds
  dns_resolvers: [system, 1.1.1.1, 8.8.8.8]  # resolvers to compare: the system resolver plus
                                          #   public ones, so "my resolver" can be told apart
                                          #   from "the network"
  traceroute_max_hops: 30                 # max hops for traceroute (privileged mode)
  retention_days: 30                      # history older than this is pruned on each run
  db_path: ~/.local/share/netdiag/history.db  # SQLite history database location
thresholds:
  dns_ms: 100                             # DNS slower than this counts as a threshold breach (exit 1)
  packet_loss_pct: 2                      # acceptable packet-loss percentage
  tls_cert_min_days: 14                   # warn when a cert is within this many days of expiry
```

### Config discovery order

When `--config` is not given, `netdiag` looks in this order and uses the first that
exists:

1. `--config PATH` (explicit flag)
2. `$NETDIAG_CONFIG` (environment variable)
3. `./netdiag.yaml` (current directory)
4. `~/.config/netdiag/netdiag.yaml`

The default `db_path` is `~/.local/share/netdiag/history.db`.

## Cron setup

```bash
netdiag schedule install --interval 5m
```

This writes a delimited **managed block** to your user crontab that runs
`netdiag run --quiet` every 5 minutes. The block is fenced with markers so it can
be updated or removed cleanly without touching the rest of your crontab:

```cron
# >>> netdiag managed block >>>
*/5 * * * * /path/to/netdiag run --quiet
# <<< netdiag managed block <<<
```

`schedule install` is idempotent — re-running it replaces the existing block rather
than duplicating it. `--interval` accepts minute (`Nm`) and hour (`Nh`) values.

Each scheduled run appends a pass to the SQLite DB, and old rows beyond
`retention_days` are pruned on every write so the database does not grow unbounded.
Use `netdiag report` to inspect the accumulated trends and any regressions. Remove
the schedule with `netdiag schedule remove`.

## Interpreting verdicts

Every target gets a **verdict** with three attribution fields:

- **`bottleneck_layer`** — the OSI layer responsible (`L1`–`L7`).
- **`bottleneck_phase`** — the waterfall phase, e.g. `dns`, `connect`, `tls`, `ttfb`.
- **`location`** — where the problem lives:
  - `local` — your machine or LAN
  - `isp` — after leaving your network (the last mile)
  - `remote` — the destination server

Every verdict also carries an **`evidence[]`** list containing the actual numbers
behind the conclusion, so it is never a black box.

### Example 1 — last-mile latency

The gateway responds in 1ms, but the first hop past the gateway takes 180ms.

```
bottleneck_layer = L3
location         = isp
```

> "The LAN is fine, but latency appears right after leaving the local network — the
> bottleneck is the last mile."

### Example 2 — server-side latency

DNS, TCP connect, and TLS are all fast, but TTFB dominates the waterfall.

```
bottleneck_layer = L7
location         = remote
```

> "Everything up to the request is fast; the server is slow to respond — the
> bottleneck is the server, not your network."

## Privileged vs. fallback mode

`netdiag` auto-detects its probe mode at startup by attempting to open a raw ICMP
socket, and records the resulting `mode` on every result. Check it any time with
`netdiag capabilities`.

- **`privileged`** — raw ICMP sockets are available (running as root, or with
  `CAP_NET_RAW`). Provides real ICMP ping and per-hop traceroute.
- **`fallback`** — unprivileged. Uses TCP-connect time as the latency proxy; no
  per-hop traceroute visibility.

In Docker, add `--cap-add NET_RAW` to the `docker run` command to get privileged
mode.

## Known limitations

- **IPv4-only resolution.** Probes resolve and connect over `AF_INET` only. Targets
  that are IPv6-only will error; dual-stack hosts are probed over IPv4.
- **macOS gateway discovery.** On macOS the tool identifies the outbound interface
  but not the gateway IP — a v1 limitation. On Linux it reads `/proc/net/route` for
  the full gateway address.

There is also no alerting beyond exit codes and stderr — no webhooks, no systemd
timers, no remote agents.

## Development

```bash
make test    # run the test suite (pytest)
make lint    # ruff check
make fmt     # ruff check --fix
make build   # build the self-contained binary (dist/netdiag)
make docker-build   # build the multi-arch container image
make clean   # remove build/, dist/, caches, and .spec files
```

Tests are hermetic — sockets and resolvers are mocked, so the default suite touches
no real network. Integration tests that exercise real loopback are marked and
excluded by default.
