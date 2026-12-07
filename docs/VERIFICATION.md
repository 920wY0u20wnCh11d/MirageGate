# Verification Report

## 2026-12-07 deception-fingerprint audit

Live probing (headers, bodies, error pages, ALPN) plus suite re-runs:

| Check | Before | After |
| :--- | :--- | :--- |
| `Server` header | `openresty` | absent |
| nginx signature error pages (400/413/414/404) | `<center>openresty</center>` | plain bodies |
| `X-Content-Type-Options` | duplicated | single |
| `Set-Cookie` on robots/sitemap | present | absent |
| robots `Sitemap:` / sitemap `<loc>` | relative (invalid) | absolute |
| robots/sitemap caching + length | `no-store`, chunked | `max-age=300`, `Content-Length`, `ETag`, `Last-Modified` |
| T3 tarpit markers | synthetic HTML comments | real body streamed in chunks |
| T0 wording across deployments | identical | per-deployment variants |
| TLS ALPN | none | `h2` |

Re-verified: Go `vet`/`gofmt`/`test -race` (unchanged), 30 Python tests,
78 Lua assertions, `make e2e` (26 checks incl. new fingerprint assertions),
`make verify-isolation` (25), base-path E2E (15), benchmark + load test.

Remaining, operator-controlled tells are documented in DECISIONS §18; `make
info` warns when the default `.mirage.invalid` zone or the self-signed
certificate is still in use.

---


## 2026-12-07 world zone/branding (`configs/world.json`)

| Command | Result |
| :--- | :--- |
| `python -m unittest discover -s tests` | PASS — 29 tests (10 new realism/zone cases) |
| `make bake` (default config) | PASS — zone `mirage.invalid`, output unchanged |
| Container bake with `domain: corp.example.net`, `organization: Example Holdings` | PASS — `stage-01.example-holdings.corp.example.net`, every host (portal, JWT iss, chained JSON, appsettings DB/cache) inside the zone, no `mirage.invalid` in the ledger |
| Edge preload after rebake | PASS — `loaded 48 artifacts across 4 world(s)`, fresh-IP client gets 200 |

Safety checks enforced by tests: hosts outside the configured zone, the bare
zone, and third-party lookalikes are refused; invalid zones (uppercase,
single-label/`localhost`, scheme, path, port, trailing dot, bad labels) and
organizations (HTML metacharacters, too short/long) are rejected; the default
reserved-zone output is byte-identical to before.

---


## 2026-12-07 base_path feature verification (full-capability path prefix)

| Command | Result |
| :--- | :--- |
| `./scripts/test-lua.sh` | PASS — 70 assertions (adds base-path normalize/strip cases) |
| `python -m unittest discover -s tests` | PASS — 19 tests (adds renderer base_path parity) |
| `go vet` / `gofmt` / `go test -race ./...` | PASS — adds Go base_path validation tests |
| `make test-edge`, compose `config -q` (base + basepath) | PASS |
| `make e2e-base-path` | **PASS — 15 checks** under `base_path: /staging` |
| `make e2e` (root-mode regression) | PASS — 26 checks + 25 isolation (unchanged behavior at `/`) |

```text
PASS  edge owns only /staging; production paths get unscored 404
PASS  T0 decoy home under prefix with re-anchored links and production exit
PASS  robots lure served under prefix with prefixed Disallow branches
PASS  sitemap under prefix contains zero decoy routes
PASS  sid cookie scoped to Path=/staging and reused when valid
PASS  T0 login under prefix is display-only
PASS  benign cachebuster under prefix stays T0
PASS  T1 escalation under prefix with slow-drip (0.532s)
PASS  T1 locked world portal fully re-anchored under prefix
PASS  T2 consistency probes byte-identical under prefix
PASS  T3 turn budget + heavy tarpit under prefix (4.001s)
PASS  T3 chained API fully re-anchored under prefix (JSON references included)
PASS  active prefix actor appears in EDL
PASS  T4 silent drop on credential attempt under prefix (RemoteDisconnected)
PASS  telemetry retains full request URI for production-log correlation
BASE-PATH E2E PASS: 15 checks
```

---

## 2026-12-07 re-verification (post-review fixes)

Host: same Kali Linux host, Docker Engine 26.1.5. All review items in
[review-2026-12-07.md](../review-2026-12-07.md) were fixed and re-verified:

| Command | Result |
| :--- | :--- |
| `go vet ./...`, `gofmt -l .`, `go test -race ./...` (golang:1.27-alpine + gcc) | PASS — all 7 packages, incl. new retention/STIX/OCSF/retry-0 tests |
| `python -m unittest discover -s tests` | PASS — 17 tests (9 baker + 8 renderer YAML-parity) |
| `./scripts/test-lua.sh` (new) | PASS — 57 Lua unit assertions (signals/IP/XFF/sanitize/seed) |
| `./scripts/lint-lua.sh`, `make test-edge` | PASS — syntax + OpenResty `-t` (IPv6 listeners, resolver_timeout, metrics) |
| `make bake` | PASS — 4 schema-valid worlds, date-anchored to the bake day |
| `make e2e` | **PASS — 26 checks** (was 22; adds cookie reuse, display-only T0 login, cachebuster false-positive regression, restart + concurrent-probe monotonicity) |
| `make verify-isolation` | PASS — all 25 checks |
| `make benchmark` | PASS — 139.9 MiB total; edge p50 0.95 ms / p95 1.75 ms; API p95 0.84 ms (probes now run from fresh-IP disposable containers, independent of prior deception state) |
| `make loadtest` (new) | PASS — 27 046 requests / 15 s (~1 800 req/s), benign T0 p95 31.7 ms all-200, zero 5xx/connection errors; per-IP `limit_conn` 429s observed as designed |
| Trivy config scan (HIGH,CRITICAL, exit-code 1) | PASS — 0 findings after Dockerfile USER fixes |
| `sh -n scripts/*.sh`, compose `config -q` | PASS |

Notable E2E evidence for the reproduced bugs:

```text
PASS  valid session cookie is reused (no per-request rotation)
PASS  T0 login form is display-only (no credential funnel)
PASS  benign browser cachebuster stays T0 (no false escalation)
PASS  edge restart + concurrent probes keep tier and world consistent
PASS  edge fails open during a Valkey outage (0.29s)
E2E PASS: 26 checks
```

The pre-existing live stack's data volumes were backed up before the
volume-resetting E2E run and restored afterwards; the fixed stack is running
with the original IOC evidence intact.

---

## 2026-12-06 reference run

Date: 2026-12-06 (Asia/Macau)  
Host: Kali Linux, kernel 6.10.9, x86_64, 8 vCPU / 16 GB RAM  
Runtime: Docker Engine 26.1.5, Docker Compose v2.39.1, Go 1.27.4, Python 3.12.6  
Images: OpenResty 1.31-alpine, Valkey 9.2.1-alpine, Vector 0.63.0-distroless,
distroless static nonroot, golang 1.27-alpine, Python 3.13-slim-trixie.

## 1. Static and unit validation

| Command | Result |
| :--- | :--- |
| `docker manifest inspect <pinned image>` (7 images) | PASS — all tags resolve on linux/amd64 |
| `go vet ./...` (ioc-engine) | PASS |
| `go test -race ./...` (ioc-engine) | PASS — api, config, consumer, ocsf, sanitize, store, webhook |
| `gofmt -l .` | PASS — no output |
| `python -m unittest discover -s tests -p 'test_*.py'` | PASS — 9 baker schema/coherence/permission tests |
| `./scripts/lint-lua.sh` | PASS — Lua syntax OK |
| `vector validate /etc/vector/vector.yaml` | PASS — config, transforms, sinks, health check |
| `openresty -t` (edge image) | PASS — syntax ok |
| `docker compose ... config -q` (base, e2e, baker) | PASS |
| `sh -n scripts/*.sh` | PASS |
| `make setup` (fresh stack, default ports) | PASS — stack healthy; summary printed |
| `make info` | PASS — effective URLs, DNS step, dry-run state |
| `make init && make recreate` | PASS — new secrets/cert applied, data volumes kept |
| `TLS_HOSTNAME=deception.example.com make init` | PASS — cert regenerated; `openssl -checkhost` succeeds |

## 2. Container E2E (`make e2e`)

Stack: base `compose.yaml` + `compose.e2e.yaml` (dry-run false, test
webhook receiver on the host, static-IP allowlist probe, resilience probe).
The run starts from empty named volumes.

```text
PASS  edge and ioc-engine health endpoints are up
PASS  443 serves TLS (self-signed decoy certificate)
PASS  allowlisted 172.30.10.200 receives the normal site
PASS  allowlisted client produces no telemetry or escalation
PASS  session cookie uses a neutral name
PASS  single canary stays T0 for 172.30.10.1 with no tarpit
PASS  T0 emits no webhook
PASS  T0 decoy page has a normal-DOM human exit link
PASS  session cookie rotates across new sessions
PASS  sitemap.xml contains zero decoy routes
PASS  multi-signal request escalates to T1 with slow-drip (0.278s)
PASS  UA/cookie reset remains at T1 (IP tier floor)
PASS  T2 consistency probes return identical, non-synthetic dead end
PASS  reasoning-turn budget escalates to T3 with heavy tarpit (4.001s)
PASS  active IP appears in /api/v1/feeds/edl.txt
PASS  T3 serves the chained staging API and synthetic configs
PASS  T4 drops the TCP connection on an active credential attempt (RemoteDisconnected)
PASS  STIX 2.1 bundle contains the T4 indicator
PASS  HMAC-signed state-transition webhooks delivered (['T3', 'T4'])
PASS  OCSF v1.10.0 T1-T4 findings flow through Vector
PASS  edge fails open during a Valkey outage (0.37s)
PASS  Valkey recovers after the outage test
E2E PASS: 22 checks
```

This proves the two-signal invariant (T1), byte-identical T2 dead ends, the T3
tarpit and chained API, the T4 drop on an active credential attempt, EDL/STIX/OCSF export, HMAC webhook
delivery, allowlist bypass, session-reset resistance and fail-open behavior.

## 3. Runtime isolation (`make verify-isolation`)

```text
PASS  edge/valkey/ioc-engine/vector rootfs read-only
PASS  all four drop ALL capabilities and set no-new-privileges
PASS  edge is not attached to ioc_net or siem_egress
PASS  ioc-engine is not attached to ingress_net or edge_net
PASS  edge cannot reach ioc-engine:9090 by IP or Docker DNS
PASS  /var/www/worlds is read-only and cannot be written by edge
PASS  vector's OCSF mount is read-only
PASS  health_user PING works
PASS  edge_user cannot FLUSHALL or CONFIG
PASS  unauthenticated Valkey access is denied
PASS  valkey publishes no host ports
PASS  ioc-engine API is bound to 127.0.0.1
All isolation checks passed.
```

## 4. Resource and latency benchmark (`make benchmark`)

Measured with `docker stats` and 40 probes per endpoint (`/` for edge, `/healthz` for API):

```text
service            memory                  cpu
edge               17.63 MiB / 128 MiB      0.02%
valkey              8.31 MiB /  96 MiB      0.16%
ioc-engine          9.97 MiB / 128 MiB      0.06%
vector            105.50 MiB / 128 MiB      0.04%
TOTAL             141.40 MiB

edge /            p50=0.28ms p95=0.44ms status=200
api  /healthz     p50=0.33ms p95=0.47ms status=200
BENCHMARK PASS (ceiling 300 MiB)
```

Vector is the largest contributor (~106 MiB, within its 128 MiB limit). The
four live containers stay well below the 300 MiB design target.

## 5. Images

```text
openresty/openresty:1.31-alpine                 OK
valkey/valkey:9.2.1-alpine                      OK
timberio/vector:0.63.0-distroless-libc          OK
gcr.io/distroless/static-debian12:nonroot       OK
golang:1.27-alpine                              OK
python:3.13-slim-trixie                         OK
```

## 6. Notes

- `make e2e` uses test-only `compose.e2e.yaml` and
  `configs/miragegate.e2e.yaml`; production defaults remain dry-run with
  empty webhook targets.
- The host `DOCKER-USER` firewall is not applied in this test host (no
  root); its check mode requires root. Docker network segmentation and the
  runtime isolation suite are verified independently.
- The SLM baker path requires a GGUF model and llama.cpp build; deterministic
  mode was executed. The SLM fallback is unit-tested (missing model returns
  `None` and the deterministic world is used).
- TLS uses the generated self-signed decoy certificate; 8443 was verified with
  verification disabled.
