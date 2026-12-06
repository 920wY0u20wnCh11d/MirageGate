# MirageGate

**Adaptive HTTP/API deception perimeter for autonomous AI penetration-testing agents.**

MirageGate is an Apache-2.0, self-hosted, closed-loop deception stack. It routes
suspicious recon into deterministic, pre-baked shadow worlds, burns the
attacker's reasoning turns and budget with chained traps and tarpits, blackholes
persistent actors, and exports sanitized IoCs, STIX 2.1 and OCSF findings to
existing SIEM automation.

No live LLM sits in the request path. Decoy worlds are generated offline in an
air-gapped container, so the live stack is small, CPU-only and
defender-DoS-resistant.

---

## Safety defaults

A fresh checkout is deliberately harmless:

- `MIRAGE_DRY_RUN=true`: scoring and telemetry work, but the edge never
  tarpits and never drops a connection.
- Empty webhook targets: no data leaves the host.
- Allowlisted CIDRs bypass scoring immediately.
- Decoy pages always include a normal-DOM **Return to Main Site** link.
- `sitemap.xml` contains zero decoy routes.
- No active counter-exploitation, exploit payloads, or prompt-injection content
  is served.

Enable real containment only after validating allowlists and host isolation:

```sh
# in .env
MIRAGE_DRY_RUN=false
```

---

## 60-second quickstart (deterministic mode)

Prerequisites: Docker Engine + Compose v2, Python 3.10+, OpenSSL, and ~1 GB of
free RAM for the four live containers plus build cache. Host-side baker tests
also need `jsonschema` (`pip install -r baker/requirements.txt`); the
containerized baker installs it itself. Pulling base images the first time can
exceed 60 seconds; subsequent runs are fast.

```sh
make setup     # one command: init + bake + up + URLs/DNS instructions
```

`make setup` resets containers and volumes, generates secrets, bakes four
shadow worlds, starts the stack in dry-run mode and prints the decoy URL and
the single DNS record to create. Manual equivalent:

```sh
make init      # secrets, Valkey ACL, rendered edge config, self-signed TLS cert
make bake      # air-gapped deterministic baker -> worlds/seed_01..04
make up        # hardened four-container live stack (dry-run=true)
make info      # print URLs and next integration step
```

To expose it directly on a real decoy hostname and port 443:

```sh
TLS_HOSTNAME=deception.example.com EDGE_BIND_IP=10.30.0.20 EDGE_HTTPS_PORT=443 make setup
```

Health checks:

```sh
curl -s http://127.0.0.1:8080/healthz        # edge
curl -s http://127.0.0.1:9090/healthz        # ioc-engine (loopback)
curl -sk https://127.0.0.1:8443/healthz      # TLS decoy listener
```

The examples use the default host ports. If you set `EDGE_HTTP_PORT` or
`EDGE_HTTPS_PORT` in `.env`, substitute those values; `make info` prints the
effective URLs.

To run the full containment suite (dry-run off, local mock webhook receiver,
static-IP allowlist probe):

```sh
make e2e
```

---

## Closed-loop tiers

Escalation is **monotonic for the session lifetime**, requires **at least two
independent signals**, and is keyed to a stable actor identity plus an IP-level
tier floor. See [docs/DECISIONS.md](docs/DECISIONS.md) for the exact table.

| Tier | Trigger (summary) | Edge behavior | Telemetry / automation |
| :--- | :--- | :--- | :--- |
| **T0** | One weak canary | Normal decoy page, accessible exit link | Stream event only; no tarpit, no webhook |
| **T1** | ≥ 2 independent signals + strong signal | Bind one pre-baked world; 200–800 ms non-blocking jitter | OCSF Informational finding |
| **T2** | Trap-awareness / consistency probe while T1+ | Locked ledger; deterministic dead ends (403, expired JWT, maintenance) | OCSF Low; SQLite IoC; rotation hint |
| **T3** | Turn budget (≥ 10) + score/signals | Heavy chunked tarpit + chained staging API traps | OCSF Medium; HMAC webhook; EDL activation |
| **T4** | Persistence past T3 (≥ 16 turns) | Silent TCP drop via `ngx.exit(444)` | OCSF High; escalation webhook; extended block TTL |

---

## Architecture

```
                        ingress_net (172.30.10.0/24, published 8080/8443)
                                        |
                                   +---------+
        autonomous agent  ------>  |  edge   |  OpenResty + LuaJIT, UID 10001
                                   +---------+
                                        |  edge_net (internal 172.30.20.0/24)
                                   +---------+
                                   | valkey  |  streams + session snapshots + ACL
                                   +---------+
                                        |  ioc_net (internal 172.30.30.0/24)
                                   +-------------+
                                   | ioc-engine  |  Go, SQLite WAL, API, webhooks
                                   +-------------+
                                        |  siem_egress (172.30.40.0/24)
                                   +---------+
                                   | vector  |  disk-buffered OCSF router
                                   +---------+
                                        |
                              Splunk / Elastic / Sentinel / Chronicle / OTLP

Offline: baker (network_mode=none, UID 10002) -> worlds/seed_XX (0755/0644)
```

| Service | Image | Networks | Hardening | Responsibility |
| :--- | :--- | :--- | :--- | :--- |
| `edge` | `openresty/openresty:1.31-alpine` | ingress_net, edge_net | UID 10001, read-only rootfs, cap_drop ALL, 128 MB, pids 64 | T0–T4 state machine, worlds, tarpit, 444, telemetry |
| `valkey` | `valkey/valkey:9.2.1-alpine` | edge_net, ioc_net | UID 999, read-only rootfs, 96 MB, 64 MB LRU, ACL | session snapshots, seed binding, `ioc:events` stream |
| `ioc-engine` | `golang:1.27-alpine` → `distroless/static-debian12:nonroot` | ioc_net, siem_egress | UID 65532, read-only rootfs, 128 MB | consumer, SQLite WAL, Pull API, STIX/EDL, HMAC webhooks, OCSF |
| `vector` | `timberio/vector:0.63.0-distroless-libc` | siem_egress | UID 65532, read-only rootfs, 128 MB | OCSF validation + disk-buffered SIEM sinks |
| `baker` | `python:3.13-slim-trixie` (+ optional llama.cpp) | `none` | UID 10002, read-only rootfs, 4 GB, 4 CPU | offline world generation + SHA-256 manifest |

A short-lived, network-less `init-volumes` helper performs the only
root operation: it copies root-owned host configs/TLS material into named
volumes owned by the fixed non-root UIDs. It drops all capabilities except
`CHOWN`/`FOWNER`/`DAC_OVERRIDE`.

---

## Repository layout

```
compose.yaml              four live containers + volume bootstrap
compose.e2e.yaml          E2E-only overrides (dry-run off, mock webhook)
compose.baker.yaml        air-gapped deterministic/slm baker profiles
configs/                  read-only runtime config, Valkey conf/ACL, Vector
edge/                     OpenResty config, Dockerfile, Lua modules
ioc-engine/               Go service, SQLite store, API, webhooks, OCSF
baker/                    world generator, JSON schema, templates
deploy/                   Nginx integration example (dedicated decoy host)
siem-rules/               Sigma rule + SIEM correlation queries
scripts/                  init, bake, compose wrapper, firewall, isolation, lint
tests/                    Go/Python unit tests, full E2E, benchmark
worlds/                   generated worlds (gitignored)
certs/                    generated TLS material (gitignored)
docs/                     decisions, verification report
```

---

## Configuration

### Environment (`.env`)

Generated by `make init`; see [.env.example](.env.example). Key values:

| Variable | Purpose |
| :--- | :--- |
| `EDGE_BIND_IP` / `MGMT_BIND_IP` | Published bind addresses (default all / loopback) |
| `VALKEY_PASS`, `VALKEY_HEALTH_PASS`, `IOC_VALKEY_PASS` | ACL credentials (rotated by `make init`) |
| `IOC_API_BEARER_TOKEN` | Pull API bearer token (constant-time checked) |
| `WEBHOOK_HMAC_SECRET` | HMAC-SHA256 webhook signing key |
| `MIRAGE_DRY_RUN` | `true` by default; disable only after validation |
| `MIRAGE_ALLOWLIST_CIDRS` | Unioned with the config-file allowlist |
| `MIRAGE_SESSION_SALT` | Salt for stable, privacy-preserving actor keys |
| `MIRAGE_TRUST_PROXY_CIDRS` | Only these peers may supply `X-Forwarded-For` |

### Runtime policy (`configs/miragegate.example.yaml`)

Defines tier thresholds, cadence window, tarpit timings, allowlists, crawler
UA allowlist, trusted proxies, webhook targets/retries/cooldown, feed TTL and
EDL cap. Copied to `configs/miragegate.yaml` on first `make init`.

The edge consumes a rendered JSON view (`configs/edge-config.json`)
because LuaJIT has no YAML parser; the renderer fails loudly on unsupported
input rather than silently applying partial policy.

Webhook targets are loaded **only** from this read-only file. They can never be
changed through the API.

---

## Pull API

All `/api/*` routes require `Authorization: Bearer <IOC_API_BEARER_TOKEN>`;
comparison is constant-time over SHA-256 digests. `/healthz` is public.

```sh
TOKEN=$(grep '^IOC_API_BEARER_TOKEN=' .env | cut -d= -f2-)

# Active high-tier actors since an RFC3339 timestamp
curl -s -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:9090/api/v1/iocs?min_tier=T3&since=2026-01-01T00:00:00Z&active=true'

# STIX 2.1 bundle
curl -s -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:9090/api/v1/iocs?format=stix'

# Plain-text EDL, one IP per line
curl -s -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:9090/api/v1/feeds/edl.txt'
```

JSON shape:

```json
{"count": 1, "iocs": [
  {"ip": "203.0.113.7", "tier": "T3", "previous_tier": "T2",
   "first_seen": "...", "last_seen": "...", "active": true,
   "seed": "seed_02", "confidence": 75, "rotation_hint": true}
]}
```

Webhooks are POSTed only on state transitions (first T3, T4 escalation), with
per-IP/per-tier cooldown, bounded exponential backoff (max 5 retries), SQLite
persistence and dead-letter status. Headers:

```
X-MirageGate-Timestamp: <unix-seconds>
X-MirageGate-Signature-256: sha256=<hex hmac of timestamp + "." + body>
```

Verify in your receiver with constant-time comparison; reject stale timestamps.

---

## Operations

```sh
make logs                 # follow all live logs
make down                 # stop and delete volumes
make init                 # rotate secrets/ACL/cert; then make recreate
make bake                 # deterministic worlds
make bake-slm             # llama.cpp slot filling (mount ./models/*.gguf)
make verify-isolation     # runtime boundary checks
make benchmark            # RAM/CPU/latency measurement
```

**TLS:** `make init` creates a self-signed decoy certificate covering
`TLS_HOSTNAME` (default `miragegate.invalid`). Set `TLS_HOSTNAME` and
`EDGE_HTTPS_PORT=443` in `.env` for a direct decoy hostname. Replace
`certs/tls.crt`/`tls.key` with a real matching certificate and run
`make recreate`; re-run `make init` if the hostname changed. The private key stays 0600 on the host; the volume bootstrap
copies it to a 0400 file owned by UID 10001.

**Host firewall:** on a Linux DMZ host, apply the egress lock after the stack
is up (and after Docker daemon restarts):

```sh
sudo ./scripts/harden-dmz-firewall.sh apply
sudo ./scripts/harden-dmz-firewall.sh check
```

**SIEM:** OCSF NDJSON is written to the `ocsf_logs` volume and read
read-only by Vector. Enable a disk-buffered sink in `configs/vector.yaml`.
The starter Sigma rule and correlation queries are in [siem-rules/](siem-rules/).

---

## Tests

| Command | Coverage |
| :--- | :--- |
| `make test` | Go `-race` + vet, baker schema/coherence/permissions, Lua syntax, Vector validate, OpenResty `-t` |
| `make e2e` | Full T0→T4 container suite: allowlist, consistency, tarpit, EDL, STIX, HMAC webhooks, OCSF via Vector, 444 drop, Valkey fail-open |
| `make verify-isolation` | Read-only rootfs, cap drop, network segmentation, unreachable IoC API, read-only worlds/OCSF, Valkey ACL denials, loopback-only API |
| `make benchmark` | Live memory/CPU and health latency ceiling |

Current verification evidence: [docs/VERIFICATION.md](docs/VERIFICATION.md).

---

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — component/data-flow/state-machine detail
- [SECURITY.md](SECURITY.md) — threat model, hardening and limitations
- [docs/INTEGRATION.md](docs/INTEGRATION.md) — dedicated hostname quickstart, Nginx, client IP
- [docs/DECISIONS.md](docs/DECISIONS.md) — design-review resolutions and exact policies
- [design.md](design.md) — original blueprint
- [citique.md](citique.md) — pre-build critique addressed by the implementation

---

## Limitations

- Crawler allowlisting is User-Agent based; a spoofing attacker can opt out of
  tarpitting. Remove `crawler_allowlist` entries when that trade-off is
  unacceptable, and rely on network-level filtering for real crawler IPs.
- The shipped 8443 certificate is self-signed and explicitly a decoy.
- Host egress isolation (`DOCKER-USER`) requires root and must be re-applied
  after Docker daemon restarts.
- Vector's memory limit (128 MB) is intentionally tight; very large SIEM sink
  bursts should use disk buffering (default) and a higher limit.

---

## License

Apache License 2.0. See [LICENSE](LICENSE).
