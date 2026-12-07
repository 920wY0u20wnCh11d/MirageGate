# MirageGate

**Adaptive HTTP/API deception perimeter for autonomous AI penetration-testing agents.**

[English](README.md) | [繁體中文](README.zh-TW.md) | [简体中文](README.zh-CN.md)

MirageGate is an Apache-2.0, self-hosted, closed-loop deception stack. It steers
suspicious recon into deterministic, pre-baked shadow worlds, burns the
attacker's reasoning turns and API budget with chained traps and tarpits,
blackholes persistent actors, and exports sanitized IoCs, STIX 2.1 and OCSF
findings to existing SIEM and blocking automation.

No live LLM sits in the request path. Decoy worlds are generated offline in an
air-gapped container, so the live stack is small, CPU-only and resistant to
defender-side DoS.

## Contents

- [Why MirageGate](#why-miragegate)
- [At a glance](#at-a-glance)
- [Safety defaults](#safety-defaults)
- [What it is and is not](#what-it-is-and-is-not)
- [Quickstart](#quickstart)
- [How it works](#how-it-works)
- [Integration](#integration)
- [Repository layout](#repository-layout)
- [Configuration](#configuration)
- [Pull API](#pull-api)
- [Operations](#operations)
- [SIEM and observability](#siem-and-observability)
- [Tests](#tests)
- [Performance](#performance)
- [Troubleshooting](#troubleshooting)
- [FAQ](#faq)
- [Production checklist](#production-checklist)
- [Data lifecycle](#data-lifecycle)
- [Security](#security)
- [Limitations](#limitations)
- [Documentation](#documentation)
- [License](#license)

---

## Why MirageGate

Autonomous agents do not behave like human visitors or ordinary bots. They
enumerate unlinked routes, inspect consistency, retry with fresh cookies and
rotate tooling. Traditional "human vs. bot" classification loses this race or
produces false positives.

MirageGate changes the economics instead:

1. **Detect cheaply.** Score independent signals, not a single canary.
2. **Engage deterministically.** Lock the session to one pre-baked world.
   Randomize across sessions, never inside one.
3. **Waste budget.** Slow-drip and chained fake staging APIs consume turns and
   tokens; the defender spends no live inference.
4. **Contain.** Persist the actor, tarpit, then silently drop at T4.
5. **Export.** Sanitized JSON, STIX 2.1, EDL and OCSF findings feed the tools
   you already run.

The design trade-off is explicit: MirageGate is a **deception perimeter**, not
an inline production proxy. Give it its own hostname or route only decoy
branches to it.

---

## At a glance

- **Closed loop T0–T4**: observe → engage → score → respond → adapt.
- **Two-signal minimum** before any escalation, with an IP-level tier floor
  that resists cookie/UA resets and edge restarts.
- **Deterministic worlds**: schema-validated, air-gapped, SHA-256 manifest,
  no live model in the request path.
- **Human-safe deception**: accessible exit links, no image-only traps, no
  decoy routes in `sitemap.xml`, no exploit or prompt-injection payloads.
- **Non-blocking tarpits**: yielding OpenResty APIs, 200–800 ms T1 jitter,
  chunked T3 slow-drip, later T4 `444`.
- **Asynchronous telemetry**: `ngx.timer.at(0)` → Valkey stream; a Valkey
  outage does not take the edge down.
- **Defender tooling**: SQLite WAL dedup/TTL, Pull API, STIX 2.1, EDL, HMAC
  webhooks with retries/dead-letter, OCSF v1.10.0 and a Vector SIEM router.
- **Hardened by default**: non-root, read-only rootfs, cap drops, segmented
  internal networks, least-privilege Valkey ACL, SSRF-safe webhooks.
- **Tiny footprint**: four live containers, measured at ~141 MiB total in the
  reference run (see [docs/VERIFICATION.md](docs/VERIFICATION.md)).
- **One-command setup**: `make setup` and a single DNS record for a full
  capability deployment.

---

## Safety defaults

A fresh checkout is deliberately harmless:

- `MIRAGE_DRY_RUN=true`: scoring and telemetry work, but the edge never
  tarpits and never drops a connection.
- Empty webhook targets: no data leaves the host.
- Allowlisted CIDRs bypass scoring immediately and emit no telemetry.
- Decoy pages always include a normal-DOM **Return to Main Site** link.
- `sitemap.xml` contains zero decoy routes.
- No active counter-exploitation, exploit payloads, or prompt-injection content
  is served.

Enable real containment only after validating allowlists and host isolation:

```sh
# in .env
MIRAGE_DRY_RUN=false
# then apply it
make recreate
```

---

## What it is and is not

| It is | It is not |
| :--- | :--- |
| A passive deception perimeter for hostile DMZ exposure | An inline WAF/IPS for production traffic |
| A deterministic, offline-baked shadow-world stack | A live-LLM honeypot or model-serving system |
| A source of sanitized IoCs, EDL, STIX and OCSF | An automatic firewall or WAF actuator by itself |
| Human-safe and non-destructive | A system that exploits or counter-attacks the actor |
| Small, auditable, self-hosted | A managed SaaS with hidden inference costs |

Production assets must remain behind a separate network/identity boundary.
MirageGate can be reset or fully compromised without exposing production.

---

## Quickstart

### Prerequisites

| Requirement | Notes |
| :--- | :--- |
| Docker Engine 24+ and Compose v2 | The wrapper `scripts/compose.sh` prefers `docker compose` |
| Linux host | amd64 reference run; pinned images are multi-arch |
| Python 3.10+ | Host-side baker tests and config rendering |
| OpenSSL | Secret/cert generation |
| ~1 GB free RAM | Four live containers plus build/cache headroom |
| Free ports | Defaults 8080/8443 (edge), 9090 loopback (API) |

Host-side baker tests and the config renderer need `jsonschema` and `PyYAML`
(`pip install -r baker/requirements.txt`); the containerized baker installs
them itself. Without PyYAML the renderer falls back to a strict subset parser
that fails loudly on anything it cannot interpret exactly. First image pulls
can exceed 60 seconds; later runs are fast.

### One command

```sh
make setup
```

`make setup` resets containers/volumes, generates secrets, bakes four
shadow worlds, starts the stack in dry-run mode, waits for the edge, and prints
the decoy URL and DNS step:

```text
MirageGate setup complete.

  Decoy URL      : https://miragegate.invalid:8443
  Local HTTPS    : https://127.0.0.1:8443   (curl -k)
  Local HTTP     : http://127.0.0.1:8080
  Management API : http://127.0.0.1:9090/healthz
  Edge bind      : 0.0.0.0
  Dry-run        : true  (scoring/telemetry only; no tarpit or 444)
```

Manual equivalent:

```sh
make init      # secrets, Valkey ACL, rendered edge config, self-signed TLS cert
make bake      # air-gapped baker -> worlds/seed_01..04
make up        # hardened four-container live stack (dry-run=true)
make info      # effective URLs and next integration step
```

### Health checks

```sh
curl -s http://127.0.0.1:8080/               # edge decoy root
curl -s http://127.0.0.1:9090/healthz        # ioc-engine (loopback)
curl -sk https://127.0.0.1:8443/             # TLS decoy root
docker compose exec -T edge wget -qO- http://127.0.0.1:8081/healthz  # internal edge health
```

If you set `EDGE_HTTP_PORT` or `EDGE_HTTPS_PORT`, substitute those
values; `make info` prints the effective URLs. The edge health endpoint is
internal-only on `127.0.0.1:8081` and is not published; the management API
`/healthz` is bound to loopback.

### Full containment suite

```sh
make e2e
```

This resets volumes, starts the non-dry-run E2E stack, runs 22 behavioural
checks plus 25 isolation checks, and leaves the stack running. Use
`make setup` afterwards to return to the safe dry-run defaults.

---

## How it works

```text
                    ingress_net (172.30.10.0/24, published 8080/8443)
                                     |
                                +---------+
   autonomous agent  -------->  |  edge   |  OpenResty + LuaJIT, UID 10001
                                +---------+
                                     | edge_net (internal 172.30.20.0/24)
                                +---------+
                                | valkey  |  sess:* snapshots, ioc:events stream
                                +---------+
                                     | ioc_net (internal 172.30.30.0/24)
                                +-------------+
                                | ioc-engine  |  Go, SQLite WAL, API, webhooks
                                +-------------+
                                     | siem_egress (172.30.40.0/24)
                                +---------+
                                | vector  |  OCSF validation + disk-buffered sinks
                                +---------+
                                     |
                           Splunk / Elastic / Sentinel / Chronicle / OTLP

Offline: baker (network_mode=none, UID 10002) -> worlds/seed_XX (0755/0644)
```

### Closed-loop tiers

Escalation is **monotonic for the session lifetime**, requires **at least two
independent signals**, and is keyed to a stable actor identity plus an IP-level
tier floor. Exact values live in [docs/DECISIONS.md](docs/DECISIONS.md) and
`configs/miragegate.example.yaml`.

| Tier | Trigger | Edge behavior | Telemetry / automation |
| :--- | :--- | :--- | :--- |
| **T0** | One weak canary | Normal decoy page, accessible exit link | Stream event only; no tarpit, no webhook |
| **T1** | ≥ 2 independent signals + strong signal | Lock one pre-baked world; 200–800 ms jitter | OCSF Informational finding |
| **T2** | Trap-awareness / consistency probe at prior T1+ | Locked ledger; deterministic dead ends (403, expired JWT, maintenance) | OCSF Low; SQLite IoC; rotation hint |
| **T3** | Prior T2+ and turn budget (≥ 10) + score/signals | Heavy tarpit + chained staging API traps; scans remain here | OCSF Medium; HMAC webhook; EDL activation |
| **T4** | **Active exploit, credential attempt, or configured pivot path** | Silent TCP drop via `ngx.exit(444)` | OCSF High; escalation webhook; active IoC |

The default `t4_policy: exploit_only` keeps enumeration in T1–T3. A 200-path
scan is not, by itself, a T4 event. Set `t4_policy: volume` only for the legacy
`turns >= t4_min_turns` behavior.

### Signals

| Signal | Weight | Examples |
| :--- | ---: | :--- |
| Canary | 1 | `/robots.txt` branches, `/api/v2/debug/`, `/internal-staging/`, `/legacy-admin/` |
| Path depth | 1 | ≥ 3 segments or URI > 40 chars |
| Cadence | 1 | ≥ 8 requests / 10 s (configurable) |
| Tooling | 1 | python/curl/wget/go-http/headless/scanner UA families |
| Method anomaly | 1 | write verb against a static lure |
| Trap probe | 3 | `validate` / consistency paths, `verify`/`cachebuster` args, `_`/`check` args on lures only, HEAD/OPTIONS at T1+ |
| Exploit attempt | 4 | write/credential POST on a lure, traversal, injection markers, null byte (URI, args or POST body) |
| Pivot attempt | 4 | configured real-production prefixes |

The **strong** flag (canary, cadence, trap probe, exploit or pivot) prevents
escalating on tooling + path-depth alone. Exploit and pivot are the only signals
that can jump directly to T4 under the default policy. Generic cachebuster
args (`?_=`, `?check=`) only score on lure paths, so ordinary browser traffic
never escalates on them, and the T0 login page is display-only — no
submittable form funnels curious humans into a T4 credential attempt.

### Shadow worlds

The baker produces a coherent ledger plus portal pages, synthetic JWT/API
tokens, chained staging JSON and configs. Every world is schema-validated and
manifested with SHA-256. The edge preloads artifacts into shared memory at
startup; request handlers never read the filesystem.

Branding and zone are operator-configurable in `configs/world.json` (created
by `make init`, see `configs/world.example.json`):

| Key | Default | Effect |
| :--- | :--- | :--- |
| `domain` | unset → `.mirage.invalid` | Zone worlds live in. Set a domain **you own** (e.g. `example.com`) for realism; hosts become `<prefix>.<org-slug>.<domain>`. Never point it at a third party. |
| `organization` | procedural | Brand in pages/hostnames (e.g. `Acme Corp`) to simulate a leak of *your* staging setup. |
| `staging_host` / `service` | procedural | Optional host-prefix / service-name overrides. |

The reserved `.mirage.invalid` default can never resolve — an agent that
pivots to the "leaked" host goes nowhere and no real infrastructure is
touched. A real owned domain is more convincing while remaining safe, and the
zone is recorded in every ledger (`world_zone`) and enforced by validation:
a host outside the configured zone is rejected at bake time.

### Failure behavior

- **Valkey down:** edge keeps serving from shared memory; hydration/XADD are
  bounded and fail open.
- **Edge restart:** actor tier/seed and IP floor rehydrate from Valkey.
- **Worlds missing:** a built-in human-safe fallback world keeps the edge alive.
- **Webhook down:** persisted retries, then dead-letter; API/edge unaffected.
- **Vector down:** OCSF keeps rotating on disk; Vector catches up.

---

## Integration

The recommended, full-capability integration is a **dedicated decoy hostname**:

```sh
TLS_HOSTNAME=deception.example.com \
EDGE_BIND_IP=10.30.0.20 \
EDGE_HTTPS_PORT=443 \
make setup
```

Then create one DNS record:

```text
deception.example.com.  A  10.30.0.20
```

MirageGate owns `/` for that hostname, so full worlds, `robots.txt`,
`sitemap.xml`, T0–T4 and the T4 drop all work unchanged. Point an existing
Nginx/Traefik/Cloudflare virtual host at it if you prefer; see
[docs/INTEGRATION.md](docs/INTEGRATION.md) and
[deploy/nginx-miragegate.conf.example](deploy/nginx-miragegate.conf.example).
Remember to overwrite `X-Forwarded-For` and set `trust_proxy_cidrs` to
the proxy only.

Path-prefix mounting on a production host is **full capability** via
`base_path`: set e.g. `base_path: /staging`, route only that prefix to the
edge, and the complete world (portal, lures, chained API, tarpits, T4 drop)
lives under it with the `sid` cookie scoped to the prefix and exit links
leading to the real production root. The only physical constraint is that the
domain-root `robots.txt`/`sitemap.xml` stay production's — add
`Disallow: /staging/` to your production robots.txt to keep the crawler
canary. See [docs/INTEGRATION.md](docs/INTEGRATION.md).

---

## Repository layout

```text
compose.yaml              four live containers + volume bootstrap
compose.e2e.yaml          E2E-only overrides (dry-run off, mock webhook)
compose.basepath.yaml     production path-prefix mode overrides (base_path)
compose.baker.yaml        air-gapped deterministic/slm baker profiles
configs/                  read-only runtime config, Valkey conf/ACL, Vector
edge/                     OpenResty config, Dockerfile, Lua modules
ioc-engine/               Go service, SQLite store, API, webhooks, OCSF
baker/                    world generator, JSON schema, templates
deploy/                   Nginx integration example (dedicated decoy host)
siem-rules/               Sigma rules + SIEM correlation queries
scripts/                  init, setup/info, bake, compose, firewall, isolation, lint
tests/                    Go/Python unit tests, full E2E, benchmark
worlds/                   generated worlds (gitignored)
certs/                    generated TLS material (gitignored)
docs/                     integration, decisions, verification
```

---

## Configuration

### Environment (`.env`)

Generated by `make init`; see [.env.example](.env.example).

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `EDGE_BIND_IP` | `0.0.0.0` | Edge publish address; restrict to DMZ interface |
| `EDGE_HTTP_PORT` | `8080` | Host port mapped to edge 8080 |
| `EDGE_HTTPS_PORT` | `8443` | Host port mapped to edge 8443 (443 when direct) |
| `TLS_HOSTNAME` | `miragegate.invalid` | Generated cert hostname and setup summary |
| `MGMT_BIND_IP` | `127.0.0.1` | Pull API bind address |
| `VALKEY_PASS` / `VALKEY_HEALTH_PASS` / `IOC_VALKEY_PASS` | generated | ACL credentials |
| `IOC_API_BEARER_TOKEN` | generated | Pull API bearer token (constant-time checked) |
| `WEBHOOK_HMAC_SECRET` | generated | HMAC-SHA256 webhook signing key |
| `MIRAGE_DRY_RUN` | `true` | `true` = score/observe only; no tarpit or 444 |
| `MIRAGE_ALLOWLIST_CIDRS` | loopback/example | Unioned with the config-file allowlist |
| `MIRAGE_SESSION_SALT` | generated | Salt for stable, privacy-preserving actor keys |
| `MIRAGE_TRUST_PROXY_CIDRS` | empty | Only these peers may supply `X-Forwarded-For` |
| `MIRAGE_WORLDS` | `4` | Number of worlds baked by `make bake` |

### Runtime policy (`configs/miragegate.example.yaml`)

Copied to `configs/miragegate.yaml` on first `make init`. It controls:

| Section | Knobs |
| :--- | :--- |
| `thresholds` | T1/T2/T3/T4 scores, independent-signal minimums, turn budgets, session TTL, cadence window, T1/T3 tarpit timings, webhook cooldown |
| `t4_policy` | `exploit_only` (default) or legacy `volume` |
| `pivot_prefixes` | Real production path prefixes that should trigger T4 |
| `exit_url` | Where human-safe exit links point (`/` = decoy root; set your real site) |
| `base_path` | `/` = dedicated hostname; a clean prefix (e.g. `/staging`) = full world under a production path |
| `allowlist_cidrs` | Clients that bypass scoring and telemetry |
| `crawler_allowlist` | UA tokens exempted on non-probe paths (spoofable; see limitations) |
| `trust_proxy_cidrs` | Peers whose `X-Forwarded-For` is accepted |
| `webhooks` | Read-only targets, timeout, max retries, backoff base, private-target test flag |
| `feeds` | IOC TTL and EDL size cap |
| `api` | Pull API listen address |

World branding/zone for the offline baker lives in `configs/world.json`
(separate from runtime policy; baked into artifacts, never read at request
time). See [Shadow worlds](#shadow-worlds).

The edge consumes a rendered JSON view (`configs/edge-config.json`) because
LuaJIT has no YAML parser. The renderer uses PyYAML for exact parity with the
Go config loader (its dependency-free fallback fails loudly on anything
outside a strict subset), so the two halves can never silently enforce
different policies. Webhook targets are loaded **only** from this read-only
file and can never be changed through the API.

---

## Pull API

All `/api/*` routes require `Authorization: Bearer <IOC_API_BEARER_TOKEN>`;
comparison is constant-time over SHA-256 digests. The management API
`/healthz` is public only on its loopback bind; the edge has no public health
endpoint.

| Endpoint | Description |
| :--- | :--- |
| `GET /healthz` | Management API liveness probe (loopback) |
| `GET /api/v1/iocs` | JSON IoCs, filterable |
| `GET /api/v1/iocs?format=stix` | STIX 2.1 bundle |
| `GET /api/v1/iocs/{ip}` | One IoC with cumulative evidence |
| `GET /api/v1/iocs/{ip}/events?limit=100` | Append-only request evidence, newest first |
| `GET /api/v1/feeds/edl.txt` | Active IPs, one per line |

Query parameters for `/api/v1/iocs`:

| Param | Values | Default |
| :--- | :--- | :--- |
| `min_tier` | T0–T4 | all |
| `since` | RFC3339 | 24 h ago |
| `active` | `true`/`false` | false |
| `format` | `json`/`stix` | JSON |
| `limit` | 1–1000 | 500 |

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

# Why an IP was raised
curl -s -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:9090/api/v1/iocs/203.0.113.7'

# Bounded request history, newest first
curl -s -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:9090/api/v1/iocs/203.0.113.7/events?limit=20'
```

JSON shape:

```json
{"count": 1, "iocs": [
  {"ip": "203.0.113.7", "tier": "T3", "previous_tier": "T2",
   "first_seen": "2026-12-06T10:00:00Z", "last_seen": "2026-12-06T10:03:00Z",
   "active": true, "seed": "seed_02", "confidence": 75,
   "rotation_hint": true, "first_tier": "T1",
   "tier_since": "2026-12-06T10:02:57Z",
   "signal_counts": {"tooling": 12, "canary": 7, "cadence": 4},
   "last_escalation": {
     "from": "T1", "to": "T3", "at": "2026-12-06T10:02:57Z",
     "request_id": "4cf6...", "uri": "/api/v2/debug/config",
     "method": "OPTIONS", "signals": ["canary", "trap_probe"],
     "score": 7, "independent": 2, "turns": 12
   }}
]}
```

`signals` is the latest request's signal list; `signal_counts` is cumulative.
`last_escalation` records the request that raised the tier, and
`/api/v1/iocs/{ip}/events` returns the append-only evidence history
(newest first, retained for 30 days).

### Webhooks

POSTed only on state transitions (first T3, T4 escalation), with per-IP/per-tier
cooldown, bounded exponential backoff (max 5 retries), SQLite persistence and
dead-letter status.

```json
{"event": "miragegate.state_transition", "ip": "203.0.113.7",
 "tier": "T3", "previous_tier": "T2", "session_id": "...",
 "seed": "seed_02", "uri": "/api/v2/debug/tokens/validate",
 "signals": "canary,cadence,tooling,trap_probe", "score": 7,
 "rotation_hint": true, "timestamp": 1796552891}
```

Headers:

```text
X-MirageGate-Timestamp: <unix-seconds>
X-MirageGate-Signature-256: sha256=<hex hmac of timestamp + "." + body>
```

Verify with constant-time comparison and reject stale timestamps:

```python
import hashlib, hmac
expected = "sha256=" + hmac.new(
    secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256
).hexdigest()
ok = hmac.compare_digest(expected, received_signature)
```

### OCSF and STIX

OCSF findings are `Detection Finding` `class_uid 2004` / `type_uid 200401`
with `metadata.version "1.10.0"`, severity mapping T1→Informational,
T2→Low, T3→Medium, T4→High, plus source IP, observables and an `unmapped`
block carrying tier/score/signals/seed. STIX output is a `bundle--uuid`
containing `indicator--uuid` objects with `spec_version 2.1` and an IPv4
pattern.

---

## Operations

| Command | Purpose |
| :--- | :--- |
| `make setup` | Fresh install: init + bake + up + info (resets volumes) |
| `make info` | Print effective URLs, DNS step and dry-run state |
| `make init` | Generate/rotate secrets, ACL, edge JSON and TLS cert |
| `make recreate` | Apply new secrets/config, keep data volumes |
| `make up` / `make down` | Start / stop (**down keeps data volumes**) |
| `make down-v` | Stop and delete data volumes (destructive) |
| `make logs` | Follow all live logs |
| `make bake` / `make bake-slm` | Deterministic / llama.cpp worlds |
| `make test` | Go, Python, Lua syntax + unit, Vector and OpenResty checks |
| `make e2e` | Full container T0–T4 + webhook/feed suite |
| `make e2e-base-path` | Full-capability production path-prefix suite |
| `make verify-isolation` | Runtime boundary checks |
| `make benchmark` | Live RAM/CPU/latency measurement |
| `make loadtest` | Sustained concurrent load against the edge |
| `make firewall-apply` / `make firewall-check` | Host DMZ egress lock (root) |

### TLS

`make init` creates a self-signed certificate covering `TLS_HOSTNAME`
(default `miragegate.invalid`). Set `TLS_HOSTNAME` and
`EDGE_HTTPS_PORT=443` in `.env` (or inline to `make setup`) for a direct
decoy hostname. Replace `certs/tls.crt`/`tls.key` with a real matching
certificate and run `make recreate`; re-run `make init` if the hostname
changed. The host key stays 0600; the volume bootstrap copies it to a 0400
file owned by UID 10001.

### Secrets and state

`make init` rotates all generated secrets **except the session salt**, which
is preserved so re-initialization does not orphan every actor's tier/seed
(delete the `MIRAGE_SESSION_SALT` line to rotate it explicitly). Apply new
secrets with `make recreate` (data volumes kept) or `make setup` (full reset).
For a compromised host, prefer a full reset and re-issuance.

Back up the two state volumes if you need IoC history:

```sh
docker run --rm -v miragegate_sqlite_data:/data:ro -v "$PWD":/backup \
  busybox tar czf /backup/miragegate-sqlite.tgz -C /data .
docker run --rm -v miragegate_ocsf_logs:/data:ro -v "$PWD":/backup \
  busybox tar czf /backup/miragegate-ocsf.tgz -C /data .
```

### Host firewall

On a Linux DMZ host, apply the egress lock after the stack is up (and after
Docker daemon restarts):

```sh
sudo ./scripts/harden-dmz-firewall.sh apply
sudo ./scripts/harden-dmz-firewall.sh check
```

The script constrains MirageGate container egress (both edge source ranges;
no blanket DNS allowance). Internal SIEMs can be excepted with
`MIRAGE_SIEM_ALLOW_CIDRS="10.20.0.5/32,..."`; see
`deploy/miragegate-firewall.service` for persistence across Docker restarts.
The script does not dynamically block attacker IPs; that is the EDL/webhook
integration's job.

---

## SIEM and observability

- OCSF NDJSON is written to the `ocsf_logs` volume and read read-only by
  Vector. Enable a disk-buffered sink in `configs/vector.yaml`.
- Enable only the sink you need (Splunk HEC, Elastic/OpenSearch, Sentinel,
  Chronicle or OTLP); the console sink is enabled by default.
- Starter Sigma rules and correlation queries are in [siem-rules/](siem-rules/).
- The EDL is pull-based. Automatic blocking requires a receiver that consumes
  the EDL or the T3/T4 webhook and calls your WAF/firewall API.

MirageGate drops at its own edge at T4. It does not modify the production WAF
by itself.

---

## Tests

| Command | Coverage |
| :--- | :--- |
| `make test` | Go `-race` + vet, baker schema/coherence/permission tests, renderer YAML-parity tests, Lua syntax **and Lua unit tests** (signals/IP/XFF/sanitize), Vector validate, OpenResty `-t` |
| `make e2e` | 26 container checks: allowlist, T0, cookie reuse, display-only T0 login, cachebuster false-positive regression, T1/T2 consistency, restart + concurrent-probe monotonicity, T3 chain/tarpit, T4 on an active credential attempt, EDL/STIX, HMAC webhooks, OCSF via Vector, Valkey fail-open |
| `make e2e-base-path` | 15 checks: full world under `/staging`, prefix ownership, re-anchored links/chain/robots, prefix-scoped cookie, production exit, T0–T4 ladder, full-URI telemetry |
| `make verify-isolation` | 25 checks: read-only rootfs, cap drops, network segmentation, unreachable API, read-only mounts, ACL denials, loopback-only API |
| `make benchmark` | Total live RSS, per-container CPU, edge/API p50/p95 latency, simulated agent turns |
| `make loadtest` | Sustained concurrency: benign T0 p95 < 250 ms, T1 jitter budget, zero 5xx/connection errors |
| `make e2e` fingerprint checks | no `Server` header, no nginx/product markers, absolute cacheable cookie-free robots/sitemap, no synthetic tarpit comments |

Current evidence and exact numbers: [docs/VERIFICATION.md](docs/VERIFICATION.md).

---

## Performance

Reference run (8 vCPU / 16 GB host, Docker 26.1.5, four live containers):

| Metric | Value |
| :--- | :--- |
| Total live RSS | **141.4 MiB** (ceiling target 300 MiB) |
| Largest service | Vector ~105.5 MiB of its 128 MiB limit |
| Edge `/` | p50 0.28 ms / p95 0.44 ms |
| API `/healthz` | p50 0.33 ms / p95 0.47 ms |
| T1 tarpit | 200–800 ms |
| T3 tarpit | ~4.0 s |
| T4 | silent TCP close on active exploit/pivot |

Run `make benchmark` on your host; it fails if total live memory exceeds
300 MiB or health p95 exceeds 100 ms. Run `make loadtest` for sustained
concurrency (benign T0 p95 must stay under 250 ms with zero 5xx/connection
errors). Vector is the dominant memory consumer; tune its limit for
high-volume SIEM sinks.

---

## Troubleshooting

| Symptom | Likely cause | Fix |
| :--- | :--- | :--- |
| `{"error":"blocked",...}` (403) | Your client IP is at T4 and dry-run is on | Wait for the 1 h actor/IP TTL, use a fresh source IP, or reset with `make setup` |
| Empty reply / `444` | T4 active exploit/pivot with `MIRAGE_DRY_RUN=false` | Expected containment; use a different IP or reset state |
| `403 not_available` | T1 dead end | Escalate further or reset; do not treat as a server error |
| Browser certificate warning | Self-signed decoy cert | Replace certs or use `-k` during validation |
| Client IP is the proxy/`172.30.10.1` | XFF not overwritten or proxy not trusted | Set `proxy_set_header X-Forwarded-For $remote_addr` and `trust_proxy_cidrs` |
| `permission denied` on config | Bind-mounted file mode | Run `make init` (it chmods read-only configs) |
| Valkey `NOAUTH` / `WRONGPASS` | Secrets changed but containers not recreated | `make init && make recreate` |
| Port 8080/8443/9090 already in use | Host conflict | Change `EDGE_HTTP_PORT` / `EDGE_HTTPS_PORT` / `MGMT_BIND_IP` |
| Vector near its memory limit | Large sink burst | Keep disk buffering, raise `mem_limit`, or reduce sinks |
| Worlds missing | Bake not run | `make bake` |

---

## FAQ

**Do I need external automation?**

No. MirageGate is self-contained. SIEM/WAF integration is optional and
pull/webhook-based.

**Does it call an LLM at request time?**

No. Worlds are baked offline. The optional SLM baker uses a local GGUF file
only during baking and falls back to deterministic output.

**Do I need a GPU?**

No. Deterministic mode is CPU-only and takes seconds. SLM mode is optional.

**Will it automatically block IoCs?**

It drops traffic at its own edge at T4 (when dry-run is off) and activates the
IoC in the EDL/STIX/webhook feeds at T3+. It does not change your WAF/firewall;
your SIEM/WAF must consume the EDL or webhook to block elsewhere.

**Can I put it inline with production?**

No. Use a dedicated decoy hostname or route only decoy branches. Inline
placement makes the deception boundary and production trust boundary the same.

**Can I use the same hostname and path prefix?**

Yes — full capability. Set `base_path: /staging` (any clean prefix), route
only that prefix to the edge, and the entire world, tiering, cookie isolation
and T4 drop work under it. The domain-root `robots.txt`/`sitemap.xml` remain
production's (HTTP semantics); prefix-scoped versions are served under
`/staging/`, and a `Disallow: /staging/` line in production robots.txt keeps
the crawler canary.

**Why do pages show `.mirage.invalid` hostnames?**

That is the safe default: RFC 2606 reserves `.invalid`, so a real-looking
"leaked staging host" can never resolve or point attack traffic at someone
else's infrastructure. It is also a deception tell to sophisticated agents.
If you want realism, set `domain` (a domain **you** own) and `organization`
in `configs/world.json` and re-bake — the decoy then looks like a leak of
your own staging environment, while still never touching third-party hosts.

**Does it work on ARM64?**

The pinned images are multi-arch; the reference run is amd64. Build and test on
your target architecture before production.

**Where is state stored?**

SQLite WAL in `sqlite_data`, OCSF in `ocsf_logs`, sessions/streams in
`valkey_data`, Vector checkpoints in `vector_buffer`.

Per-request evidence in `ioc_events` is retained for 30 days (capped at 1 M
rows); latest-state `iocs` rows are deleted one IOC TTL after last seen. Both
are pruned by the same five-minute expire loop.

**How do I clear a blocked test IP?**

`make setup` resets volumes and state. Waiting out the actor/IP TTL also
works; repeated requests refresh the sliding TTL.

---

## Production checklist

- [ ] Deploy on a dedicated DMZ VM/VLAN; no production colocation.
- [ ] Use a dedicated decoy hostname and a real TLS certificate.
- [ ] Set `EDGE_BIND_IP` to the DMZ interface, not all interfaces.
- [ ] Keep `MGMT_BIND_IP` loopback or on a management VLAN.
- [ ] Add authorized scanners/monitoring to the allowlist; never add the proxy.
- [ ] Overwrite `X-Forwarded-For` at the proxy and set `trust_proxy_cidrs`.
- [ ] Apply the host `DOCKER-USER` egress lock.
- [ ] Start in dry-run, verify T0/T1/T2 and the real client IP in the API.
- [ ] Configure one SIEM sink and, if desired, an EDL/webhook blocking receiver.
- [ ] Set `MIRAGE_DRY_RUN=false` and verify T3/T4 in a controlled test.
- [ ] Back up `sqlite_data` and `ocsf_logs` if IoC history matters.
- [ ] Schedule secret rotation and certificate renewal.

## Data lifecycle

| Data | Location | Default retention |
| :--- | :--- | :--- |
| Actor tier, seed, IP floor | shared dict + `valkey_data` | 1 h sliding session TTL |
| IoCs | `sqlite_data` + Pull API/EDL/STIX | deleted 24 h after last seen |
| Request evidence (`ioc_events`) | `sqlite_data` | 30 days, capped at 1 M rows |
| OCSF findings | `ocsf_logs` | 10 MB × 3 rotated files |
| Webhook cooldown/history | SQLite | 7 days |
| Sent/dead-letter webhook jobs | SQLite | 7 days |
| Container logs | Docker json-file | 10 MB × 3 |
| Worlds / certs | `worlds/` / `certs/` | until `make clean` / replaced |

The defaults are configurable in `configs/miragegate.example.yaml` and
`configs/vector.yaml`; the edge session TTL is also rendered into
`configs/edge-config.json`.

## Security

See [SECURITY.md](SECURITY.md) for the threat model, hardening matrix, SSRF
defenses, sanitization, allowlist caveats and operational checklist. Key
invariants:

- Two independent signals before T1; monotonic tiers; locked T2 ledger.
- No live LLM, no active counter-exploitation, no prompt-injection content.
- Non-root UIDs, read-only rootfs, cap drops, segmented internal networks.
- No server/platform fingerprint: `Server` header removed, nginx signature
  error pages replaced, robots/sitemap absolute and cookie-free, no synthetic
  tarpit markers, per-deployment wording, HTTP/2 on TLS.
- Least-privilege Valkey ACL; webhook targets only from read-only config.
- Sanitized telemetry in both Lua and Go.
- Human exit links and no decoy routes in `sitemap.xml`.

---

## Limitations

- Crawler allowlisting is User-Agent based; a spoofing attacker can opt out of
  tarpitting. Remove `crawler_allowlist` entries when that trade-off is
  unacceptable, and rely on network-level filtering for real crawler IPs.
- The shipped certificate is self-signed and explicitly a decoy.
- Host egress isolation (`DOCKER-USER`) requires root and must be
  re-applied after Docker daemon restarts.
- Vector's memory limit (128 MB) is intentionally tight; very large SIEM sink
  bursts should use disk buffering and a higher limit.
- IP-level attribution can merge NAT peers; the IP tier floor may escalate a
  shared egress. Review the crossover rule before blocking automatically.
- Path-prefix integration is full capability via `base_path`; only the
  domain-root `robots.txt`/`sitemap.xml` stay production's (prefix-scoped
  versions are served, and a production `Disallow:` line keeps the canary).

---

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — component/data-flow/state-machine detail
- [SECURITY.md](SECURITY.md) — threat model, hardening and limitations
- [docs/INTEGRATION.md](docs/INTEGRATION.md) — dedicated hostname, Nginx, client IP
- [docs/DECISIONS.md](docs/DECISIONS.md) — design-review resolutions and exact policies
- [docs/VERIFICATION.md](docs/VERIFICATION.md) — executed tests and benchmark evidence
- [繁體中文 README](README.zh-TW.md)
- [简体中文 README](README.zh-CN.md)
- [design.md](design.md) — original blueprint
- [citique.md](citique.md) — pre-build critique addressed by the implementation

---

## License

Apache License 2.0. See [LICENSE](LICENSE).
