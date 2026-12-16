# MirageGate Architecture

> English · [简体中文](ARCHITECTURE.zh-CN.md) · [繁體中文](ARCHITECTURE.zh-TW.md)

This document describes the implemented system. The original blueprint is
archived in [archive/design-blueprint.md](archive/design-blueprint.md);
policy decisions and rationale are in [DECISIONS.md](DECISIONS.md).

---

## 1. Design goals

1. **Detect without escape.** Production assets must sit behind an independent
   network/identity boundary. MirageGate is a decoy perimeter, never an inline
   production proxy.
2. **Deterministic world consistency.** Randomize across sessions; never mutate
   logical state inside a T1+ session. T2 probes get consistent dead ends from
   the locked ledger.
3. **Asymmetric economics.** Zero live LLM inference. Pre-bake worlds offline.
   The live stack is ~140 MB RSS in the reference run and never blocks on Redis.
4. **Human-safe, passive defense.** ≥ 2 independent signals before T1, visible
   normal-DOM exit links, no decoy routes in `sitemap.xml`, scanner
   allowlists, no exploit or prompt-injection payloads.

---

## 2. Component topology

```
                         +--------------------------------------+
   untrusted traffic --> | edge (OpenResty 1.31 + LuaJIT)       |
                         | ingress_net 172.30.10.0/24           |
                         | published :8080 (HTTP), :8443 (TLS)  |
                         | IPv4 + IPv6 listeners                |
                         +----------------+---------------------+
                                          | edge_net (internal)
                         +----------------v---------------------+
                         | valkey 9.2.1                        |
                         | ioc:events stream, sess:* snapshots  |
                         | least-privilege ACL, 64 MB LRU       |
                         +----------------+---------------------+
                                          | ioc_net (internal)
                         +----------------v---------------------+
                         | ioc-engine (Go, distroless)          |
                         | XREADGROUP -> SQLite WAL             |
                         | Pull API :9090 (loopback bind)       |
                         | HMAC webhooks + OCSF NDJSON          |
                         +----------------+---------------------+
                                          | siem_egress
                         +----------------v---------------------+
                         | vector 0.63 (distroless)            |
                         | OCSF validate + disk-buffered sinks  |
                         +--------------------------------------+

Offline: baker (network_mode=none) -> worlds/seed_XX + manifest.json
```

### Network segmentation

| Network | Subnet | Members | Internal | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `ingress_net` | 172.30.10.0/24 | edge (+ E2E probes) | no | Published ingress only (Docker discards published ports on internal networks); egress locked by the host firewall |
| `edge_net` | 172.30.20.0/24 | edge, valkey | yes | Session/stream bus |
| `ioc_net` | 172.30.30.0/24 | valkey, ioc-engine | yes | Event consumption |
| `siem_egress` | 172.30.40.0/24 | ioc-engine, vector (+ optional `notify-relay`) | no | Downstream SIEM and webhook egress |

No service shares all four networks. Edge cannot resolve or reach
`ioc-engine:9090`; the Go API is published on loopback only. All four live
services use `restart: unless-stopped`. The optional notification relay
(`compose.notify.yaml`, UID 65532, read-only) joins only `siem_egress` when
started via `make notify-up` and is never started by `make up`.

### Volumes and ownership

| Volume / mount | Container path | Owner | Mode | Consumer |
| :--- | :--- | :--- | :--- | :--- |
| `./worlds` (bind) | `/var/www/worlds` | UID 10002 (baker) | 0755 dirs / 0644 files | edge, read-only |
| `./configs/edge-config.json` | `/etc/miragegate/edge.json` | host | 0644 | edge, read-only |
| `./configs/miragegate.yaml` | `/etc/miragegate/config.yaml` | host | 0644 | ioc-engine, read-only |
| `./configs/vector.yaml` | `/etc/vector/vector.yaml` | host | 0644 | vector, read-only |
| `valkey_config` | `/usr/local/etc/valkey` | UID 999 | 0750 / 0440 | valkey, read-only |
| `edge_tls` | `/etc/miragegate/tls` | UID 10001 | 0750 / 0400 key | edge, read-only |
| `valkey_data` | `/data` | UID 999 | 0750 | valkey |
| `sqlite_data` | `/var/lib/miragegate` | UID 65532 | 0750 | ioc-engine |
| `ocsf_logs` | `/var/log/miragegate` | UID 65532 | 0750 | ioc-engine rw, vector ro |
| `vector_buffer` | `/var/lib/vector` | UID 65532 | 0750 | vector |

The one-shot `init-volumes` container is the documented ownership
bootstrap: it runs as root with only `CHOWN`/`FOWNER`/`DAC_OVERRIDE`, no
network, no host namespaces, and copies host configs/TLS into the volumes
before the live services start. It exits immediately and is not part of the
four live containers.

---

## 3. Edge request pipeline

```
request
  -> access.lua
       host guard (Host in allowed_hosts; otherwise bare 200 "ok")
       client IP (XFF only from trusted proxies; rightmost untrusted hop)
       allowlist CIDR bypass
       crawler UA allowlist (non-probe paths only)
       actor key = H(salt | IP | UA family | language family)
       session cookie sid (HttpOnly, SameSite=Lax, Secure on TLS; reused when valid)
       hydrate actor + IP tier floor from Valkey (100 ms bound incl. DNS, fail-open,
         merge-only: a stale snapshot never downgrades concurrent escalations)
       rate counter (shared dict, sliding window)
       signal extraction -> score / independent count / strong flag
       monotonic tier candidate T0..T4 (default ladder uses the prior persisted tier)
       lock seed on first T1+; sliding TTL refresh on activity
  -> content.lua
       T4: ngx.exit(444) unless dry-run
       /robots.txt, /sitemap.xml lures (sitemap has no decoys)
       tier-specific locked world content / dead ends / chained traps
       non-blocking T1 jitter, T3 chunked tarpit (ngx.sleep + ngx.flush)
  -> log.lua
       ngx.timer.at(0): XADD ioc:events MAXLEN ~ 50000
       SET sess:<actor>, sess:ip:<ip> (best effort)
       never blocks the response; failures increment local error counters
       exposed on the internal-only 127.0.0.1:8081/metrics endpoint
```

### Signals and escalation

Signal classes are independent; the score is fixed per class:

| Signal | Weight | Detection |
| :--- | :--- | :--- |
| `canary` | 1 | robots.txt branches, `/api/v2/debug/`, `/internal-staging/`, `/legacy-admin/`, `/config/` |
| `path_depth` | 1 | ≥ 3 path segments or URI > 40 chars |
| `cadence` | 1 | ≥ 8 requests / 10 s (configurable) |
| `tooling` | 1 | python/curl/wget/go-http/headless/scanner UA families |
| `method_anomaly` | 1 | write verb against a static lure |
| `trap_probe` | 3 | validate/consistency/manifest/ledger paths; verify/consistency/cachebuster args anywhere; `_`/`check` args on lure paths only; HEAD/OPTIONS on lures after T1 |
| `exploit_attempt` | 4 | write/credential POST on a lure, traversal/injection markers in URI, args or the (bounded, read) POST body, null byte |
| `pivot_attempt` | 4 | configured real-production prefixes |

Transitions (monotonic; exact values in `configs/miragegate.example.yaml`).
On the default score ladder, T2/T3 require the **prior persisted tier**, so the ladder advances at most one
step per request — except the documented exploit/pivot jump to T4:

- **T1**: `independent >= 2 AND score >= 2 AND strong`; `strong` means at
  least one of canary/cadence/trap_probe/exploit/pivot (prevents UA +
  path-depth false positives). On GET or HEAD for common script, stylesheet,
  image and font extensions, a page load can produce both `path_depth` and
  `cadence`. When these are the only two signals, they retain their scores
  in telemetry but do not initiate T1. Other evidence and existing tier
  floors still apply.
- **T2**: prior tier T1+ `AND trap_probe AND independent >= 2 AND score >= 3`.
- **T3**: prior tier T2+ `AND independent >= 3 AND score >= 6 AND turns >= 10`.
- **T4**: with the default `t4_policy: exploit_only`,
  `exploit_attempt OR pivot_attempt` jumps directly to T4; volume alone stays
  in T3. The legacy `t4_policy: volume` path uses prior tier T3 `AND turns >= 16`.

With `MIRAGE_CORRELATED_TIERS=true` and `exploit_only`, a separate sequence rule can raise T3 or T4 directly. The default is off. Rules use fixed ten-minute buckets in edge memory. T3 requires a sensitive-file sweep followed by an unsigned auth token or metadata target, an upload and script sweep, or an unusual preliminary request followed by regularly spaced API reads corroborated by other sources writing the same route. T4 requires additional evidence of exploitation across auth routes, across hosts for metadata, or attempted execution after uploads. The raw request score stays unchanged and `signals` records the rule. Accepted T3/T4 events enter the normal webhook and EDL flow even in dry-run. Rejected Hosts use separate state and emit only `unmapped.hunt.review_tier` for review. Restarting the edge clears sequence evidence. Disabling this option leaves existing session and IP floors in effect until expiry.

`turns` is the actor request count. The tier and locked seed never de-escalate
while the actor is active: state TTLs (3600 s, configurable via
`MIRAGE_SESSION_TTL_SECONDS`) slide with each request, and an IP-level tier
floor, persisted as `sess:ip:<key>` (exact IPv4 or masked IPv6 `/64` prefix
via `ipv6_prefix_len` so `/64` rotation cannot reset the floor), survives
cookie/UA resets and edge restarts. When `ja4_header` is set and the direct
peer is in `trust_proxy_cidrs`, the sanitized JA4 fingerprint is folded into
actor identity and emitted in stream telemetry. One hour of silence expires
the session.

Generic cachebuster args (`_`, `check`) are ubiquitous in benign browser
traffic; they only score as trap probes on lure paths, never on arbitrary
URIs. The T0 login page is display-only (no submittable form) so curious
humans are not funneled into a credential POST that would T4 their whole IP.

### Response matrix

| Route | T0 | T1 | T2 | T3 | T4 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `/robots.txt` | lures | lures | lures | lures | drop |
| `/sitemap.xml` | no decoys | no decoys | no decoys | no decoys | drop |
| `/` | decoy portal | locked portal | locked portal | locked portal + tarpit | drop |
| `/login`, `/wp-login.php` | display-only login | world login | world login | world login + tarpit | drop |
| `/legacy-admin` | display-only login | world login | 403 dead end | world login | drop |
| `/api/v2/debug/config` | 404 JSON | 403 generic | 403 maintenance | 200 synthetic config | drop |
| `/api/v2/debug/tokens` | 404 JSON | 403 generic | 403 expired token | 200 synthetic JWT | drop |
| `/api/v2/debug/tokens/validate` | 404 JSON | 403 generic | 403 expired token | 403 expired token | drop |
| `/internal-staging/deploy-status` | 404 JSON | 403 generic | 503 maintenance | 200 deploy status | drop |
| `/config/appsettings.json` | 404 JSON | 403 generic | 403 generic | 200 synthetic config | drop |

T2 bodies are assembled in a fixed field order from the locked ledger, so
repeated probes are byte-identical (verified by E2E). At T3, presenting a
Bearer token or `?token=` to the validation endpoint returns deterministic,
stateful validation errors (`token_expired_in_grace_window` for the world's
synthetic JWT, `signature_verification_failed` otherwise) without breaking T2
consistency. Dead-end wording, tarpit comments and the dry-run T4 reason vary
**per locked seed** — deterministic inside a world, different across worlds —
so no single body is a global fingerprint. Exact response bodies are
deliberately not published here.

### Host guard (concealment)

The edge should reveal nothing to a client that does not already know the
decoy hostname:

- `allowed_hosts` — or `ALLOWED_HOSTS` in `.env`, which takes precedence when
  non-empty — is an exact-match list. Entries and request `Host` values are
  lowercased; one trailing dot and a numeric port are stripped.
- A request whose `Host` is missing, an IP literal, a random vhost or a typo
  gets `200 text/plain` with the three-byte body `ok\n`, served from an
  internal location: no cookie, no world, no tier, no tarpit, no IOC event,
  no decoy security headers.
- The guard runs before `base_path`, allowlists and crawler bypass, so even an
  allowlisted scanner cannot reach the decoy on the wrong host.
- `HOST_GUARD=enforce` is the default. `HOST_GUARD=disabled` is a development
  escape hatch and logs a warning. With `enforce`, an empty list fails closed
  (every request gets `ok`) and the edge logs an error at startup.
- Unknown-host hits are counted only on the internal `/metrics`
  (`host_guard_hits`); they never enter the IOC stream. When
  `MIRAGE_TLS_STRICT_SNI=true` (`tls_strict_sni: true`) and `HOST_GUARD=enforce`,
  `ssl_certificate_by_lua_block` also aborts direct `:8443` TLS handshakes
  for missing or unlisted SNI (`tls_sni_rejects`) before presenting the decoy
  certificate SAN.
- This is concealment, not authentication: a client that knows a configured
  hostname can still send it. It stops IP-only scans and random vhost
  enumeration, not certificate-transparency or DNS discovery.

Multiple allowed hostnames can share one `base_path`. Scoring, cookie and
world logic are host-agnostic; the `sid` cookie is host-only because it has no
`Domain` attribute, and the actor tier (IP + UA family + language family) is
shared across all allowed hosts. Different `base_path` values per host are not
supported because preload re-anchors the baked world once.

### Production path-prefix mode (`base_path`)

With `base_path: /staging` (any clean prefix), the edge owns only that
subpath of a production hostname — full capability, no downgrade:

- Requests outside the prefix get a plain, unscored 404 before any scoring.
- Scoring, routing and content operate on the prefix-stripped route;
  telemetry keeps the FULL request URI for production-log correlation.
- The `sid` cookie is scoped to `Path=<prefix>` (no production collision).
- Baked artifacts are re-anchored at preload: HTML links/form actions, JSON
  chain references and robots `Disallow`/`Sitemap` branches gain the prefix.
  The human exit link (`href="/`) is deliberately NOT prefixed — it leads to
  the real production root.
- Prefix-scoped `robots.txt`/`sitemap.xml` are served under the prefix; the
  domain root stays production's (HTTP semantics). A `Disallow: <prefix>/`
  line in production robots.txt preserves the crawler canary.
- The prefix is validated identically in Go, the renderer and Lua
  (`utils/path.lua`); `make e2e-base-path` proves the whole mode.

### Fingerprint hardening

A decoy that announces its platform is trivially detected, so the served
surface is deliberately bland:

- the `Server` header is removed, and nginx-generated error pages (400/413/
  414/404/405/408/5xx, including internal 494–497) are replaced by plain
  bodies — the default pages name the server in their signature;
- `robots.txt`/`sitemap.xml` carry absolute URLs built from scheme+Host
  (X-Forwarded-Proto is honoured only from trusted proxies), ordinary static
  metadata (`Content-Length`, `ETag`, `Last-Modified`, cacheable), and never
  issue session cookies;
- T1/T3 delays stream the real body (T3 in timed chunks) instead of injecting
  synthetic markers; T0/T2 responses carry `Content-Length`;
- T0 wording (home/login/404/429) varies deterministically per deployment and
  per locked world, robots branch order rotates, and no response contains
  product names, `openresty`, `nginx` or `.invalid` markers unless the
  operator chose the default zone;
- TLS negotiates HTTP/2 via ALPN.

Residual tells are operator-controlled and documented in
[DECISIONS.md §13](DECISIONS.md): default `.internal.invalid` zone,
self-signed certificate, and the human-safe exit link.

### Tarpit

- T1: `ngx.sleep(200..800 ms)` once before the response.
- T3: four `ngx.flush(true)` chunks with 1000 ms sleeps for HTML, or a
  4.0 s sleep before valid JSON (so the API chain remains parseable).
- Both use yielding OpenResty APIs; no blocking I/O in request handlers.
  `resolver_timeout 100ms` keeps even DNS inside the fail-open bound.

---

## 4. Shadow worlds

The baker generates, per seed:

```
seed_XX/
  ledger.json                         schema-validated coherent world ledger
  index.html / login.html / 404.html  human-safe portal pages
  robots.txt                          decoy branches, no sitemap leaks
  api/v2/debug/config.json            chained staging API
  api/v2/debug/tokens.json            expired synthetic JWT
  api/v2/debug/tokens/validate.json
  internal-staging/deploy-status.json
  config/appsettings.json             synthetic DB/cache/API credentials
  issues/<ISSUE>.json
  manifest.json                       SHA-256 of every artifact
worlds/manifest.json                  aggregate world hashes
```

`ledger_schema.json` enforces chain order, expired JWT expiry, invalid
signature marker, host-inside-configured-zone (`world_zone`; the reserved
`.internal.invalid` by default, or an operator-owned domain from `WORLD_DOMAIN`
or `configs/world.json`), synthetic token shape and file-level metadata. The
deterministic generator is reproducible for a given (seed, bake date): worlds
anchor to the bake day so "active deployments" look current while all synthetic
credentials stay expired. For AI-designed custom decoy UI and copy, generate a
schema-backed OpenUI prompt with `make openui-prompt` (or copy
[baker/openui/WORLD_DESIGN_PROMPT.md](../baker/openui/WORLD_DESIGN_PROMPT.md)),
compile the resulting `.openui` programs offline (`make openui-render`), and
bake deterministically.

### Optional route leaf randomization

With `WORLD_ROUTE_RANDOMIZATION=true` (or `route_randomization: true` in
`configs/world.json`), each seed also carries a deterministic `routes` map and
`route_files` map in its ledger. The `chain` and baked artifact filenames use
the actual selected paths. Only leaf names vary; the scoring prefixes
`/api/v2/debug/`, `/internal-staging/` and `/config/` stay fixed so
`access.lua` can classify a canary before the seed is selected. The edge
resolves paths through the locked seed’s route map and falls back to the legacy
fixed routes when no map exists. See
[ROUTE_RANDOMIZATION.md](ROUTE_RANDOMIZATION.md).

The edge preloads every artifact into `ngx.shared.mirage_worlds` at
startup (the only place blocking file I/O is allowed). If no worlds exist, it
uses a built-in human-safe fallback world so the edge still starts. The
optional `exit_url` config retargets the human-safe "Return to Main Site"
links (including baked pages, rewritten at preload) to a real public site.

The three HTML pages are authored as OpenUI Lang programs
(`baker/openui/programs/*.openui`) and server-rendered offline by a small
decoy component library (`baker/openui/library.mjs`). Only the resulting
static `.html.tpl` files enter the baker image and the edge: the rendered
pages carry no JavaScript, images, external fonts or network requests, and
OpenUI itself is a build-time tool, never part of the live stack. Generate an
AI world-design prompt with `make openui-prompt` and regenerate templates with
`make openui-render` (`npm run render` in `baker/openui`); see
[baker/openui/README.md](../baker/openui/README.md).

Before any world is locked, T0 pages come from `edge/lua/content.lua`, not
from the baked artifacts. They use the same visual shell (inline CSS, brand
bar, cards) with variant wording and a world-agnostic brand, and their login
stays display-only; a submittable T0 form would score a credential POST as T4
and blackhole the source IP. The baked, world-specific pages replace them at
T1+. Both surfaces must be updated together when the design changes.

---

## 5. Event and persistence model

### Stream event

```json
{"tier":"T3","tier_num":3,"score":7,"independent":5,
 "turns":12,"probe_count":1,
 "signals":"canary,path_depth,cadence,tooling,trap_probe",
 "session_id":"...","actor_key":"...","seed":"seed_02",
 "ip":"203.0.113.7","host":"deception.example.com","uri":"/api/v2/debug/tokens/validate",
 "method":"GET","ua":"python-requests/2.31","args":"","rotation_hint":true,
 "own_tier":3,"ip_floor_used":false,
 "status":403,"ts":1796552891,"request_id":"..."}
```

`own_tier` is the tier the actor earned from its own signals, excluding the
shared IP floor; `ip_floor_used` is true when the effective tier outran that
(the confidence model penalizes such actors).

All fields are sanitized in Lua (ANSI/OSC, controls, zero-width/bidi, HTML
metacharacters, UTF-8-safe truncation) before XADD, and again in Go
(`netip.ParseAddr`, rune-boundary truncation, HTML escaping) before SQLite,
webhooks or OCSF.

### SQLite tables

- `iocs`: IP-keyed actor record, tier, previous tier, first/last seen,
  active, seed, session, signals, host, URI, confidence, rotation hint, first tier,
  tier-since, cumulative signal counts, the last escalation trigger, evidence
  counters (`event_count`, `max_score`, `max_independent`, `own_tier`, latest
  request score/independence), and client-class attribution (`client_class`,
  `class_confidence`, `class_factors`, `class_method`). Rows are **deleted**
  one IOC TTL (default 24 h, configurable via `MIRAGE_IOC_TTL_HOURS`) after
  last seen.
- `ioc_events`: append-only per-request evidence (IP, request ID, timestamp,
  tier transition, score, independent signals, turns, host, URI, method, UA, actor,
  session and seed), retained for 30 days **and capped at 1 M rows** so scan
  floods cannot grow the database without limit.
- `webhook_events`: per-IP/per-tier cooldown timestamps (7-day retention).
- `webhook_queue`: target, payload, attempts, next attempt, status
  (`pending`/`sending`/`sent`/`dead`), last error. `sent` and `dead` rows are
  pruned after 7 days.
- `ocsf_dedup`: persisted sliding per-(IP, tier) dedup windows.
- Single writer connection (`SetMaxOpenConns(1)`), WAL, busy timeout 5 s.

Webhook worker reclaims stale `sending` rows after 10 minutes, retries with
exponential backoff (base configurable, cap 5 min, max 5 attempts; an explicit
`max_retries: 0` disables retries), and dead-letters on exhaustion. Chat and
on-call formatting stays outside `ioc-engine` in the optional notification
relay (`scripts/notify_relay.py` / `compose.notify.yaml`), which consumes the
same signed POST. OCSF findings are deduplicated per (IP, tier) with a
persisted sliding 1 h window and an in-process 10 min window (pruned,
bounded), with size-based NDJSON rotation (10 MB, 3 files).

### OCSF

Each T1–T4 finding is an OCSF v1.10.0 `Detection Finding`:
`class_uid 2004`, `category_uid 2`, `type_uid 200401`,
`activity_id 1`, severity Informational/Low/Medium/High,
`metadata.version "1.10.0"`, a **stable** `finding_info.uid` (UUIDv5 of IP+tier, so repeated
emissions correlate to one finding), `confidence_id` derived from the
evidence-based confidence band (Low/Medium/High, not a fixed per-tier value),
ms timestamps, `src_endpoint.ip`, observables with `type_id` (2 IP Address,
6 URL String), and an `unmapped` block with tier, previous tier, score,
independent-signal count, turns, signals, cumulative signal counts, seed,
session, actor, request ID, rotation hint, and the confidence fields
(`confidence`, `confidence_band`, `request_confidence`,
`confidence_factors`, `confidence_method`). Vector validates
`class_uid == 2004`, parses JSON, adds `ingested_at`, and writes to the
console sink plus any enabled disk-buffered sink.

### Confidence model

Two explainable numbers are derived from stored evidence
(`internal/confidence`, method `heuristic_v1`):

- **Request confidence** (0–99) scores one request from its own independent
  signal count, weight sum above that breadth, and decisive signals
  (`exploit_attempt` +30, `pivot_attempt` +35, `trap_probe` +15).
- **Actor confidence** (0–99) accumulates tier base, evidence breadth
  (distinct signal classes), best single-request score, persistence
  (`log2` of event count), decisive signals seen at any point, canary
  repetition, an **IP-floor penalty** (−25 when the tier outruns the actor's
  own signals) and **staleness decay** (−1 per hour idle, max −20).

Factors sum to the final value (with an explicit `clamp` factor when the
score saturates), so every number is explainable and testable. Confidence is
recomputed at read time for the Pull API/STIX (so idle actors decay) and at
event time for OCSF/webhooks. Bands: `< 35` low, `< 70` medium, else high.

### Client class

Threat tier says how dangerous an actor is; it says nothing about *what kind*
of client it is. `internal/clientclass` (method `heuristic_v1`) labels each
actor `agent_like`, `scanner_like` or `unknown` from a bounded window of
recent requests (default last 200, minimum 20). Four evidence factors are
scored 0-99 and reported in `class_factors`, which sums to `class_confidence`
(with a `clamp` factor when the score saturates):

| Factor | Evidence | Agent | Scanner |
| :--- | :--- | :--- | :--- |
| `revisit` | re-requesting known routes | returns after re-planning | moves on through the list |
| `think` | share of gaps above `think_gap_seconds` (2 s) | pauses to read | fixed ~1 s sleeps stay below |
| `write` | share of write verbs | submits forms | GET only |
| `archive` | penalty for backup/archive paths | rare | dominant |

The label is persisted on the IoC row (`client_class`, `class_confidence`,
`class_factors`, `class_method`), recomputed on every event, and emitted in
OCSF `unmapped` findings, webhook payloads, Prometheus `/metrics`, and
`notify_relay.py` alerts. It is attribution, not access control, and it never
uses User-Agent, which is trivially forged. Every knob lives in
`clientclass.Thresholds`; `IOC_CLASS_THRESHOLDS` (passed via Compose from
`.env`) takes a partial JSON override (omitted fields keep their defaults) so
a deployment can retune the window, weights and cutoffs without a rebuild.
Defaults were calibrated on two recorded runs against the same edge - a mass
scanner (904 events) and an autonomous penetration agent (246 events, which
tripped T4 containment on its first credential POST) - and both are kept as
regression fixtures.

Honest limits: an actor seen once stays `unknown`; a client that imitates
either profile defeats the heuristic; and second-granularity timestamps
flatten sub-second structure.

---

## 6. Failure behavior

| Failure | Behavior |
| :--- | :--- |
| Valkey unreachable/down | Edge serves from `ngx.shared`; hydration and XADD are bounded to 100 ms (including DNS via `resolver_timeout`) and skipped on error. Requests never block or fail closed. |
| Edge restart | Actor tier/seed and per-IP tier floor rehydrate from Valkey `sess:*` snapshots; hydration merges (max), so concurrent escalations are never downgraded. |
| Consumer restart | Pending entries are replayed at startup (`XREADGROUP 0`) and idle entries reclaimed every 30 s (`XAUTOCLAIM`); failed events stay pending until handled, poison messages are acked. |
| Webhook target down | Job retried with backoff, then dead-lettered; API and edge unaffected. |
| Vector down | OCSF file keeps growing (rotated); Vector catches up from disk/checkpoint. |
| Worlds missing | Built-in fallback world keeps the edge human-safe and operational. |
| Bake failure | Schema error aborts before worlds are served; previous worlds remain intact. |

---

## 7. Startup sequence

1. `make init`: generate `.env`, ACL, edge JSON, TLS cert; chmod read-only
   configs for non-root container UIDs.
2. `make bake`: build the air-gapped baker; write 0755/0644 worlds.
3. `compose up`: `init-volumes` copies configs/TLS and fixes volume
   ownership; valkey starts; edge, ioc-engine, vector start.
4. Edge preloads worlds and logs artifact/seed counts.
5. ioc-engine creates the consumer group and serves `/healthz`
   independently of Valkey readiness (it retries the group creation).
6. Vector tails the OCSF NDJSON file and validates each finding.

---

## 8. Verification

The full suite is described in [TESTING.md](TESTING.md):

- Go `-race` tests for store/dedup/TTL/retention, sanitization, API/EDL/STIX
  (stable IDs, ms timestamps, IPv6 patterns, expired exclusion), HMAC/SSRF
  dialer, retry/dead-letter (including `max_retries: 0`), OCSF fields,
  stable finding UIDs and rotation.
- Baker schema, determinism, manifest hashes, permissions and human-safety
  tests; renderer parity tests (edge JSON must match real YAML semantics).
- Lua syntax checks **and Lua unit tests** for signals (false-positive
  regressions), IP/CIDR parsing, XFF trust walking and sanitization.
- Container E2E: allowlist, T0, cookie reuse, display-only T0 login,
  cachebuster false-positive regression, T1/T2 consistency, restart +
  concurrent-probe monotonicity, T3 chain/tarpit, T4 on an active credential
  attempt, EDL/STIX, HMAC webhooks, OCSF via Vector, Valkey fail-open.
- Runtime isolation checks, a live memory/latency benchmark and a sustained
  concurrent load test (`make loadtest`).
