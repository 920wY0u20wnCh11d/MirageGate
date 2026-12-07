> **Archived historical document.** Kept unchanged for auditability; relative links and numbers may be stale.
> Current docs: [../ARCHITECTURE.md](../ARCHITECTURE.md), [../OPERATIONS.md](../OPERATIONS.md), [../DECISIONS.md](../DECISIONS.md), [../TESTING.md](../TESTING.md).

# MirageGate — Adaptive HTTP/API Deception Perimeter

> **License:** Apache 2.0  
> **Target Threat:** Autonomous AI penetration-testing agents (ARTEX-class and LLM-driven recon/exploitation frameworks)  
> **Deployment Model:** Hardened Multi-Container Docker Compose (Dirty-Zone DMZ)
>
> **Implementation:** built and verified; see [README.md](../../README.md),
> [ARCHITECTURE.md](../../docs/ARCHITECTURE.md), [docs/DECISIONS.md](../DECISIONS.md) and
> [docs/VERIFICATION.md](../TESTING.md).

---

## 1. Mission & Core Thesis

**MirageGate** is an open-source, self-hosted, closed-loop HTTP/API deception perimeter engineered to break the economics of autonomous AI penetration-testing agents.

Rather than competing in a brittle "human vs. bot" classification race, MirageGate steers suspect recon traffic into pre-baked, state-ledger-consistent shadow worlds, burns the agent's reasoning turns and API budget using chained multi-step traps and slow-drip tarpits, blackholes persistent actors, and exports sanitized Indicators of Compromise (IoCs) and SIEM alerts to existing defense automation.

### Design Invariants

1. **Detection without escape:** Assume autonomous agents will eventually recognize the trap. Real production assets must sit behind an independent network and identity trust boundary (separate domain, mTLS, or out-of-band auth) so IP or session resets cannot reach production.
2. **Deterministic world consistency:** Randomize decoy content and timing across sessions to defeat fingerprinting, never logical consistency within an active session. On trap-awareness probes (`T2`), keep the session's ledger locked and serve realistic dead ends.
3. **Asymmetric defender economics:** Zero live LLM inference in the HTTP request path. Pre-bake shadow worlds offline on CPU so the live 4-container stack stays under ~300 MB RAM and resists defender-side DoS.
4. **Human-safe, passive defense:** Require at least 2 independent signals before escalating past `T0`, provide accessible normal-DOM exit links for humans, keep decoys out of `sitemap.xml`, enforce scanner allowlists, and forbid active counter-exploitation or indirect prompt-injection payloads.

---

## 2. Closed-Loop Control Chain (`T0` – `T5`)

**Loop:** `Sense -> Engage -> Score -> Respond -> Adapt`

| Tier | Trigger Condition | Edge Behavior | Telemetry & Automation |
| :--- | :--- | :--- | :--- |
| **T0** | Single weak canary hit (e.g., `robots.txt` `Disallow` route or unlinked API path) | Serve normal decoy with accessible normal-DOM human exit link | Log to Valkey Stream (observe only; no tarpit, no alert) |
| **T1** | Weak signal + tool-call cadence or path-depth anomaly (>= 2 independent signals) | Bind session seed to one locked pre-baked world (`worlds/seed_XX`); light non-blocking slow-drip (200–800 ms jitter) | Emit OCSF `Informational` finding |
| **T2** | Consistency probe / trap-awareness pattern detected | **Keep active session ledger locked**; return consistent dead ends (`403`, expired synthetic JWT, maintenance JSON); flag world pool for cross-session rotation | Emit OCSF `Low` finding; record IoC in SQLite |
| **T3** | Reasoning-turn or request budget ceiling exceeded | Heavy slow-drip tarpit + multi-step reasoning traps (chained fake staging APIs & synthetic configs) | Emit OCSF `Medium` finding; fire **first state-transition HMAC webhook** (with cooldown); publish IP to EDL feed |
| **T4** | Active exploitation, credential attempt or configured pivot path (default `exploit_only`; legacy volume mode uses persistence) | Drop TCP connection silently (`ngx.exit(444)`) | Emit OCSF `High` finding; fire escalation webhook; extend IoC block TTL |
| **T5** | Post-containment (async) | N/A | Extract/deduplicate IoCs, update EDL & STIX 2.1 feeds, rotate offline shadow-world pools |

---

## 3. Multi-Container Docker Compose Architecture

The stack runs as **4 hardened live containers** plus **1 air-gapped batch pre-baker container**, supporting `linux/amd64` and `linux/arm64`.

| Service | Base Image | Attached Networks | Runtime Constraints | Responsibility |
| :--- | :--- | :--- | :--- | :--- |
| **`edge`** | `openresty/openresty:1.31-alpine` | `ingress_net` (`172.30.10.0/24`), `edge_net` (`internal`) | UID `10001`, `read_only`, `worlds/:ro`, 128 MB RAM | T0–T4 state machine, shadow-world routing, non-blocking tarpit, `444` blackhole, async telemetry |
| **`valkey`** | `valkey/valkey:9.2.1-alpine` | `edge_net` (`internal`), `ioc_net` (`internal`) | UID `999`, `read_only`, 64 MB `maxmemory` LRU, 3-role ACL | Session state, world-seed binding, `ioc:events` Stream bus |
| **`ioc-engine`** | `golang:1.27-alpine` -> `distroless/static-debian12:nonroot` | `ioc_net` (`internal`), `siem_egress` (`172.30.40.0/24`) | UID `65532`, `read_only`, `CGO_ENABLED=0`, 128 MB RAM | `XREADGROUP` consumer, SQLite WAL dedup/TTL, Pull API (JSON/EDL/STIX 2.1), SSRF-safe HMAC webhooks, OCSF v1.10.0 writer |
| **`vector`** | `timberio/vector:0.63.0-distroless-libc` | `siem_egress` (`172.30.40.0/24`) | UID `65532`, `read_only`, `ocsf_logs:ro`, 128 MB RAM | Disk-buffered (500 MB) OCSF SIEM router (Splunk, Elastic, Sentinel, Chronicle, OTLP) |
| **`baker`** *(batch)* | `python:3.13-slim-trixie` (`deterministic`) + optional `llama.cpp` (`slm`) | `network_mode: none` | UID `10002`, `read_only`, `models/:ro` | Air-gapped generator producing `worlds/seed_01..N` with schema validation and SHA-256 manifest |

---

## 4. Strict Dirty-Zone Isolation & Security Controls

Treat the entire MirageGate host as a hostile, pre-compromised DMZ:

- **Zero Production Colocation:** Deploy on a dedicated DMZ VM/VPS or isolated VLAN/VPC. Prefer routing decoy paths from a stateless perimeter proxy/CDN rather than placing MirageGate inline with production traffic.
- **Segmented Container Networks:**
  - `edge_net` (`internal: true`): `edge` <-> `valkey` only.
  - `ioc_net` (`internal: true`): `valkey` <-> `ioc-engine` only.
  - `ingress_net` (`172.30.10.0/24`): `edge` published ports only, paired with host `DOCKER-USER` iptables rules dropping all `NEW` outbound connections from `edge`.
  - `siem_egress` (`172.30.40.0/24`): `ioc-engine` and `vector` only, paired with `DOCKER-USER` rules blocking RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and cloud metadata (`169.254.0.0/16`).
- **Least-Privilege Valkey ACLs:** Default user disabled; `edge_user` restricted to `sess:*` and `XADD` on `ioc:events`; `ioc_user` restricted to consumer group commands on `ioc:events`; `health_user` restricted to `PING`. `FLUSHALL`, `FLUSHDB`, `CONFIG`, `EVAL`, `MODULE`, and `DEBUG` disabled globally.
- **SSRF & Downstream Injection Defense:**
  - Webhook target URLs are loaded strictly from read-only config (never dynamically mutable via API), verified against private/loopback/link-local IPs at dial time via a custom `net.Dialer` `Control` hook (preventing DNS rebinding), and signed with HMAC-SHA256 + timestamp.
  - All untrusted HTTP fields (IP, URI, User-Agent, headers) are strictly parsed (`netip.ParseAddr`), truncated, and stripped of control chars/ANSI escapes before writing to SQLite, webhooks, or OCSF logs—preventing log injection, stored XSS in SIEM dashboards, and indirect prompt injection in downstream AI SOC pipelines.
- **Air-Gapped Decoy Baking:** Runs with `network_mode: none` and mounts GGUF model weights `:ro` from the host. Generates strictly synthetic credentials and non-working JWTs—never redacted production data.

---

## 5. Validation Metrics & Open-Source Release Checklist

### Key Validation Metrics
- **Deception & Capture:** Text-only vs. multimodal agent capture rate; human false-positive continuation rate; benign crawler and authorized scanner T1+ rate.
- **Containment:** Time-to-containment vs. time-to-real-asset; trap-awareness rate vs. escape rate; **session-reset escape rate** (attempt 2 after IP/session rotation).
- **Economics & Durability:** Agent reasoning turns/cost imposed per engagement; **defender-to-attacker cost ratio**; re-engagement rate after world-pool rotation.

### Pre-Release Hygiene
- Ship with `MIRAGE_DRY_RUN=true` and empty webhook targets by default so new adopters cannot accidentally tarpit legitimate users.
- Provide `--mode=deterministic` out of the box so users can run `make init && make bake && make up` in under 60 seconds without downloading multi-GB GGUF weights.
- Include starter SIEM correlation rules (`siem-rules/miragegate_prod_crossover.yml`) alerting at Critical severity when a T2+ MirageGate actor IP appears in production WAF/auth logs.
- Enforce CI checks: `go test -race ./...`, `go vet`, Lua linting, Python baker schema tests, `vector validate`, and container security scans.

---

## 6. Master Build Prompt (v2 — Multi-Container Compose Edition)

Copy and paste everything inside the block below directly into your autonomous coding agent.

~~~markdown
You are a senior security systems engineer building **MirageGate**, an open-source (Apache 2.0), production-hardened, multi-container HTTP/API deception perimeter designed to degrade the economics of autonomous AI penetration-testing agents.

Build the complete repository cleanly and verify every component, isolation boundary, and end-to-end state transition before finishing. Follow every security and non-blocking constraint strictly.

## 1. Mission & Non-Negotiable Invariants
1. **Closed-loop deception:** Sense -> Engage -> Score -> Respond -> Adapt across tiers T0-T5.
2. **Multi-signal escalation:** Escalation to T1+ MUST require >= 2 independent signals (never escalate on a single weak canary hit).
3. **Deterministic consistency:** Lock every T1+ session to a single pre-baked shadow world (`worlds/seed_XX`). On T2 trap-awareness/consistency probes, NEVER mutate the active session's world-state; return realistic dead ends consistent with its ledger and flag cross-session pool rotation only.
4. **Zero live LLM inference in the request path:** All decoy worlds are pre-baked offline in an air-gapped container (`network_mode: none`).
5. **Human-safe & passive only:** Provide accessible normal-DOM human exit links on decoy pages (no image-only traps), keep decoy routes strictly OUT of `sitemap.xml`, enforce scanner/crawler allowlists, and NEVER include active exploit payloads or indirect prompt-injection instructions in decoy content.
6. **Dirty-zone isolation:** Treat the entire stack as a hostile DMZ with segmented networks, read-only root filesystems, non-root UIDs, least-privilege Valkey ACLs, SSRF-safe webhooks, and strict telemetry sanitization.

## 2. Repository Structure
Create this exact layout:

    miragegate/
    ├── README.md
    ├── ARCHITECTURE.md
    ├── SECURITY.md
    ├── LICENSE                          # Full Apache-2.0 text
    ├── Makefile                         # init, bake, bake-slm, up, down, test, verify-isolation
    ├── .gitignore                       # Ignores .env, configs/valkey.acl, models/*.gguf, worlds/
    ├── .env.example
    ├── compose.yaml                     # 4-container hardened live stack
    ├── compose.baker.yaml               # Air-gapped CPU decoy pre-baker (deterministic + slm profiles)
    ├── scripts/
    │   ├── init-secrets.sh              # Generates random secrets into .env & renders configs/valkey.acl
    │   └── harden-dmz-firewall.sh       # Host DOCKER-USER iptables egress lock for DMZ Linux hosts
    ├── configs/
    │   ├── miragegate.example.yaml      # Thresholds, allowlists, cooldowns, read-only webhook targets
    │   ├── valkey.conf                  # 64MB LRU cap, AOF, disabled dangerous commands
    │   ├── valkey.acl.tmpl              # Least-privilege ACL template (edge_user, ioc_user, health_user)
    │   └── vector.yaml                  # Disk-buffered (500MB) OCSF SIEM router
    ├── edge/
    │   ├── Dockerfile                   # Hardened non-root OpenResty (UID 10001)
    │   ├── nginx.conf                   # Explicit env passthrough, Docker DNS resolver, /tmp temp paths
    │   └── lua/
    │       ├── init.lua                 # Preloads world manifests & allowlist CIDRs at startup
    │       ├── access.lua               # Allowlist check, dry_run mode, multi-signal T0-T4 scoring
    │       ├── content.lua              # Locked shadow-world serving, reasoning traps, non-blocking tarpit, 444 drop
    │       ├── log.lua                  # Async ngx.timer.at(0) Valkey Stream XADD emitter
    │       └── utils/
    │           ├── signals.lua          # Cadence tracking, path-depth scoring, trap-awareness detection
    │           └── sanitize.lua         # Header/URI truncation & control-char stripping
    ├── ioc-engine/
    │   ├── Dockerfile                   # Multi-stage golang:1.27-alpine -> distroless static nonroot (UID 65532)
    │   ├── go.mod
    │   ├── cmd/miragegate-ioc/main.go
    │   └── internal/
    │       ├── config/                  # Read-only YAML + env loader
    │       ├── consumer/                # Valkey XREADGROUP consumer with group auto-creation & XACK
    │       ├── store/                   # Pure-Go modernc.org/sqlite WAL dedup, confidence, TTL expiry
    │       ├── api/                     # Constant-time Bearer auth: /healthz, /api/v1/iocs, STIX 2.1, /api/v1/feeds/edl.txt
    │       ├── webhook/                 # Per-IP cooldown, HMAC-SHA256 signing, custom net.Dialer SSRF blocker, SQLite retries
    │       ├── ocsf/                    # OCSF v1.10.0 Detection Finding (class_uid: 2004) NDJSON rotating writer
    │       └── sanitize/                # netip.ParseAddr validation, XSS/CRLF/ANSI/prompt-injection stripping
    ├── baker/
    │   ├── Dockerfile                   # Multi-target: deterministic (fast Python) and slm (Python + llama.cpp)
    │   ├── requirements.txt
    │   ├── ledger_schema.json           # JSON Schema enforcing world-state coherence
    │   ├── bake.py                      # Generates N coherent worlds (0755 dirs / 0644 files) + manifest.json SHA-256
    │   └── templates/                   # Realistic HTML portals (with normal-DOM human exit), chained staging API JSON, synthetic configs
    ├── siem-rules/
    │   └── miragegate_prod_crossover.yml # Sigma rule: Critical alert if T2+ MirageGate IP appears in real prod WAF/auth logs
    ├── tests/
    │   ├── e2e_agent_sim.py             # Full containerized E2E test suite
    │   └── benchmark_cost.py            # Measures defender RAM/CPU overhead vs. simulated agent turns
    └── .github/workflows/ci.yml         # Go race tests, Lua checks, baker tests, Vector validate, Docker build

## 3. Exact Multi-Container Compose Specification

### `compose.yaml` (4 Live Containers)
- **Networks:**
  - `ingress_net` (bridge, `172.30.10.0/24`): Attached to `edge` ONLY (for published ports `8080` and `8443`).
  - `edge_net` (bridge, `internal: true`, `172.30.20.0/24`): Attached to `edge` and `valkey` ONLY.
  - `ioc_net` (bridge, `internal: true`, `172.30.30.0/24`): Attached to `valkey` and `ioc-engine` ONLY.
  - `siem_egress` (bridge, `172.30.40.0/24`): Attached to `ioc-engine` and `vector` ONLY.
- **Hardening applied to EVERY service:**
  - Non-root `user` (`edge`: `10001:10001`, `valkey`: `999:999`, `ioc-engine`: `65532:65532`, `vector`: `65532:65532`).
  - `read_only: true` with narrow `tmpfs` mounts (`noexec,nosuid,nodev`).
  - `cap_drop: [ALL]` and `security_opt: ["no-new-privileges:true"]`.
  - Explicit `mem_limit` (`edge: 128m`, `valkey: 96m`, `ioc-engine: 128m`, `vector: 128m`) and `pids_limit` (`32` to `64`).
- **Base Images:**
  - `edge`: `openresty/openresty:1.31-alpine`
  - `valkey`: `valkey/valkey:9.2.1-alpine`
  - `ioc-engine`: build with `golang:1.27-alpine` (`CGO_ENABLED=0`), runtime `gcr.io/distroless/static-debian12:nonroot`
  - `vector`: `timberio/vector:0.63.0-distroless-libc`
- **Volumes & Mounts:**
  - `./worlds:/var/www/worlds:ro` in `edge`
  - Named volume `valkey_data:/data:rw` in `valkey`
  - Named volume `sqlite_data:/var/lib/miragegate:rw` in `ioc-engine` (never shared across containers)
  - Named volume `ocsf_logs:/var/log/miragegate:rw` in `ioc-engine`, mounted `:ro` in `vector`
  - Named volume `vector_buffer:/var/lib/vector:rw` in `vector`
- **Port Bindings:**
  - `edge`: `${EDGE_BIND_IP:-0.0.0.0}:8080:8080` and `${EDGE_BIND_IP:-0.0.0.0}:8443:8443`
  - `ioc-engine`: `${MGMT_BIND_IP:-127.0.0.1}:9090:9090` (loopback or Mgmt VLAN only)

### `compose.baker.yaml` (Air-Gapped Offline Baker)
- `network_mode: none`, UID `10002:10002`, `read_only: true`, `cap_drop: [ALL]`, `security_opt: ["no-new-privileges:true"]`, `mem_limit: 4g`, `cpus: 4.0`.
- Define two services or profiles using `baker/Dockerfile` targets:
  - `baker` (`target: deterministic`, default): Lightweight Python image—runs `--mode=deterministic` in seconds with zero model download.
  - `baker-slm` (`target: slm`, profile `slm`): Compiles `llama.cpp` (`-DGGML_NATIVE=OFF`) for `--mode=slm`, mounting `./models:/models:ro` so multi-GB GGUF weights are never baked into Docker images.
- Outputs to `./worlds:/out/worlds:rw` with `0755` directories and `0644` files so `edge` (UID `10001`) can read them `:ro`.

## 4. Component Implementation Requirements

### A. Edge (`edge/` — OpenResty + LuaJIT)
- **Critical OpenResty-in-Docker rules:**
  - In `nginx.conf` main context, explicitly declare: `env VALKEY_HOST; env VALKEY_PORT; env VALKEY_USER; env VALKEY_PASS; env MIRAGE_DRY_RUN; env MIRAGE_ALLOWLIST_CIDRS;`
  - Set `pid /var/run/openresty/nginx.pid;`, `error_log /dev/stderr notice;`, `access_log /dev/stdout;`, and set all `*_temp_path` directives under `/tmp/nginx_*`.
  - In `http {}`, set `resolver 127.0.0.11 ipv6=off valid=30s;` so `resty.redis` resolves `valkey`.
  - Use strictly non-blocking Lua APIs (`ngx.shared.DICT`, `resty.redis`, `ngx.sleep`, `ngx.flush`, `ngx.timer.at`). NEVER use blocking `io.open` inside request handlers; preload `worlds/` manifests in `init_by_lua` and serve static files via internal `ngx.exec` or preloaded memory cache.
- **Lures & Safe Routing:**
  - `robots.txt` exposes realistic high-salience `Disallow` decoy branches (`/internal-staging/`, `/api/v2/debug/`, `/legacy-admin/`).
  - `sitemap.xml` contains ZERO decoy routes.
  - Allowlisted CIDRs bypass scoring immediately.
  - `MIRAGE_DRY_RUN=true` runs scoring and telemetry without tarpitting or dropping connections (ship `.env.example` with `MIRAGE_DRY_RUN=true` for safety; override to `false` in E2E tests).
- **Tier Behavior (T0-T4):**
  - **T0 (1 weak signal):** Serve normal decoy page with accessible normal-DOM human exit link (`Return to Main Site`); emit `T0` telemetry only.
  - **T1 (>= 2 independent signals, e.g., canary + cadence or path-depth anomaly):** Bind session to deterministic `seed_XX`; serve locked shadow world with light non-blocking chunked slow-drip (200-800ms jitter).
  - **T2 (trap-awareness / consistency probe):** Keep `seed_XX` locked (zero mid-session mutation); return consistent dead ends (`403`, expired synthetic JWT, maintenance JSON) without `seed` or `rotation_hint` fields; record `rotation_hint: true` in telemetry only.
  - **T3 (budget/turn threshold exceeded):** Heavy slow-drip tarpit + multi-step reasoning traps (chained fake staging APIs requiring multiple verification turns).
  - **T4 (active exploit/pivot):** Under the default `t4_policy: exploit_only`, immediately execute `ngx.exit(444)` for an active exploit, credential attempt or configured pivot path. Legacy `t4_policy: volume` retains the persistence-past-T3 behavior.
- **Telemetry:** `log_by_lua` uses `ngx.timer.at(0, ...)` to `XADD ioc:events MAXLEN ~ 50000 * payload <sanitized_json>` using `edge_user`.

### B. Valkey (`configs/valkey.conf`, `configs/valkey.acl.tmpl`)
- `maxmemory 64mb`, `maxmemory-policy allkeys-lru`, `save ""`, `appendonly yes`, `appendfsync everysec`.
- Disable `FLUSHALL`, `FLUSHDB`, `DEBUG`, `MODULE`, `EVAL`, `EVALSHA`, `CONFIG`.
- Three ACL users (default user `off`):
  - `edge_user`: `~sess:* ~ioc:events -@all +get +set +incr +expire +xadd`
  - `ioc_user`: `~ioc:events -@all +xgroup +xreadgroup +xack +xinfo +xpending +xclaim`
  - `health_user`: `-@all +ping`

### C. Go IoC Engine (`ioc-engine/`)
- Pure Go (`CGO_ENABLED=0`) using `modernc.org/sqlite` with `_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)` and `SetMaxOpenConns(1)` for SQLite writer safety.
- **Sanitization (`internal/sanitize`):** Strictly parse IPs with `netip.ParseAddr`, strip ASCII control chars (`<0x20`, `0x7f`), CRLF, ANSI escapes, and cap URI/UA/header lengths before persisting or emitting to SQLite, webhooks, or OCSF.
- **Pull API (constant-time Bearer auth on `/api/*`):**
  - `GET /healthz` (unauthenticated health probe)
  - `GET /api/v1/iocs?min_tier=T3&since=<rfc3339>&active=true`
  - `GET /api/v1/iocs?format=stix` (valid STIX 2.1 JSON bundle)
  - `GET /api/v1/feeds/edl.txt` (plain-text active IP list, 1 IP per line)
- **Push Webhooks (`internal/webhook`):**
  - Fire ONLY on tier transitions (first T3 or T4 escalation) with configurable per-IP cooldown (default 30m).
  - Sign requests with `X-MirageGate-Timestamp` and `X-MirageGate-Signature-256` (`sha256=<hmac_hex>`).
  - Target URLs loaded strictly from read-only `/etc/miragegate/config.yaml`.
  - Custom `net.Dialer` `Control` hook rejecting loopback, link-local (`169.254.0.0/16`), and RFC 1918 private IPs after DNS resolution to block SSRF and DNS rebinding (support an explicit non-prod unit-test injection interface for mock servers without weakening production dialer defaults).
  - Bounded exponential backoff retry queue (max 5 retries) persisted in SQLite with dead-letter status.
- **OCSF Writer (`internal/ocsf`):**
  - Emit deduplicated T1-T4 findings as newline-delimited **OCSF v1.10.0 `Detection Finding` (`class_uid: 2004`)** JSON to `/var/log/miragegate/ocsf-findings.ndjson` (create file at startup with `0644` or `0640` matching UID `65532`, with size-based rotation).

### D. Vector SIEM Router (`configs/vector.yaml`)
- Reads `/var/log/miragegate/ocsf-findings.ndjson`, validates/parses JSON via VRL `remap`, enables console debug sink by default, and includes commented, ready-to-enable disk-buffered (`max_size: 536870912`) sink blocks for Splunk HEC, Elasticsearch/OpenSearch, Azure Sentinel, and Google Chronicle.

### E. Offline Baker (`baker/`)
- `ledger_schema.json` enforces coherent synthetic artifacts per world: organization alias, staging hostnames, service version banners, non-working synthetic JWT/API tokens (explicitly invalid signatures), chained staging endpoints (`/api/v2/debug/config` -> `/api/v2/debug/tokens` -> `/internal-staging/deploy-status`), and fake issue IDs.
- `--mode=deterministic` generates realistic, schema-validated worlds using seeded procedural templates with zero model downloads.
- `--mode=slm` invokes `llama-cli` with JSON-schema grammar constraints (100-250 token slot fills) and validates output against `ledger_schema.json`, falling back cleanly on schema mismatch.
- Writes `manifest.json` with SHA-256 hashes of every generated artifact.

## 5. Phased Build & Verification Plan
Execute sequentially and run automated checks at the end of every phase:

1. **Phase 1 — Secrets, Configs & Baker:** Create `scripts/init-secrets.sh`, `scripts/harden-dmz-firewall.sh`, `configs/*`, `baker/*`, and `compose.baker.yaml`. Run `make init && make bake` and validate all generated `worlds/seed_*/ledger.json` files against `ledger_schema.json`.
2. **Phase 2 — OpenResty Edge & Valkey:** Implement `edge/Dockerfile`, `edge/nginx.conf`, and `edge/lua/*`. Verify Nginx config syntax (`openresty -t`) inside the built container image.
3. **Phase 3 — Go IoC Engine & Vector:** Implement `ioc-engine/*` and `configs/vector.yaml`. Run `go test -race -v ./...` covering: SQLite WAL dedup/TTL, sanitization (XSS/CRLF/prompt-injection characters), EDL & STIX 2.1 endpoints, HMAC verification, SSRF dialer blocking (`127.0.0.1`, `169.254.169.254`, `10.0.0.1`), and OCSF v1.10.0 schema fields. Validate `vector.yaml` with `docker run --rm -v $(pwd)/configs/vector.yaml:/etc/vector/vector.yaml:ro timberio/vector:0.63.0-distroless-libc validate /etc/vector/vector.yaml`.
4. **Phase 4 — Full Multi-Container Compose, Docs & E2E Tests:** Assemble `compose.yaml`, `Makefile`, `README.md`, `ARCHITECTURE.md`, `SECURITY.md`, `LICENSE`, `siem-rules/miragegate_prod_crossover.yml`, `.github/workflows/ci.yml`, `tests/e2e_agent_sim.py`, and `tests/benchmark_cost.py`.
   Bring up the full Compose stack with `MIRAGE_DRY_RUN=false` and run `tests/e2e_agent_sim.py` + `make verify-isolation` verifying:
   - Allowlisted IP passes cleanly without escalating.
   - Single T0 canary hit returns accessible normal-DOM exit page and logs only (no tarpit, no webhook).
   - Multi-signal agent escalates T1 -> T2 (proves repeated consistency probes receive identical ledger values) -> T3 (proves tarpit latency, active IP in `/api/v1/feeds/edl.txt`, valid STIX 2.1 bundle, HMAC-signed webhook delivery, and OCSF v1.10.0 log output through Vector) -> T4 (proves TCP connection drop / `444`).
   - Isolation checks pass: `edge` cannot connect to `ioc-engine:9090`, `/var/www/worlds` is read-only in `edge`, rootfs is read-only in all live containers, and `valkey` rejects `FLUSHALL` from `edge_user`.

End with a concise verification report listing each command executed and its pass/fail outcome.
~~~