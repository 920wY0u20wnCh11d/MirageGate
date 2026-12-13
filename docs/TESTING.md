# Testing & Verification

> English · [简体中文](TESTING.zh-CN.md) · [繁體中文](TESTING.zh-TW.md)

How to validate a MirageGate deployment and what each suite proves. These are
the suites CI runs; evidence from the reference host is at the bottom.

> **Warning:** `make e2e` and `make e2e-base-path` reset containers **and
> named volumes** (IoC/OCSF data is deleted). Back up `sqlite_data` and
> `ocsf_logs` first if you care about history, or run them on a scratch host.

## 1. Quick matrix

| Command | Needs | Proves |
| :--- | :--- | :--- |
| `make test-go` | Go 1.26+ | store/dedup/TTL/retention, sanitization, API/STIX, OCSF, confidence, client-class, HMAC/SSRF dialer, retries |
| `make test-python` | Python 3.10+ | baker schemas/coherence/permissions, world zone+branding, OpenUI templates, renderer, env init, notify relay, docs parity |
| `make test-lua` / `make test-lua-unit` | Docker or `luacheck`/`resty` | Lua syntax; signals, IP/CIDR/XFF, sanitize, wording variants |
| `make test-vector` | Docker | `configs/vector.yaml` validates |
| `make test-edge` | Docker | OpenResty `-t` with the real config and certs |
| `make e2e` | Docker, stack | 30 container checks (host guard, T0–T4, feeds, webhooks, OCSF, fail-open, fingerprints) |
| `make e2e-base-path` | Docker, stack | 18 checks for full-capability `base_path` + host-guard mode |
| `make verify-isolation` | Running stack | 25 runtime boundary/ACL checks |
| `make benchmark` | Running stack | memory ceiling, edge/API latency, agent turn cost |
| `make loadtest` | Running stack | sustained concurrency, no 5xx/connection errors |
| `make validate` | Docker, Go, Python | compose config + the static suites above |

`make test` runs Go, Python, Lua (syntax + unit), Vector and OpenResty checks.

## 2. What the suites cover

### Go (`go vet`, `gofmt -l`, `go test -race ./...`)

- SQLite store: IOC upsert semantics, tier filtering, TTL deletion, evidence
  retention/capping, webhook queue lifecycle, dedup windows.
- Sanitization: ANSI/control/bidi stripping, HTML escaping, rune-safe
  truncation, strict IP/tier validation.
- API: auth (constant-time), Prometheus `/metrics`, `DELETE /api/v1/iocs/{ip}`
  unban + Valkey session cleanup, EDL, STIX (stable IDs, ms timestamps, IPv6
  patterns, expired exclusion), IoC detail/events.
- Consumer: evidence accumulation, monotonic tier, webhook planning.
- OCSF: required fields, stable finding UIDs, per-tier confidence, observables,
  rotation, bounded dedup map.
- Webhooks: HMAC signing/verification, redirect refusal, dial-time SSRF
  checks (incl. DNS resolving to loopback and scoped `allowed_private_hosts`),
  retries/backoff/dead-letter, `max_retries: 0`.
- Config: defaults, validation, retry/`base_path` edge cases, host-guard
  modes, allowed-hostname normalization/rejection, and `.env` retention
  overrides (`MIRAGE_IOC_TTL_HOURS`, `MIRAGE_EDL_MAX_ENTRIES`,
  `MIRAGE_IP_COOLDOWN_MINUTES`).
- Confidence: band thresholds, evidence breadth/depth/persistence, IP-floor
  penalty, staleness decay, request scoring, saturation clamping, and the
  invariant that factors sum to the final value.
- Client class: behavioral classification (`agent_like`/`scanner_like`/
  `unknown`), factor-sum invariant, `IOC_CLASS_THRESHOLDS` partial JSON
  overrides, SQLite persistence/migration, and regression fixtures from
  recorded scanner and agent runs.

### Python

- Baker: every ledger validates against `ledger_schema.json`; chain, host zone,
  expired JWT/invalid signature, manifest hashes, permissions, human exit
  links, no self-announcing decoy content, deterministic output.
- World zone/branding: hosts confined to the configured zone, branding in
  pages/hosts, invalid zone/organization rejection, missing/bad config,
  operator-config overrides over procedural defaults.
- Route randomization: deterministic route maps, unique paths, schema/chain
  validation, artifact/link/JSON rewriting, legacy fallback, disabled-by-default
  behavior and env/config precedence.
- Renderer: edge JSON matches real YAML semantics (inline comments), rejects
  invalid `base_path`/`t4_policy`/threshold types, folds `.env` overrides
  (deployment mode, CIDRs, `MIRAGE_SESSION_TTL_SECONDS`), and normalizes/
  validates `allowed_hosts` and the `host_guard` mode (including YAML boolean
  spellings).
- Env init (`test_config_env.py`): end-to-end `init-secrets.sh` rendering from
  `.env` to `configs/edge-config.json`, `DEPLOY_MODE` validation/warnings, and
  upgrade preservation of YAML fallbacks.
- Notification relay (`test_notify_relay.py`): TOML/JSON config, `env:`/`file:`/
  `${VAR}` refs, per-channel `min_tier` and escaping across all 17 providers,
  HMAC/timestamp verification, retry-safe dedup, and redirect/proxy refusal.
- Image pulls & OpenUI templates (`test_pull_images.py`,
  `test_docker_auth_fallback.py`, `test_openui_baker_templates.py`):
  digest-pinned image discovery, headless credential-helper fallback, rendered
  HTML template placeholder/safety invariants, and OpenUI AI world-design prompt
  contract/sync checks.
- Docs parity (`test_docs_parity.py`): heading, table and code-fence structural
  mirroring, relative links, switchers and localized links across English,
  Simplified Chinese and Traditional Chinese docs.
- Operator CLI, WAF sync & health watchdog (`test_mgctl.py`, `test_waf_sync.py`,
  `test_health_watch.py`): status/edl/unban CLI against local HTTP mocks;
  Cloudflare, CrowdSec, nftables, atomic file and webhook sync with batched
  `waf_sync` notifications; edge-triggered `system_status` watchdog alerts and
  per-channel `events` routing in `notify_relay.py`.

### Lua

Syntax (`lint-lua.sh`) plus unit tests (`scripts/test-lua.sh`) for the
security-critical pure modules: signal extraction/false positives
(cachebusters, exploit in body), IP/CIDR parsing parity with Go, rightmost-
untrusted XFF walking, sanitization, deterministic wording variants, path
prefix normalization/stripping, and Host normalization/allowlist matching
(case, port, trailing dot, missing/duplicate/invalid hosts, punycode).

### Container E2E (`make e2e`)

Host guard (unknown `Host` gets a bare `ok` with no cookie/headers); allowlist
bypass and no-telemetry; T0 single canary (no tarpit/webhook);
cookie issuance/reuse; display-only T0 login; cachebuster false-positive
regression; T1 escalation and IP-floor reset resistance; T2 byte-identical
dead ends; restart + concurrent probes keep tier/world; T3 chain + tarpit;
T4 silent drop on credential attempt; EDL/STIX activation; HMAC webhooks;
OCSF through Vector; Valkey fail-open; fingerprint invariants (no
`Server` header, no nginx/product markers, cookie-free absolute cacheable
robots/sitemap, no synthetic tarpit comments); and evidence-based confidence
bands (T0 low, T1 not high, T3 medium/high with accumulated evidence, T4 high
with a self-earned tier, webhook payloads carrying confidence).

### Base-path E2E (`make e2e-base-path`, `base_path: /staging`)

Host guard before the prefix check (unknown `Host` gets `ok`, POST included,
allowed `Host:port` normalized); prefix ownership and unscored 404 outside the
prefix; re-anchored portal /
chain / robots / sitemap; prefix-scoped cookie reuse; production exit link;
T0–T4 ladder under the prefix; full-URI telemetry retention.

### Isolation (`make verify-isolation`)

Read-only rootfs (4 services), `cap_drop: ALL` + no-new-privileges, network
segmentation (edge cannot reach IoC/SIEM nets or the API by name/IP), read-only
worlds/OCSF mounts, least-privilege Valkey ACL denials, unauthenticated access
denied, loopback-only API, no published Valkey port.

## 3. Performance & load

`make benchmark` fails above 300 MiB total live RSS or 100 ms health p95.
`make loadtest` fails above 250 ms benign T0 p95, 1.5 s lure p95, or any
5xx/connection error. Both probe from disposable fresh-IP containers so prior
deception state (IP tier floor) cannot skew results.

## 4. Reference evidence (2026-12-07)

Host: Kali Linux, kernel 6.10.9, x86_64, 8 vCPU / 16 GB, Docker 26.1.5.

| Check | Result |
| :--- | :--- |
| Go `vet`/`gofmt`/`test -race` | PASS (all packages) |
| Python unittest | PASS — 53 tests |
| Lua syntax + unit | PASS — 100 assertions |
| `make test-edge`, Vector validate, compose config | PASS |
| `make e2e` | PASS — **29/29** (host-guard check added after this run) |
| `make verify-isolation` | PASS — **25/25** |
| `make e2e-base-path` | PASS — **15/15** (host-guard checks added after this run) |
| `make benchmark` | PASS — **135.9 MiB** total; edge `/` p50 1.6 ms / p95 3.4 ms; API p95 1.7 ms |
| `make loadtest` | PASS — 18 075 requests / 15 s (~1 200 req/s), zero 5xx/connection errors |
| Fingerprint probe | no `Server` header, no nginx/product markers, absolute cacheable cookie-free robots/sitemap, `h2` on TLS |

The host-guard checks and subsequent test suites were added after the
reference run above: a fresh `make test-python` runs 147 tests (covering the
notification relay, env-driven config, image pulls, OpenUI templates and docs
parity), and `make e2e` / `make e2e-base-path` report 30 and 18 checks
respectively.

Historical verification runs, the pre-build critique and the full
implementation review are kept under [HISTORY.md](HISTORY.md) for auditability.