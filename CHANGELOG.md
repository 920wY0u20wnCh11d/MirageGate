# Changelog

All notable changes to MirageGate are documented here. This project follows
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- **End-to-end request `host` attribution & `MIRAGE_VERBOSE` diagnostics**:
  - Edge captures normalized request `host` in `access.lua`, emits it in the
    Valkey `ioc:events` stream (`log.lua`) and edge JSON access log
    (`edge/nginx.conf`).
  - `ioc-engine` sanitizes (`sanitize.CleanHost`) and persists `host` on
    `iocs`, `ioc_events`, and `last_escalation` (with SQLite `ALTER TABLE`
    migrations), supports `GET /api/v1/iocs?host=<domain>`, includes `host` in
    OCSF (`unmapped.host` and `Hostname` observable), STIX descriptions,
    webhook payloads, `scripts/notify_relay.py` alerts, and `mgctl status`.
  - Added `MIRAGE_VERBOSE=false` in `.env` (wired through `compose.yaml`,
    `compose.notify.yaml`, `compose.waf-sync.yaml`, and `init-secrets.sh`) to
    enable per-request scoring, host-guard/bypass, IoC processing, webhook,
    relay, and WAF-sync diagnostic logs without logging secrets.

- **Never-expire IoC option & Pull API TTL alignment**:
  - `MIRAGE_IOC_TTL_HOURS=0` (or `never`, or `feeds.ioc_ttl_hours: 0` in YAML)
    disables automatic IoC expiration in `ioc-engine` so blocked IPs stay
    retained across SQLite, `/api/v1/iocs`, `/api/v1/feeds/edl.txt`, STIX 2.1,
    and `waf-sync` until explicitly removed via `make unban IP=<ip>`.
  - Aligned `GET /api/v1/iocs` default `since` window with the configured
    `ioc_ttl_hours` (no cutoff when never-expire is active) so `waf-sync`
    honors retention windows longer than 24 hours as well as never-expire.

- **Change-only WAF sync**: `scripts/waf_sync.py` tracks per-target synced IP
  sets (and supports `--state-file` + `--force` for `--once` timer runs),
  skipping outbound Cloudflare/CrowdSec/webhook/nftables/file writes when a
  target's active IP set is unchanged while retrying only failed targets.

- **AI OpenUI world-design prompt workflow (replacing `baker-slm`)**:
  - Removed the heavy `llama.cpp` `baker-slm` build target/service,
    `baker/grammar.gbnf`, `make bake-slm`, and `--mode=slm` slot-filling code.
  - Added `baker/openui/prompt.mjs` (`npm run prompt`, `npm run prompt:write`)
    and committed `baker/openui/WORLD_DESIGN_PROMPT.md` generated directly from
    `baker/openui/library.mjs` via `@openuidev/react-lang`'s `library.prompt()`,
    plus `make openui-prompt`, `make openui-render`, and `make openui-check`
    so operators can design custom decoy worlds with an AI assistant or OpenUI
    Gateway and compile/bake them deterministically offline.

- **Operational hardening, observability, deception depth & `.env` parity**:
  - **Safe render vs. explicit secret rotation**: `make render` / `make init`
    preserve existing strong Valkey/API/HMAC secrets so day-2 config edits do
    not break SIEM pollers or `notify-relay`; `make rotate-secrets`
    (`./scripts/init-secrets.sh --rotate`) rotates credentials explicitly.
  - **`.env` control & Compose wiring**: wired `IOC_CLASS_THRESHOLDS`,
    `MGMT_PORT`, runtime `MIRAGE_SESSION_TTL_SECONDS` on `edge`, Vector SIEM
    sink tokens (`SPLUNK_HEC_TOKEN`, `ELASTIC_*`, `AZURE_*`, `CHRONICLE_TOKEN`),
    and policy overrides (`MIRAGE_T4_POLICY`, `MIRAGE_PIVOT_PREFIXES`,
    `MIRAGE_CRAWLER_ALLOWLIST` / `MIRAGE_DISABLE_CRAWLER_ALLOWLIST`,
    `MIRAGE_IPV6_PREFIX_LEN`, `MIRAGE_JA4_HEADER`, `MIRAGE_TLS_STRICT_SNI`,
    `MIRAGE_WEBHOOK_TARGETS`, `MIRAGE_WEBHOOK_ALLOWED_PRIVATE_HOSTS`,
    `MIRAGE_EVIDENCE_RETENTION_DAYS`, `MIRAGE_EVIDENCE_MAX_ROWS`, `WORLD_THEME`).
  - **Scoped SSRF private-host allowlist**: `webhooks.allowed_private_hosts`
    permits private IPs only for exact `host[:port]` entries (e.g.
    `notify-relay:9099`) while keeping dial-time SSRF blocking active for all
    other webhook targets.
  - **Observability & operator unban**: Bearer-authenticated Prometheus
    `GET /metrics` and `DELETE /api/v1/iocs/{ip}` (deletes SQLite state and
    clears Valkey `sess:ip:`/`sess:` keys via least-privilege `ioc_user`
    `+del`), plus `scripts/mgctl.py` (`make status`, `make unban IP=<ip>`).
  - **`client_class` in OCSF & webhooks**: OCSF `unmapped` blocks, webhook
    payloads, and `notify_relay.py` alerts now include `client_class` and
    `class_confidence`.
  - **Edge deception & attribution depth**: IPv6 `/64` prefix floor
    aggregation (`ipv6_prefix_len`, matching Go's RFC 5952 canonical prefix),
    optional trusted-proxy JA4 fingerprint correlation (`ja4_header`),
    interactive deterministic T3 JWT validation responses, and opt-in direct
    TLS strict-SNI handshake rejection (`tls_strict_sni`).
  - **Pluggable world themes**: `WORLD_THEME` / `world.json` `"theme"`
    supports `deploy_console`, `api_gateway`, `ci_runner`, `saas_admin`, and
    `auto` (rotates themes across seeds while preserving all safety invariants).
  - **Downstream WAF/firewall EDL sync & operational alerts**:
    `scripts/waf_sync.py`, `configs/waf-sync.example.toml`, the separate
    hardened `compose.waf-sync.yaml` overlay (`make waf-sync-up`, isolated
    from `notify-relay`), and host `deploy/miragegate-waf-sync.{service,timer}`
    sync filtered active IoCs to Cloudflare IP Lists, CrowdSec LAPI, host
    `nftables` sets, atomic Nginx `deny`/CSV/plain files, or a SOAR webhook.
    `scripts/notify_relay.py` now supports `miragegate.waf_sync` (batched
    diff + edge-triggered error/recovery) and `miragegate.system_status`
    events with per-channel `events` routing; `scripts/health_watch.py` and
    `deploy/miragegate-health-watch.{service,timer}` watch `/healthz`,
    dead-letter webhooks, Valkey telemetry errors, and TLS cert expiry with
    optional external heartbeat pings.
- **Retention configurable from `.env`**: `MIRAGE_IOC_TTL_HOURS` (EDL, Pull
  API and STIX retention after last seen, 1–8760), `MIRAGE_SESSION_TTL_SECONDS`
  (edge tier/seed/IP-floor memory), `MIRAGE_EDL_MAX_ENTRIES` and
  `MIRAGE_IP_COOLDOWN_MINUTES` override the engine/edge configuration; empty
  values keep the YAML, and compose passes them to the ioc-engine. Docs
  explain why the 24 h default exists (bounded SQLite/EDL growth, data
  minimization, NAT/CGNAT and recycled-IP decay) and how to keep a returning
  T4 IP in the feed. New Go config and renderer env-override tests.
- **Notification relay**: `scripts/notify_relay.py` fans the HMAC-signed
  state-transition webhook out to Telegram, Discord, Slack, Microsoft Teams,
  Google Chat, Mattermost, Rocket.Chat, Matrix, Feishu/Lark, DingTalk, WeCom,
  ntfy, Gotify, Pushover, PagerDuty, SMTP or a generic HTTP endpoint, with a
  TOML/JSON config (`env:`/`file:`/`${VAR}` references, per-channel
  `min_tier`), retry-safe dedup, optional signature verification and
  `--check`/`--test`. It runs from the host or as the optional
  `compose.notify.yaml` overlay (`make notify-up`); `make up` and the edge
  payload are unchanged. New `tests/test_notify_relay.py` and a docs pointer
  in all three languages.
- **Deployment modes driven by `.env`**: `DEPLOY_MODE=direct|base_path|behind_proxy`
  plus `BASE_PATH` and `EXIT_URL` are now rendered into
  `configs/edge-config.json` by `make init`, together with the existing
  `HOST_GUARD`/`ALLOWED_HOSTS` and CIDR overrides. A base-path deployment
  therefore survives `make setup` instead of falling back to `/`, and editing
  `MIRAGE_TRUST_PROXY_CIDRS` (or the allowlist) in `.env` is reflected in the
  rendered config, not only at runtime. Empty values keep the YAML fallback,
  so upgrading does not override an existing YAML-only install. `make init`
  validates the mode and warns about a missing prefix or trust CIDRs;
  `.env.example` documents all three presets. New
  `tests/test_config_env.py`, renderer env-override tests and a docs-parity
  test.
- **Cloudflare client-IP guidance**: new `deploy/cloudflare-realip.conf.example`
  and `docs/OPERATIONS.md` §2.3 (all three languages) cover the deployment
  where Cloudflare terminates TLS, so nginx's `$remote_addr` is an edge
  address and `proxy_set_header X-Forwarded-For $remote_addr` forwards that
  edge IP instead of the client - every actor, allowlist match and per-source
  counter then keys on a Cloudflare host. Documents the
  `ngx_http_realip_module` include placement (`http {}` only, never top level
  or a single `server {}`), the published `ips-v4`/`ips-v6` ranges,
  `real_ip_header CF-Connecting-IP` over `X-Forwarded-For` and why, the
  `trust_proxy_cidrs` rule (nginx peer only, never Cloudflare ranges), a
  regenerate-don't-edit snippet for stale ranges, and the Tunnel /
  Pseudo-IPv4 / flapping edge cases. Troubleshooting table and production
  checklist gained the matching rows; the WAF section points at §2.3.
- **Anonymous public-image pulls**: `make pull` (`scripts/pull-images.sh`)
  discovers every pinned public image from the Dockerfiles and compose files -
  base stages and runtime images, all digest-pinned - and pulls them without a
  registry login. Docker commands in the Makefile, the baker's helper
  containers and the Lua checks now go through `scripts/docker.sh`, which
  shares the credential-helper fallback, so public pulls and builds work on
  headless servers instead of failing on a desktop keyring.
  `scripts/pull-images.sh --list` prints the image set; new
  `tests/test_pull_images.py`.
- **Host guard / vhost concealment**: `HOST_GUARD=enforce|disabled` and
  `ALLOWED_HOSTS` in `.env` let the edge serve the decoy only to configured
  hostnames; every other `Host` (IP-only scans, random vhosts, typos) receives
  a bare `200 text/plain "ok"` from an internal location with no cookie, world,
  scoring, tarpit, decoy headers or IOC event. The guard runs before
  `base_path`, allowlists and crawler bypass, is normalized (case, `:port`,
  trailing dot), fails closed when enforced with an empty list, and exposes
  only an internal `host_guard_hits` counter. Multiple domains can share one
  `base_path` and one actor tier. Go/renderer validation, Lua unit tests,
  renderer tests, base-path/agent E2E checks, and WAF→nginx→edge integration
  and threat-model docs updated (multi-domain virtual server, WAF
  pass-through/Host/client-IP rules, neutral default TLS server).
- **Client-class identifier (`heuristic_v1`)**: IoCs now carry
  `client_class` (`agent_like`/`scanner_like`/`unknown`), `class_confidence`,
  `class_factors` and `class_method`, derived from the recent request window -
  route revisits, think gaps, write verbs and an archive-hunting penalty. The
  class is persisted on the IoC row (with an ALTER-based migration for
  existing databases) and recomputed per event. Thresholds, window size,
  weights and cutoffs are runtime-configurable via `IOC_CLASS_THRESHOLDS`
  (partial JSON; omitted fields keep calibrated defaults). Defaults derived
  from two recorded runs - a mass scanner and an autonomous agent - both kept
  as test fixtures.
- **Optional per-seed route randomization**: set
  `WORLD_ROUTE_RANDOMIZATION=true` (or `route_randomization: true` in
  `configs/world.json`) and re-bake to give each seed deterministic
  debug/deploy/config leaf names. Ledgers gain `routes`/`route_files` maps,
  the `chain`, portal links, chained JSON and artifact names are rewritten,
  and the edge resolves the locked seed’s map with legacy fallback. Scoring
  prefixes stay fixed for pre-seed canary detection. Default off; five new
  baker tests and [docs/ROUTE_RANDOMIZATION.md](docs/ROUTE_RANDOMIZATION.md).
- **Evidence-based confidence (`heuristic_v1`)**: `confidence` is no longer a
  fixed tier relabelling. The Pull API/STIX/OCSF/webhook surface now carries
  an explainable 0–99 score computed from evidence: evidence breadth (distinct
  signal classes), best single-request score, persistence (`log2` of event
  count), decisive signals (exploit/pivot saw anywhere), canary repetition,
  minus an IP-floor penalty (tier inherited from a shared address, not earned
  by the actor) and staleness decay (idle hours). `confidence_factors` sums
  to `confidence`; `confidence_band` (`low`/`medium`/`high`) drives OCSF
  `confidence_id`; `request_confidence` scores the latest request only; a
  normalized `evidence` block exposes `event_count`, `max_score`,
  `max_independent`, `distinct_signal_classes`, `ip_floor_only` and
  `last_event_age_s`. The edge now sends `own_tier`/`ip_floor_used` (own tier
  tracked separately from the shared IP floor), the store gains evidence
  columns, and the API recomputes confidence at read time so idle actors
  decay. New `internal/confidence` package with unit tests; E2E asserts the
  bands; docs (EN/zh-CN/zh-TW) and the OCSF confidence_id mapping updated.
- **Simplified and Traditional Chinese editions of the documentation**:
  `SECURITY.zh-CN.md`/`.zh-TW.md`, `docs/{OPERATIONS,ARCHITECTURE,DECISIONS,TESTING,HISTORY}.zh-CN.md`/`.zh-TW.md`
  and `siem-rules/README.zh-CN.md`/`.zh-TW.md`, mirroring the English documents
  section for section (verified parity of headings/tables, no untranslated
  prose), with language switchers on every document and updated README doc
  tables.
- **World zone/brand defaults in `.env`**: `WORLD_DOMAIN` and
  `WORLD_ORGANIZATION` set the baked-world zone and branding without editing
  `configs/world.json` (which remains a per-checkout override and wins where
  set). Values are validated like the config file; `make bake` prints the
  effective zone, `make init` adds missing keys to an existing `.env` without
  touching operator values, and `make info` uses the same precedence for its
  fingerprint warning. Inline overrides (`WORLD_DOMAIN=... make bake`) work.
- **Deception-fingerprint audit and hardening** (see [docs/DECISIONS.md §13](docs/DECISIONS.md)): removed
  the `Server: openresty` header, replaced nginx signature error pages with
  plain bodies (400/413/414/404/5xx, incl. internal 494–497), de-duplicated
  `X-Content-Type-Options`, stopped issuing session cookies from
  `robots.txt`/`sitemap.xml`, made robots/sitemap URLs absolute (and
  cacheable with `Content-Length`/`ETag`/`Last-Modified`), replaced synthetic
  tarpit HTML comments with real-body chunked streaming, added per-deployment
  wording variants (home/login/404/429), rotated robots branch order, enabled
  HTTP/2 on TLS, and removed the `MG-` ticket prefix and "Mirage Holdings"
  fallback brand. E2E now asserts the fingerprint invariants.
- **Operator-owned world zone and branding (`configs/world.json`)**: the
  offline baker can render worlds inside a domain the operator actually owns
  (`domain: example.com` instead of the reserved `.mirage.invalid` default)
  and with their own organization name, so the decoy reads as a plausible leak
  of *their* staging environment instead of a honeypot — while still never
  pointing at third-party infrastructure. Validation rejects hosts outside
  the configured zone; the zone is recorded in every ledger (`world_zone`);
  credentials stay synthetic. Default output is unchanged. 10 new baker tests.
- **Full-capability production path-prefix mode (`base_path`)**: the complete
  deception world can live under a production path (e.g. `/staging`) with no
  capability downgrade. The edge owns only the prefix (everything else gets a
  plain unscored 404), scoring uses the stripped route while telemetry keeps
  the full URI, the `sid` cookie is scoped to `Path=<prefix>`, baked links /
  JSON chain references / robots branches are re-anchored at preload, and the
  human exit link leads to the real production root. Prefix-scoped
  `robots.txt`/`sitemap.xml` are served; a `Disallow: <prefix>/` line in
  production robots.txt preserves the crawler canary (domain-root ownership is
  the one physical constraint). Validated identically in Go, the renderer and
  Lua; proven by `make e2e-base-path` (15 checks). See docs/OPERATIONS.md and
  [docs/DECISIONS.md §11](docs/DECISIONS.md).

### Fixed

- **Edge pid file**: nginx now writes `/tmp/nginx.pid` instead of
  `/var/run/openresty/nginx.pid`. On some Docker/runc versions the tmpfs for
  that path - under the image's `/var/run` -> `/run` symlink - is listed in
  `docker inspect` but not actually applied, so the non-root edge (UID 10001)
  crash-looped with `open() "/var/run/openresty/nginx.pid" failed
  (13: Permission denied)` while its `/tmp/nginx_*` temp dirs were created
  normally. `/tmp` is already a 1777 tmpfs in the edge service; the unused
  `/var/run/openresty` mount and the image-side workaround were removed.
  Docs/troubleshooting updated.
- **1 GB hosts**: the `ioc-engine` build stage caps Go's GC heap
  (`GOMEMLIMIT=512MiB`), and `make build` compiles `edge` then `ioc-engine` one
  service at a time instead of `up --build` compiling while the edge image
  exports. `make setup`/`make up`/`make recreate` use that sequential build,
  which avoids the `go build ... exit code: 137` OOM kill on a 1 vCPU/1 GB
  VPS. Docs add a 2 GB swap recipe and an exit-137 troubleshooting row.
- **Bake after a root-run/UID change**: `make bake` no longer aborts with
  `[Errno 13] Permission denied: /out/worlds/seed_01` when `worlds/` holds a
  stale seed directory owned by another UID (a bake or `make clean` that ran
  as root, or a changed container UID). `scripts/bake.sh` re-owns the staging
  contents for the baker UID (10002) before the unprivileged `--clean` run,
  using the same pinned busybox helper as `make clean`; when that is not
  possible, `bake.py` names the owner/mode and the fix instead of a bare
  EACCES. `worlds/` itself owned by the baker (as left by
  `sudo chown -R 10002:10002 worlds`) is accepted instead of failing on
  `chmod 0777`, and any other owner is repaired through the same helper.
  Regression test and troubleshooting row added.
- **Headless Docker credential helpers**: a fresh `make setup` could abort
  during `docker compose build` with `error getting credentials ... Cannot
  autolaunch D-Bus without X11 $DISPLAY` when `~/.docker/config.json` sets a
  `credsStore`/`credHelpers` (Pass, Secret Service, ...) that needs a desktop
  session. `scripts/compose.sh` now probes the configured helper; when it is
  unusable, builds use a fallback Docker config that keeps inline `auths`,
  points the store at a bundled no-credentials helper
  (`scripts/docker-credential-miragegate-none`) and links `cli-plugins` /
  `contexts` / `buildx` so compose and its cache keep working. Public base
  images resolve anonymously instead of blocking setup. Opt out with
  `MIRAGE_DOCKER_AUTH_FALLBACK=disabled`; new
  `tests/test_docker_auth_fallback.py` and a troubleshooting row.
- Review fixes (see [docs/archive/review-2026-12-07.md](docs/archive/review-2026-12-07.md)):
  - Session cookie validator: `^%x{32}$` is not a Lua pattern, so `sid` was
    re-issued on every request. Valid cookies are now reused; E2E echoes the
    cookie and asserts no rotation.
  - Hydration race: Valkey snapshots now merge (max) into shared state instead
    of blind overwrites, so concurrent escalations are never downgraded and a
    locked seed is never switched. E2E restarts the edge mid-session and fires
    parallel probes.
  - Config drift: the edge-config renderer uses PyYAML for exact parity with
    the Go loader (inline comments no longer change T4 policy silently); the
    dependency-free fallback fails loudly outside its strict subset. Parity
    tests added.
  - Fail-open bound: `resolver_timeout 100ms` — a failing embedded DNS can no
    longer stall the first request per actor for 30 s.
  - False positives: `_`/`check` cachebuster args only score as trap probes on
    lure paths; T2/T3 require the prior persisted tier (one ladder step per
    request, exploit/pivot jump excepted); the T0 login page is display-only.
  - Consumer recovery: pending stream entries are replayed at startup and
    reclaimed via periodic `XAUTOCLAIM`; events are acknowledged only after
    successful handling (poison messages excepted).
  - Data lifecycle: IOC rows are deleted one TTL after last seen; sent webhook
    rows are pruned; the OCSF in-process dedup map is pruned/bounded; evidence
    is capped at 1 M rows. README lifecycle tables corrected (all languages).
  - STIX: millisecond timestamps, stable per-IP indicator IDs (UUIDv5),
    family-correct `ipv6-addr` patterns, expired IOCs excluded instead of
    re-animated. OCSF: stable per-(IP,tier) finding UIDs, per-tier
    `confidence_id`, observable `type_id`, sliding dedup window (no clock-hour
    bucket double-emission).
  - `max_retries: 0` is preserved (no retries) instead of silently becoming 5;
    removed the unused `t4_score` knob.
  - XFF: rightmost-untrusted-hop walk (safe with append-style proxies); Lua IP
    parser parity with Go `netip` (leading zeros/malformed IPv6 rejected,
    hex-form IPv4-mapped normalization); IPv6 listeners added.
  - Firewall script: rules match both edge source ranges, no blanket DNS
    allowance, `MIRAGE_SIEM_ALLOW_CIDRS` exceptions for on-prem SIEMs, IPv6
    rules scoped to actual MirageGate subnets; systemd persistence example.
  - Live services use `restart: unless-stopped`.

### Added

- Lua unit tests (`make test-lua-unit`, 57 assertions) for signals, IP/CIDR
  parsing, XFF trust walking and sanitization; sustained load test
  (`make loadtest`).
- `exit_url` config retargets human-safe exit links (baked pages rewritten at
  preload); internal-only edge `/metrics` telemetry error counters;
  `health_user` read-only `INFO` for eviction monitoring.
- Per-seed wording variants for dead ends, tarpit comments and the dry-run T4
  body (deterministic inside a locked world; no global response fingerprint).
- Image pins by multi-arch manifest digest; llama.cpp pinned to release
  `b13044`; Trivy config scan is now blocking in CI.
- `make down-v` (destructive) split from `make down`, which now keeps data
  volumes; `make init` preserves the session salt across re-init.
- Worlds anchor to the bake date (no more frozen-2024 "active deployments");
  entropy-backed worker RNG seed.
- Cumulative IoC evidence: per-signal counters, `first_tier`, `tier_since`,
  the triggering `last_escalation` and an append-only `ioc_events` history
  retained for 30 days.
- `GET /api/v1/iocs/{ip}` and `GET /api/v1/iocs/{ip}/events` for explainable
  tier decisions; OCSF and transition webhooks now carry previous tier,
  independent-signal count, turn count and request ID.

### Changed

- T4 now defaults to `t4_policy: exploit_only`: scans and consistency probes
  stay in T1–T3, while active exploitation, credential attempts or configured
  pivot prefixes trigger T4. Legacy volume-based T4 remains available as
  `t4_policy: volume`.
- T3 tarpit default increased to 4 × 1000 ms, and the edge caps per-source
  concurrency at 8 with a realistic 429 response.
- The edge no longer exposes a public `/healthz`; container liveness is served
  only on the unpublished loopback listener `127.0.0.1:8081`.
- The session cookie is now `sid` and rotates per new session instead of using
  the deterministic `mirage_sid` value.
- T2/T3 dead-end bodies no longer include `seed` or `rotation_hint`; rotation
  hints remain telemetry-only.
- E2E now honours `EDGE_HTTP_PORT` / `EDGE_HTTPS_PORT`, checks the neutral
  rotating cookie and verifies the non-synthetic T2 body.

## [1.0.0] - 2026-12-06

Initial implementation of the design described in
[docs/archive/design-blueprint.md](docs/archive/design-blueprint.md).

### Added

- Hardened four-container live stack: OpenResty edge, Valkey, Go IoC engine and
  Vector, with a short-lived volume-ownership bootstrap.
- One-command `make setup`, non-destructive `make recreate`, `make info`,
  configurable `TLS_HOSTNAME` / `EDGE_HTTP_PORT` / `EDGE_HTTPS_PORT`, and a
  dedicated-hostname integration guide that keeps full T0-T4 capability.
- Traditional Chinese (`README.zh-TW.md`) and Simplified Chinese
  (`README.zh-CN.md`) operator guides with a language switcher.
- Edge T0–T4 state machine with multi-signal escalation, stable actor identity,
  IP-level tier floor, locked shadow worlds, deterministic T2 dead ends,
  T1/T3 tarpits, T4 `ngx.exit(444)`, TLS 8443 and asynchronous Valkey
  stream telemetry.
- Air-gapped deterministic baker with strict JSON-Schema ledgers, coherent
  templates, SHA-256 manifests, 0755/0644 output and optional llama.cpp SLM
  slot filling with deterministic fallback.
- Go IoC engine with SQLite WAL dedup/TTL, constant-time Bearer API, JSON/STIX
  2.1/EDL feeds, HMAC-SHA256 webhooks with persisted exponential retries and
  dead-lettering, SSRF/DNS-rebinding-safe dialer and OCSF v1.10.0 writer.
- Vector OCSF validation router with disk-buffered Splunk, Elastic/OpenSearch,
  Sentinel, Chronicle and OTLP sink templates.
- Least-privilege Valkey ACL, read-only root filesystems, cap drops, network
  segmentation, secret/cert generation, host DMZ firewall script and
  non-root volume ownership handling.
- Sigma OCSF/crossover rules plus Splunk, Elastic, Sentinel and Chronicle
  correlation queries.
- Go race tests, Python baker tests, Lua syntax checks, OpenResty/Vector/Compose
  validation, full container E2E (T0–T4), runtime isolation checks, benchmark,
  CI workflow and documentation.

### Security

- Dry-run and empty webhook targets are the defaults.
- Allowlisted clients bypass scoring and emit no telemetry.
- Telemetry is sanitized in both Lua and Go (ANSI/control/bidi/XSS/CRLF,
  bounded lengths, validated IPs/tiers).
- Webhooks are signed, redirect-free, proxy-free and dial-time address checked.
- Decoy pages keep normal-DOM human exit links; `sitemap.xml` contains no
  decoy routes; no exploit or prompt-injection payloads are served.

### Verification

- `go vet ./...` / `go test -race ./...`: pass.
- Baker schema/coherence/permission tests: 9 pass.
- Lua syntax, Vector validate, OpenResty `-t`, Compose validation: pass.
- `make e2e`: 20 E2E checks + 25 isolation checks pass.
- Benchmark: 141.4 MiB total live RSS; edge p95 0.44 ms; API p95 0.47 ms.

[1.0.0]: https://github.com/miragegate/miragegate/releases/tag/v1.0.0
