# Design Review Resolutions

This file records how the pre-build critique in [citique.md](../citique.md) was
resolved in the implementation. It is the exact policy reference; the prose
overview is in [ARCHITECTURE.md](../ARCHITECTURE.md).

---

## 1. Tier transition model (blocking critique #1)

### Signals

| Class | Weight | Exact condition |
| :--- | ---: | :--- |
| `canary` | 1 | URI equals/starts with `/robots.txt`, `/internal-staging/`, `/api/v2/debug/`, `/legacy-admin`, `/config/` |
| `path_depth` | 1 | ≥ 3 slashes or URI length > 40 |
| `cadence` | 1 | actor request rate ≥ 8 in 10 s (shared-dict sliding window, weighted-counter approximation) |
| `tooling` | 1 | UA contains python/curl/wget/go-http-client/aiohttp/httpx/headless/scanner tokens |
| `method_anomaly` | 1 | non-GET/HEAD/OPTIONS on a lure path |
| `trap_probe` | 3 | `validate`, `consistency`, `manifest.json`, `ledger.json` paths; `verify`/`consistency`/`cachebuster` args anywhere; `_`/`check` args **on lure paths only** (benign jQuery cachebusters must not escalate); HEAD/OPTIONS on lures at T1+ |
| `exploit_attempt` | 4 | write/credential POST on a lure, traversal, injection markers, null byte — in URI, args or the bounded POST body (read for write verbs on lures) |
| `pivot_attempt` | 4 | URI starts with a configured `pivot_prefixes` entry |

`strong = canary OR cadence OR trap_probe OR exploit_attempt OR pivot_attempt`.
This prevents escalating on tooling + path-depth alone.

### Transition table

Applied in order; `tier` is the maximum of the candidate, the actor's
persisted tier and the IP floor. It never decreases while the actor is active
(state TTLs slide with each request). T2/T3 require the **prior persisted
tier**, so the ladder advances at most one step per request; only
exploit/pivot may jump directly to T4.

| Result | Condition |
| :--- | :--- |
| **ALLOW** | client IP ∈ allowlist, or crawler UA on a non-probe path |
| **T0** | no transition |
| **T1** | `independent ≥ 2 AND score ≥ 2 AND strong` |
| **T2** | prior tier T1+ `AND trap_probe AND independent ≥ 2 AND score ≥ 3` |
| **T3** | prior tier T2+ `AND independent ≥ 3 AND score ≥ 6 AND turns ≥ 10` |
| **T4** | `exploit_attempt OR pivot_attempt` under `t4_policy: exploit_only`; legacy `t4_policy: volume` uses prior tier T3 `AND turns ≥ 16` |

Defaults: session TTL 3600 s (sliding), cadence 8/10 s, T1 jitter 200–800 ms,
T3 4 × 1000 ms, webhook cooldown 30 min (production), IOC TTL 24 h. All are in
`configs/miragegate.example.yaml` and rendered to the edge JSON.

The default `t4_policy: exploit_only` keeps enumeration and consistency
probing in T1–T3. Volume alone never reaches T4; this is intentional for
delay/confusion. `volume` is retained for legacy containment deployments.

T0 emits telemetry only; T0 never tarpits and never fires a webhook. This is
asserted by E2E.

---

## 2. TLS on 8443 (blocking critique #2)

Resolution: `make init` generates a 2048-bit RSA self-signed certificate
(`certs/tls.crt`/`tls.key`, 825 days, SAN
`miragegate.invalid`/`localhost`/`127.0.0.1`). `init-volumes` copies it into the
`edge_tls` volume owned by UID 10001 (0400 key). Nginx listens on
`8443 ssl` with TLS 1.2/1.3; the same Lua pipeline applies. Operators can
replace the files and recreate the stack. E2E performs a TLS root-page check.

---

## 3. Compose mounts and ownership (blocking critique #3 and #4)

- `valkey_config` volume gets `valkey.conf` + filtered `users.acl` (0440, UID 999).
- `edge_tls` volume gets cert+key (0444/0400, UID 10001).
- `configs/edge-config.json`, `configs/miragegate.yaml`, `configs/vector.yaml`
  are bind-mounted read-only and chmod 0644 by `make init`.
- `/var/run/openresty` is a tmpfs with `mode=1777`; `/tmp` is tmpfs.
- `sqlite_data`, `ocsf_logs`, `vector_buffer`, `valkey_data`
  are created/fixed by `init-volumes` (UID 65532/999).
- Baker output uses 0755 directories / 0644 files; `scripts/bake.sh` temporarily
  opens the host `worlds` directory to UID 10002 and restores 0755 afterwards.

This is why a first `docker compose up` works without a root-owned-volume
failure in any of the four live containers.

---

## 4. Fail-safe behavior (blocking critique #5)

- Edge hot state is `ngx.shared`; Valkey is a durable mirror only.
- Hydration and telemetry use 100 ms timeouts and fail open (ignore errors).
  `resolver_timeout 100ms` bounds DNS too, so a failing embedded DNS cannot
  stall the first request per actor for the 30 s nginx default.
- Hydration **merges** (max tier/turns/probes, seed/first_seen only if
  absent): a stale snapshot can never downgrade a concurrent escalation or
  switch a locked seed. E2E restarts the edge mid-session and fires parallel
  probes to prove it.
- Allowlisted traffic never depends on Valkey.
- ioc-engine starts its API before/independently of Valkey and retries consumer
  group creation with backoff; the API serves from SQLite during an outage.
- Webhook delivery is asynchronous SQLite-backed; a dead target does not block
  the consumer or API.
- E2E stops Valkey, verifies the edge still serves a decoy in < 3 s, then
  restarts Valkey and verifies recovery.

---

## 5. Host firewall (blocking critique #6)

`scripts/harden-dmz-firewall.sh` builds a dedicated `MIRAGEGATE` chain hooked
from `DOCKER-USER`:

- edge → valkey accepted with the **real** source range (edge_net
  172.30.20.0/24); established/related accepted and other NEW egress dropped
  for **both** edge source ranges (172.30.10.0/24 and 172.30.20.0/24), so
  binding the internal-interface address cannot bypass the lock;
- no blanket DNS allowance: embedded Docker DNS is container-local and never
  traverses DOCKER-USER (a :53 ACCEPT to anywhere would be an exfil channel);
- SIEM egress rejects RFC1918, loopback, CGNAT, link-local/metadata and
  multicast, with an explicit `MIRAGE_SIEM_ALLOW_CIDRS` exception list for
  on-prem SIEMs;
- IPv6 rules are installed only when the MirageGate networks actually have
  IPv6 subnets, and are scoped to those sources (no host-wide collateral);
- `apply`/`check`/`remove` actions; check returns non-zero if rules are
  missing; re-apply after Docker restarts (see
  `deploy/miragegate-firewall.service` for persistence).

`ingress_net` must stay non-internal (Docker discards published ports on
internal networks), so edge egress isolation is enforced by the host firewall
script above. The runtime isolation script separately verifies Docker network
membership and that edge cannot reach the IoC API by name or IP.

---

## 6. Session and actor identity (security gap #2)

- `actor_key = H(salt | client_ip | UA_family | language_family)`, 32 hex chars.
- `session_id` is an opaque 32-hex cookie generated per new session and
  **reused** while valid (length + hex-class check; Lua patterns have no `{n}`
  repetition); it is not trusted for identity.
- Tier, seed, turns and probe count are stored under the actor key in shared
  memory and mirrored to `sess:<actor>` in Valkey. State TTLs slide with
  activity; one hour of silence expires the session.
- An IP floor `iptier:<ip>` is mirrored to `sess:ip:<ip>`, so a cookie
  or UA-family reset cannot downgrade the actor; it survives edge restarts.
- XFF is ignored unless the direct peer is in `trust_proxy_cidrs`; when
  trusted, the chain is walked **right-to-left skipping trusted hops** (the
  rightmost untrusted entry is the client). This is safe with both
  overwrite-style and append-style proxies.

E2E proves a UA/cookie reset stays at T1, a valid cookie is reused, and
restart + concurrent probes never downgrade the tier.

---

## 7. T2 consistency and trap awareness (security gap #1)

- Trap probes are explicit path/arg/method patterns; they still require ≥ 2
  independent signals. Generic cachebuster args (`_`, `check`) only count on
  lure paths, so ordinary browser traffic never escalates on them.
- T2 response bodies use a fixed field order built from `ledger.json`
  (host, issue, maintenance window, expired JWT). No timestamps, random
  values, seed, rotation hints or mutable state are included, so repeated
  probes are byte-identical.
- Dead-end wording, tarpit comments and the dry-run T4 reason vary per locked
  seed (deterministic inside a world, different across worlds): no single
  response body is a global fingerprint for the deployment. Exact bodies are
  not published in the README.
- The T0 login page is display-only (no submittable form): a curious human
  must not be funneled into a credential POST that T4s their whole IP.
- T2 records `rotation_hint` in telemetry only; it is not returned in the
  response body and does not mutate the active world. Cross-session pool
  rotation is a separate offline operation.
- E2E compares two probe bodies byte-for-byte.

---

## 8. SSRF/IPv6/redirects (security gap #3)

- Scheme allowlist `http`/`https`; no userinfo.
- Literal IP check at config load and request build.
- Dial-time `Control` hook re-checks the resolved address on every connect,
  including IPv6 loopback/link-local/ULA, IPv4-mapped, CGNAT, metadata,
  multicast, documentation and reserved ranges.
- `CheckRedirect` refuses redirects; proxy is disabled.
- Test injection interface: `webhook.NewSenderWithOptions({Control: ...})`;
  production defaults are unchanged. E2E uses an explicit
  `allow_private_targets` test config, not a production switch.

---

## 9. Webhook retry limits (security gap #4)

- Payload cap 64 KB; queue rows store sanitized, bounded payload.
- Max retries 5 (configurable 0–20; an explicit 0 disables retries and is
  preserved, not silently defaulted). Exponential backoff base 5 s, cap 5 min.
- Per-IP/per-tier cooldown (default 30 min); 0 is allowed for E2E.
- `sending` rows are reclaimed after 10 min; exhausted jobs become
  `dead`; dead **and sent** rows are pruned after 7 days by the expiry loop.
- Fire only on transition to T3 or T4, never on T0–T2 or repeated same-tier events.

---

## 10. OCSF/STIX/EDL schemas (security gap #5)

- OCSF v1.10.0 Detection Finding, `class_uid 2004`, `type_uid 200401`,
  severity mapping T1→Informational(1), T2→Low(2), T3→Medium(3), T4→High(4),
  **stable** `finding--<uuidv5(ip|tier)>` UID, `confidence_id` per tier
  (T1 Low, T2 Medium, T3/T4 High), ms timestamps, `metadata.version "1.10.0"`,
  observables with `type_id` (2 IP Address, 6 URL String).
- Dedup persisted per (IP, tier) with a sliding 1 h window in SQLite (no
  clock-hour buckets, which double-emitted across boundaries) and in-process
  per 10 min; the in-process map is pruned and bounded.
- STIX 2.1 bundle with `bundle--<uuid>`, one **stable**
  `indicator--<uuidv5(ip)>` per IOC, `spec_version 2.1`, `pattern_type stix`,
  family-correct `ipv4-addr`/`ipv6-addr` patterns, millisecond-precision
  created/modified/valid_from/valid_until, confidence, labels and an external
  reference. Expired IOCs drop out of the feed instead of being re-animated
  with a fresh validity window.
- EDL is plain text, one active IP per line, active = tier ≥ T3 and not expired.

Tests assert these fields and that Vector ingests all T1–T4 findings.

---

## 11. Allowlist trust and forwarding headers (security gap #6)

- Empty `trust_proxy_cidrs` by default: `X-Forwarded-For` is ignored, so a
  direct client cannot spoof its source.
- When configured, the XFF chain is walked right-to-left, skipping hops inside
  `trust_proxy_cidrs`; the rightmost untrusted, strictly parsed IP is the
  client. Append-style proxies are therefore as safe as overwrite-style ones.
- CIDRs are validated at config load (Go) and parsed with a dedicated
  IPv4/IPv6 matcher (Lua) that rejects leading-zero octets and malformed
  addresses exactly like Go's `netip`, and normalizes hex-form IPv4-mapped
  IPv6 so IPv4 allowlists match mapped clients.
- Crawler UA allowlist is documented as spoofable; remove it when evasion risk
  outweighs crawler fairness.

---

## 12. Operability

- ioc-engine fails fast if required secrets are missing/short/placeholders.
- `make init` rewrites ACL/config/cert; restart the stack afterwards. The
  session salt is preserved across re-init (rotating it would orphan every
  actor's tier/seed); delete the `MIRAGE_SESSION_SALT` line to rotate it
  explicitly after a suspected compromise.
- Compose config is validated in CI and `make validate`.
- Images are pinned by tag **and multi-arch manifest digest**; the SLM
  llama.cpp build is pinned to a release tag (`b13044`), not moving HEAD.
- Live services use `restart: unless-stopped`; `make down` keeps data
  volumes (use `make down-v` to delete evidence deliberately).
- Edge telemetry error counters are exposed on the internal-only
  `127.0.0.1:8081/metrics`; `health_user` may run read-only `INFO` for
  eviction/memory monitoring.
- Image tags were checked with `docker manifest inspect`: OpenResty 1.31,
  Valkey 9.2.1, Vector 0.63.0, distroless static nonroot, golang 1.27, Python
  3.13-slim-trixie all resolve on linux/amd64. (arm64 is supported by the same
  multi-arch tags; only amd64 was executed in this environment.)
- RAM claim is measured, not assumed: reference run totals ~141 MiB for the
  four live containers, below the 300 MiB ceiling. Vector is the largest
  contributor (~104 MiB) and can be tuned. `make loadtest` adds a sustained
  concurrent-load check (benign T0 p95 < 250 ms, no 5xx/connection errors).

---

## 13. Deviations / additions relative to design.md

- Added `/api/v2/debug/tokens/validate` as the explicit trap-awareness probe
  route (the design described the behavior, not the path).
- Added the short-lived `init-volumes` helper to satisfy non-root named-volume
  ownership without weakening the live services.
- Valkey config/ACL are copied into a volume by the helper because host bind
  mounts cannot be made readable by UID 999 without loosening host permissions.
- Webhook cooldown is per (IP, tier), not strictly per IP, so a genuine T3→T4
  escalation is not suppressed by the T3 cooldown.
- Go module requires Go 1.26; the image and CI use Go 1.27 as specified.
- E2E uses a test-only config with private webhook targets; production ships
  empty targets and `allow_private_targets: false`.

---

## 14. Evidence accumulation

- The edge still scores each request independently; the score is not summed
  across requests. Escalation requires the per-request independent-signal rule,
  while `turns` and the IP floor remain the only cumulative tier inputs.
- The Go engine accumulates signal counts, first tier, tier-since and the
  triggering escalation, and writes every request to the append-only
  `ioc_events` table.
- The IOC row remains a latest-state view; `signals`/URI describe the last
  request, while `signal_counts` and `last_escalation` answer why the tier rose.
- Evidence is bounded to 30 days **and 1 M rows** by the five-minute expire
  loop; IOC rows themselves are deleted one TTL after last seen.
- OCSF and transition webhooks include the triggering request ID, previous tier,
  independent-signal count, turn count and cumulative signal counts; the Pull API
  exposes `/api/v1/iocs/{ip}` and `/api/v1/iocs/{ip}/events`.

---

## 15. Post-implementation review fixes (2026-12-07)

The implementation review in [review-2026-12-07.md](../review-2026-12-07.md)
found four reproduced defects and several gaps; all were addressed:

- **Cookie validator**: `^%x{32}$` is not a Lua pattern (no `{n}` repetition);
  sid rotated on every request. Fixed with explicit length + hex-class checks;
  E2E now echoes a valid cookie and asserts reuse.
- **Hydration race**: blind snapshot overwrites could downgrade concurrent
  escalations. Hydration now merges (max) and keeps existing seed/first_seen;
  E2E restarts the edge and fires parallel probes.
- **Config drift**: the hand-rolled YAML subset kept inline comments, so the
  edge and Go could enforce different T4 policies. The renderer now uses
  PyYAML (strict, loudly-failing fallback) with parity tests.
- **DNS bound**: `resolver_timeout 100ms` makes the fail-open claim true even
  when the embedded DNS fails.
- False-positive funnel: `_`/`check` cachebusters only score on lures; T2/T3
  require the prior persisted tier; the T0 login form is display-only.
- Consumer recovery: startup pending replay + periodic `XAUTOCLAIM`;
  acknowledgements only after successful handling (poison excepted).
- Lifecycle: IOC rows deleted after TTL, sent webhook rows pruned, OCSF dedup
  map pruned, evidence row cap; README lifecycle table corrected.
- Feeds: STIX ms timestamps, stable indicator IDs, IPv6 patterns, expired
  exclusion; OCSF stable finding UIDs, per-tier confidence, observable
  `type_id`; sliding dedup window.
- Hardening: rightmost-untrusted XFF walk, IP parser parity with Go `netip`,
  IPv6 listeners, firewall source-range/DNS/SIEM-exception fixes,
  restart policies, `make down` keeps volumes, digest-pinned images,
  pinned llama.cpp, blocking Trivy config scan, Lua unit tests, load test,
  per-seed response wording variants, configurable `exit_url`, entropy-backed
  RNG seed, bake-date-anchored worlds. (`ingress_net` stays non-internal:
  Docker discards published ports on internal networks.)

---

## 16. Full-capability production path prefix (`base_path`, 2026-12-07)

The original integration guide called path-prefix mounting "reduced
capability" and `base_path` "a new feature, not a configuration switch". It
is now implemented with no capability downgrade:

- `base_path` (default `/`) is validated identically by the Go loader, the
  renderer and `edge/lua/utils/path.lua` (clean URL segments, ≤ 64 chars, no
  `..`, no trailing slash after normalization). Invalid values fail startup
  in Go/renderer; the edge logs loudly and serves at `/`.
- The front proxy routes ONLY the prefix to the edge without stripping it.
  The edge 404s everything outside the prefix before scoring (unscored,
  unlogged) — defense in depth on top of proxy routing.
- Signals/routing use the stripped route; telemetry keeps the full URI so
  SOC correlation with production logs works.
- Cookie isolation improves: `sid` is scoped to `Path=<prefix>`.
- Preload rewrites re-anchor HTML links/actions, JSON chain references and
  robots branches under the prefix. The exit link is exempt: under a
  production path it leads to the real site root (human-safety improvement).
- The only physical constraint: domain-root `robots.txt`/`sitemap.xml` belong
  to production. Mitigation: prefix-scoped versions are served, and a
  `Disallow: <prefix>/` line in production robots.txt preserves the crawler
  canary. This is documented, not hidden.
- `make e2e-base-path` (15 checks) proves prefix ownership, re-anchoring,
  cookie scoping, the T0–T4 ladder and full-URI telemetry under `/staging`.

---

## 17. Operator-owned world zone and branding (`configs/world.json`, 2026-12-07)

Worlds previously always lived under the reserved `.mirage.invalid` zone with
procedural fictional branding. That is safe (never resolves, never points at
third-party infrastructure) but reads as a honeypot to sophisticated agents.

The baker now accepts an optional world config (`configs/world.json`, created
from `configs/world.example.json` by `make init`, mounted read-only into the
air-gapped baker):

- `domain`: zone the worlds live in. `null`/unset keeps the safe default
  `.mirage.invalid`; an operator-owned domain (e.g. `example.com`) makes
  hosts `<prefix>.<org-slug>.<domain>` — realistic because it is *their*
  infrastructure, which they can DNS to the decoy or a blackhole.
- `organization`: brand used in pages and hostname slugs, so the world can
  look like a leak of the operator's own staging setup.
- `staging_host` / `service`: optional overrides.

Safety and testability rules:

- Validation refuses any `staging_host` outside the configured zone, the bare
  zone itself, and third-party lookalikes; the zone is recorded in every
  ledger as `world_zone` so artifacts are self-describing and auditable.
- `validate_zone` rejects uppercase, single-label (`localhost`), schemes,
  paths, ports, trailing dots and malformed labels; `validate_organization`
  rejects HTML/quote metacharacters so template substitution cannot inject
  markup (the ledger schema enforces the same pattern).
- Credentials stay synthetic and explicitly invalid; only the zone/brand
  change.
- Precedence: operator config > SLM slot > procedural default (an
  operator's explicit brand/host must never be overridden by model output).
- Deterministic output for a given (seed, bake date, config); default config
  output is unchanged.
- Verified by 10 new baker unit tests (29 Python tests total), plus an
  end-to-end container bake with `domain: corp.example.net` /
  `organization: Example Holdings` producing
  `stage-01.example-holdings.corp.example.net` with every host (portal, JWT
  `iss`, chained JSON, appsettings DB/cache) inside that zone and no
  `mirage.invalid` left in the ledger.

---

## 18. Deception-fingerprint audit (2026-12-07)

After fixing the `.mirage.invalid` hostname tell, the served surface was
audited for equivalent self-identifying artifacts. Findings and resolutions:

| Tell (observed) | Why it mattered | Resolution |
| :--- | :--- | :--- |
| `Server: openresty` on every response | Names the exact server/platform | Header removed in `header_filter_by_lua_block` |
| nginx signature error pages (`<center>openresty</center>`) for 400/413/414/404/5xx | Same leak on malformed/probing requests | Server-level `error_page` mappings to plain bodies (incl. internal 494–497) |
| nginx default 404 in `base_path` mode for out-of-prefix requests | Signature page | Mapped to plain `Not Found` |
| Duplicate `X-Content-Type-Options: nosniff` | `add_header` + Lua both emitted it; duplicate headers are unusual | Lua no longer sets it |
| `Set-Cookie` on `robots.txt` / `sitemap.xml` | Real servers never issue sessions for crawler files | Cookie suppressed on those routes |
| Relative `Sitemap:` in robots.txt and relative `<loc>` in sitemap.xml | Invalid per spec; a strong automated-tool signature | Absolute URLs built from scheme+Host (X-Forwarded-Proto only from trusted proxies) |
| `Cache-Control: no-store` + chunked transfer on tiny static files | Real static files are cacheable with `Content-Length`/`ETag`/`Last-Modified` | Static metadata for robots/sitemap; `Content-Length` on every non-streamed response |
| Synthetic tarpit HTML comments (`deploy verification pass i of n`) | Recognizable marker injected only by this software | T3 now streams the real body in timed chunks; no synthetic markers |
| Same T0 wording (home/login/404/429) across every deployment | Global byte-signature | Deterministic per-deployment wording variants (host-keyed), per-world for locked worlds |
| `MG-` ticket prefix / "Mirage Holdings" fallback brand | Spells the product name | Generic ticket prefixes; neutral fallback brand |
| No HTTP/2 | Modern production sites negotiate h2 | `http2 on` for the TLS listener (ALPN verified) |
| Identical robots.txt bytes across deployments | Easy fingerprint | Branch order rotated per deployment variant |

Residual, documented tells (cannot be removed without lying about other
people's infrastructure or breaking HTTP semantics):

- The TLS certificate is self-signed by default (`miragegate.invalid`). Set
  `TLS_HOSTNAME` to the decoy hostname and install a matching certificate for
  production. `make info` warns when the default is still in use.
- The default world zone is `.mirage.invalid`; configure `configs/world.json`
  with a domain you own (see §17) to remove it.
- Decoy pages keep the human-safe exit link by design.
- A deliberate T4 `ngx.exit(444)` is observable but is the intended
  containment action.

Verified by live probing (headers, bodies, error pages, ALPN) plus new E2E
assertions: no `Server` header, single `nosniff`, no `openresty`/`nginx`/
product markers in served bodies, absolute cookie-free cacheable
robots/sitemap, and real-body T3 streaming.
