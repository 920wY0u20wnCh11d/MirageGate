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
| `cadence` | 1 | actor request count ≥ 8 in 10 s (shared-dict sliding window) |
| `tooling` | 1 | UA contains python/curl/wget/go-http-client/aiohttp/httpx/headless/scanner tokens |
| `method_anomaly` | 1 | non-GET/HEAD/OPTIONS on a lure path |
| `trap_probe` | 3 | `validate`, `consistency`, `manifest.json`, `ledger.json`, `verify`/`consistency`/`check`/`cachebuster`/`*` args, or HEAD/OPTIONS on lures at T1+ |
| `exploit_attempt` | 4 | write/credential POST on a lure, traversal, injection markers, null byte |
| `pivot_attempt` | 4 | URI starts with a configured `pivot_prefixes` entry |

`strong = canary OR cadence OR trap_probe OR exploit_attempt OR pivot_attempt`.
This prevents escalating on tooling + path-depth alone.

### Transition table

Applied in order; `tier` is the maximum of the candidate, the actor's
persisted tier and the IP floor. It never decreases within the session TTL.

| Result | Condition |
| :--- | :--- |
| **ALLOW** | client IP ∈ allowlist, or crawler UA on a non-probe path |
| **T0** | no transition |
| **T1** | `independent ≥ 2 AND score ≥ 2 AND strong` |
| **T2** | already T1+ `AND trap_probe AND independent ≥ 2 AND score ≥ 3` |
| **T3** | already T2+ `AND independent ≥ 3 AND score ≥ 6 AND turns ≥ 10` |
| **T4** | `exploit_attempt OR pivot_attempt` under `t4_policy: exploit_only`; legacy `t4_policy: volume` uses already T3 `AND turns ≥ 16` |

Defaults: session TTL 3600 s, cadence 8/10 s, T1 jitter 200–800 ms, T3
4 × 1000 ms, webhook cooldown 30 min (production), IOC TTL 24 h. All are in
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

- edge → valkey subnet accepted, DNS (53) and established/related accepted,
  other NEW edge egress dropped;
- SIEM egress rejects RFC1918, loopback, CGNAT, link-local/metadata, multicast
  and IPv6 ULA/link-local;
- `apply`/`check`/`remove` actions; check returns non-zero if rules are
  missing; re-apply after Docker restarts.

The runtime isolation script separately verifies Docker network membership and
that edge cannot reach the IoC API by name or IP.

---

## 6. Session and actor identity (security gap #2)

- `actor_key = H(salt | client_ip | UA_family | language_family)`, 32 hex chars.
- `session_id` is an opaque 32-hex cookie generated per new session; it is
  not trusted for identity.
- Tier, seed, turns and probe count are stored under the actor key in shared
  memory and mirrored to `sess:<actor>` in Valkey.
- An IP floor `iptier:<ip>` is mirrored to `sess:ip:<ip>`, so a cookie
  or UA-family reset cannot downgrade the actor; it survives edge restarts.
- XFF is ignored unless the direct peer is in `trust_proxy_cidrs`.

E2E proves a UA/cookie reset stays at T1.

---

## 7. T2 consistency and trap awareness (security gap #1)

- Trap probes are explicit path/arg/method patterns; they still require ≥ 2
  independent signals.
- T2 response bodies use a fixed field order built from `ledger.json`
  (host, issue, maintenance window, expired JWT). No timestamps, random
  values, seed, rotation hints or mutable state are included, so repeated
  probes are byte-identical.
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
- Max retries 5 (configurable 0–20), exponential backoff base 5 s, cap 5 min.
- Per-IP/per-tier cooldown (default 30 min); 0 is allowed for E2E.
- `sending` rows are reclaimed after 10 min; exhausted jobs become
  `dead`; dead rows and old cooldown rows are pruned by the expiry loop.
- Fire only on transition to T3 or T4, never on T0–T2 or repeated same-tier events.

---

## 10. OCSF/STIX/EDL schemas (security gap #5)

- OCSF v1.10.0 Detection Finding, `class_uid 2004`, `type_uid 200401`,
  severity mapping T1→Informational(1), T2→Low(2), T3→Medium(3), T4→High(4),
  stable `finding--<uuid>` UID, ms timestamps, `metadata.version "1.10.0"`.
- Dedup persisted per (IP, tier, hour) in SQLite and in-process per 10 min.
- STIX 2.1 bundle with `bundle--<uuid>`, one `indicator--<uuid>` per IOC,
  `spec_version 2.1`, `pattern_type stix`, IPv4 pattern, created/modified/
  valid_from/valid_until, confidence, labels and an external reference.
- EDL is plain text, one active IP per line, active = tier ≥ T3 and not expired.

Tests assert these fields and that Vector ingests all T1–T4 findings.

---

## 11. Allowlist trust and forwarding headers (security gap #6)

- Empty `trust_proxy_cidrs` by default: `X-Forwarded-For` is ignored, so a
  direct client cannot spoof its source.
- When configured, only the first XFF hop from a trusted peer is used, after
  strict IP parsing; otherwise the socket peer is used.
- CIDRs are validated at config load (Go) and parsed with a dedicated
  IPv4/IPv6 matcher (Lua).
- Crawler UA allowlist is documented as spoofable; remove it when evasion risk
  outweighs crawler fairness.

---

## 12. Operability

- ioc-engine fails fast if required secrets are missing/short/placeholders.
- `make init` rewrites ACL/config/cert; restart the stack afterwards.
- Compose config is validated in CI and `make validate`.
- Image tags were checked with `docker manifest inspect`: OpenResty 1.31,
  Valkey 9.2.1, Vector 0.63.0, distroless static nonroot, golang 1.27, Python
  3.13-slim-trixie all resolve on linux/amd64. (arm64 is supported by the same
  multi-arch tags; only amd64 was executed in this environment.)
- RAM claim is measured, not assumed: reference run totals ~141 MiB for the
  four live containers, below the 300 MiB ceiling. Vector is the largest
  contributor (~104 MiB) and can be tuned.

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
- Evidence is bounded to 30 days by the existing five-minute expire loop.
- OCSF and transition webhooks include the triggering request ID, previous tier,
  independent-signal count, turn count and cumulative signal counts; the Pull API
  exposes `/api/v1/iocs/{ip}` and `/api/v1/iocs/{ip}/events`.
