# MirageGate Security

> English · [简体中文](SECURITY.zh-CN.md) · [繁體中文](SECURITY.zh-TW.md)

MirageGate is a **hostile-DMZ decoy perimeter**. Treat the host, the Docker
socket, and every generated world as untrusted. It must never be deployed
inline with production traffic, and production assets must remain behind an
independent network/identity boundary.

---

## 1. Threat model

| Adversary | Capability | Mitigation |
| :--- | :--- | :--- |
| Autonomous recon/exploitation agent | High-volume HTTP, session/IP rotation, tool-aware probing, LLM reasoning | Multi-signal scoring, deterministic locked worlds, tarpit budget burn, IP tier floor, T4 drop |
| Human curiosity / crawler | Occasional access to lures | T0 observe-only, human exit links, crawler UA allowlist, scanner CIDR allowlist |
| Attacker who reached the edge container | Arbitrary request fields, headers, URIs, cookies | No shell in request path, read-only rootfs, non-root UID, no capabilities, sanitized telemetry |
| Attacker who reached the DMZ host | Full host compromise | Explicitly out of scope for confidentiality of host secrets; segmentation and firewall still limit production reach |
| Malicious SIEM/downstream AI | Displays logged fields | HTML metacharacter escaping, control/ANSI removal, CRLF removal, bounded lengths |
| SSRF via webhook config | Attempt to reach metadata/private services | Read-only target file, scheme allowlist, dial-time IP checks, no redirects, no proxy |

### Out of scope / assumptions

- The host kernel, Docker daemon and SIEM receivers are trusted.
- TLS termination uses a self-signed decoy cert unless the operator installs
  their own.
- IP-level attribution is approximate; NAT and shared egress can merge actors.
  The implementation uses an IP tier floor to resist trivial resets, at the cost
  of possibly escalating a NAT peer.

---

## 2. Non-negotiable safety invariants

1. **Never point at real infrastructure.** Decoy hosts stay inside a zone
   the operator controls: the reserved `.internal.invalid` zone by default, or a
   domain they own via `WORLD_DOMAIN` in `.env` (or `configs/world.json`).
   Third-party domains are refused at bake time, and every synthetic
   credential is explicitly invalid.
2. **Never escalate on one weak signal.** T1 requires ≥ 2 independent signals
   and at least one strong signal (canary/cadence/trap probe).
3. **Never mutate a T2 ledger.** T2 bodies are built from the locked ledger in a
   fixed field order; repeated probes are byte-identical and contain no seed or
   rotation markers.
4. **Never let a reset escape.** Tier and seed are keyed to a salted actor hash
   plus an IP floor persisted in Valkey; a new cookie or UA family does not
   reset them.
5. **No live LLM.** The request path never calls a model.
6. **Human-safe output.** All HTML decoy pages contain a normal-DOM exit link;
   no image-only traps; `sitemap.xml` contains no decoy routes.
7. **Passive defense only.** No exploit payloads, active counter-exploitation,
   credential theft, or prompt-injection instructions in decoy content.

---

## 3. Container hardening

Every live service:

- fixed non-root UID: edge 10001, valkey 999, ioc-engine 65532, vector 65532;
- `read_only: true` with only narrow `noexec,nosuid,nodev` tmpfs mounts;
- `cap_drop: [ALL]` and `no-new-privileges:true`;
- explicit `mem_limit` and `pids_limit`;
- JSON log rotation (10 MB × 3);
- no host PID/network/user namespaces, no Docker socket mount;
- published ports limited to edge 8080/8443 and loopback-bound API 9090.

The short-lived `init-volumes` helper runs as root with only
`CHOWN`/`FOWNER`/`DAC_OVERRIDE`, no network, read-only rootfs, then
exits. It exists because named volumes are root-owned on first creation while
the live UIDs are fixed; it never executes application code.

Network segmentation: edge ↔ valkey on internal `edge_net`; valkey ↔
ioc-engine on internal `ioc_net`; ioc-engine ↔ vector on `siem_egress`.
Edge has no route to the Pull API or the SIEM network. The runtime suite verifies
this by name and by IP.

The optional `notify-relay` overlay (`compose.notify.yaml`, started only via
`make notify-up`) follows the same container baseline: UID 65532, read-only
rootfs, `cap_drop: [ALL]`, `no-new-privileges`, 64 MiB memory / 32 pids
limits, attached only to `siem_egress`. Compose passes only individual channel
credentials from `.env` (never the Pull API bearer token or Valkey passwords).

---

## 4. Secrets and TLS

- `make init` / `make render` initializes missing/placeholder 48-hex secrets
  and atomically rewrites `.env`, `configs/valkey.acl`,
  `configs/edge-config.json`, and `certs/tls.{crt,key}` **without rotating
  existing strong secrets**. Use `make rotate-secrets`
  (`./scripts/init-secrets.sh --rotate`) to rotate Valkey, API and HMAC
  secrets explicitly (the session salt stays preserved unless `--rotate-salt`
  is passed or `MIRAGE_SESSION_SALT` is deleted).
- `.env` and `configs/valkey.acl` are 0600 on the host.
- The ACL and TLS key are copied by `init-volumes` into named volumes with
  ownership/modes 999:999 0440 and 10001:10001 0400 respectively. The host key
  never needs to be readable by the container UID.
- ioc-engine refuses to start if `IOC_API_BEARER_TOKEN`,
  `WEBHOOK_HMAC_SECRET` or `IOC_VALKEY_PASS` is missing/short/placeholder.
- Rotating secrets: run `make init` then `make recreate` (data volumes kept).
  Running `make init` against a live stack invalidates clients until recreate.
- The 8443 certificate is self-signed and explicitly a decoy. Replace it for
  production and keep the private key 0600.

---

## 5. Valkey least privilege

- Default user disabled; every client authenticates.
- `edge_user`: only `sess:*` / `ioc:events` keys, `get/set/incr/expire/xadd`.
- `ioc_user`: `ioc:events` consumer-group commands (including
  `xautoclaim`/`xclaim`/`xpending`, used for pending-entry recovery), plus
  explicit `+del` on `~sess:*` strictly for authenticated operator unban
  (`DELETE /api/v1/iocs/{ip}`; no read/write/config).
- `health_user`: `PING` plus read-only `INFO` for eviction/memory monitoring.
- `FLUSHALL`, `FLUSHDB`, `DEBUG`, `MODULE`, `EVAL`,
  `SCRIPT`, `CONFIG`, `SHUTDOWN`, `SLAVEOF`/`REPLICAOF` are
  renamed away; ACL files do not support comments, so the template is filtered
  at render time.
- No host port is published for Valkey. Memory is capped at 64 MB with
  `allkeys-lru` and AOF `everysec`.

The isolation suite proves `edge_user` cannot `FLUSHALL` or `CONFIG` and
unauthenticated access is denied.

---

## 6. SSRF and webhook safety

Targets are read from `/etc/miragegate/config.yaml` only (never from
the API). At load time:

- scheme must be `http`/`https`;
- no userinfo in the URL;
- literal private/loopback/link-local/metadata addresses are rejected unless
  matched by `allowed_private_hosts` (scoped `host[:port]` exception for a
  trusted local relay) or `allow_private_targets` (global test escape hatch).

At dial time a custom `net.Dialer` `Control` hook re-parses the resolved
IP and rejects loopback, RFC1918/ULA, link-local, CGNAT, metadata, multicast,
unspecified, documentation and reserved ranges. This defeats DNS rebinding.
HTTP redirects are refused; proxies are disabled; response bodies are drained
with a 64 KB cap; payloads are capped at 64 KB.

Requests are signed with `sha256=<hex HMAC-SHA256(timestamp + "." + body)>` and a
Unix timestamp header. Receivers should reject stale timestamps.

Delivery is persisted in SQLite: cooldown per IP+tier, exponential backoff,
max 5 retries, dead-letter status. A failed receiver never blocks the request
path or the API.

The E2E suite uses a test-only config with `allow_private_targets: true`
and a local mock receiver. Production configuration ships with empty targets.
To reach the local notification relay (`http://notify-relay:9099/hook` or
`http://172.30.40.1:9099/hook`), prefer `allowed_private_hosts`
(`MIRAGE_WEBHOOK_ALLOWED_PRIVATE_HOSTS=notify-relay:9099`) over global
`allow_private_targets: true` so dial-time SSRF protection stays active for
all other targets. Set `secret = "env:WEBHOOK_HMAC_SECRET"` in
`configs/notify.toml` to verify signatures; the relay also enforces its own
outbound hardening (no proxy, no redirects, control-character stripping and
per-channel escaping).

---

## 7. Telemetry sanitization

Untrusted fields (IP, URI, User-Agent, headers, args, session IDs) are:

- length-capped (IP 64, URI 512, UA 256, args 512, session 64);
- stripped of ANSI/OSC escapes, C0 controls, DEL, zero-width and bidi runes;
- stripped of HTML metacharacters / escaped before storage or display;
- normalized (whitespace collapsed, UTF-8 boundary truncation);
- IP-validated with `netip.ParseAddr` (Go) and a strict parser (Lua);
- tier-validated against T0–T4;
- JSON-encoded before XADD/SQLite/OCSF/webhooks.

This prevents log injection, stored XSS in SIEM dashboards, CRLF header/log
forgery, and naive indirect prompt-injection payloads in downstream AI SOC
pipelines. It is not a substitute for treating log data as data in your SOC.

---

## 8. Allowlists and trust boundaries

- `allowlist_cidrs` (file) is unioned with `MIRAGE_ALLOWLIST_CIDRS` (env).
  Allowlisted clients bypass scoring entirely and produce no telemetry.
- In `base_path` (production path-prefix) mode the edge owns only the prefix:
  other paths get a plain unscored 404, and the `sid` cookie is scoped to
  `Path=<prefix>` so it never collides with production cookies. Telemetry
  keeps the full request URI for correlation with production logs.
- `trust_proxy_cidrs` is empty by default; `X-Forwarded-For` is ignored
  unless the direct peer is in this list. When trusted, the chain is walked
  right-to-left, skipping trusted hops; the rightmost untrusted entry is the
  client, which is safe with both overwrite-style and append-style proxies.
  Do not enable it for direct published ports without a trusted proxy in front.
- Known crawler User-Agents in `crawler_allowlist` bypass scoring on
  non-probe paths to avoid tarpitting legitimate crawlers. **This is spoofable.**
  Remove the entries if attacker evasion dominates; use network-level allowlists
  for verified crawler IPs instead.

---

## 9. Host DMZ hardening

Run on a dedicated DMZ VM/VLAN. Apply the egress lock after the stack is up:

```sh
sudo ./scripts/harden-dmz-firewall.sh apply
sudo ./scripts/harden-dmz-firewall.sh check
```

The `MIRAGEGATE` chain hooked from `DOCKER-USER`:

- allows edge → valkey with the real edge_net source range, and drops other
  `NEW` egress from **both** edge source ranges (ingress and edge_net), so
  binding the internal-interface address cannot bypass the lock;
- allows no blanket DNS: embedded Docker DNS is container-local and never
  traverses DOCKER-USER (a :53 ACCEPT to anywhere would be an exfil channel);
- rejects SIEM egress to RFC1918, loopback, CGNAT, link-local (metadata) and
  multicast, with an explicit `MIRAGE_SIEM_ALLOW_CIDRS` exception list for
  on-prem SIEMs;
- installs IPv6 rules only for actual MirageGate IPv6 subnets, scoped to
  those sources;
- re-apply after Docker daemon restarts (see
  `deploy/miragegate-firewall.service`).

`ingress_net` must stay non-internal (Docker discards published ports on
internal networks), so apply the egress lock on any internet-facing host.

Also:

- do not colocate production services on the DMZ host;
- restrict `EDGE_BIND_IP` to the DMZ interface, not `0.0.0.0`;
- keep `MGMT_BIND_IP=127.0.0.1` or a dedicated management VLAN;
- monitor the `ocsf_logs` volume and SIEM sink health;
- rotate secrets periodically and after any suspected host compromise.

---

## 10. Fingerprint hygiene

The decoy must not identify itself through protocol details:

- no `Server` header, no nginx signature error pages, single security headers;
- robots/sitemap are absolute, cacheable, cookie-free;
- no product/brand/platform markers in served bodies (default zone excepted);
- response shapes and wording vary per deployment and per locked world;
- HTTP/2 on TLS.

Remaining tells are deliberate or operator-controlled: the default
`.internal.invalid` zone (set `WORLD_DOMAIN` in `.env` or `configs/world.json`),
the self-signed certificate (install a matching certificate), and the
human-safe exit link. `make info` warns about the first two.

## 11. Known limitations

- **Host guard is concealment, not authentication.** It makes IP-only scans
  and random vhost enumeration see a bare `ok`, but `Host` is client-controlled:
  an attacker who learns a listed hostname can still reach the decoy. DNS,
  certificate-transparency logs, passive DNS and a differential response
  (3-byte `ok` vs. the decoy HTML) can confirm a guessed hostname. Use
  high-entropy names, explicit DNS records, and a neutral certificate for
  unknown SNI if this matters.
- **The guard depends on the front proxy.** If a WAF or nginx rewrites `Host`
  to a fixed origin name, the edge either rejects every request or accepts
  every request. Preserve the original host end to end.
- Self-signed decoy TLS by default.
- Optional route randomization varies only route leaves; page layout, CSS and
  scoring prefixes remain identical across seeds.
- UA-based crawler allowlist is spoofable.
- IP floor can merge NAT peers and over-escalate a shared egress.
- Host firewall rules require root and are not applied automatically by Compose.
- Vector memory is tightly capped; tune for high-volume sinks.
- MirageGate is not an inline WAF and does not block production-path attacks by
  itself; use it with production WAF/auth controls and the provided crossover
  Sigma rule.

---

## 12. Reporting

Do not file public issues for vulnerabilities. Send a private report to the
maintainers with reproduction steps, affected version/commit, and impact. Allow
time for a fix before disclosure. This project follows the Apache-2.0 license
and provides no warranty.
