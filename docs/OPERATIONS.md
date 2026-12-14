# Operations & Integration

> English · [简体中文](OPERATIONS.zh-CN.md) · [繁體中文](OPERATIONS.zh-TW.md)

Deployment, configuration, API/feeds and day-2 operations for MirageGate.
For the design see [ARCHITECTURE.md](ARCHITECTURE.md); for policy rationale see
[DECISIONS.md](DECISIONS.md); for tests and evidence see [TESTING.md](TESTING.md).

MirageGate is **not an inline production proxy**. It is a deception perimeter
that owns its own HTTP hostname — or a subpath of a production hostname with
`base_path` (full capability, see below).

---

## 1. Deploy: dedicated decoy hostname

### 1.1 Point the edge at the DMZ and pick the hostname

Run from the repository root. Inline values are persisted into `.env`.

```sh
TLS_HOSTNAME=deception.example.com \
EDGE_BIND_IP=10.30.0.20 \
EDGE_HTTPS_PORT=443 \
make setup
```

- `TLS_HOSTNAME` is the DNS name you control and the certificate subject.
- `EDGE_BIND_IP` is the DMZ interface address (use the real address, not
  `0.0.0.0`).
- `EDGE_HTTPS_PORT=443` assumes port 443 is free; otherwise keep `8443` and
  put a reverse proxy in front.

`make setup` resets containers/volumes, generates secrets, bakes worlds,
starts the stack and prints the URLs and DNS step. It is destructive to
existing MirageGate volumes — use `make init && make recreate` to apply
config or secret changes while keeping data.

On a 1 GB host the Go build can exceed RAM and be killed (`go build ...
exit code: 137`). Add swap before the first build; `make setup` also builds
`edge` and `ioc-engine` one at a time to keep peak memory down:

```sh
sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile
sudo mkswap /swapfile && sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
```

### 1.2 Create the DNS record

```text
deception.example.com.  A  10.30.0.20
```

Use AAAA if the DMZ edge has a public/ULA IPv6 address. The edge listens on
IPv4 and IPv6 inside the container; for direct IPv6 ingress the published bind
must also cover IPv6 (`EDGE_BIND_IP`), or terminate IPv6 at your host proxy.

### 1.3 Verify

```sh
curl -k https://deception.example.com/robots.txt   # decoy branches
curl -k https://deception.example.com/sitemap.xml  # zero decoy routes
docker compose exec -T edge wget -qO- http://127.0.0.1:8081/healthz  # edge health
```

Replace `certs/tls.crt` / `certs/tls.key` with a real certificate for the
hostname and run `make recreate`. The self-signed default is one of the two
remaining deception fingerprints; `make info` warns while it is in use.

### 1.4 Host guard: hide the page from IP/vhost scans

The edge serves the decoy only to the hostnames you list. Every other `Host`
(IP-only scans, random vhosts, typos) gets a bare `200 text/plain` with body
`ok\n`. Rejection observations are available for hunt correlation without cookies or tier scoring. Choose the mode in
`.env`; compose passes it to the edge as `MIRAGE_HOST_GUARD` /
`MIRAGE_ALLOWED_HOSTS`:

```sh
HOST_GUARD=enforce
ALLOWED_HOSTS=deception.example.com,www.deception.example.com
```

- `enforce` (default): exact, case-insensitive match. One trailing dot and a
  numeric `:port` are normalized. Unknown, missing and IP-literal `Host`
  values get `ok`.
- `disabled`: development only. The guard is off, every Host reaches the
  decoy, and startup logs a warning.
- An empty `ALLOWED_HOSTS` with `enforce` fails closed: every request gets
  `ok` and the edge logs an error. Add all public names.
- `configs/miragegate.yaml` also accepts `host_guard` / `allowed_hosts` as a
  fallback; a non-empty `.env` `ALLOWED_HOSTS` replaces that list.
  `HOST_GUARD` in `.env` likewise overrides `host_guard` in YAML.

```sh
make init       # adds missing .env keys, re-renders the edge JSON
make recreate   # apply
```

Verify from the edge host:

```sh
# Unknown host: 200, exactly 3 bytes, no Set-Cookie
curl -si -H 'Host: not-mine.example' http://127.0.0.1:8080/ | head
# Allowed host: the normal decoy
curl -si -H 'Host: deception.example.com' http://127.0.0.1:8080/ | head
```

`localhost` and `127.0.0.1` are useful for local checks but should be removed
from `ALLOWED_HOSTS` on a public deployment. The guard is concealment, not
authentication: a client that already knows a listed hostname can still send
it. It does not hide DNS, certificate-transparency records or the TLS
fingerprint.

---

**Do not set `MIRAGE_DRY_RUN=false` until routing and client IPs are verified.**

### 1.5 Deployment modes

Three deployment shapes are supported. The deployment switches live in
`.env`; `make init` renders them on top of `configs/miragegate.yaml` into
`configs/edge-config.json`, so `make setup` and `make recreate` reproduce the
same shape instead of falling back to a YAML default.

| Mode | `DEPLOY_MODE` | Required | Front proxy |
| :--- | :--- | :--- | :--- |
| Dedicated decoy host | `direct` | `TLS_HOSTNAME`, `ALLOWED_HOSTS` | optional |
| Production subpath | `base_path` | `BASE_PATH=/staging`, `ALLOWED_HOSTS`, `MIRAGE_TRUST_PROXY_CIDRS=<proxy peer>` | routes only the prefix (§3) |
| Behind WAF/CDN | `behind_proxy` | `MIRAGE_TRUST_PROXY_CIDRS=<proxy peer>`, `ALLOWED_HOSTS` | real-IP restore (§2.3), cache bypass (§2.4) |

`make init` rejects an unknown `DEPLOY_MODE`, and warns when `base_path` mode
has no `BASE_PATH` (and the YAML has no prefix) or `behind_proxy` mode has no
trust CIDRs. An empty `BASE_PATH`/`EXIT_URL` keeps the YAML value, so an
existing YAML-only deployment is not overridden on upgrade.

```sh
# Dedicated host (default)
DEPLOY_MODE=direct
TLS_HOSTNAME=deception.example.com
ALLOWED_HOSTS=deception.example.com
BASE_PATH=
EXIT_URL=

# Production subpath: the FULL world under /staging
DEPLOY_MODE=base_path
BASE_PATH=/staging
EXIT_URL=https://www.example.com/
ALLOWED_HOSTS=www.example.com
MIRAGE_TRUST_PROXY_CIDRS=10.30.0.10/32   # the front proxy peer

# Behind nginx/WAF/Cloudflare
DEPLOY_MODE=behind_proxy
MIRAGE_TRUST_PROXY_CIDRS=10.30.0.10/32
ALLOWED_HOSTS=deception.example.com
```

After changing `.env`, run `make init && make recreate` (or `make setup` for a
fresh install). Editing `configs/miragegate.yaml` directly also works, but a
non-empty `.env` value wins — the YAML value is the fallback.

---

## 2. Reverse proxy in front (Nginx / ingress)

Use the dedicated hostname as a new virtual server; a complete example is in
[deploy/nginx-miragegate.conf.example](../deploy/nginx-miragegate.conf.example).

```nginx
upstream miragegate_edge { server 10.30.0.20:8080; }

server {
    listen 443 ssl;
    server_name deception.example.com;

    ssl_certificate     /etc/ssl/deception.example.com.crt;
    ssl_certificate_key /etc/ssl/deception.example.com.key;

    location / {
        proxy_pass http://miragegate_edge;
        proxy_http_version 1.1;
        proxy_set_header Host              $host;
        # Overwrite, do not append client-supplied XFF.
        proxy_set_header X-Forwarded-For   $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

Then let the edge trust **only the proxy**, from `.env`:

```sh
# .env
MIRAGE_TRUST_PROXY_CIDRS=10.30.0.10/32   # the nginx peer, not client ranges
DEPLOY_MODE=behind_proxy
```

`make init` renders this into `configs/edge-config.json`; the edge also unions
the environment value at runtime, so the rendered file and the live policy
agree. The YAML `trust_proxy_cidrs` list remains a fallback. The edge walks the
XFF chain right-to-left and skips trusted hops, so both overwrite-style
(`$remote_addr`) and append-style (`proxy_add_x_forwarded_for`) proxies are
safe; overwriting is simplest.

Do **not** put the proxy address into `MIRAGE_ALLOWLIST_CIDRS`: the allowlist
means "never score", the trust-proxy list means "accept XFF from".

Apply `.env` or `configs/miragegate.yaml` policy changes with:

```sh
make init        # re-render configs/edge-config.json
make recreate    # apply to running containers
```

Verify the client IP after the first proxied request:

```sh
TOKEN=$(grep '^IOC_API_BEARER_TOKEN=' .env | cut -d= -f2-)
curl -s -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:9090/api/v1/iocs?limit=10'
```

The returned `ip` must be the real client, not the proxy or `172.30.10.1`.

### 2.1 Multiple domains sharing one `base_path`

All allowed hostnames can share one `base_path` and one edge config. Put every
name in `ALLOWED_HOSTS` and use one virtual server (or one per certificate):

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name deception.example.com deception2.example.com;
    ssl_certificate     /etc/ssl/decoy-multisan.crt;   # SANs or wildcard
    ssl_certificate_key /etc/ssl/decoy-multisan.key;

    location = /staging { return 301 /staging/; }
    location /staging/ {
        proxy_pass http://miragegate_edge;
        proxy_http_version 1.1;
        proxy_set_header Host              $host;
        proxy_set_header X-Forwarded-For   $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_buffering off;
        proxy_read_timeout 30s;
    }
    location / { return 404; }
}
```

The edge `sid` cookie is host-only (no `Domain` attribute), so each domain has
its own session, while the actor tier (IP + UA family + language family) is
shared across all allowed hosts. Different per-host `base_path` values are not
supported: the baked world is re-anchored once at preload.

### 2.2 WAF in front of nginx

`client -> WAF -> nginx -> edge` is supported, with these rules:

1. **Preserve the original `Host` end to end.** If the WAF or nginx rewrites
   `Host` to a fixed origin name, the host guard either rejects everything or
   accepts everything. Never use a fixed origin host header for this route.
2. **Run the WAF in detection/pass-through mode for decoy hosts.** Bot
   challenges, JS challenges, managed-rule blocks and WAF rate limits prevent
   the edge from seeing probes and scoring them. WAF caching also breaks
   cadence and dead-end consistency.
3. **Pass a trustworthy client IP.** The WAF must overwrite/sanitize
   `X-Forwarded-For` (or use a dedicated header). At nginx restore it with
   `set_real_ip_from <WAF ranges>; real_ip_header ...; real_ip_recursive on;`
   so `$remote_addr` is the client, then send only that to the edge. Set the
   edge `trust_proxy_cidrs` to the **nginx peer only**. Cloudflare has a
   fixed, published range list — see §2.3.
4. **Pass the raw URI and bounded bodies.** WAF URI normalization can erase
   traversal/injection signals; `client_max_body_size 16k` and
   `client_body_buffer_size 16k` keep POST inspection working.
5. **Timeouts must exceed the T3 tarpit** (~4 s): `proxy_read_timeout 30s`,
   `proxy_buffering off`.
6. **Harden the public default server.** Unknown `Host`/SNI should get a bare
   `ok` with a neutral certificate, not the decoy certificate and not a
   vendor-branded WAF/nginx page. On port 80, redirect to `https://$host/`,
   never to a hard-coded decoy domain.

If the edge is only reachable from nginx, keep its published ports off the
public interface (`EDGE_BIND_IP=127.0.0.1` or an internal Docker network).
The host guard is the backstop if an edge port is accidentally exposed.

### 2.3 Cloudflare in front of nginx

Cloudflare terminates TCP, so nginx sees a **Cloudflare edge address** in
`$remote_addr` (`172.64.x.x`, `104.16.x.x`, `2606:4700::...`). With
`proxy_set_header X-Forwarded-For $remote_addr` the edge then receives that
edge IP, and every actor key, allowlist match and per-source counter keys on a
Cloudflare host instead of the client.

The proxy lines in §2 do not change. Fix what `$remote_addr` *means* with
`ngx_http_realip_module`, included once in `/etc/nginx/nginx.conf`:

```nginx
http {
    include /etc/nginx/cloudflare-realip.conf;   # before the vhost includes
    include /etc/nginx/conf.d/*.conf;
    include /etc/nginx/sites-enabled/*;
}
```

It must be **inside `http {}`**, for every vhost: not at the top level of the
file (`"set_real_ip_from" directive is not allowed here`), not in `events {}`,
and not in one `server {}`, which leaves the other vhosts on edge IPs. Order
inside `http` does not matter; the directives apply per request. A ready file
is in
[deploy/cloudflare-realip.conf.example](../deploy/cloudflare-realip.conf.example):
every range from `https://www.cloudflare.com/ips-v4` and `.../ips-v6`, plus
`real_ip_header CF-Connecting-IP;` and `real_ip_recursive on;`.

Use `CF-Connecting-IP`, not `X-Forwarded-For`. Cloudflare always overwrites
`CF-Connecting-IP` with the client address but *appends* to `X-Forwarded-For`,
so XFF needs `real_ip_recursive on` to walk from the right past the
client-supplied prefix; a single-value header has no such case.
`set_real_ip_from` also makes the header untrusted unless the peer is
Cloudflare, so a direct hit on the origin cannot spoof it. Firewall the origin
to Cloudflare ranges anyway: a leaked origin IP bypasses every control at once.

Then reload and confirm:

```sh
nginx -t && nginx -s reload
TOKEN=$(grep '^IOC_API_BEARER_TOKEN=' .env | cut -d= -f2-)
curl -s -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:9090/api/v1/iocs?limit=10'
```

The returned `ip` must be the client, not a Cloudflare range. Keep the edge
trusting nginx alone: Cloudflare ranges in `trust_proxy_cidrs` would make the
edge trust a header Cloudflare only appends to.

```sh
# .env
MIRAGE_TRUST_PROXY_CIDRS=10.30.0.10/32   # the nginx peer, never Cloudflare ranges
```

**Keeping the ranges fresh.** Cloudflare adds ranges, and a stale list silently
reverts clients to edge IPs. Generate the file rather than editing it (weekly
cron is enough):

```sh
# `echo` matters: both endpoints omit the final newline.
{ curl -fsS https://www.cloudflare.com/ips-v4; echo
  curl -fsS https://www.cloudflare.com/ips-v6; echo; } \
  | sed 's|^|set_real_ip_from |; s|$|;|' > /tmp/cf-realip
printf 'real_ip_header    CF-Connecting-IP;\nreal_ip_recursive on;\n' >> /tmp/cf-realip
install -m 0644 /tmp/cf-realip /etc/nginx/cloudflare-realip.conf
nginx -t && nginx -s reload
```

**Edge cases.**

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| Client IP is still `172.64.x.x` / `104.16.x.x` / `2606:4700::` | Include missing, in the wrong context, or not reloaded | `nginx -T` prints the expanded config; the ranges must sit inside `http {}` |
| Client IP is `127.0.0.1` / `::1` | Cloudflare **Tunnel** (`cloudflared`), not proxy DNS | Add `set_real_ip_from 127.0.0.1;` and `set_real_ip_from ::1;` |
| Client IP is in `240.0.0.0/4` | **Pseudo IPv4** enabled on the zone | Turn it off: the origin is dual-stack and `CF-Connecting-IP` carries the real family |
| Clients flap between real and edge IPs | Stale range list, or one range missing | Regenerate the include |

### 2.4 Real IP and cache bypass for any WAF/CDN

Cloudflare is the worked example above; the same two rules apply to any
TLS-terminating WAF or CDN in front of nginx:

1. **Restore the client IP before proxying.** nginx must resolve
   `$remote_addr` from the WAF's overwritten header, otherwise the edge sees
   the WAF egress address:

   ```nginx
   # http {} on the nginx that fronts MirageGate
   set_real_ip_from 203.0.113.0/24;      # the WAF egress ranges
   real_ip_header X-Forwarded-For;
   real_ip_recursive on;
   ```

   Use `CF-Connecting-IP` for Cloudflare (§2.3). Keep
   `MIRAGE_TRUST_PROXY_CIDRS` to the nginx peer only, never the WAF ranges.

2. **Bypass caching for the decoy host/vhost.** A cached decoy response
   replays one client's body, `Set-Cookie` and date to everyone, collapsing
   scoring, actor identity and IOC telemetry onto the first request:

   - Cloudflare: a Cache Rule with `Cache eligibility: Bypass cache` (or a
     Page Rule `Cache Level: Bypass`); never "Cache Everything".
   - nginx: keep `proxy_cache off;` on this vhost; override any global
     `proxy_cache` here.
   - Other WAF/CDN: disable response caching for the decoy route, and never
     cache responses carrying `Set-Cookie`.

   Verify with
   `curl -sI https://decoy.example.com/ | grep -i cf-cache-status`: Cloudflare
   prints `BYPASS`; other proxies expose no cache header at all.

---

## 3. Deploy under a production path (`base_path`)

MirageGate can own a subpath of a production hostname (e.g.
`https://www.example.com/staging/`) with the **complete** world: portal, login,
robots/sitemap lures, chained staging API, dead ends, tarpits, T0–T4 scoring
and the T4 drop. No capability downgrade.

```sh
# .env
DEPLOY_MODE=base_path
BASE_PATH=/staging                     # clean prefix; "/" = dedicated host
EXIT_URL=https://www.example.com/      # real production root for exit links
ALLOWED_HOSTS=www.example.com
MIRAGE_TRUST_PROXY_CIDRS=10.30.0.10/32 # your front proxy peer (never allowlist it)
```

```sh
make init        # renders configs/edge-config.json with the prefix
make recreate    # applies it (use make setup on a fresh install)
```

The YAML fallback is `base_path: /staging` and `exit_url: ...` in
`configs/miragegate.yaml`; an empty `BASE_PATH` keeps it. Because the
renderer reads `.env`, `make setup` reproduces the base-path mode instead of
falling back to `/`.

Route ONLY the prefix at the front proxy and **do not strip it**:

```nginx
location = /staging { return 301 /staging/; }
location /staging/ {
    proxy_pass http://10.30.0.20:8080;
    proxy_http_version 1.1;
    proxy_set_header Host              $host;
    proxy_set_header X-Forwarded-For   $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
}
# everything else stays on production
```

The domain-root `robots.txt`/`sitemap.xml` stay production's (HTTP semantics).
Add `Disallow: /staging/` to production robots.txt to keep the crawler canary;
prefix-scoped versions are served under `/staging/` with re-anchored branches.

| Capability | Path-prefix mode |
| :--- | :--- |
| Full world, API chain, dead ends, tarpits, T4 drop | ✅ under the prefix |
| T0–T4 scoring, actor identity, IP floor, locked seeds | ✅ unchanged |
| `sid` cookie isolation | ✅ `Path=/staging`, no production collision |
| Human exit link | ✅ leads to the real production root |
| Telemetry | ✅ keeps the FULL request URI |
| Domain-root robots/sitemap ownership | ⚠️ stays production's; use the `Disallow:` canary |

Verify with `make e2e-base-path` (18 checks). Requests outside the prefix that
still reach the edge get a plain, unscored 404.

---

## 4. World realism: your own domain and brand

Worlds default to the RFC 2606-reserved `.internal.invalid` zone with fictional
branding (safe: never resolves, never points at third-party infrastructure,
but a honeypot tell). Control the zone from `.env`:

```sh
# .env
WORLD_DOMAIN=example.com            # a domain YOU own
WORLD_ORGANIZATION="Example Holdings"
```

Then re-bake and recreate:

```sh
make bake && make recreate
# bake output: ... (mode=deterministic, zone=example.com)
```

Inline overrides also work (`WORLD_DOMAIN=staging.example.com make bake`).
The advanced per-checkout file `configs/world.json` (created by `make init`,
`domain`/`organization`/`staging_host`/`service`) still exists and **wins over
`.env`** where it sets a non-empty value, so `.env` is the deployment default
and the file is the specific override.

Worlds then render as `stage-01.example-holdings.example.com` — a plausible
leak of *your* staging setup. Safety is unchanged: credentials stay synthetic
and expiry-marked, the zone is recorded in each ledger (`world_zone`), and the
baker refuses any host outside the configured zone. Use a zone you control and
point it at the decoy or leave it non-resolving; never a third-party domain.
Clear `WORLD_DOMAIN` (and set `domain` to `null` in `configs/world.json`) to
return to the reserved-zone default. `make info` warns while the default is in
use.

---

## 5. Configuration reference

### 5.1 Environment (`.env`)

Generated by `make init`; template in [.env.example](../.env.example).
`make init` applies the deployment knobs below on top of
`configs/miragegate.yaml` when rendering `configs/edge-config.json`: a
non-empty `.env` value wins, an empty one keeps the YAML. CIDR lists are
unioned. Run `make init && make recreate` after editing either source.

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `EDGE_BIND_IP` | `0.0.0.0` | Edge publish address; restrict to the DMZ interface |
| `EDGE_HTTP_PORT` / `EDGE_HTTPS_PORT` | `8080` / `8443` | Host port mappings (443 when direct) |
| `TLS_HOSTNAME` | `staging.invalid` | Certificate hostname and setup summary |
| `DEPLOY_MODE` | `direct` | `direct`, `base_path` or `behind_proxy`; validated by `make init` (§1.5) |
| `BASE_PATH` | empty | Path prefix for `base_path` mode (empty = YAML, default `/`) |
| `EXIT_URL` | empty | Human exit-link target (empty = YAML, default `/`) |
| `HOST_GUARD` | `enforce` | `enforce` = only `ALLOWED_HOSTS` see the decoy; `disabled` = dev only |
| `ALLOWED_HOSTS` | TLS hostname | Comma-separated exact decoy hostnames (punycode for IDN) |
| `MGMT_BIND_IP` / `MGMT_PORT` | `127.0.0.1` / `9090` | Pull API & `/metrics` bind address and host port |
| `VALKEY_PASS` / `VALKEY_HEALTH_PASS` / `IOC_VALKEY_PASS` | generated | ACL credentials (preserved by `make render`/`make init`; rotated by `make rotate-secrets`) |
| `IOC_API_BEARER_TOKEN` | generated | Pull API & `/metrics` bearer token |
| `WEBHOOK_HMAC_SECRET` | generated | Webhook signing key |
| `MIRAGE_WEBHOOK_TARGETS` | empty | Comma-separated webhook URLs (empty = YAML) |
| `MIRAGE_WEBHOOK_ALLOWED_PRIVATE_HOSTS` | empty | Scoped private `host[:port]` SSRF allowlist (e.g. `notify-relay:9099`; preferred over `ALLOW_PRIVATE`) |
| `MIRAGE_WEBHOOK_ALLOW_PRIVATE` | empty | Global private-target escape hatch (`true`/`false`, empty = YAML; test-only) |
| `IOC_CLASS_THRESHOLDS` | empty | Partial JSON override for client-class attribution thresholds |
| `MIRAGE_DRY_RUN` | `true` | `true` = score/observe only; no tarpit or 444 |
| `MIRAGE_T4_POLICY` | empty | `exploit_only` (default) or `volume` (empty = YAML) |
| `MIRAGE_PIVOT_PREFIXES` | empty | Comma-separated production prefixes triggering T4 `pivot_attempt` (empty = YAML) |
| `MIRAGE_ALLOWLIST_CIDRS` | loopback/example | Rendered into the edge config and unioned with the file at runtime |
| `MIRAGE_CRAWLER_ALLOWLIST` / `MIRAGE_DISABLE_CRAWLER_ALLOWLIST` | YAML default | Override crawler UA tokens (`none` or `DISABLE=true` clears UA bypass) |
| `MIRAGE_SESSION_SALT` | generated | Actor-key salt (preserved across `make init`/`make rotate-secrets`) |
| `MIRAGE_TRUST_PROXY_CIDRS` | empty | Only these peers may supply `X-Forwarded-For` / JA4 headers; rendered + unioned at runtime |
| `MIRAGE_IPV6_PREFIX_LEN` | empty | IPv6 prefix length for IP floor aggregation (1–128; empty = YAML, default `64`) |
| `MIRAGE_JA4_HEADER` | empty | Trusted-proxy header carrying a TLS/JA4 fingerprint (e.g. `X-JA4`; empty = disabled) |
| `MIRAGE_TLS_STRICT_SNI` | empty | `true` aborts direct `:8443` TLS handshakes for unknown/missing SNI when `HOST_GUARD=enforce` |
| `MIRAGE_WORLDS` | `4` | Number of worlds baked by `make bake` |
| `MIRAGE_VERBOSE` | `false` | `true` enables verbose diagnostics across edge, ioc-engine, notify-relay, and waf-sync (never logs secrets) |
| `MIRAGE_IOC_TTL_HOURS` | empty | EDL/API/STIX retention after last seen (empty = YAML, default 24; 1–8760) |
| `MIRAGE_SESSION_TTL_SECONDS` | empty | Edge tier/seed/IP-floor memory after idle (empty = YAML, default 3600; read at runtime + rendered) |
| `MIRAGE_EDL_MAX_ENTRIES` | empty | EDL size cap (empty = YAML, default 10000) |
| `MIRAGE_IP_COOLDOWN_MINUTES` | empty | Per-IP webhook cooldown; not tier retention |
| `MIRAGE_EVIDENCE_RETENTION_DAYS` / `MIRAGE_EVIDENCE_MAX_ROWS` | empty | `ioc_events` retention days (1–3650, default 30) and row cap (default 1000000) |
| `WORLD_DOMAIN` | empty | Zone for baked worlds (empty = reserved `.internal.invalid`); set a domain you own |
| `WORLD_ORGANIZATION` | empty | Brand in decoy pages/hostnames (empty = fictional); quote values with spaces |
| `WORLD_THEME` | empty | World persona/palette: `deploy_console` (default), `api_gateway`, `ci_runner`, `saas_admin`, or `auto` |
| `WORLD_ROUTE_RANDOMIZATION` | `false` | Opt-in per-seed route leaf randomization; requires re-bake |

Fine-grained scoring/tarpit micro-thresholds stay in `configs/miragegate.yaml`,
multi-channel routing stays in `configs/notify.toml`, and Vector pipeline
definitions stay in `configs/vector.yaml` (SIEM sink tokens such as
`SPLUNK_HEC_TOKEN`, `ELASTIC_*`, `AZURE_*` and `CHRONICLE_TOKEN` are passed
through from `.env`).

Optional per-seed route randomization is a **bake-time** feature: set
`WORLD_ROUTE_RANDOMIZATION=true` (or `route_randomization: true` in
`configs/world.json`) and run `make bake`. Existing worlds without a route
map are served through the legacy fixed paths. See
[ROUTE_RANDOMIZATION.md](ROUTE_RANDOMIZATION.md).

### 5.2 Runtime policy (`configs/miragegate.yaml`)

Copied from `configs/miragegate.example.yaml` on first `make init`.

`.env` deployment overrides win where set: `BASE_PATH`, `EXIT_URL`,
`HOST_GUARD`/`ALLOWED_HOSTS` and the CIDR lists are applied by the renderer
(and again at runtime); empty values keep the YAML. `MIRAGE_IOC_TTL_HOURS`,
`MIRAGE_EDL_MAX_ENTRIES` and `MIRAGE_IP_COOLDOWN_MINUTES` override the
corresponding `feeds`/`thresholds` fields in the engine;
`MIRAGE_SESSION_TTL_SECONDS` is rendered into the edge JSON. Other advanced
thresholds are YAML-only.

| Section | Knobs |
| :--- | :--- |
| `thresholds` | tier scores/signal minimums/turn budgets, session TTL, cadence, tarpit timings, webhook cooldown |
| `t4_policy` | `exploit_only` (default) or legacy `volume` |
| `pivot_prefixes` | Production path prefixes that should trigger T4 |
| `exit_url` | Human-safe exit link target (`/` = decoy root) |
| `base_path` | `/` = dedicated hostname; clean prefix = full world under a production path |
| `host_guard` / `allowed_hosts` | Fallback for the `.env` `HOST_GUARD`/`ALLOWED_HOSTS` (a non-empty env list wins) |
| `allowlist_cidrs` | Clients that bypass scoring and telemetry |
| `crawler_allowlist` | UA tokens exempted on non-probe paths (spoofable) |
| `trust_proxy_cidrs` | Peers whose `X-Forwarded-For` is accepted |
| `webhooks` | Targets, timeout, retries, backoff base, private-target test flag |
| `feeds` | IOC TTL and EDL size cap |
| `api` | Pull API listen address |

World branding/zone lives in `configs/world.json` (bake-time only, never read
at request time). The edge consumes a rendered JSON view
(`configs/edge-config.json`) because LuaJIT has no YAML parser; the renderer
uses PyYAML for exact parity with the Go loader (its fallback fails loudly
outside a strict subset), so both halves always enforce the same policy.

---

## 6. Secrets, TLS and state

- `make init` / `make render` generates any missing/placeholder secrets and
  re-renders `configs/valkey.acl` and `configs/edge-config.json` **without
  rotating existing strong secrets**, so day-2 config edits do not break SIEM
  pollers or `notify-relay`. Use `make rotate-secrets`
  (`./scripts/init-secrets.sh --rotate`) to rotate Valkey, API and webhook
  HMAC credentials explicitly (keeping `MIRAGE_SESSION_SALT` unless
  `--rotate-salt` is passed), then apply with `make recreate` (volumes kept)
  or `make setup` (full reset). After a suspected host compromise, do a full
  reset and re-issue secrets.
- TLS: `make init` creates a self-signed certificate for `TLS_HOSTNAME`.
  Install a real certificate at `certs/tls.crt|tls.key` and `make recreate`;
  re-run `make init` if the hostname changes. The host key stays 0600; the
  volume bootstrap copies it to a 0400 file owned by UID 10001.
- Back up state volumes if IoC history matters:

```sh
docker run --rm -v miragegate_sqlite_data:/data:ro -v "$PWD":/backup \
  busybox tar czf /backup/miragegate-sqlite.tgz -C /data .
docker run --rm -v miragegate_ocsf_logs:/data:ro -v "$PWD":/backup \
  busybox tar czf /backup/miragegate-ocsf.tgz -C /data .
```

### Data lifecycle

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

Defaults are configurable in `configs/miragegate.example.yaml` and
`configs/vector.yaml`; the edge session TTL is rendered into
`configs/edge-config.json`. The retention knobs can also be set from `.env`
(non-empty values win): `MIRAGE_IOC_TTL_HOURS`,
`MIRAGE_SESSION_TTL_SECONDS`, `MIRAGE_EDL_MAX_ENTRIES` and
`MIRAGE_IP_COOLDOWN_MINUTES`.

**Why 24 h?** There is one IOC row per source IP on an internet-facing decoy.
Unbounded retention grows SQLite and the EDL feed and keeps source IPs
(personal data in many jurisdictions) longer than needed. 24 h covers a day of
triage and SIEM ingestion, then lets NAT/CGNAT peers and recycled cloud
addresses decay instead of staying blocked forever; `feeds.ioc_ttl_hours`
accepts 1–8760 (one year). The 1 h session TTL is separate and shorter on
purpose: it is volatile edge memory (tier, seed, IP floor), not the archive. If
a returning actor must keep its tier, raise both
`MIRAGE_SESSION_TTL_SECONDS` and `MIRAGE_IOC_TTL_HOURS`; for durable blocking,
enforce the EDL in your WAF/firewall.

---

## 7. Host firewall (DMZ egress lock)

On a Linux DMZ host, apply the egress lock after the stack is up and after
Docker daemon restarts:

```sh
sudo ./scripts/harden-dmz-firewall.sh apply
sudo ./scripts/harden-dmz-firewall.sh check
```

The script constrains MirageGate container egress (both edge source ranges; no
blanket DNS allowance). Internal SIEMs can be excepted with
`MIRAGE_SIEM_ALLOW_CIDRS="10.20.0.5/32,..."`; see
[deploy/miragegate-firewall.service](../deploy/miragegate-firewall.service) for
persistence. It does not dynamically block attacker IPs — that is the
EDL/webhook integration's job.

---

## 8. Pull API

All `/api/*` routes require `Authorization: Bearer <IOC_API_BEARER_TOKEN>`;
comparison is constant-time over SHA-256 digests. `/healthz` is public only on
its loopback bind; the edge has no public health endpoint.

| Endpoint | Description |
| :--- | :--- |
| `GET /healthz` | Management API liveness probe (loopback) |
| `GET /metrics` | Prometheus metrics (tiers, client class, events, webhook queue, stream counters; Bearer auth) |
| `GET /api/v1/iocs` | JSON IoCs, filterable |
| `GET /api/v1/iocs?format=stix` | STIX 2.1 bundle |
| `GET /api/v1/iocs/{ip}` | One IoC with cumulative evidence |
| `DELETE /api/v1/iocs/{ip}` | Unban/reset an IP (deletes SQLite state + Valkey `sess:ip:`/`sess:` keys) |
| `GET /api/v1/iocs/{ip}/events?limit=100` | Append-only request evidence, newest first (`limit` 1–500, default 100) |
| `GET /api/v1/feeds/edl.txt` | Active T3/T4 IPs, one per line (up to `edl_max_entries`) |

For day-2 triage from the host, use [scripts/mgctl.py](../scripts/mgctl.py)
(`make status`, `make unban IP=203.0.113.7`, or `python3 scripts/mgctl.py inspect <ip>`).

`/api/v1/iocs` query parameters: `min_tier` (T0–T4, default all),
`host` (exact normalized decoy hostname), `since` (RFC3339, default 24 h ago),
`active` (`true`/`false`, default false), `format` (`json`/`stix`, default
JSON), `limit` (1–1000, default 500).
`/api/v1/feeds/edl.txt` exports active T3/T4 IPs only and takes no query
parameters; query `/api/v1/iocs?min_tier=T2&active=true` if you also want T2
actors.

```sh
TOKEN=$(grep '^IOC_API_BEARER_TOKEN=' .env | cut -d= -f2-)

curl -s -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:9090/api/v1/iocs?min_tier=T3&since=2026-01-01T00:00:00Z&active=true'
curl -s -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:9090/api/v1/iocs?format=stix'
curl -s -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:9090/api/v1/feeds/edl.txt'
curl -s -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:9090/api/v1/iocs/203.0.113.7'
curl -s -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:9090/api/v1/iocs/203.0.113.7/events?limit=20'
```

JSON shape:

```json
{"count": 1, "iocs": [
  {"ip": "203.0.113.7", "host": "deception.example.com", "tier": "T3", "previous_tier": "T2",
   "first_seen": "2026-12-06T10:00:00Z", "last_seen": "2026-12-06T10:03:00Z",
   "active": true, "seed": "seed_02", "confidence": 75,
   "confidence_band": "high", "confidence_method": "heuristic_v1",
   "request_confidence": 61,
   "confidence_factors": {"tier_base": 40, "breadth": 16, "max_score": 14,
     "persistence": 11, "decisive": 0, "repetition": 0, "penalty": -6},
   "evidence": {"event_count": 12, "max_score": 7, "max_independent": 3,
     "distinct_signal_classes": 5, "ip_floor_only": false,
     "last_event_age_s": 180},
   "client_class": "agent_like", "class_confidence": 72,
   "class_factors": {"revisit": 28, "think": 32, "write": 12, "archive": 0},
   "class_method": "heuristic_v1",
   "rotation_hint": true,
   "first_tier": "T1", "tier_since": "2026-12-06T10:02:57Z",
   "signal_counts": {"tooling": 12, "canary": 7, "cadence": 4},
   "last_escalation": {
     "from": "T1", "to": "T3", "at": "2026-12-06T10:02:57Z",
     "request_id": "4cf6...", "host": "deception.example.com", "uri": "/api/v2/debug/config",
     "method": "OPTIONS", "signals": ["canary", "trap_probe"],
     "score": 7, "independent": 2, "turns": 12
   }}
]}
```

`signals` is the latest request's list; `signal_counts` is cumulative;
`last_escalation` records the triggering request. `/events` returns the
append-only evidence history, newest first.

`confidence` (0–99) is now **evidence-derived**, not a fixed per-tier value:
it combines tier base, evidence breadth (distinct signal classes), best
single-request score, persistence, decisive signals and canary repetition,
minus an IP-floor penalty and staleness decay. `confidence_factors` are the
exact contributions and sum to `confidence`, so every score is explainable;
`confidence_band` is `low`/`medium`/`high` (`< 35`, `< 70`, else high) and is
what OCSF `confidence_id` uses. `request_confidence` scores only the latest
request, and `evidence` summarizes the counters behind the actor score.
Confidence is recomputed at read time, so idle actors decay; the tier never
decreases. See [ARCHITECTURE.md §Confidence model](ARCHITECTURE.md#confidence-model).

`client_class` (`agent_like`, `scanner_like` or `unknown`) is a behavioral
attribution derived from the actor's recent request window (revisits, think
gaps, write verbs, archive-hunting penalty; never User-Agent), persisted on
each event along with `class_confidence`, `class_factors` and `class_method`.
Tune cutoffs at runtime with a partial JSON `IOC_CLASS_THRESHOLDS` override on
`ioc-engine`. See [ARCHITECTURE.md §Client class](ARCHITECTURE.md#client-class).

### Webhooks

POSTed only on state transitions (first T3, T4 escalation) with per-IP/per-tier
cooldown, bounded exponential backoff (max 5 retries; `0` disables), SQLite
persistence and dead-letter status.

```json
{"event": "miragegate.state_transition", "ip": "203.0.113.7",
 "host": "deception.example.com",
 "tier": "T3", "previous_tier": "T2", "session_id": "...",
 "seed": "seed_02", "uri": "/api/v2/debug/tokens/validate",
 "signals": "canary,cadence,tooling,trap_probe", "score": 7,
 "confidence": 75, "confidence_band": "high", "request_confidence": 61,
 "rotation_hint": true, "timestamp": 1796552891}
```

Headers: `X-MirageGate-Timestamp: <unix-seconds>` and
`X-MirageGate-Signature-256: sha256=<hex HMAC of timestamp + "." + body>`.

```python
import hashlib, hmac
expected = "sha256=" + hmac.new(
    secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256
).hexdigest()
ok = hmac.compare_digest(expected, received_signature)
```

Receivers should verify with constant-time comparison and reject stale
timestamps.

### Notification relay

Chat and on-call formatting stays outside the core stack.
[scripts/notify_relay.py](../scripts/notify_relay.py) receives the same signed
state-transition POST and fans it out to Telegram, Discord, Slack, Microsoft
Teams, Google Chat, Mattermost, Rocket.Chat, Matrix, Feishu/Lark, DingTalk,
WeCom, ntfy, Gotify, Pushover, PagerDuty, SMTP or a generic HTTP endpoint
without changing the edge payload or HMAC contract.

**Containerized overlay (recommended):** `compose.notify.yaml` runs the relay as
a non-root, read-only container on `siem_egress`. `make up` never starts it.

```sh
cp configs/notify.example.toml configs/notify.toml   # configure channels & secret = "env:WEBHOOK_HMAC_SECRET"
make notify-check                                    # validate config and env:/file: references
make notify-up                                       # build and start notify-relay
```

Then point `.env` (`MIRAGE_WEBHOOK_TARGETS=http://notify-relay:9099/hook` and
`MIRAGE_WEBHOOK_ALLOWED_PRIVATE_HOSTS=notify-relay:9099`) or
`configs/miragegate.yaml` at it and apply with `make recreate`:

```yaml
webhooks:
  targets: ["http://notify-relay:9099/hook"]         # or http://172.30.40.1:9099/hook in host mode
  allowed_private_hosts: ["notify-relay:9099"]       # scoped SSRF exception (preferred over allow_private_targets)
```

**Host mode:** run `python3 scripts/notify_relay.py --config configs/notify.toml`
(use `--check` to validate or `--test` to send a sample T4 alert to every
enabled channel) and target the `siem_egress` host gateway
(`http://172.30.40.1:9099/hook`, with `allowed_private_hosts: ["172.30.40.1:9099"]`).

Set `secret = "env:WEBHOOK_HMAC_SECRET"` in `configs/notify.toml` so the relay
verifies `X-MirageGate-Signature-256`. In addition to attacker
`miragegate.state_transition` events (which include `client_class` and
`class_confidence`), the relay accepts batched `miragegate.waf_sync` updates/
errors from [scripts/waf_sync.py](../scripts/waf_sync.py) and edge-triggered
`miragegate.system_status` alerts from
[scripts/health_watch.py](../scripts/health_watch.py). Use per-channel
`events = ["state_transition"]` vs `events = ["waf_sync", "system_status"]` in
`configs/notify.toml` to separate SOC and ops channels. In container mode,
`compose.notify.yaml` passes only individual channel credentials from `.env`,
never the Pull API bearer token or Valkey passwords. Prefer
`allowed_private_hosts` over the global `allow_private_targets: true` flag so
SSRF dial-time checks remain enforced for all other targets.

---

## 9. SIEM and downstream blocking

- OCSF NDJSON is written to the `ocsf_logs` volume and mounted read-only by
  Vector. Enable a disk-buffered sink in `configs/vector.yaml` (Splunk HEC,
  Elastic/OpenSearch, Sentinel, Chronicle, OTLP). The console sink is enabled
  by default.
- Starter Sigma rules and correlation queries are in
  [siem-rules/](../siem-rules/README.md).
- OCSF findings are `Detection Finding` `class_uid 2004` / `type_uid 200401`,
  `metadata.version "1.10.0"`, severity T1 Informational → T4 High, with a
  stable per-IP/tier `finding_info.uid`, ms timestamps, observables and an
  `unmapped` evidence block.
- STIX output is a `bundle--uuid` of stable `indicator--uuid` objects
  (`spec_version 2.1`, family-correct `ipv4-addr`/`ipv6-addr` patterns,
  millisecond timestamps); expired IOCs are excluded rather than re-animated.
- Blocking is separate from routing: pull the EDL or consume the T3/T4 webhook
  and call your WAF/firewall API. MirageGate only drops at its own edge (T4).
  For turnkey enforcement sync, configure
  [configs/waf-sync.example.toml](../configs/waf-sync.example.toml) and run
  [scripts/waf_sync.py](../scripts/waf_sync.py) (`--check`, `--once --dry-run`)
  to push active filtered IPs to Cloudflare IP Lists, CrowdSec LAPI, host
  `nftables` sets, atomic Nginx `deny`/CSV/plain files, or a SOAR webhook. For
  API targets (`cloudflare`/`crowdsec`/`webhook`), run the separate hardened
  `compose.waf-sync.yaml` overlay (`make waf-sync-up`; isolated from
  `notify-relay`); for host `nftables`/Nginx files, use
  [deploy/miragegate-waf-sync.timer](../deploy/miragegate-waf-sync.timer).
  Optional `[notify]` sends batched block/unblock summaries and edge-triggered
  error/recovery alerts to `notify-relay`; for standalone VPS health monitoring
  (dead-letters, Valkey fail-open errors, cert expiry), run
  [scripts/health_watch.py](../scripts/health_watch.py) via
  [deploy/miragegate-health-watch.timer](../deploy/miragegate-health-watch.timer).

---

## 10. Commands

| Command | Purpose |
| :--- | :--- |
| `make setup` | Fresh install: init + bake + up + info (resets volumes) |
| `make info` | Effective URLs, DNS step, dry-run state and fingerprint warnings |
| `make init` / `make render` | Initialize missing secrets and render ACL, edge JSON and TLS cert (preserves strong secrets) |
| `make rotate-secrets` | Explicitly rotate Valkey, API and webhook HMAC secrets (then `make recreate`) |
| `make status` / `make unban IP=<ip>` | Inspect live IoC/metrics summary / remove a false-positive IP from SQLite + Valkey |
| `make pull` | Pre-pull every pinned public image (no registry login required) |
| `make build` | Build `edge` then `ioc-engine` one at a time (low-memory safe) |
| `make recreate` | Apply new secrets/config, keep data volumes |
| `make up` / `make down` | Start / stop (**down keeps data volumes**) |
| `make down-v` | Stop and delete data volumes (destructive) |
| `make logs` | Follow all live logs |
| `make notify-up` / `make notify-down` | Start / stop the optional notification relay overlay |
| `make notify-check` / `make notify-logs` | Validate `configs/notify.toml` / follow relay logs |
| `make waf-sync-up` / `make waf-sync-down` | Start / stop the optional WAF sync overlay (API targets) |
| `make waf-sync-check` / `make waf-sync-logs` | Validate `configs/waf-sync.toml` / follow WAF sync logs |
| `make bake` | Build and run the deterministic air-gapped baker |
| `make openui-prompt` / `make openui-render` / `make openui-check` | Print AI OpenUI world-design prompt (`SCENARIO=...`) / render & check templates |
| `make test` | Go, Python, Lua syntax + unit, Vector and OpenResty checks |
| `make validate` | Validate all Compose files + run `make test` |
| `make e2e` / `make e2e-base-path` | Full container suites (root / path-prefix) |
| `make verify-isolation` | Runtime boundary checks |
| `make benchmark` / `make loadtest` | Memory/latency and sustained concurrency |
| `make firewall-apply` / `make firewall-check` | Host DMZ egress lock (root) |
| `make clean` | Stop stack, delete volumes, baked worlds, certs and generated configs (destructive) |

Test details and current evidence: [TESTING.md](TESTING.md).

---

## 11. Troubleshooting

| Symptom | Likely cause | Fix |
| :--- | :--- | :--- |
| `{"error":"blocked",...}` (403) | Client IP at T4 with dry-run on | Wait for the 1 h TTL, use a fresh IP, or `make setup` |
| Empty reply / `444` | T4 containment with `MIRAGE_DRY_RUN=false` | Expected; use a different IP or reset state |
| `403 not_available` | T1 dead end | Escalate further or reset; not a server error |
| Browser certificate warning | Self-signed decoy cert | Install a real certificate or use `-k` while validating |
| Client IP is the proxy / `172.30.10.1` | XFF not overwritten or proxy not trusted | Set `proxy_set_header X-Forwarded-For $remote_addr` and `trust_proxy_cidrs` |
| Client IP is a Cloudflare range (`172.64.x.x`, `104.16.x.x`, `2606:4700::`) | Cloudflare terminates TCP and `$remote_addr` was never restored | `ngx_http_realip_module` include in `http {}`, `real_ip_header CF-Connecting-IP` (§2.3) |
| `permission denied` on config | Bind-mounted file mode | Run `make init` (it chmods read-only configs) |
| Valkey `NOAUTH` / `WRONGPASS` | Secrets changed, containers not recreated | `make init && make recreate` |
| Port 8080/8443/9090 in use | Host conflict | Change `EDGE_HTTP_PORT` / `EDGE_HTTPS_PORT` / `MGMT_BIND_IP` |
| Vector near its memory limit | Large sink burst | Keep disk buffering, raise `mem_limit`, or reduce sinks |
| Worlds missing | Bake not run | `make bake` |
| Bake fails with `Permission denied` on `/out/worlds/seed_*` or `chmod: ... 'worlds': Operation not permitted` | `worlds/` or a seed directory inside it is owned by another UID (root-run bake/clean, or a recursive chown of `worlds`) | `make bake` repairs the ownership automatically; otherwise `make clean`; do not chown `worlds` itself to 10002 |
| `go build ... exit code: 137` | OOM on a small host (1 GB) | Add swap (see §1.1) and retry `make setup` |
| Edge restart loop: `open() "/var/run/openresty/nginx.pid" failed (13: Permission denied)` | Some Docker/runc versions list the `tmpfs` in `docker inspect` but do not apply it at the `/var/run` symlink, so UID 10001 cannot write there | Current images write the pid to `/tmp/nginx.pid`, on the same writable `/tmp` tmpfs nginx uses for its temp dirs; run `make build` and `make recreate` |
| `! Your kernel does not support swap limit capabilities ... Memory limited without swap.` | cgroup v1 without swap accounting (4.x kernels / older Ubuntu) | Benign: `mem_limit` still applies, swap is just not capped. Add `swapaccount=1` to the kernel cmdline and reboot to enable it, or ignore |
| `error getting credentials` / `Cannot autolaunch D-Bus` | Credential helper (`credsStore`/`credHelpers`) needs a desktop session | The compose wrapper falls back to a neutral helper automatically; repair the keyring/helper to make that permanent |
| `base_path` reverts to `/` after `make setup` | Only `configs/miragegate.yaml` (or the e2e basepath file) was edited; `.env` `BASE_PATH`/`DEPLOY_MODE` are empty | Set `DEPLOY_MODE=base_path` and `BASE_PATH=/staging` in `.env`, then `make init && make recreate` (or `make setup`) |
| `MIRAGE_TRUST_PROXY_CIDRS` change has no effect | `edge-config.json` was not re-rendered, or the edge container was not recreated | `make init && make recreate`; the runtime also unions the env value |
| A T4 IP left the EDL / returned as T0 | IOC row retention (`feeds.ioc_ttl_hours`, 24 h) and the edge session/IP-floor TTL (`session_ttl_seconds`, 1 h) both expired | Raise `MIRAGE_IOC_TTL_HOURS` / `MIRAGE_SESSION_TTL_SECONDS` in `.env` and run `make init && make recreate` (`make init` re-renders `edge-config.json`); enforce long blocks in the WAF (§6) |
| Notification relay receives nothing / webhook dead-letters with private-IP error | `allow_private_targets` is `false` (default SSRF block), or relay HMAC secret / channel config failed | Set `allow_private_targets: true` in `configs/miragegate.yaml` + `make recreate`; check `make notify-check` and `make notify-logs` (§8) |
| `make down` lost data | Used `down -v` / `make down-v` | Destructive by design; restore from backup |

---

## 12. Production checklist

- [ ] Dedicated DMZ VM/VLAN; no production colocation.
- [ ] Dedicated decoy hostname, real TLS certificate, and `HOST_GUARD=enforce` with only public names in `ALLOWED_HOSTS` (no `localhost`/`127.0.0.1`).
- [ ] `EDGE_BIND_IP` = DMZ interface; `MGMT_BIND_IP` loopback or management VLAN.
- [ ] Authorized scanners/monitoring in the allowlist; never the proxy.
- [ ] Proxy overwrites `X-Forwarded-For`; `trust_proxy_cidrs` set to the proxy only.
- [ ] Behind Cloudflare or any WAF/CDN: realip include inside `http {}`, `$remote_addr` is the client (not an edge IP), and response caching is bypassed (§2.3–§2.4).
- [ ] Host `DOCKER-USER` egress lock applied (and after Docker restarts).
- [ ] Dedicated SIEM sink; EDL/webhook receiver (or optional `notify-relay` with HMAC verification) if desired.
- [ ] Start in dry-run; verify T0/T1/T2 and the real client IP.
- [ ] Set `MIRAGE_DRY_RUN=false`; verify T3/T4 in a controlled test.
- [ ] Set `WORLD_DOMAIN` / `WORLD_ORGANIZATION` in `.env` (or `configs/world.json`) and re-bake.
- [ ] Back up `sqlite_data`/`ocsf_logs`; schedule secret and certificate rotation.
