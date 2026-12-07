# Integration Guide

MirageGate is not an inline production proxy. It is a **deception perimeter**
that should own its own HTTP hostname. Give it a decoy DNS name and you keep
every capability: full shadow worlds, `robots.txt` lures, a clean
`sitemap.xml`, T0-T4 scoring and the T4 drop.

## Fast path: one command + one DNS record

### 1. Point the edge at the DMZ and pick the hostname

Run from the repository root. Inline values are persisted into `.env`.

```sh
TLS_HOSTNAME=deception.example.com \
EDGE_BIND_IP=10.30.0.20 \
EDGE_HTTPS_PORT=443 \
make setup
```

- `TLS_HOSTNAME` is the DNS name you control. It is added to the
  generated self-signed certificate.
- `EDGE_BIND_IP` is the DMZ interface address (use the real address,
  not `0.0.0.0`).
- `EDGE_HTTPS_PORT=443` assumes port 443 is free on that host. If it is
  already used by a host reverse proxy, keep `8443` and put the proxy in
  front (see below).

`make setup` resets containers/volumes, generates secrets, bakes worlds,
starts the stack and prints the exact URLs and DNS step. It is destructive to
existing MirageGate volumes; use `make init && make recreate` to apply config
or secret changes while keeping data volumes.

### 2. Create the DNS record

```text
deception.example.com.  A  10.30.0.20
```

Use AAAA if the DMZ edge has a public/ULA IPv6 address. The edge listens on
IPv4 and IPv6 inside the container; for direct IPv6 ingress the published
bind must also cover IPv6 (set `EDGE_BIND_IP` accordingly), or terminate IPv6
at your host proxy and forward over IPv4.

### 3. Verify

```sh
curl -k https://deception.example.com/robots.txt   # decoy branches
curl -k https://deception.example.com/sitemap.xml  # zero decoy routes
docker compose exec -T edge wget -qO- http://127.0.0.1:8081/healthz  # internal edge health
```

Replace `certs/tls.crt` / `certs/tls.key` with a real certificate for
the hostname and run `make recreate` when you are past validation.
The certificate is a deception fingerprint: a self-signed cert issued to
`miragegate.invalid` identifies the decoy immediately, so use the real decoy
hostname for `TLS_HOSTNAME` (and pair it with `configs/world.json` for the
worlds). `make info` warns while the defaults are in use.
The setup summary is available later with `make info`.

**Do not set `MIRAGE_DRY_RUN=false` until routing and client IPs are verified.**

---

## Existing Nginx / ingress in front

Use the dedicated hostname as a new virtual server. A complete example is in
[deploy/nginx-miragegate.conf.example](../deploy/nginx-miragegate.conf.example):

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

Then tell the edge to trust **only the proxy** so it can recover the real client
IP:

```yaml
# configs/miragegate.yaml
trust_proxy_cidrs:
  - 10.30.0.10/32     # the Nginx peer, not client ranges
```

The edge walks the XFF chain right-to-left and skips trusted hops, so both
overwrite-style (`$remote_addr`) and append-style
(`proxy_add_x_forwarded_for`) proxies are safe; overwriting is still the
simplest configuration.

After editing policy config:

```sh
# re-render edge JSON from YAML
python3 scripts/render_edge_config.py configs/miragegate.yaml configs/edge-config.json
make recreate
```

Warning: do **not** put the proxy address into `MIRAGE_ALLOWLIST_CIDRS`. The
allowlist means "never score"; the trust-proxy list means "accept XFF from".
They are different controls.

---

## Mounting under a production path — full capability (`base_path`)

MirageGate can own a subpath of your production hostname (e.g.
`https://www.example.com/staging/`) with the **complete** deception world:
portal, login, robots/sitemap lures, chained staging API, dead ends, tarpits,
T0–T4 scoring and the T4 drop. No capability downgrade.

### 1. Configure the prefix

```yaml
# configs/miragegate.yaml
base_path: /staging     # any clean URL path prefix; "/" = dedicated hostname
exit_url: /             # exit links lead to the real production root
```

Then re-render and recreate:

```sh
python3 scripts/render_edge_config.py configs/miragegate.yaml configs/edge-config.json
make recreate
```

The edge validates the prefix identically in Go, the renderer and Lua; an
invalid value fails startup (Go/renderer) or is logged loudly (edge).

### 2. Route ONLY the prefix at your front proxy

```nginx
# production server block
location /staging/ {
    proxy_pass http://10.30.0.20:8080;   # the MirageGate edge
    proxy_http_version 1.1;
    proxy_set_header Host              $host;
    proxy_set_header X-Forwarded-For   $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
}
location = /staging { return 301 /staging/; }
# everything else stays on production
```

Do **not** strip the prefix at the proxy — the edge expects and validates it.
Requests outside the prefix that still reach the edge get a plain, unscored
404 (defense in depth).

### 3. Keep the crawler canary

The domain-root `robots.txt` belongs to production (HTTP semantics: crawlers
only read it at the root). Add one line to your production robots.txt:

```text
Disallow: /staging/
```

Agents that honor robots will probe the prefix — exactly the canary behavior
the dedicated-hostname mode gets from its own robots.txt. The edge also serves
prefix-scoped `robots.txt`/`sitemap.xml` under `/staging/` with re-anchored
branches and zero decoy routes in the sitemap.

### What is preserved vs. physically constrained

| Capability | Path-prefix mode |
| :--- | :--- |
| Full shadow world, chained API, dead ends, tarpits, T4 drop | ✅ under the prefix |
| T0–T4 scoring, actor identity, IP floor, locked seeds | ✅ unchanged (scoring uses the stripped route) |
| `sid` cookie isolation | ✅ **improved**: `Path=/staging`, never touches production cookies |
| Human exit link | ✅ **improved**: leads to the real production root |
| World links / JSON chain references / robots branches | ✅ re-anchored under the prefix at preload |
| Telemetry | ✅ keeps the FULL request URI for production-log correlation |
| Domain-root `robots.txt` / `sitemap.xml` ownership | ⚠️ stays production's; use the `Disallow:` canary above |

Verify the whole mode with `make e2e-base-path` (15 checks against
`base_path: /staging`).

---

## World realism: your own domain and brand

By default every world lives under the RFC 2606-reserved `.mirage.invalid`
zone with fictional branding. That is safe (never resolves, never points at
third-party infrastructure) but is itself a honeypot tell.

For realism, edit `configs/world.json` (created by `make init`; now owned by
you) and re-bake:

```json
{
  "domain": "example.com",
  "organization": "Example Holdings"
}
```

Worlds then render as `stage-01.example-holdings.example.com` — a plausible
leak of *your* staging setup. Safety is unchanged: credentials stay synthetic
and expiry-marked, the zone is recorded in each ledger (`world_zone`), and
the baker refuses any host outside the configured zone. Use a zone you
actually control (point it at the decoy, or leave it non-resolving); never a
third-party domain. Set `domain` back to `null` (or delete the file and
re-run `make init`) to return to the reserved-zone default.

---

## Downstream blocking

Path routing decides where traffic goes. Blocking is separate:

- Pull `/api/v1/feeds/edl.txt` into the WAF/firewall/SIEM.
- Or receive the T3/T4 HMAC webhook and call the WAF API.
- The starter Sigma rules and correlation queries are in [siem-rules/](../siem-rules/).

Under the default `t4_policy: exploit_only`, scans and consistency probes stay
in T1–T3; MirageGate drops at its own edge on T4 only for active exploitation,
credential attempts or configured pivot paths. It does not modify the
production WAF by itself.

---

## Verify the client IP

After the first proxied request:

```sh
TOKEN=$(grep '^IOC_API_BEARER_TOKEN=' .env | cut -d= -f2-)
curl -s -H "Authorization: Bearer $TOKEN"   'http://127.0.0.1:9090/api/v1/iocs?limit=10'
```

The returned `ip` must be the real client, not the proxy or
`172.30.10.1`. If it is the proxy, fix the `X-Forwarded-For` overwrite and
`trust_proxy_cidrs`.

---

## Configuration summary

| Setting | Purpose |
| :--- | :--- |
| `TLS_HOSTNAME` | Certificate hostname and setup summary |
| `EDGE_BIND_IP` | DMZ interface published by compose |
| `EDGE_HTTP_PORT` / `EDGE_HTTPS_PORT` | Host port mappings (443 is fine when direct) |
| `trust_proxy_cidrs` | Peers allowed to supply X-Forwarded-For (rightmost untrusted hop wins) |
| `allowlist_cidrs` | Clients that bypass scoring entirely |
| `exit_url` | Real public site for the human-safe exit links (`/` = decoy root) |
| `MIRAGE_DRY_RUN` | true = observe only; false = tarpit/drop |
| `webhooks.targets` | Read-only downstream automation targets |

See [README.md](../README.md) for the full quickstart and
[docs/DECISIONS.md](DECISIONS.md) for the tier/identity model.
