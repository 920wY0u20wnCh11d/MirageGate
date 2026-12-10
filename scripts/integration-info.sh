#!/bin/sh
# Post-setup summary: decoy URL, local checks and the one DNS step needed.
# Never prints generated secrets.
set -eu

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
ENV_FILE="$ROOT_DIR/.env"

get_env() {
  if [ -f "$ENV_FILE" ]; then
    grep -m1 "^$1=" "$ENV_FILE" 2>/dev/null | cut -d= -f2- || true
  fi
}

BIND="${EDGE_BIND_IP:-$(get_env EDGE_BIND_IP)}"
BIND="${BIND:-0.0.0.0}"
HTTP_PORT="${EDGE_HTTP_PORT:-$(get_env EDGE_HTTP_PORT)}"
HTTP_PORT="${HTTP_PORT:-8080}"
HTTPS_PORT="${EDGE_HTTPS_PORT:-$(get_env EDGE_HTTPS_PORT)}"
HTTPS_PORT="${HTTPS_PORT:-8443}"
HOST="${TLS_HOSTNAME:-$(get_env TLS_HOSTNAME)}"
HOST="${HOST:-miragegate.invalid}"
DRY_RUN="${MIRAGE_DRY_RUN:-$(get_env MIRAGE_DRY_RUN)}"
DRY_RUN="${DRY_RUN:-true}"
HOST_GUARD="${HOST_GUARD:-$(get_env HOST_GUARD)}"
HOST_GUARD="${HOST_GUARD:-enforce}"
ALLOWED_HOSTS="${ALLOWED_HOSTS:-$(get_env ALLOWED_HOSTS)}"

# Wait briefly for the edge health endpoint (setup may still be starting).
i=0
while [ "$i" -lt 30 ]; do
  if curl -fsS -m 1 -H "Host: $HOST" "http://127.0.0.1:$HTTP_PORT/" >/dev/null 2>&1; then
    break
  fi
  i=$((i + 1))
  sleep 1
done

https_suffix=""
if [ "$HTTPS_PORT" != "443" ]; then
  https_suffix=":$HTTPS_PORT"
fi
http_suffix=""
if [ "$HTTP_PORT" != "80" ]; then
  http_suffix=":$HTTP_PORT"
fi

printf '\nMirageGate setup complete.\n\n'
printf '  Decoy URL      : https://%s%s\n' "$HOST" "$https_suffix"
printf '  Local HTTPS    : https://127.0.0.1:%s   (curl -k)\n' "$HTTPS_PORT"
printf '  Local HTTP     : http://127.0.0.1%s\n' "$http_suffix"
printf '  Management API : http://127.0.0.1:9090/healthz\n'
printf '  Edge bind      : %s\n' "$BIND"
printf '  Host guard     : %s' "$HOST_GUARD"
if [ "$HOST_GUARD" != "disabled" ]; then
  printf '  (allowed: %s)\n' "${ALLOWED_HOSTS:-<none: everything gets ok>}"
else
  printf '  (disabled: every Host reaches the decoy)\n'
fi
printf '  Dry-run        : %s' "$DRY_RUN"
if [ "$DRY_RUN" = "true" ]; then
  printf '  (scoring/telemetry only; no tarpit or 444)\n'
else
  printf '  (containment enabled)\n'
fi
printf '\nNext steps:\n'
printf '  1. Point an A/AAAA record for %s at the DMZ host IP.\n' "$HOST"
printf '  2. Verify: curl -k -H \"Host: %s\" https://127.0.0.1%s/robots.txt\n' "$HOST" "$https_suffix"
printf '  3. Read docs/OPERATIONS.md for reverse-proxy, Cloudflare and client-IP setup.\n'
case "$HOST" in
  *.invalid)
    printf '\nNOTE: TLS_HOSTNAME is still %s. Set a DNS name you control and run\n' "$HOST"
    printf '      make setup again (or edit .env and run make init && make recreate).\n'
    ;;
esac

# Deception-fingerprint warnings: the remaining tells an operator controls
# (see docs/DECISIONS.md section 13).
WORLD_CFG="$ROOT_DIR/configs/world.json"
# Precedence matches the baker: configs/world.json > WORLD_DOMAIN from .env.
WORLD_DOMAIN=""
if [ -f "$WORLD_CFG" ]; then
  WORLD_DOMAIN=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("domain") or "")' "$WORLD_CFG" 2>/dev/null || true)
fi
if [ -z "$WORLD_DOMAIN" ]; then
  WORLD_DOMAIN="${WORLD_DOMAIN:-$(get_env WORLD_DOMAIN)}"
fi
if [ -z "$WORLD_DOMAIN" ]; then
  printf '\nFINGERPRINT: worlds still use the reserved .mirage.invalid zone.\n'
  printf '      Set WORLD_DOMAIN (a domain you own) and WORLD_ORGANIZATION in .env,\n'
  printf '      or "domain"/"organization" in configs/world.json, then run\n'
  printf '      make bake && make recreate.\n'
fi
case "$HOST" in
  *.invalid|"")
    printf 'FINGERPRINT: the TLS certificate is a self-signed decoy for %s.\n' "${HOST:-<unset>}"
    printf '      Replace certs/tls.crt|tls.key with a certificate for the decoy\n'
    printf '      hostname and run make recreate.\n'
    ;;
esac
