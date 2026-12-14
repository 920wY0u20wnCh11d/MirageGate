#!/bin/sh
# Generate deployment secrets (preserving existing strong secrets unless
# --rotate is passed), render the Valkey ACL, render the edge config, and
# create a self-signed TLS certificate for the decoy 8443 listener.
#
# Deployment knobs from .env (DEPLOY_MODE, BASE_PATH, EXIT_URL, HOST_GUARD,
# ALLOWED_HOSTS, MIRAGE_ALLOWLIST_CIDRS, MIRAGE_TRUST_PROXY_CIDRS,
# MIRAGE_SESSION_TTL_SECONDS, MIRAGE_T4_POLICY, MIRAGE_PIVOT_PREFIXES,
# MIRAGE_CRAWLER_ALLOWLIST, MIRAGE_DISABLE_CRAWLER_ALLOWLIST,
# MIRAGE_IPV6_PREFIX_LEN, MIRAGE_JA4_HEADER, MIRAGE_TLS_STRICT_SNI) are
# exported before rendering, so make render/init/setup reproduce the selected
# deployment mode.
#
# Use `--rotate` (or `make rotate-secrets`) to rotate Valkey/API/HMAC secrets;
# day-2 config renders (`make render` / `make init`) keep existing strong
# secrets so SIEM pollers and notify-relay keep working.
set -eu

ROTATE_SECRETS=0
ROTATE_SALT=0
if [ "${MIRAGE_ROTATE_SECRETS:-false}" = "true" ]; then
  ROTATE_SECRETS=1
fi
for arg in "$@"; do
  case "$arg" in
    --rotate) ROTATE_SECRETS=1 ;;
    --rotate-salt) ROTATE_SECRETS=1; ROTATE_SALT=1 ;;
    -h|--help)
      echo "usage: $0 [--rotate] [--rotate-salt]" >&2
      exit 0 ;;
    *)
      echo "ERROR: unknown argument '$arg' (expected --rotate or --rotate-salt)" >&2
      exit 2 ;;
  esac
done

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
ENV_FILE="$ROOT_DIR/.env"
ACL_TMPL="$ROOT_DIR/configs/valkey.acl.tmpl"
ACL_OUT="$ROOT_DIR/configs/valkey.acl"
CFG_EXAMPLE="$ROOT_DIR/configs/miragegate.example.yaml"
CFG_OUT="$ROOT_DIR/configs/miragegate.yaml"
CERT_DIR="$ROOT_DIR/certs"

gen_secret() {
  # Hex keeps the value sed-safe and avoids SIGPIPE noise from head/tr.
  openssl rand -hex 24
}

mkdir -p "$ROOT_DIR/configs" "$CERT_DIR" "$ROOT_DIR/worlds"

if [ ! -f "$ENV_FILE" ]; then
  cp "$ROOT_DIR/.env.example" "$ENV_FILE"
fi

set_kv() {
  key="$1"
  value="$2"
  if grep -q "^$key=" "$ENV_FILE"; then
    # Generated secrets are alphanumeric, so a plain sed is safe.
    sed -i "s#^$key=.*#$key=$value#g" "$ENV_FILE"
  else
    printf '%s=%s\n' "$key" "$value" >>"$ENV_FILE"
  fi
}

keep_or_gen() {
  key="$1"
  force="$2"
  existing="$(grep -m1 "^$key=" "$ENV_FILE" 2>/dev/null | cut -d= -f2- || true)"
  if [ "$force" -eq 1 ]; then
    gen_secret
    return
  fi
  case "$existing" in
    ""|change-me|miragegate-dev-salt|miragegate-insecure-dev-salt)
      gen_secret ;;
    *)
      if [ "${#existing}" -ge 16 ]; then
        printf '%s\n' "$existing"
      else
        gen_secret
      fi ;;
  esac
}

EDGE_PASS="$(keep_or_gen VALKEY_PASS "$ROTATE_SECRETS")"
IOC_PASS="$(keep_or_gen IOC_VALKEY_PASS "$ROTATE_SECRETS")"
HEALTH_PASS="$(keep_or_gen VALKEY_HEALTH_PASS "$ROTATE_SECRETS")"
API_TOKEN="$(keep_or_gen IOC_API_BEARER_TOKEN "$ROTATE_SECRETS")"
HMAC_SECRET="$(keep_or_gen WEBHOOK_HMAC_SECRET "$ROTATE_SECRETS")"
# Rotating the session salt orphans every actor's tier/seed (they are keyed by
# a salted hash). Keep an existing strong salt unless --rotate-salt is passed
# or the MIRAGE_SESSION_SALT line is deleted.
SESSION_SALT="$(keep_or_gen MIRAGE_SESSION_SALT "$ROTATE_SALT")"

set_kv VALKEY_PASS "$EDGE_PASS"
set_kv IOC_VALKEY_PASS "$IOC_PASS"
set_kv VALKEY_HEALTH_PASS "$HEALTH_PASS"
set_kv IOC_API_BEARER_TOKEN "$API_TOKEN"
set_kv WEBHOOK_HMAC_SECRET "$HMAC_SECRET"
set_kv MIRAGE_SESSION_SALT "$SESSION_SALT"

# World zone/branding/theme defaults for the baker. Add missing keys without
# touching operator values (empty = reserved .mirage.invalid zone / default theme).
for key in WORLD_DOMAIN WORLD_ORGANIZATION WORLD_THEME; do
  grep -q "^$key=" "$ENV_FILE" || printf '%s=\n' "$key" >>"$ENV_FILE"
done

# Hostname and host-port overrides are persisted so compose and the setup
# summary always read the same values. Environment wins over .env.
if [ -n "${EDGE_BIND_IP:-}" ]; then
  set_kv EDGE_BIND_IP "$EDGE_BIND_IP"
fi
if [ -n "${MGMT_BIND_IP:-}" ]; then
  set_kv MGMT_BIND_IP "$MGMT_BIND_IP"
fi
if [ -n "${MGMT_PORT:-}" ]; then
  set_kv MGMT_PORT "$MGMT_PORT"
elif ! grep -q '^MGMT_PORT=' "$ENV_FILE"; then
  set_kv MGMT_PORT 9090
fi
if [ -n "${EDGE_HTTP_PORT:-}" ]; then
  set_kv EDGE_HTTP_PORT "$EDGE_HTTP_PORT"
elif ! grep -q '^EDGE_HTTP_PORT=' "$ENV_FILE"; then
  set_kv EDGE_HTTP_PORT 8080
fi
if [ -n "${EDGE_HTTPS_PORT:-}" ]; then
  set_kv EDGE_HTTPS_PORT "$EDGE_HTTPS_PORT"
elif ! grep -q '^EDGE_HTTPS_PORT=' "$ENV_FILE"; then
  set_kv EDGE_HTTPS_PORT 8443
fi

ENV_TLS_HOSTNAME="$(grep -m1 '^TLS_HOSTNAME=' "$ENV_FILE" 2>/dev/null | cut -d= -f2- || true)"
TLS_HOSTNAME="${TLS_HOSTNAME:-$ENV_TLS_HOSTNAME}"
TLS_HOSTNAME="${TLS_HOSTNAME:-miragegate.invalid}"
set_kv TLS_HOSTNAME "$TLS_HOSTNAME"

# Host guard (chosen in .env): add missing keys without touching operator
# values. The TLS hostname keeps an upgraded install reachable; set
# ALLOWED_HOSTS to every public decoy hostname before exposing it.
grep -q '^HOST_GUARD=' "$ENV_FILE" || set_kv HOST_GUARD enforce
grep -q '^ALLOWED_HOSTS=' "$ENV_FILE" || set_kv ALLOWED_HOSTS "$TLS_HOSTNAME"

HOST_GUARD_VALUE="$(grep -m1 '^HOST_GUARD=' "$ENV_FILE" | cut -d= -f2- || true)"
ALLOWED_HOSTS_VALUE="$(grep -m1 '^ALLOWED_HOSTS=' "$ENV_FILE" | cut -d= -f2- || true)"
case "$HOST_GUARD_VALUE" in
  ""|enforce|"on"|"true"|"yes")
    if [ -z "$ALLOWED_HOSTS_VALUE" ]; then
      echo "WARNING: HOST_GUARD=$HOST_GUARD_VALUE with empty ALLOWED_HOSTS;" >&2
      echo "         the edge will answer 'ok' to every request until hosts are set." >&2
    fi ;;
esac

# Deployment mode and the .env knobs that feed the rendered edge config.
# Inline environment (BASE_PATH=... make setup) wins over .env, like the
# ports/TLS overrides above. Empty values leave configs/miragegate.yaml in
# charge, so upgraded installs keep their YAML base_path/exit_url.
env_get() {
  grep -m1 "^$1=" "$ENV_FILE" 2>/dev/null | cut -d= -f2- || true
}

# Add the deployment-mode keys on upgrade; empty BASE_PATH/EXIT_URL keep the
# YAML values, so existing installs are not overridden.
grep -q '^DEPLOY_MODE=' "$ENV_FILE" || set_kv DEPLOY_MODE direct
grep -q '^BASE_PATH=' "$ENV_FILE" || set_kv BASE_PATH ""
grep -q '^EXIT_URL=' "$ENV_FILE" || set_kv EXIT_URL ""
grep -q '^MIRAGE_VERBOSE=' "$ENV_FILE" || set_kv MIRAGE_VERBOSE false

# Retention and policy knobs. Empty = keep the YAML/default value, so an
# upgraded install with tuned feeds/* or thresholds/* is not overridden.
for key in MIRAGE_IOC_TTL_HOURS MIRAGE_EDL_MAX_ENTRIES \
           MIRAGE_IP_COOLDOWN_MINUTES MIRAGE_SESSION_TTL_SECONDS \
           MIRAGE_EVIDENCE_RETENTION_DAYS MIRAGE_EVIDENCE_MAX_ROWS \
           MIRAGE_T4_POLICY MIRAGE_PIVOT_PREFIXES \
           MIRAGE_CRAWLER_ALLOWLIST MIRAGE_DISABLE_CRAWLER_ALLOWLIST \
           MIRAGE_IPV6_PREFIX_LEN MIRAGE_JA4_HEADER MIRAGE_TLS_STRICT_SNI \
           MIRAGE_WEBHOOK_TARGETS MIRAGE_WEBHOOK_ALLOW_PRIVATE \
           MIRAGE_WEBHOOK_ALLOWED_PRIVATE_HOSTS IOC_CLASS_THRESHOLDS; do
  grep -q "^$key=" "$ENV_FILE" || set_kv "$key" ""
done

DEPLOY_MODE_VALUE="${DEPLOY_MODE:-$(env_get DEPLOY_MODE)}"
BASE_PATH_VALUE="${BASE_PATH:-$(env_get BASE_PATH)}"
EXIT_URL_VALUE="${EXIT_URL:-$(env_get EXIT_URL)}"
ALLOWLIST_VALUE="${MIRAGE_ALLOWLIST_CIDRS:-$(env_get MIRAGE_ALLOWLIST_CIDRS)}"
TRUST_VALUE="${MIRAGE_TRUST_PROXY_CIDRS:-$(env_get MIRAGE_TRUST_PROXY_CIDRS)}"
SESSION_TTL_VALUE="${MIRAGE_SESSION_TTL_SECONDS:-$(env_get MIRAGE_SESSION_TTL_SECONDS)}"
T4_POLICY_VALUE="${MIRAGE_T4_POLICY:-$(env_get MIRAGE_T4_POLICY)}"
PIVOT_PREFIXES_VALUE="${MIRAGE_PIVOT_PREFIXES:-$(env_get MIRAGE_PIVOT_PREFIXES)}"
CRAWLER_ALLOWLIST_VALUE="${MIRAGE_CRAWLER_ALLOWLIST:-$(env_get MIRAGE_CRAWLER_ALLOWLIST)}"
DISABLE_CRAWLER_VALUE="${MIRAGE_DISABLE_CRAWLER_ALLOWLIST:-$(env_get MIRAGE_DISABLE_CRAWLER_ALLOWLIST)}"
IPV6_PREFIX_VALUE="${MIRAGE_IPV6_PREFIX_LEN:-$(env_get MIRAGE_IPV6_PREFIX_LEN)}"
JA4_HEADER_VALUE="${MIRAGE_JA4_HEADER:-$(env_get MIRAGE_JA4_HEADER)}"
TLS_STRICT_SNI_VALUE="${MIRAGE_TLS_STRICT_SNI:-$(env_get MIRAGE_TLS_STRICT_SNI)}"

DEPLOY_MODE_VALUE="${DEPLOY_MODE_VALUE:-direct}"
case "$DEPLOY_MODE_VALUE" in
  direct) ;;
  base_path)
    if [ -z "$BASE_PATH_VALUE" ] || [ "$BASE_PATH_VALUE" = "/" ]; then
      echo "WARNING: DEPLOY_MODE=base_path but BASE_PATH is empty; if" >&2
      echo "         configs/miragegate.yaml has no base_path the edge serves /." >&2
    fi ;;
  behind_proxy)
    if [ -z "$TRUST_VALUE" ]; then
      echo "WARNING: DEPLOY_MODE=behind_proxy but MIRAGE_TRUST_PROXY_CIDRS is empty;" >&2
      echo "         X-Forwarded-For will be ignored and every client is the proxy IP." >&2
    fi ;;
  *)
    echo "ERROR: DEPLOY_MODE must be direct, base_path or behind_proxy (got '$DEPLOY_MODE_VALUE')" >&2
    exit 1 ;;
esac

[ -n "$BASE_PATH_VALUE" ] && export MIRAGE_BASE_PATH="$BASE_PATH_VALUE"
[ -n "$EXIT_URL_VALUE" ] && export MIRAGE_EXIT_URL="$EXIT_URL_VALUE"
[ -n "$ALLOWLIST_VALUE" ] && export MIRAGE_ALLOWLIST_CIDRS="$ALLOWLIST_VALUE"
[ -n "$TRUST_VALUE" ] && export MIRAGE_TRUST_PROXY_CIDRS="$TRUST_VALUE"
[ -n "$SESSION_TTL_VALUE" ] && export MIRAGE_SESSION_TTL_SECONDS="$SESSION_TTL_VALUE"
[ -n "$T4_POLICY_VALUE" ] && export MIRAGE_T4_POLICY="$T4_POLICY_VALUE"
[ -n "$PIVOT_PREFIXES_VALUE" ] && export MIRAGE_PIVOT_PREFIXES="$PIVOT_PREFIXES_VALUE"
[ -n "$CRAWLER_ALLOWLIST_VALUE" ] && export MIRAGE_CRAWLER_ALLOWLIST="$CRAWLER_ALLOWLIST_VALUE"
[ -n "$DISABLE_CRAWLER_VALUE" ] && export MIRAGE_DISABLE_CRAWLER_ALLOWLIST="$DISABLE_CRAWLER_VALUE"
[ -n "$IPV6_PREFIX_VALUE" ] && export MIRAGE_IPV6_PREFIX_LEN="$IPV6_PREFIX_VALUE"
[ -n "$JA4_HEADER_VALUE" ] && export MIRAGE_JA4_HEADER="$JA4_HEADER_VALUE"
[ -n "$TLS_STRICT_SNI_VALUE" ] && export MIRAGE_TLS_STRICT_SNI="$TLS_STRICT_SNI_VALUE"
export MIRAGE_HOST_GUARD="$HOST_GUARD_VALUE"
[ -n "$ALLOWED_HOSTS_VALUE" ] && export MIRAGE_ALLOWED_HOSTS="$ALLOWED_HOSTS_VALUE"

# Render the least-privilege ACL. Only alphanumeric secrets are substituted.
umask 077
# Valkey ACL files do not support comments; strip comments and blank lines.
sed \
  -e "s|{{EDGE_PASS}}|$EDGE_PASS|g" \
  -e "s|{{IOC_PASS}}|$IOC_PASS|g" \
  -e "s|{{HEALTH_PASS}}|$HEALTH_PASS|g" \
  "$ACL_TMPL" | grep -Ev '^[[:space:]]*(#|$)' >"$ACL_OUT"

# Deployment config: never overwrite an operator-edited file.
if [ ! -f "$CFG_OUT" ]; then
  cp "$CFG_EXAMPLE" "$CFG_OUT"
fi

# World branding/zone config for the offline baker: never overwrite edits.
if [ ! -f "$ROOT_DIR/configs/world.json" ]; then
  cp "$ROOT_DIR/configs/world.example.json" "$ROOT_DIR/configs/world.json"
fi

# Render the JSON view consumed by the edge (Lua has no YAML parser).
if command -v python3 >/dev/null 2>&1; then
  python3 "$ROOT_DIR/scripts/render_edge_config.py" "$CFG_OUT" "$ROOT_DIR/configs/edge-config.json"
else
  echo "WARNING: python3 not found; edge falls back to built-in defaults." >&2
fi

# Self-signed decoy TLS certificate. Regenerate only when missing or when the
# current certificate does not cover TLS_HOSTNAME. A real operator-supplied
# certificate that matches the hostname is left untouched.
if [ ! -f "$CERT_DIR/tls.crt" ] || [ ! -f "$CERT_DIR/tls.key" ]; then
  NEED_CERT=1
elif ! command -v openssl >/dev/null 2>&1; then
  NEED_CERT=0
elif ! openssl x509 -in "$CERT_DIR/tls.crt" -noout -checkhost "$TLS_HOSTNAME" >/dev/null 2>&1; then
  echo "TLS certificate does not cover $TLS_HOSTNAME; regenerating self-signed cert." >&2
  NEED_CERT=1
else
  NEED_CERT=0
fi

if [ "$NEED_CERT" -eq 1 ]; then
  if command -v openssl >/dev/null 2>&1; then
    openssl req -x509 -newkey rsa:2048 -sha256 -days 825 -nodes \
      -keyout "$CERT_DIR/tls.key" -out "$CERT_DIR/tls.crt" \
      -subj "/CN=$TLS_HOSTNAME" \
      -addext "subjectAltName=DNS:$TLS_HOSTNAME,DNS:localhost,IP:127.0.0.1" \
      >/dev/null 2>&1 || \
    openssl req -x509 -newkey rsa:2048 -sha256 -days 825 -nodes \
      -keyout "$CERT_DIR/tls.key" -out "$CERT_DIR/tls.crt" \
      -subj "/CN=$TLS_HOSTNAME" >/dev/null 2>&1
    chmod 0644 "$CERT_DIR/tls.crt"
    chmod 0600 "$CERT_DIR/tls.key"
  else
    echo "ERROR: openssl is required to create certs/tls.crt and certs/tls.key" >&2
    exit 1
  fi
fi

chmod 0600 "$ENV_FILE" "$ACL_OUT"
# Bind-mounted configs are read by non-root container UIDs; none contain secrets.
for f in "$ROOT_DIR/configs/valkey.conf" "$ROOT_DIR/configs/vector.yaml" \
         "$ROOT_DIR/configs/miragegate.e2e.yaml" "$ROOT_DIR/configs/miragegate.basepath.yaml" \
         "$ROOT_DIR/configs/world.json" \
         "$CFG_OUT" "$ROOT_DIR/configs/edge-config.json"; do
  if [ -f "$f" ]; then
    chmod 0644 "$f"
  fi
done

EFFECTIVE_BIND="$(grep -m1 '^EDGE_BIND_IP=' "$ENV_FILE" 2>/dev/null | cut -d= -f2- || true)"
EFFECTIVE_HTTPS_PORT="$(grep -m1 '^EDGE_HTTPS_PORT=' "$ENV_FILE" 2>/dev/null | cut -d= -f2- || true)"
EFFECTIVE_BIND="${EFFECTIVE_BIND:-0.0.0.0}"
EFFECTIVE_HTTPS_PORT="${EFFECTIVE_HTTPS_PORT:-8443}"

printf 'Initialized .env, configs/valkey.acl, configs/edge-config.json and %s/tls.{crt,key}\n' "$CERT_DIR"
printf 'Edge ingress: https://%s:%s (host bind %s)\n' \
  "$TLS_HOSTNAME" "$EFFECTIVE_HTTPS_PORT" "$EFFECTIVE_BIND"
