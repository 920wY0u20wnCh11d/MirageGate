#!/bin/sh
set -eu

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
ENV_FILE="$ROOT_DIR/.env"
ACL_TMPL="$ROOT_DIR/configs/valkey.acl.tmpl"
ACL_OUT="$ROOT_DIR/configs/valkey.acl"

gen_secret() {
  tr -dc 'A-Za-z0-9' </dev/urandom | head -c 40
}

if [ ! -f "$ENV_FILE" ]; then
  cp "$ROOT_DIR/.env.example" "$ENV_FILE"
fi

set_kv() {
  key="$1"
  value="$2"
  if grep -q "^${key}=" "$ENV_FILE"; then
    sed -i "s#^${key}=.*#${key}=${value}#g" "$ENV_FILE"
  else
    printf '%s=%s\n' "$key" "$value" >>"$ENV_FILE"
  fi
}

VALKEY_PASS="$(gen_secret)"
IOC_VALKEY_PASS="$(gen_secret)"
IOC_API_BEARER_TOKEN="$(gen_secret)"
WEBHOOK_HMAC_SECRET="$(gen_secret)"

set_kv VALKEY_PASS "$VALKEY_PASS"
set_kv IOC_VALKEY_PASS "$IOC_VALKEY_PASS"
set_kv IOC_API_BEARER_TOKEN "$IOC_API_BEARER_TOKEN"
set_kv WEBHOOK_HMAC_SECRET "$WEBHOOK_HMAC_SECRET"

mkdir -p "$ROOT_DIR/configs"
sed \
  -e "s|{{EDGE_PASS}}|$VALKEY_PASS|g" \
  -e "s|{{IOC_PASS}}|$IOC_VALKEY_PASS|g" \
  "$ACL_TMPL" >"$ACL_OUT"

chmod 0600 "$ENV_FILE" "$ACL_OUT"
echo "Initialized .env and configs/valkey.acl"
