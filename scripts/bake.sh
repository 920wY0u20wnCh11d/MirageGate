#!/bin/sh
# Bake shadow worlds with the air-gapped container.
#
# The baker runs as UID 10002 (per design) while ./worlds is a host bind mount.
# We temporarily make the staging directory world-writable, then restore 0755
# directories so the edge (UID 10001) can read them :ro.
set -eu

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
# Inline overrides (WORLD_DOMAIN=x make bake) win over .env.
WORLD_DOMAIN_OVERRIDE="${WORLD_DOMAIN:-}"
WORLD_ORGANIZATION_OVERRIDE="${WORLD_ORGANIZATION:-}"
if [ -f "$ROOT_DIR/.env" ]; then
  set -a
  # shellcheck disable=SC1091
  . "$ROOT_DIR/.env"
  set +a
fi
[ -n "$WORLD_DOMAIN_OVERRIDE" ] && WORLD_DOMAIN="$WORLD_DOMAIN_OVERRIDE"
[ -n "$WORLD_ORGANIZATION_OVERRIDE" ] && WORLD_ORGANIZATION="$WORLD_ORGANIZATION_OVERRIDE"
export WORLD_DOMAIN WORLD_ORGANIZATION
WORLDS="$ROOT_DIR/worlds"
SEEDS="${MIRAGE_WORLDS:-4}"
MODE="${1:-deterministic}"

# World branding/zone config. Must exist before the container starts: a
# missing bind-mount source would be created as a directory.
WORLD_CONFIG="$ROOT_DIR/configs/world.json"
if [ ! -f "$WORLD_CONFIG" ]; then
  mkdir -p "$ROOT_DIR/configs"
  cp "$ROOT_DIR/configs/world.example.json" "$WORLD_CONFIG"
  chmod 0644 "$WORLD_CONFIG"
fi

case "$MODE" in
  deterministic)
    SERVICE="baker"
    PROFILE=""
    EXTRA=""
    ;;
  slm)
    SERVICE="baker-slm"
    PROFILE="--profile slm"
    EXTRA="--models=/models"
    ;;
  *)
    echo "usage: $0 [deterministic|slm]" >&2
    exit 2
    ;;
esac

mkdir -p "$WORLDS"
chmod 0777 "$WORLDS"
restore() {
  chmod 0755 "$WORLDS" 2>/dev/null || true
}
trap restore EXIT INT TERM

# shellcheck disable=SC2086
"$ROOT_DIR/scripts/compose.sh" -f "$ROOT_DIR/compose.baker.yaml" $PROFILE \
  run --rm --no-deps --build "$SERVICE" \
  python bake.py --mode="$MODE" --out=/out/worlds --seeds="$SEEDS" --clean \
  --config=/etc/miragegate/world.json $EXTRA

printf 'Baked %s worlds into %s (mode=%s)\n' "$SEEDS" "$WORLDS" "$MODE"
