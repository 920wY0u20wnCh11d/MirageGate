#!/bin/sh
# Bake shadow worlds with the air-gapped container.
#
# The baker runs as UID 10002 (per design) while ./worlds is a host bind mount.
# We temporarily make the staging directory world-writable, then restore 0755
# directories so the edge (UID 10001) can read them :ro.
set -eu

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
# Same pinned helper image as "make clean"; used only to repair ownership of
# stale staging output before the unprivileged bake.
CLEAN_IMAGE="busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662"
# Inline overrides (WORLD_DOMAIN=x make bake) win over .env.
WORLD_DOMAIN_OVERRIDE="${WORLD_DOMAIN:-}"
WORLD_ORGANIZATION_OVERRIDE="${WORLD_ORGANIZATION:-}"
WORLD_THEME_OVERRIDE="${WORLD_THEME:-}"
WORLD_ROUTE_RANDOMIZATION_OVERRIDE="${WORLD_ROUTE_RANDOMIZATION:-}"
if [ -f "$ROOT_DIR/.env" ]; then
  set -a
  # shellcheck disable=SC1091
  . "$ROOT_DIR/.env"
  set +a
fi
[ -n "$WORLD_DOMAIN_OVERRIDE" ] && WORLD_DOMAIN="$WORLD_DOMAIN_OVERRIDE"
[ -n "$WORLD_ORGANIZATION_OVERRIDE" ] && WORLD_ORGANIZATION="$WORLD_ORGANIZATION_OVERRIDE"
[ -n "$WORLD_THEME_OVERRIDE" ] && WORLD_THEME="$WORLD_THEME_OVERRIDE"
[ -n "$WORLD_ROUTE_RANDOMIZATION_OVERRIDE" ] && WORLD_ROUTE_RANDOMIZATION="$WORLD_ROUTE_RANDOMIZATION_OVERRIDE"
export WORLD_DOMAIN WORLD_ORGANIZATION WORLD_THEME WORLD_ROUTE_RANDOMIZATION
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

# The baker (UID 10002) must create and replace seed_* entries. Usually the
# host user owns ./worlds, so open it up for the bake and restore 0755 after.
# "sudo chown -R 10002:10002 worlds" also changes the directory itself, where
# chmod is no longer ours to make; 0755 is already enough for the baker, so
# accept that. A third-party owner is repaired through the root helper.
RESTORE_WORLDS_MODE=0
baker_can_write() {
  [ "$(stat -c %u "$WORLDS" 2>/dev/null || echo none)" = "10002" ] || return 1
  _mode="$(stat -c %a "$WORLDS" 2>/dev/null || echo 0)"
  [ "$(( 0$_mode & 0200 ))" -ne 0 ]
}
if chmod 0777 "$WORLDS" 2>/dev/null; then
  RESTORE_WORLDS_MODE=1
elif ! baker_can_write; then
  printf 'bake: fixing ownership of %s for UID 10002\n' "$WORLDS" >&2
  if ! "$ROOT_DIR/scripts/docker.sh" run --rm -v "$WORLDS:/w" "$CLEAN_IMAGE" sh -c \
       'chown 10002:10002 /w && chmod 0755 /w'; then
    printf 'bake: ERROR: cannot make %s writable for UID 10002; run "make clean" or fix ownership as root\n' "$WORLDS" >&2
    exit 1
  fi
fi

# "--clean" replaces seed_* directories as UID 10002, but must first remove
# stale ones. A bake/clean that ran as root (or a changed container UID)
# leaves entries 10002 cannot even read, aborting with
# "[Errno 13] Permission denied: /out/worlds/seed_01". Re-own only the
# contents - the host user keeps ./worlds itself - before the bake.
if find "$WORLDS" -mindepth 1 ! -uid 10002 -print -quit 2>/dev/null | grep -q .; then
  printf 'bake: re-owning stale %s contents for UID 10002\n' "$WORLDS" >&2
  if ! "$ROOT_DIR/scripts/docker.sh" run --rm -v "$WORLDS:/w" "$CLEAN_IMAGE" sh -c \
       'for f in /w/* /w/.[!.]*; do [ -e "$f" ] && chown -R 10002:10002 "$f"; done'; then
    printf 'bake: WARNING: could not fix ownership; run "make clean" or chown the contents of %s to 10002\n' "$WORLDS" >&2
  fi
fi

restore() {
  if [ "$RESTORE_WORLDS_MODE" -eq 1 ]; then
    chmod 0755 "$WORLDS" 2>/dev/null || true
  fi
}
trap restore EXIT INT TERM

# shellcheck disable=SC2086
"$ROOT_DIR/scripts/compose.sh" -f "$ROOT_DIR/compose.baker.yaml" $PROFILE \
  run --rm --no-deps --build "$SERVICE" \
  python bake.py --mode="$MODE" --out=/out/worlds --seeds="$SEEDS" --clean \
  --config=/etc/miragegate/world.json $EXTRA

printf 'Baked %s worlds into %s (mode=%s)\n' "$SEEDS" "$WORLDS" "$MODE"
