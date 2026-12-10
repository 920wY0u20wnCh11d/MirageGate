#!/bin/sh
# Pull every public image MirageGate uses - no registry login required.
#
# The image list is discovered from the Dockerfiles (base stages) and the
# compose files (runtime images), so it cannot drift; locally built tags are
# skipped. Pulls run through scripts/docker.sh, which falls back to a
# neutral-helper config when a desktop credential helper is unavailable.
#
# Usage: scripts/pull-images.sh [--list]
set -eu

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"

list_images() {
  {
    # Base images from every Dockerfile; stage aliases ("deterministic") and
    # "scratch" carry no registry and are filtered below.
    find "$ROOT_DIR" -name 'Dockerfile' -not -path '*/node_modules/*' \
      -exec grep -hE '^[[:space:]]*FROM[[:space:]]' {} + |
      awk '{print $2}'
    # Runtime images from the compose files.
    find "$ROOT_DIR" -maxdepth 1 -name 'compose*.yaml' \
      -exec grep -hE '^[[:space:]]*image:' {} + |
      sed -E 's/^[[:space:]]*image:[[:space:]]*//'
  } | grep -E '[/:@]' | grep -vE '^(scratch|miragegate-)' | sort -u
}

IMAGES="$(list_images)"
[ -n "$IMAGES" ] || { echo "pull-images: no image references found" >&2; exit 1; }

if [ "${1:-}" = "--list" ]; then
  printf '%s\n' "$IMAGES"
  exit 0
fi

# shellcheck source=docker_auth_env.sh
. "$ROOT_DIR/scripts/docker_auth_env.sh"

printf '%s\n' "$IMAGES" | while IFS= read -r image; do
  printf '==> docker pull %s\n' "$image"
  docker pull "$image"
done

printf 'Pulled %s public image(s).\n' "$(printf '%s\n' "$IMAGES" | wc -l)"
