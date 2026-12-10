#!/bin/sh
# Compose wrapper: prefers the Docker Compose v2 plugin, then docker-compose.
set -eu

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"

if [ -n "${COMPOSE_CMD:-}" ]; then
  # shellcheck disable=SC2086
  exec $COMPOSE_CMD "$@"
fi

# A configured Docker credential helper (credsStore/credHelpers) can be
# unusable in a headless session - no D-Bus/X11 - which makes BuildKit refuse
# to resolve even public base images. Fall back to a neutral-helper config;
# see scripts/docker_auth_env.sh and docs/OPERATIONS.md section 11.
# shellcheck source=docker_auth_env.sh
. "$ROOT_DIR/scripts/docker_auth_env.sh"

if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  if docker compose version >/dev/null 2>&1; then
    exec docker compose "$@"
  fi
fi

if command -v docker-compose >/dev/null 2>&1; then
  exec docker-compose "$@"
fi

if command -v docker >/dev/null 2>&1 && ! docker info >/dev/null 2>&1; then
  cat >&2 <<'EOF'
Docker is installed but inaccessible. Add your user to the docker group:
  sudo usermod -aG docker "$USER" && newgrp docker
Or install the Compose v2 plugin and use docker compose.
EOF
  exit 1
fi

echo "No Docker Compose runtime found (need docker compose v2 or docker-compose)." >&2
exit 1
