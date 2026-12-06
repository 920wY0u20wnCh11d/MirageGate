#!/bin/sh
# Compose wrapper: prefers the Docker Compose v2 plugin, then docker-compose.
set -eu

if [ -n "${COMPOSE_CMD:-}" ]; then
  # shellcheck disable=SC2086
  exec $COMPOSE_CMD "$@"
fi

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
