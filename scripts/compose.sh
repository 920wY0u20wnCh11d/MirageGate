#!/bin/sh
set -eu

if command -v docker >/dev/null 2>&1 && docker version >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  exec docker compose "$@"
fi

if command -v docker-compose >/dev/null 2>&1; then
  exec docker-compose "$@"
fi

if command -v docker >/dev/null 2>&1 && docker version >/dev/null 2>&1; then
  exec docker run --rm \
    -v /var/run/docker.sock:/var/run/docker.sock \
    -v "$PWD:$PWD" \
    -w "$PWD" \
    docker/compose:1.29.2 "$@"
fi

if command -v sudo >/dev/null 2>&1 && sudo -n docker version >/dev/null 2>&1; then
  if sudo -n docker compose version >/dev/null 2>&1; then
    exec sudo docker compose "$@"
  fi
  exec sudo docker run --rm \
    -v /var/run/docker.sock:/var/run/docker.sock \
    -v "$PWD:$PWD" \
    -w "$PWD" \
    docker/compose:1.29.2 "$@"
fi

if command -v docker >/dev/null 2>&1; then
  echo "Docker is installed but inaccessible (permission denied on /var/run/docker.sock)." >&2
  echo "Fix: add your user to docker group and relogin, or run with sudo." >&2
  echo "Example: sudo usermod -aG docker \"$USER\" && newgrp docker" >&2
  exit 1
fi

echo "No Docker Compose runtime found. Install Docker Compose plugin or docker-compose." >&2
exit 1
