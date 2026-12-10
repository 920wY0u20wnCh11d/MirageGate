#!/bin/sh
# Docker CLI wrapper used by the Makefile and pull script.
#
# Applies the headless credential-helper fallback (scripts/docker_auth_env.sh),
# then runs the real docker. Public images therefore pull and build without a
# registry login when the desktop helper is unavailable.
set -eu

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"

# shellcheck source=docker_auth_env.sh
. "$ROOT_DIR/scripts/docker_auth_env.sh"

exec docker "$@"
