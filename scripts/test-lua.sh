#!/bin/sh
# Unit tests for the pure edge Lua modules, executed with the OpenResty resty
# CLI (LuaJIT + cjson + ngx.md5) from the pinned image, or a host resty.
set -eu

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
IMAGE="${OPENRESTY_IMAGE:-openresty/openresty:1.31-alpine@sha256:604c8c67ac5531f564c4ad282a8c3bb137c5a5ecb6caefb6e4354fae9d96b637}"

if command -v resty >/dev/null 2>&1; then
  MIRAGE_LUA_DIR="$ROOT_DIR/edge/lua" resty "$ROOT_DIR/tests/lua/test_edge.lua"
  exit 0
fi

"$ROOT_DIR/scripts/docker.sh" run --rm \
  -v "$ROOT_DIR/edge/lua:/opt/miragegate/lua:ro" \
  -v "$ROOT_DIR/tests/lua:/tests:ro" \
  -e MIRAGE_LUA_DIR=/opt/miragegate/lua \
  --entrypoint /bin/sh "$IMAGE" \
  -c 'command -v perl >/dev/null 2>&1 || apk add --no-cache perl >/dev/null 2>&1; exec /usr/local/openresty/bin/resty /tests/test_edge.lua'