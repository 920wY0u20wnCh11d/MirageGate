#!/bin/sh
# Lua syntax/lint check. Uses luacheck when available, otherwise compiles every
# module with the LuaJIT bundled in the pinned OpenResty image.
set -eu

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
LUA_DIR="$ROOT_DIR/edge/lua"
IMAGE="${OPENRESTY_IMAGE:-openresty/openresty:1.31-alpine@sha256:604c8c67ac5531f564c4ad282a8c3bb137c5a5ecb6caefb6e4354fae9d96b637}"

if command -v luacheck >/dev/null 2>&1; then
  luacheck --no-color --globals ngx "$LUA_DIR"
  exit 0
fi

for file in $(find "$LUA_DIR" -name '*.lua' -type f | sort); do
  rel="${file#"$LUA_DIR"/}"
  "$ROOT_DIR/scripts/docker.sh" run --rm -v "$LUA_DIR:/lua:ro" \
    --entrypoint /usr/local/openresty/luajit/bin/luajit "$IMAGE" \
    -bl "/lua/$rel" >/dev/null
done
echo "Lua syntax OK."
