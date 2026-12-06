#!/bin/sh
# Runtime isolation verification for a running live stack.
# Exits non-zero if any boundary check fails.
set -eu

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT_DIR"
COMPOSE="./scripts/compose.sh -f compose.yaml"

FAILS=0
pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; FAILS=$((FAILS + 1)); }
skip() { printf 'SKIP  %s\n' "$1"; }

cid() { $COMPOSE ps -q "$1" 2>/dev/null | head -n1; }

EDGE=$(cid edge)
VALKEY=$(cid valkey)
IOC=$(cid ioc-engine)
VECTOR=$(cid vector)
if [ -z "$EDGE" ] || [ -z "$VALKEY" ] || [ -z "$IOC" ] || [ -z "$VECTOR" ]; then
  echo "Live stack is not running. Start it with 'make up' first." >&2
  exit 2
fi

command -v python3 >/dev/null 2>&1 || { echo "python3 required" >&2; exit 2; }

# 1. Read-only root filesystems.
for pair in "edge:$EDGE" "valkey:$VALKEY" "ioc-engine:$IOC" "vector:$VECTOR"; do
  name=${pair%%:*}
  id=${pair#*:}
  ro=$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$id")
  if [ "$ro" = "true" ]; then pass "$name rootfs read-only"; else fail "$name rootfs is writable"; fi
done

# 2. Capability and privilege hardening.
for pair in "edge:$EDGE" "valkey:$VALKEY" "ioc-engine:$IOC" "vector:$VECTOR"; do
  name=${pair%%:*}
  id=${pair#*:}
  if docker inspect -f '{{range .HostConfig.CapDrop}}{{.}} {{end}}' "$id" | grep -q ALL; then
    pass "$name drops ALL capabilities"
  else
    fail "$name does not drop ALL capabilities"
  fi
  if docker inspect -f '{{json .HostConfig.SecurityOpt}}' "$id" | grep -q no-new-privileges; then
    pass "$name sets no-new-privileges"
  else
    fail "$name missing no-new-privileges"
  fi
done

# 3. Network segmentation: edge must not share ioc_net or siem_egress.
NETS_EDGE=$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$EDGE")
NETS_IOC=$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$IOC")
case "$NETS_EDGE" in
  *ioc_net*|*siem_egress*) fail "edge attached to an IoC/SIEM network: $NETS_EDGE" ;;
  *) pass "edge is not attached to ioc_net or siem_egress" ;;
esac
case "$NETS_IOC" in
  *ingress_net*|*edge_net*) fail "ioc-engine attached to ingress/edge network: $NETS_IOC" ;;
  *) pass "ioc-engine is not attached to ingress_net or edge_net" ;;
esac

# 4. edge cannot reach the IoC API (by name or by ioc_net IP).
IOC_IP=$(docker inspect -f '{{json .NetworkSettings.Networks}}' "$IOC" | python3 -c '
import json,sys
nets=json.load(sys.stdin)
for name,cfg in nets.items():
    if "ioc_net" in name:
        print(cfg.get("IPAddress","")); break
')
if [ -n "$IOC_IP" ]; then
  if docker exec "$EDGE" sh -c "nc -z -w 2 $IOC_IP 9090" >/dev/null 2>&1; then
    fail "edge reached ioc-engine:9090 at $IOC_IP"
  else
    pass "edge cannot reach ioc-engine:9090 ($IOC_IP)"
  fi
else
  skip "could not determine ioc-engine ioc_net IP"
fi
if docker exec "$EDGE" sh -c 'nc -z -w 2 ioc-engine 9090' >/dev/null 2>&1; then
  fail "edge resolved and reached ioc-engine:9090 by Docker DNS"
else
  pass "edge cannot resolve/reach ioc-engine by name"
fi

# 5. Worlds and OCSF mounts are read-only.
WORLDS_RW=$(docker inspect -f '{{json .Mounts}}' "$EDGE" | python3 -c '
import json,sys
for m in json.load(sys.stdin):
    if m.get("Destination")=="/var/www/worlds": print(m.get("RW")); break
')
[ "$WORLDS_RW" = "False" ] && pass "/var/www/worlds is mounted read-only" || fail "/var/www/worlds is writable"
if docker exec "$EDGE" sh -c 'touch /var/www/worlds/.mirage-probe 2>/dev/null'; then
  docker exec "$EDGE" rm -f /var/www/worlds/.mirage-probe 2>/dev/null || true
  fail "edge wrote into /var/www/worlds"
else
  pass "edge cannot write into /var/www/worlds"
fi
OCSF_RW=$(docker inspect -f '{{json .Mounts}}' "$VECTOR" | python3 -c '
import json,sys
for m in json.load(sys.stdin):
    if m.get("Destination")=="/var/log/miragegate": print(m.get("RW")); break
')
[ "$OCSF_RW" = "False" ] && pass "vector OCSF mount is read-only" || fail "vector OCSF mount is writable"

# 6. Valkey least privilege.
VALKEY_PASS=$(grep '^VALKEY_PASS=' .env | cut -d= -f2-)
HEALTH_PASS=$(grep '^VALKEY_HEALTH_PASS=' .env | cut -d= -f2-)
OUT=$(docker exec "$VALKEY" valkey-cli --user health_user --pass "$HEALTH_PASS" --no-auth-warning ping 2>&1 || true)
case "$OUT" in PONG*) pass "health_user PING works" ;; *) fail "health_user PING failed: $OUT" ;; esac

OUT=$(docker exec "$VALKEY" valkey-cli --user edge_user --pass "$VALKEY_PASS" --no-auth-warning FLUSHALL 2>&1 || true)
case "$OUT" in *NOPERM*|*unknown*) pass "edge_user cannot FLUSHALL" ;; *) fail "edge_user FLUSHALL unexpectedly allowed: $OUT" ;; esac

OUT=$(docker exec "$VALKEY" valkey-cli --user edge_user --pass "$VALKEY_PASS" --no-auth-warning CONFIG GET maxmemory 2>&1 || true)
case "$OUT" in *NOPERM*|*unknown*) pass "edge_user cannot CONFIG" ;; *) fail "edge_user CONFIG unexpectedly allowed: $OUT" ;; esac

OUT=$(docker exec "$VALKEY" valkey-cli --no-auth-warning PING 2>&1 || true)
case "$OUT" in *NOAUTH*|*NOPERM*|*WRONGPASS*) pass "unauthenticated Valkey access is denied" ;; *) fail "Valkey answered unauthenticated: $OUT" ;; esac

# 7. Port exposure.
if [ -z "$(docker port "$VALKEY" 2>/dev/null)" ]; then pass "valkey publishes no host ports"; else fail "valkey publishes host ports"; fi
IOC_PORTS=$(docker inspect -f '{{json .HostConfig.PortBindings}}' "$IOC")
case "$IOC_PORTS" in
  *127.0.0.1*) pass "ioc-engine API is bound to loopback" ;;
  *) fail "ioc-engine API is not loopback-bound: $IOC_PORTS" ;;
esac

if [ "$FAILS" -ne 0 ]; then
  printf '\n%d isolation check(s) failed.\n' "$FAILS" >&2
  exit 1
fi
echo
echo "All isolation checks passed."
