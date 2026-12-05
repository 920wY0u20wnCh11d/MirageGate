#!/bin/sh
set -eu

CHECK_ONLY="${1:-}"

rule_exists() {
  iptables -C DOCKER-USER "$@" 2>/dev/null
}

add_rule() {
  if ! rule_exists "$@"; then
    iptables -I DOCKER-USER "$@"
  fi
}

if [ "$CHECK_ONLY" = "--check-only" ]; then
  iptables -S DOCKER-USER | grep -E "172.30.10|172.30.40|169.254|10\.|192\.168|172\.16" || true
  exit 0
fi

add_rule -s 172.30.10.0/24 -d 172.30.20.0/24 -j ACCEPT
add_rule -s 172.30.10.0/24 -m conntrack --ctstate NEW -j DROP
add_rule -s 172.30.40.0/24 -d 10.0.0.0/8 -j REJECT
add_rule -s 172.30.40.0/24 -d 172.16.0.0/12 -j REJECT
add_rule -s 172.30.40.0/24 -d 192.168.0.0/16 -j REJECT
add_rule -s 172.30.40.0/24 -d 169.254.0.0/16 -j REJECT

echo "DOCKER-USER hardening rules applied."
