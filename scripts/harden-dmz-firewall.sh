#!/bin/sh
# Host-level egress lock for a Linux DMZ running Docker.
#
# Installs a dedicated MIRAGEGATE chain hooked from DOCKER-USER. Apply this
# AFTER the Compose stack is up (Docker recreates DOCKER-USER rules on restart,
# so re-apply after any Docker daemon restart).
#
#   ./scripts/harden-dmz-firewall.sh apply
#   ./scripts/harden-dmz-firewall.sh check
#   ./scripts/harden-dmz-firewall.sh remove
set -eu

ACTION="${1:-apply}"
CHAIN="MIRAGEGATE"

require_root() {
  if [ "$(id -u)" -ne 0 ]; then
    echo "This script must run as root (iptables). Use sudo." >&2
    exit 1
  fi
}

ensure_chain() {
  iptables -N "$CHAIN" 2>/dev/null || true
  iptables -F "$CHAIN"
}

hook_chain() {
  if ! iptables -C DOCKER-USER -j "$CHAIN" 2>/dev/null; then
    iptables -I DOCKER-USER 1 -j "$CHAIN"
  fi
}

populate() {
  # Edge: only valkey on edge_net plus DNS and return traffic. Everything else
  # that originates from the edge is dropped.
  iptables -A "$CHAIN" -s 172.30.10.0/24 -d 172.30.20.0/24 -j ACCEPT
  iptables -A "$CHAIN" -s 172.30.10.0/24 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  iptables -A "$CHAIN" -s 172.30.10.0/24 -p udp --dport 53 -j ACCEPT
  iptables -A "$CHAIN" -s 172.30.10.0/24 -p tcp --dport 53 -j ACCEPT
  iptables -A "$CHAIN" -s 172.30.10.0/24 -m conntrack --ctstate NEW -j DROP

  # SIEM egress: public destinations only. RFC1918, loopback, CGNAT, link-local
  # (cloud metadata) and multicast are rejected.
  iptables -A "$CHAIN" -s 172.30.40.0/24 -d 10.0.0.0/8 -j REJECT
  iptables -A "$CHAIN" -s 172.30.40.0/24 -d 172.16.0.0/12 -j REJECT
  iptables -A "$CHAIN" -s 172.30.40.0/24 -d 192.168.0.0/16 -j REJECT
  iptables -A "$CHAIN" -s 172.30.40.0/24 -d 169.254.0.0/16 -j REJECT
  iptables -A "$CHAIN" -s 172.30.40.0/24 -d 127.0.0.0/8 -j REJECT
  iptables -A "$CHAIN" -s 172.30.40.0/24 -d 100.64.0.0/10 -j REJECT
  iptables -A "$CHAIN" -s 172.30.40.0/24 -d 224.0.0.0/4 -j REJECT

  # IPv6 equivalents for the SIEM segment (best effort).
  if command -v ip6tables >/dev/null 2>&1; then
    ip6tables -N "$CHAIN" 2>/dev/null || true
    ip6tables -F "$CHAIN" 2>/dev/null || true
    if ! ip6tables -C DOCKER-USER -j "$CHAIN" 2>/dev/null; then
      ip6tables -I DOCKER-USER 1 -j "$CHAIN" 2>/dev/null || true
    fi
    ip6tables -A "$CHAIN" -d fc00::/7 -j REJECT 2>/dev/null || true
    ip6tables -A "$CHAIN" -d fe80::/10 -j REJECT 2>/dev/null || true
    ip6tables -A "$CHAIN" -d ::1/128 -j REJECT 2>/dev/null || true
  fi
}

check_rules() {
  missing=0
  for spec in \
    "-s 172.30.10.0/24 -d 172.30.20.0/24 -j ACCEPT" \
    "-s 172.30.10.0/24 -m conntrack --ctstate NEW -j DROP" \
    "-s 172.30.40.0/24 -d 10.0.0.0/8 -j REJECT" \
    "-s 172.30.40.0/24 -d 169.254.0.0/16 -j REJECT"
  do
    # shellcheck disable=SC2086
    if ! iptables -C "$CHAIN" $spec 2>/dev/null; then
      echo "MISSING: iptables -A $CHAIN $spec"
      missing=1
    fi
  done
  if ! iptables -C DOCKER-USER -j "$CHAIN" 2>/dev/null; then
    echo "MISSING: DOCKER-USER -> $CHAIN jump"
    missing=1
  fi
  if [ "$missing" -eq 0 ]; then
    echo "OK: MirageGate host egress rules present."
    exit 0
  fi
  echo "FAIL: host egress rules incomplete; run with 'apply'." >&2
  exit 1
}

remove_rules() {
  while iptables -C DOCKER-USER -j "$CHAIN" 2>/dev/null; do
    iptables -D DOCKER-USER -j "$CHAIN"
  done
  iptables -F "$CHAIN" 2>/dev/null || true
  iptables -X "$CHAIN" 2>/dev/null || true
  if command -v ip6tables >/dev/null 2>&1; then
    while ip6tables -C DOCKER-USER -j "$CHAIN" 2>/dev/null; do
      ip6tables -D DOCKER-USER -j "$CHAIN"
    done
    ip6tables -F "$CHAIN" 2>/dev/null || true
    ip6tables -X "$CHAIN" 2>/dev/null || true
  fi
  echo "MirageGate host egress rules removed."
}

case "$ACTION" in
  apply)
    require_root
    ensure_chain
    hook_chain
    populate
    echo "Applied MirageGate DOCKER-USER egress rules."
    ;;
  check)
    require_root
    check_rules
    ;;
  remove)
    require_root
    remove_rules
    ;;
  *)
    echo "usage: $0 {apply|check|remove}" >&2
    exit 2
    ;;
esac
