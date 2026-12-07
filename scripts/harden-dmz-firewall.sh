#!/bin/sh
# Host-level egress lock for a Linux DMZ running Docker.
#
# Installs a dedicated MIRAGEGATE chain hooked from DOCKER-USER. Apply this
# AFTER the Compose stack is up (Docker recreates DOCKER-USER rules on restart,
# so re-apply after any Docker daemon restart; see deploy/miragegate-firewall.service
# for a persistence example).
#
#   ./scripts/harden-dmz-firewall.sh apply
#   ./scripts/harden-dmz-firewall.sh check
#   ./scripts/harden-dmz-firewall.sh remove
#
# Optional: MIRAGE_SIEM_ALLOW_CIDRS="10.20.0.5/32,192.168.50.0/24" permits the
# SIEM egress segment to reach specific internal SIEM/log collectors before
# the RFC1918 rejects (most on-prem SIEMs need this).
set -eu

ACTION="${1:-apply}"
CHAIN="MIRAGEGATE"
PROJECT="${COMPOSE_PROJECT_NAME:-miragegate}"

# Edge is multi-homed: ingress_net 172.30.10.0/24 AND edge_net 172.30.20.0/24.
# Rules must cover BOTH source ranges, or a compromised edge can bypass the
# lock by binding its internal-interface address.
EDGE_SUBNETS="172.30.10.0/24 172.30.20.0/24"
SIEM_SUBNET="172.30.40.0/24"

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
  # Edge -> valkey (both endpoints live on edge_net; the real flow sources
  # from 172.30.20.x, not the ingress address).
  iptables -A "$CHAIN" -s 172.30.20.0/24 -d 172.30.20.0/24 -j ACCEPT
  for subnet in $EDGE_SUBNETS; do
    iptables -A "$CHAIN" -s "$subnet" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  done
  # No DNS allowance: the embedded Docker DNS (127.0.0.11) is container-local
  # and never traverses DOCKER-USER; upstream resolution is done by dockerd in
  # the host namespace. A blanket :53 ACCEPT would be an exfiltration channel.
  for subnet in $EDGE_SUBNETS; do
    iptables -A "$CHAIN" -s "$subnet" -m conntrack --ctstate NEW -j DROP
  done

  # SIEM egress: same-segment traffic, explicit internal exceptions, then
  # public destinations only. RFC1918, loopback, CGNAT, link-local (cloud
  # metadata) and multicast are rejected.
  iptables -A "$CHAIN" -s "$SIEM_SUBNET" -d "$SIEM_SUBNET" -j ACCEPT
  if [ -n "${MIRAGE_SIEM_ALLOW_CIDRS:-}" ]; then
    OLD_IFS="$IFS"
    IFS=','
    for cidr in $MIRAGE_SIEM_ALLOW_CIDRS; do
      IFS="$OLD_IFS"
      cidr=$(printf '%s' "$cidr" | tr -d '[:space:]')
      if [ -n "$cidr" ]; then
        iptables -A "$CHAIN" -s "$SIEM_SUBNET" -d "$cidr" -j ACCEPT
      fi
    done
    IFS="$OLD_IFS"
  fi
  iptables -A "$CHAIN" -s "$SIEM_SUBNET" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  for blocked in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 \
                 127.0.0.0/8 100.64.0.0/10 224.0.0.0/4; do
    iptables -A "$CHAIN" -s "$SIEM_SUBNET" -d "$blocked" -j REJECT
  done

  # IPv6: only install rules when the MirageGate networks actually have IPv6
  # subnets, and scope them to those sources (host-wide rejects would break
  # unrelated IPv6 workloads).
  if command -v ip6tables >/dev/null 2>&1 && command -v docker >/dev/null 2>&1; then
    v6_sources=""
    for net in "${PROJECT}_ingress_net" "${PROJECT}_edge_net" "${PROJECT}_ioc_net" "${PROJECT}_siem_egress"; do
      subnets=$(docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' "$net" 2>/dev/null || true)
      for s in $subnets; do
        case "$s" in *:*) v6_sources="$v6_sources $s" ;; esac
      done
    done
    if [ -n "$v6_sources" ]; then
      ip6tables -N "$CHAIN" 2>/dev/null || true
      ip6tables -F "$CHAIN" 2>/dev/null || true
      if ! ip6tables -C DOCKER-USER -j "$CHAIN" 2>/dev/null; then
        ip6tables -I DOCKER-USER 1 -j "$CHAIN" 2>/dev/null || true
      fi
      for s in $v6_sources; do
        ip6tables -A "$CHAIN" -s "$s" -d fc00::/7 -j REJECT 2>/dev/null || true
        ip6tables -A "$CHAIN" -s "$s" -d fe80::/10 -j REJECT 2>/dev/null || true
        ip6tables -A "$CHAIN" -s "$s" -d ::1/128 -j REJECT 2>/dev/null || true
      done
    fi
  fi
}

check_rules() {
  missing=0
  for spec in \
    "-s 172.30.20.0/24 -d 172.30.20.0/24 -j ACCEPT" \
    "-s 172.30.10.0/24 -m conntrack --ctstate NEW -j DROP" \
    "-s 172.30.20.0/24 -m conntrack --ctstate NEW -j DROP" \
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