#!/bin/sh
# spicealert observe: let the log stack's network through Docker's firewall.
# Docker drops forwarded packets by default, and an accept in Podman's own nftables
# table can't undo that. DOCKER-USER is the chain Docker leaves to others; our rules
# there carry a comment, so we only ever remove our own.
# Usage: docker-forward.sh add|remove (spicealert-observe-docker.service)
set -eu
tag=spicealert-observe

remove() {
  iptables -w -S DOCKER-USER 2>/dev/null | grep -- "--comment $tag " | while read -r _ rule; do
    # shellcheck disable=SC2086 # the rule is a list of arguments
    iptables -w -D $rule
  done
}

case "${1:-}" in
  add)
    bridge=$(podman network inspect spicealert --format '{{.NetworkInterface}}')
    [ -n "$bridge" ]
    remove
    iptables -w -I DOCKER-USER -i "$bridge" -m comment --comment "$tag" -j ACCEPT
    # DNAT: connections to published ports (observe.grafana_host)
    iptables -w -I DOCKER-USER -o "$bridge" -m conntrack --ctstate RELATED,ESTABLISHED,DNAT \
      -m comment --comment "$tag" -j ACCEPT
    ;;
  remove) remove ;;
  *) exit 2 ;;
esac
