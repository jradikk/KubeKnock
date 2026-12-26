#!/usr/bin/env bash
# Install the OS packages the build and tests need, and add swap if there is none.
source "$(dirname "$0")/lib.sh"
# Unit tests use the PostgreSQL programs, but no service may run.
PKGS="make gcc libc6-dev clang llvm libbpf-dev conntrack iperf3 tcpdump protobuf-compiler libprotobuf-dev nodejs npm postgresql jq nftables shellcheck"
missing=""; for p in $PKGS; do dpkg -s "$p" >/dev/null 2>&1 || missing="$missing $p"; done
if [ -n "$missing" ]; then
  sudo mkdir -p /etc/postgresql-common
  [ -e /etc/postgresql-common/createcluster.conf ] || echo 'create_main_cluster = false' | sudo tee /etc/postgresql-common/createcluster.conf >/dev/null
  sudo apt-get update -qq
  # shellcheck disable=SC2086
  sudo DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get install -y -qq --no-install-recommends $missing
fi
if [ -z "$(swapon --show --noheadings)" ]; then
  free=$(df -BG --output=avail / | tail -1 | tr -dc 0-9); size=8; [ "$free" -ge 40 ] || size=4
  if [ ! -e /swapfile ]; then sudo fallocate -l ${size}G /swapfile; sudo chmod 600 /swapfile; sudo mkswap /swapfile >/dev/null; fi
  sudo swapon /swapfile; log "swap enabled"
fi
