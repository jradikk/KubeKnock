#!/usr/bin/env bash
# Install the OS packages the build and tests need, and add swap if there is none.
source "$(dirname "$0")/lib.sh"
# Unit tests use the PostgreSQL programs, but no service may run.
PKGS="make gcc libc6-dev clang llvm libbpf-dev conntrack iperf3 tcpdump protobuf-compiler libprotobuf-dev nodejs npm postgresql jq nftables shellcheck"
# What the browser of the UI tests needs.
PKGS="$PKGS libatk1.0-0t64 libatk-bridge2.0-0t64 libatspi2.0-0t64 libxcomposite1 libxdamage1 libxfixes3 libxrandr2 libgbm1 libasound2t64 libxkbcommon0 libnss3 libnspr4 libcups2t64 libcairo2 libpango-1.0-0 fonts-liberation"
if on_github; then
  "$ROOT/hack/ci-prepare.sh"
  PKGS="${PKGS/nodejs npm /}" # they are there, in a newer version
fi
missing=""; for p in $PKGS; do dpkg -s "$p" >/dev/null 2>&1 || missing="$missing $p"; done
if [ -n "$missing" ]; then
  sudo mkdir -p /etc/postgresql-common
  [ -e /etc/postgresql-common/createcluster.conf ] || echo 'create_main_cluster = false' | sudo tee /etc/postgresql-common/createcluster.conf >/dev/null
  sudo apt-get update -qq
  # shellcheck disable=SC2086
  sudo DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get install -y -qq --no-install-recommends $missing
fi
# Docker builds the images and runs the k3d nodes. hack/docker.sh starts it on demand.
# It must not set the policy of the FORWARD chain to drop, which would cut other
# networks of this machine. Masked units keep the package from starting it now.
if on_github; then "$ROOT/hack/docker.sh" down
elif ! dpkg -s docker.io docker-buildx >/dev/null 2>&1; then
  [ -e /etc/docker/daemon.json ] && die "/etc/docker/daemon.json exists, but docker.io is not installed: check it first"
  sudo mkdir -p /etc/docker
  echo '{"ip-forward-no-drop": true, "log-opts": {"max-size": "5m"}}' | sudo tee /etc/docker/daemon.json >/dev/null
  units="docker.service docker.socket containerd.service"
  # shellcheck disable=SC2086
  sudo systemctl mask -q $units
  sudo DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get install -y -qq --no-install-recommends docker.io docker-buildx
  # shellcheck disable=SC2086
  { sudo systemctl unmask -q $units; sudo systemctl disable -q $units; }
fi
if [ -z "$(swapon --show --noheadings)" ]; then
  free=$(df -BG --output=avail / | tail -1 | tr -dc 0-9); size=8; [ "$free" -ge 40 ] || size=4
  if [ ! -e /swapfile ]; then sudo fallocate -l ${size}G /swapfile; sudo chmod 600 /swapfile; sudo mkswap /swapfile >/dev/null; fi
  sudo swapon /swapfile; log "swap enabled"
fi
