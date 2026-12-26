#!/usr/bin/env bash
# Docker runs only while images are built or a k3d profile is up: docker.sh up|down
source "$(dirname "$0")/lib.sh"
SYSCTL=/var/lib/kubeknock-test/docker-sysctl
case ${1:-} in
up)
  sudo systemctl is-active -q docker && exit 0
  sudo mkdir -p "$(dirname $SYSCTL)"
  sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding | tr -d ' ' | sudo tee $SYSCTL >/dev/null
  "$ROOT/hack/netguard.sh" start
  sudo systemctl start docker
  "$ROOT/hack/netguard.sh" cancel;;
down)
  sudo systemctl is-active -q docker || exit 0
  ! sudo systemctl is-active -q k3s || [ "$(sysctl -n net.ipv4.ip_forward)" = "$(sed -n 's/^net.ipv4.ip_forward=//p' $SYSCTL)" ] || die "k3s was started after Docker: stop k3s first"
  [ -z "$(sudo docker ps -q)" ] || die "containers are still running"
  "$ROOT/hack/netguard.sh" start
  sudo systemctl stop docker.socket docker.service containerd.service
  sudo ip link del docker0 2>/dev/null || true
  sudo rmdir /etc/cni/net.d /etc/cni 2>/dev/null || true # made by its containerd; only if empty
  # Docker leaves its chains behind, and rules that name its bridges.
  NFT_MATCH='DOCKER|docker0|"br-[0-9a-f]{12}"' "$ROOT/hack/nft-cleanup.sh"
  sudo sysctl -q -p $SYSCTL
  "$ROOT/hack/netguard.sh" cancel;;
*) die "usage: docker.sh up|down";;
esac
