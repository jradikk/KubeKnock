#!/usr/bin/env bash
# Build the binaries and images. arm64 is what the tests use; amd64 is only built.
source "$(dirname "$0")/lib.sh"
cd "$ROOT" || exit 1
# Stop Docker again if it was not running, so that it never outlives the start of a
# cluster: stopping it restores the forwarding settings from before.
sudo systemctl is-active -q docker || trap '"$ROOT/hack/docker.sh" down' EXIT
"$ROOT/hack/docker.sh" up
export CGO_ENABLED=0 GOFLAGS=-p=2
make ui
mkdir -p "$STATE/images"
for arch in arm64 amd64; do
  mkdir -p "bin/linux-$arch"
  for c in agent:cmd/agent sidecar:cmd/sidecar cni:cmd/cni server:cmd/server controller:cmd/controller tool:test/tool; do
    GOARCH=$arch nice -n 10 go build -trimpath -ldflags "-s -w -X kubeknock/internal/product.Version=${VERSION:-dev}" -o "bin/linux-$arch/${c%%:*}" "./${c#*:}"
  done
  # Unit tests that need root run in a pod; see inPrivilegedPod in test/e2e.
  for t in process datapath; do GOARCH=$arch nice -n 10 go test -c -trimpath -o "bin/linux-$arch/$t.test" "./internal/$t"; done
  for i in agent server controller tool; do
    out="$STATE/images/$i.tar"; [ $arch = arm64 ] || out="$STATE/images/$i-$arch.tar"
    sudo docker buildx build -q --platform "linux/$arch" --provenance=false --target "$i" -t "kubeknock-$i:dev" --output "type=docker,dest=$out" .
    sudo chown "$(id -u):$(id -g)" "$out"
  done
done
"$ROOT/hack/previous.sh"
# external.sh runs the test server directly on this machine.
cp "bin/linux-$(go env GOARCH)/tool" bin/tool
go build -trimpath -ldflags "-s -w -X kubeknock/internal/product.Version=${VERSION:-dev}" -o bin/kubeknock ./cmd/cli
log "images are in $STATE/images"
