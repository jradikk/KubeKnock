#!/usr/bin/env bash
# Build the programs for the images into bin/linux-<arch>. VERSION is built into them.
# The interface must exist already: make ui.
source "$(dirname "$0")/lib.sh"
cd "$ROOT" || exit 1
[ -s internal/ui/dist/index.html ] || die "the interface is not built; run make ui"
export CGO_ENABLED=0 GOFLAGS=-p=2
for arch in arm64 amd64; do
  mkdir -p "bin/linux-$arch"
  for c in agent:cmd/agent sidecar:cmd/sidecar cni:cmd/cni server:cmd/server controller:cmd/controller tool:test/tool; do
    GOARCH=$arch nice -n 10 go build -trimpath -ldflags "-s -w -X kubeknock/internal/product.Version=${VERSION:-dev}" -o "bin/linux-$arch/${c%%:*}" "./${c#*:}"
  done
  # Unit tests that need root run in a pod; see inPrivilegedPod in test/e2e.
  for t in process datapath; do GOARCH=$arch nice -n 10 go test -c -trimpath -o "bin/linux-$arch/$t.test" "./internal/$t"; done
done
log "programs of version ${VERSION:-dev} are in bin"
