#!/usr/bin/env bash
# Build the version from which the end-to-end tests upgrade, as images with the tag
# "previous". images.sh runs this, because it needs Docker. arm64 only.
source "$(dirname "$0")/lib.sh"
D="$STATE/previous"; id="$(git -C "$ROOT" rev-parse "$PREVIOUS^{commit}")" || die "the tag $PREVIOUS is missing; run git fetch --tags"
arch="$(go env GOARCH)"
[ "$(cat "$D/id" 2>/dev/null)" = "$id" ] && exit 0
rm -rf "$D"; mkdir -p "$D/src"
git -C "$ROOT" archive "$id" | tar -x -C "$D/src"
cd "$D/src" || exit 1
export CGO_ENABLED=0 GOFLAGS=-p=2
mkdir -p "bin/linux-$arch"
for c in agent:cmd/agent sidecar:cmd/sidecar cni:cmd/cni server:cmd/server controller:cmd/controller; do
  nice -n 10 go build -trimpath -ldflags "-s -w -X kubeknock/internal/product.Version=previous" -o "bin/linux-$arch/${c%%:*}" "./${c#*:}"
done
for i in agent server controller; do
  sudo docker buildx build -q --platform "linux/$arch" --provenance=false --target "$i" -t "kubeknock-$i:previous" --output "type=docker,dest=$D/$i.tar" . >/dev/null 2>"$STATE/image.log" || { show <"$STATE/image.log"; die "cannot build the older image $i"; }
  sudo chown "$(id -u):$(id -g)" "$D/$i.tar"
done
rm -rf bin; echo "$id" >"$D/id"
log "images of $PREVIOUS are in $D"
