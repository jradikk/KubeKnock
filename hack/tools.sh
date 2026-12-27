#!/usr/bin/env bash
# Download the pinned tools into .tools. Every file is checked against hack/versions.env.
source "$(dirname "$0")/lib.sh"
mkdir -p "$TOOLS/bin" "$TOOLS/cache"
fetch() { # url sha256 destination
  if [ -s "$3" ] && echo "$2  $3" | sha256sum -c --status; then return; fi
  log "download $1"
  curl -fsSL --retry 10 --retry-all-errors --retry-delay 6 "$1" -o "$3.part"
  echo "$2  $3.part" | sha256sum -c --status || die "checksum mismatch for $1"
  mv "$3.part" "$3"
}
C="$TOOLS/cache"
if [ "$("$TOOLS/go/bin/go" env GOVERSION 2>/dev/null)" != "go$GO_VERSION" ]; then
  fetch "https://go.dev/dl/go$GO_VERSION.linux-arm64.tar.gz" "$GO_SHA256" "$C/go.tgz"
  rm -rf "$TOOLS/go"; tar -C "$TOOLS" -xzf "$C/go.tgz"
fi
K3S_URL="${K3S_VERSION/+/%2B}"
fetch "https://github.com/k3s-io/k3s/releases/download/$K3S_URL/k3s-arm64" "$K3S_SHA256" "$C/k3s"
fetch "https://raw.githubusercontent.com/k3s-io/k3s/$K3S_URL/install.sh" "$K3S_INSTALL_SHA256" "$C/k3s-install.sh"
fetch "https://get.helm.sh/helm-$HELM_VERSION-linux-arm64.tar.gz" "$HELM_SHA256" "$C/helm.tgz"
fetch "https://github.com/istio/istio/releases/download/$ISTIO_VERSION/istioctl-$ISTIO_VERSION-linux-arm64.tar.gz" "$ISTIOCTL_SHA256" "$C/istioctl.tgz"
fetch "https://helm.cilium.io/cilium-$CILIUM_VERSION.tgz" "$CILIUM_CHART_SHA256" "$C/cilium-chart.tgz"
fetch "https://github.com/k3d-io/k3d/releases/download/$K3D_VERSION/k3d-linux-arm64" "$K3D_SHA256" "$C/k3d"
tar -xzf "$C/helm.tgz" -C "$TOOLS/bin" --strip-components=1 linux-arm64/helm
tar -xzf "$C/istioctl.tgz" -C "$TOOLS/bin" istioctl
install -m755 "$C/k3d" "$TOOLS/bin/k3d"
# The k3s binary acts as kubectl when it is called by that name.
install -m755 "$C/k3s" "$TOOLS/bin/k3s"; ln -sf k3s "$TOOLS/bin/kubectl"
# A registry for the profile airgap, and the tool that fills it.
[ "$(cat "$TOOLS/bin/.crane" 2>/dev/null)" = "$CRANE_VERSION" ] || { GOBIN="$TOOLS/bin" go install "github.com/google/go-containerregistry/cmd/crane@$CRANE_VERSION"; echo "$CRANE_VERSION" >"$TOOLS/bin/.crane"; }
# k3d starts a helper container. Its image is only on ghcr.io, whose downloads come from
# a host that at times refuses connections; so it is built from the same release instead.
[ "$(cat "$TOOLS/bin/.k3d-tools" 2>/dev/null)" = "$K3D_COMMIT" ] || { d="$(mktemp -d)"; CGO_ENABLED=0 GOBIN="$d" go install -trimpath "github.com/k3d-io/k3d/tools@$K3D_COMMIT"; mv "$d/tools" "$TOOLS/bin/k3d-tools"; rmdir "$d"; echo "$K3D_COMMIT" >"$TOOLS/bin/.k3d-tools"; }
log "tools ready"
