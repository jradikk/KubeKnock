#!/usr/bin/env bash
# Pack the chart with everything in it: package-chart.sh <version> <directory>
# The version is also the tag of the images that it uses.
source "$(dirname "$0")/lib.sh"
VERSION=${1:-}; OUT=${2:-}
[ -n "$VERSION" ] && [ -d "$OUT" ] || die "usage: package-chart.sh <version> <directory>"
d="$(mktemp -d)"; trap 'rm -r "${d:?}"' EXIT
cp -r "$ROOT/charts/kubeknock" "$d/"
find "$d" -name Chart.yaml -exec sed -i -E "s/^( *)version: .*/\1version: $VERSION/; s/^appVersion: .*/appVersion: \"$VERSION\"/" {} +
helm package "$d/kubeknock" --destination "$OUT" >/dev/null
for i in agent server controller; do
  helm template kubeknock "$OUT/kubeknock-$VERSION.tgz" -n kubeknock | has "image: ghcr.io/jradikk/kubeknock-$i:$VERSION" || die "the chart does not use version $VERSION of the image $i"
done
