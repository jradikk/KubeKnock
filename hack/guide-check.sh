#!/usr/bin/env bash
# Follows docs/install.md: runs every command of the guide, in order, in one shell.
# Usage: guide-check.sh <profile>, on a fresh cluster of that profile.
source "$(dirname "$0")/lib.sh"
PROFILE=${1:-}; require_profile "$PROFILE"; assert_owned "$PROFILE"
KUBECONFIG="$(kubeconfig_for "$PROFILE")"; export KUBECONFIG
cd "$ROOT" || exit 1
for i in agent server controller; do sudo k3s ctr -n k8s.io images import "$STATE/images/$i.tar" >/dev/null; done
export REGISTRY=docker.io/library # where the import has put them
{ echo 'set -euo pipefail'; awk '/^```sh$/{on=1; next} /^```$/{on=0} on' docs/install.md; } >"$STATE/guide.sh"
out="$STATE/guide.log"
bash -x "$STATE/guide.sh" >"$out" 2>&1 || { tail -n 30 "$out" >&2; die "the guide does not work"; }
grep -q '^the connection went through' "$out" || { tail -n 60 "$out" >&2; die "the connection of step 7 was not released"; }
awk '/^IDENTITY/ {getline; if ($0 !~ /^\+/ && NF > 3) ok=1} END {exit !ok}' "$out" || die "the list of agents of step 6 is empty"
left="$("$ROOT/hack/node.sh" leftovers)"
[ -z "$left" ] || { echo "$left" >&2; die "the uninstall left something behind"; }
log "every command of docs/install.md works"
