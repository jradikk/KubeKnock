#!/usr/bin/env bash
# Remove the product and its data from the test cluster and install it again with rules
# from a file, to repeat tests while developing: reset.sh <profile>. The real runs in
# verify.sh always use a new cluster instead.
source "$(dirname "$0")/lib.sh"
PROFILE=${1:-}; require_profile "$PROFILE"; assert_owned "$PROFILE"
[ "$PROFILE" != multi ] || die "not for multi: create new clusters"
KC="$(kubeconfig_for "$PROFILE")"
for r in kubeknock-agent kubeknock-server; do
  if helm --kubeconfig "$KC" -n kubeknock status $r >/dev/null 2>&1; then helm --kubeconfig "$KC" -n kubeknock uninstall $r --wait --timeout 3m >/dev/null; fi
done
kubectl --kubeconfig "$KC" delete namespace kubeknock kubeknock-db kubeknock-idp --ignore-not-found --timeout=3m >/dev/null
"$ROOT/hack/deploy.sh" "$PROFILE" files
