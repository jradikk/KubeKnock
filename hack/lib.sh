# Shared helpers. Source this file; do not run it.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=hack/versions.env
source "$ROOT/hack/versions.env"
STATE="$ROOT/.state"
TOOLS="$ROOT/.tools"
export PATH="$TOOLS/bin:$TOOLS/go/bin:$PATH"
# Never pick up a kubeconfig or context that belongs to someone else.
unset KUBECONFIG
export HELM_CACHE_HOME="$STATE/helm/cache" HELM_CONFIG_HOME="$STATE/helm/config" HELM_DATA_HOME="$STATE/helm/data"

# Root-owned record of the cluster these scripts created on this machine.
OWNER_FILE=/var/lib/kubeknock-test/owner.env
PROFILES="flannel ambient cilium multinode multi airgap"

# A machine of GitHub exists for one job only. It has Docker already, and its gateway
# does not answer to ping. GitHub sets this variable; on any other machine it is empty.
on_github() { [ "${GITHUB_ACTIONS:-}" = true ] && [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ]; }

log()  { printf '%s [%s] %s\n' "$(date +%H:%M:%S)" "$(basename "$0" .sh)" "$*" >&2; }
# show prints its input as an error. On GitHub it also becomes a note on the page of the
# run, which can be read without a login and without searching the log.
show() {
  local t; t="$(cat)"; printf '%s\n' "$t" >&2; on_github || return 0
  [ ${#t} -le 3000 ] || t="${t: -3000}"
  t="${t//'%'/%25}"; t="${t//$'\r'/}"; printf '::error title=%s::%s\n' "$(basename "$0")" "${t//$'\n'/%0A}" >&2
}
die()  { log "ERROR: $*"; ! on_github || show <<<"$*" 2>&1 | grep '^::' >&2; exit 1; }
if on_github; then set -E; trap 'show <<<"$0, line $LINENO: exit code $?: $BASH_COMMAND"' ERR; fi

# has is "grep -q" for the end of a pipe. grep -q ends at the first match, and if the
# program before it still writes then, pipefail turns the match into a failure.
has() { local all; all="$(cat)"; grep -q "$@" <<<"$all"; }

require_profile() {
  case " $PROFILES " in *" ${1:-} "*) ;; *) die "PROFILE must be one of: $PROFILES" ;; esac
}
kubeconfig_for() { echo "$STATE/$1/kubeconfig"; }

# Refuse to continue unless the live cluster carries the ID we wrote at creation.
assert_owned() {
  local profile=$1 kc id live
  kc="$(kubeconfig_for "$profile")"
  [ -s "$kc" ] || die "no kubeconfig for profile $profile; run make cluster-up"
  id="$(sudo sed -n 's/^ID=//p' "$OWNER_FILE" 2>/dev/null || true)"
  [ -n "$id" ] || die "no owner record at $OWNER_FILE: refusing to touch a cluster these scripts did not create"
  live="$(kubectl --kubeconfig "$kc" -n kube-system get configmap kubeknock-test-owner -o jsonpath='{.data.id}' 2>/dev/null || true)"
  [ "$live" = "$id" ] || die "cluster owner ID does not match $OWNER_FILE: refusing to touch it"
}
