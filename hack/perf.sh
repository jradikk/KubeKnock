#!/usr/bin/env bash
# Measure the performance targets on a fresh test cluster: perf.sh <profile>
# The result is written to .state/<profile>/performance.md.
source "$(dirname "$0")/lib.sh"
PROFILE=${1:-}; require_profile "$PROFILE"; assert_owned "$PROFILE"
[ "$PROFILE" != multi ] || die "not for multi"
TAGS=e2e,perf "$ROOT/hack/e2e.sh" "$PROFILE" -run '^TestPerformance$'
cat "$STATE/$PROFILE/performance.md"
