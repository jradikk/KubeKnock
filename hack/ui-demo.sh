#!/usr/bin/env bash
# Serve the UI with sample data, without a cluster. "test" runs the browser tests
# against it; without an argument it stays until you press Ctrl-C.
source "$(dirname "$0")/lib.sh"
cd "$ROOT" || exit 1
dir="$(mktemp -d)"; pid=
trap 'touch "$dir/stop"; [ -z "$pid" ] || wait "$pid"; rm -r "$dir"' EXIT
make -s ui
go test -tags demo -c -o "$dir/demo" ./internal/server
export DEMO_ADDR=127.0.0.1:8099 DEMO_STOP="$dir/stop"
(cd internal/server && exec "$dir/demo" -test.run '^TestDemo$' -test.timeout 0) >"$dir/log" 2>&1 &
pid=$!
until grep -q '^ready' "$dir/log"; do kill -0 $pid 2>/dev/null || { cat "$dir/log"; exit 1; }; sleep 0.2; done
export UI_URL=http://localhost:8099 UI_TOKEN=demodemodemodemodemodemodemodemo PLAYWRIGHT_BROWSERS_PATH="$TOOLS/browsers"
if [ "${1:-}" = test ]; then
  cd ui && npx playwright install --only-shell chromium >/dev/null && npx playwright test demo
else
  echo "Open $UI_URL and log in with $UI_TOKEN"; wait "$pid"
fi
