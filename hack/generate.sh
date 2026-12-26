#!/usr/bin/env bash
# Generate Go code from the protobuf definitions. The result is committed.
source "$(dirname "$0")/lib.sh"
cd "$ROOT" || exit 1
v="$(go list -m -f '{{.Version}}' google.golang.org/protobuf)"
[ "$(protoc-gen-go --version 2>/dev/null)" = "protoc-gen-go $v" ] || GOBIN="$TOOLS/bin" go install "google.golang.org/protobuf/cmd/protoc-gen-go@$v"
mapfile -t files < <(cd proto && find . -name '*.proto' | sed 's|^\./||' | sort)
protoc -I proto --go_out=. --go_opt=module=kubeknock "${files[@]}"
