#!/usr/bin/env bash
# Generate Go code from the protobuf definitions, and the eBPF object. The result is committed.
source "$(dirname "$0")/lib.sh"
cd "$ROOT" || exit 1
v="$(go list -m -f '{{.Version}}' google.golang.org/protobuf)"
[ "$(protoc-gen-go --version 2>/dev/null)" = "protoc-gen-go $v" ] || GOBIN="$TOOLS/bin" go install "google.golang.org/protobuf/cmd/protoc-gen-go@$v"
[ -x "$TOOLS/bin/protoc-gen-go-grpc" ] || GOBIN="$TOOLS/bin" go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.6.2
gw="$(go list -m -f '{{.Version}}' github.com/grpc-ecosystem/grpc-gateway/v2)"
for g in protoc-gen-grpc-gateway protoc-gen-openapiv3; do
  [ "$(cat "$TOOLS/bin/.$g" 2>/dev/null)" = "$gw" ] || { GOBIN="$TOOLS/bin" go install "github.com/grpc-ecosystem/grpc-gateway/v2/$g@$gw"; echo "$gw" >"$TOOLS/bin/.$g"; }
done
mapfile -t files < <(cd proto && find . -name '*.proto' -not -path './third_party/*' | sed 's|^\./||' | sort)
protoc -I proto -I proto/third_party --go_out=. --go_opt=module=kubeknock --go-grpc_out=. --go-grpc_opt=module=kubeknock \
  --grpc-gateway_out=. --grpc-gateway_opt=module=kubeknock "${files[@]}"
mkdir -p api
protoc -I proto -I proto/third_party --openapiv3_out=api api/v1/api.proto
jq '.info = {title: "KubeKnock API", version: "v1", description: "Everything the UI can do. Send an access token as \"Authorization: Bearer ...\"."}
  | .components.securitySchemes = {bearer: {type: "http", scheme: "bearer"}} | .security = [{bearer: []}]' api/api/v1/api.openapi.json >api/openapi.json
rm -r api/api
# The same object works on every architecture and kernel, because the loader adapts it.
clang -O2 -g -Wall -Werror -target bpf -mcpu=v3 -I"/usr/include/$(uname -m)-linux-gnu" -c internal/process/bpf/flow.c -o internal/process/flow.bpf.o
llvm-strip -g internal/process/flow.bpf.o
