# KubeKnock build and test entry points. Run `make help` for a list.
PROFILE ?= flannel
SHELL := /bin/bash
export PATH := $(CURDIR)/.tools/bin:$(CURDIR)/.tools/go/bin:$(PATH)

VERSION ?= dev

.PHONY: help verify setup-host tools check-host cluster-up cluster-down test lint generate ui images deploy e2e perf
help: ## List the targets
	@grep -hE '^[a-z0-9-]+:.*##' $(MAKEFILE_LIST) | sed 's/:.*##/\t/' | expand -t 18
setup-host: ## Install OS packages and add swap
	@hack/setup-host.sh
tools: ## Download the pinned tools into .tools
	@hack/tools.sh
check-host: ## Check that this machine can run the tests
	@hack/check-host.sh
cluster-up: tools ## Create the test cluster for PROFILE
	@hack/cluster.sh up $(PROFILE)
cluster-down: ## Remove the test cluster for PROFILE
	@hack/cluster.sh down $(PROFILE)
test: tools ## Run the unit tests
	go vet ./cmd/... ./internal/... ./examples/...
	go test ./cmd/... ./internal/... ./examples/...
lint: tools ## Check scripts, chart and test code
	shellcheck -S warning -e SC1091,SC2024,SC2148,SC2164 hack/*.sh
	helm lint charts/kubeknock
	helm lint charts/kubeknock --set server.ingress.enabled=true,server.ingress.host=lint.example,server.mcp.enabled=true,server.oidc.issuer=https://idp.example,server.oidc.clientID=x,agent.agentMode.default=sidecar
	helm lint charts/kubeknock --set server.enabled=false,global.clusterName=other,agent.server.address=s:8443,agent.server.existingCAConfigMap=,agent.server.caCert=x
	helm lint charts/kubeknock/charts/agent --set cluster.name=lint
	helm lint charts/kubeknock/charts/server --set database.existingSecret=lint
	@d=$$(mktemp -d) && hack/package-chart.sh 0.0.0-lint "$$d" && rm -r "$$d"
	go vet -tags e2e,perf ./test/e2e
generate: tools ## Regenerate the code from proto/
	@hack/generate.sh
ui: ## Build the web interface, which the server embeds
	@cd ui && npm ci --ignore-scripts --no-audit --no-fund && npm run build
images: tools ## Build the images for arm64 and amd64 into .state/images
	@VERSION=$(VERSION) hack/images.sh
deploy: images ## Build the images and install the product into the cluster for PROFILE
	@hack/deploy.sh $(PROFILE)
e2e: ## Run the end-to-end tests against the installed product
	@hack/e2e.sh $(PROFILE)
perf: ## Measure the performance targets on a fresh cluster
	@hack/perf.sh $(PROFILE)
verify: tools ## Run everything for every profile from nothing, then clean up
	@hack/verify.sh $(or $(ROUNDS),1) $(PROFILES)
