# KubeKnock build and test entry points. Run `make help` for a list.
PROFILE ?= flannel
SHELL := /bin/bash
export PATH := $(CURDIR)/.tools/bin:$(CURDIR)/.tools/go/bin:$(PATH)

.PHONY: help setup-host tools check-host cluster-up cluster-down spike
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
spike: tools ## Build the M0 spike
	CGO_ENABLED=0 go build -o bin/m0 ./spike/m0
