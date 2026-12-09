# Image URL to use all building/pushing image targets
IMG ?= ghcr.io/dana-team/ownersref-name-validator:latest
CHART ?= charts/ownersref-name-validator
NAMESPACE ?= ownersref-name-validator-system
# true: install the webhook; false: install the ValidatingAdmissionPolicies (1.30+).
WEBHOOK ?= true
# cert-manager: 1.18 is the last release supporting Kubernetes 1.29, 1.16 the
# last supporting 1.27 / 1.28.
CERT_MANAGER_VERSION ?= v1.18.6

# CONTAINER_TOOL defines the container tool to be used for building images.
CONTAINER_TOOL ?= docker

# Setting SHELL to bash allows bash commands to be executed by recipes.
# Options are set to exit when a recipe line exits non-zero or a piped command fails.
SHELL = /usr/bin/env bash -o pipefail
.SHELLFLAGS = -ec

.PHONY: all
all: build

##@ General

.PHONY: help
help: ## Display this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

##@ Development

.PHONY: fmt
fmt: ## Run go fmt against code.
	go fmt ./...

.PHONY: vet
vet: ## Run go vet against code.
	go vet ./...

.PHONY: test
test: fmt vet helm-lint verify-chart ## Run unit tests, chart lint and chart render checks.
	go test -race ./... -coverprofile cover.out

.PHONY: bench
bench: ## Run admission handler benchmarks.
	go test -run xxx -bench . -benchmem ./internal/webhook/

.PHONY: verify-chart
verify-chart: ## Render the chart across modes/versions/toggles and assert on the output.
	./hack/verify-chart.sh

.PHONY: test-e2e
test-e2e: ## Run the e2e suite against the chart installed in the current cluster (make prereq deploy).
	@test -n "${KUBECONFIG}" -o -r ${HOME}/.kube/config || (echo "Failed to find kubeconfig in ~/.kube/config or no KUBECONFIG set"; exit 1)
	./hack/e2e.sh

.PHONY: test-e2e-kind
test-e2e-kind: ## Build, load into the local kind cluster, install in webhook mode and run the e2e suite.
	./hack/kind-deploy.sh
	./hack/e2e.sh

.PHONY: lint
lint: golangci-lint ## Run golangci-lint linter
	$(GOLANGCI_LINT) run

.PHONY: lint-fix
lint-fix: golangci-lint ## Run golangci-lint linter and perform fixes
	$(GOLANGCI_LINT) run --fix

.PHONY: helm-lint
helm-lint: ## Lint the chart in both modes.
	helm lint $(CHART) --kube-version 1.31.0
	helm lint $(CHART) --kube-version 1.29.0 --set webhook.enabled=true
	helm lint $(CHART) --kube-version 1.27.0 --set webhook.enabled=true

##@ Build

.PHONY: build
build: fmt vet ## Build webhook binary.
	go build -o bin/webhook ./cmd/webhook

.PHONY: docker-build
docker-build: ## Build docker image with the webhook.
	$(CONTAINER_TOOL) build -t ${IMG} .

.PHONY: docker-push
docker-push: ## Push docker image with the webhook.
	$(CONTAINER_TOOL) push ${IMG}

PLATFORMS ?= linux/arm64,linux/amd64
.PHONY: docker-buildx
docker-buildx: ## Build and push docker image for the webhook for cross-platform support
	- $(CONTAINER_TOOL) buildx create --name ownersref-name-validator-builder
	$(CONTAINER_TOOL) buildx use ownersref-name-validator-builder
	- $(CONTAINER_TOOL) buildx build --push --platform=$(PLATFORMS) --tag ${IMG} .
	- $(CONTAINER_TOOL) buildx rm ownersref-name-validator-builder

# install.yaml renders the chart in webhook mode for Kubernetes 1.28/1.29
# (matchConditions on). For <= 1.27 or for the VAP mode, install the chart.
.PHONY: build-installer
build-installer: ## Generate a consolidated YAML (webhook mode) to dist/install.yaml.
	mkdir -p dist
	helm template ownersref-name-validator $(CHART) --namespace $(NAMESPACE) --kube-version 1.28.0 \
		--set webhook.enabled=true \
		--set webhook.image.repository=$(shell echo ${IMG} | cut -d: -f1) \
		--set webhook.image.tag=$(shell echo ${IMG} | cut -d: -f2) > dist/install.yaml

##@ Deployment

.PHONY: prereq
prereq: ## Install prerequisites (cert-manager, webhook mode only).
ifeq ($(WEBHOOK),true)
	kubectl apply -f https://github.com/cert-manager/cert-manager/releases/download/$(CERT_MANAGER_VERSION)/cert-manager.yaml
	kubectl -n cert-manager rollout status deploy --timeout=300s
endif

.PHONY: deploy
deploy: ## Install the chart with IMG into the current cluster (WEBHOOK=false for VAP mode).
	helm upgrade --install ownersref-name-validator $(CHART) -n $(NAMESPACE) --create-namespace \
		--set webhook.enabled=$(WEBHOOK) \
		--set webhook.image.repository=$(shell echo ${IMG} | cut -d: -f1) \
		--set webhook.image.tag=$(shell echo ${IMG} | cut -d: -f2) --wait --timeout 5m

.PHONY: undeploy
undeploy: ## Uninstall the chart.
	helm uninstall ownersref-name-validator -n $(NAMESPACE)

.PHONY: doc-chart
doc-chart: helm-docs ## Generate the chart README.
	$(HELM_DOCS) charts/

##@ Dependencies

## Location to install dependencies to
LOCALBIN ?= $(shell pwd)/bin
$(LOCALBIN):
	mkdir -p $(LOCALBIN)

## Tool Binaries
GOLANGCI_LINT = $(LOCALBIN)/golangci-lint-$(GOLANGCI_LINT_VERSION)
HELM_DOCS ?= $(LOCALBIN)/helm-docs-$(HELM_DOCS_VERSION)

## Tool Versions
GOLANGCI_LINT_VERSION ?= v2.15.0
HELM_DOCS_VERSION ?= v1.14.2

.PHONY: golangci-lint
golangci-lint: $(GOLANGCI_LINT) ## Download golangci-lint locally if necessary.
$(GOLANGCI_LINT): $(LOCALBIN)
	$(call go-install-tool,$(GOLANGCI_LINT),github.com/golangci/golangci-lint/v2/cmd/golangci-lint,${GOLANGCI_LINT_VERSION})

.PHONY: helm-docs
helm-docs: $(HELM_DOCS) ## Download helm-docs locally if necessary.
$(HELM_DOCS): $(LOCALBIN)
	$(call go-install-tool,$(HELM_DOCS),github.com/norwoodj/helm-docs/cmd/helm-docs,$(HELM_DOCS_VERSION))

# go-install-tool will 'go install' any package with custom target and name of binary, if it doesn't exist
# $1 - target path with name of binary (ideally with version)
# $2 - package url which can be installed
# $3 - specific version of package
define go-install-tool
@[ -f $(1) ] || { \
set -e; \
package=$(2)@$(3) ;\
echo "Downloading $${package}" ;\
GOBIN=$(LOCALBIN) go install $${package} ;\
mv "$$(echo "$(1)" | sed "s/-$(3)$$//")" $(1) ;\
}
endef
