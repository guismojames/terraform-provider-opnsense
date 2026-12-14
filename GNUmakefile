default: fmt lint install generate

build:
	go build -v ./...

install: build
	go install -v ./...

lint:
	golangci-lint run

# tfplugindocs only works with HashiCorp Terraform. When "terraform" in PATH is
# OpenTofu, point TF_DOCS_BIN_DIR to a directory holding a Terraform binary:
#   make generate TF_DOCS_BIN_DIR=$HOME/.local/share/hashicorp/terraform/1.17.3
TF_DOCS_BIN_DIR ?=

# terraform-plugin-testing (lifecycle tests against a fake API, acceptance
# tests) needs HashiCorp Terraform too: reuse the same binary when available.
TF_ACC_TERRAFORM_PATH ?= $(if $(TF_DOCS_BIN_DIR),$(TF_DOCS_BIN_DIR)/terraform)
export TF_ACC_TERRAFORM_PATH

generate:
	cd tools; PATH="$(if $(TF_DOCS_BIN_DIR),$(TF_DOCS_BIN_DIR):)$$PATH" go generate ./...

fmt:
	gofmt -s -w -e .

tidy:
	go mod tidy
	cd tools; go mod tidy

# Unit tests only: never talk to a real firewall. Lifecycle tests run against
# an in-memory fake API and are skipped without a HashiCorp Terraform binary.
test:
	go test -v -cover -timeout=120s -parallel=10 ./...

# Acceptance tests: create REAL objects on the OPNsense instance pointed to by
# OPNSENSE_URI / OPNSENSE_API_KEY / OPNSENSE_API_SECRET. Use a lab firewall.
testacc:
	TF_ACC=1 go test -v -cover -timeout 120m ./...

# What CI runs on every pull request.
check: lint test

.PHONY: default build install lint generate fmt tidy test testacc check
