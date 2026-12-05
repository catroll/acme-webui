# acme-webui - build, test and install helpers.
#
# Every Go target sources scripts/goenv.sh first: the default module proxy is
# unreachable from this host and the script points Go at one that works.

SHELL := /bin/bash
BIN   := bin/acme-webui
GO    ?= go
CONFIG ?=
STATE  ?= .data
ADDR   ?=

FLAGS := $(if $(CONFIG),-config $(CONFIG),) $(if $(ADDR),-listen $(ADDR),)
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -X main.version=$(VERSION)

.DEFAULT_GOAL := help

.PHONY: help
help: ## Show this help
	@grep -hE '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

.PHONY: build
build: ## Compile the server binary to bin/acme-webui
	source scripts/goenv.sh && $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) .

.PHONY: run
run: build ## Run the panel with the local config (state in ./.data)
	ACME_WEBUI_STATE_DIR=$(STATE) ./$(BIN) $(FLAGS)

.PHONY: dev
dev: ## Run from source (no build step, state in ./.data)
	source scripts/goenv.sh && ACME_WEBUI_STATE_DIR=$(STATE) $(GO) run . $(FLAGS)

.PHONY: test
test: ## Run the Go test suite
	source scripts/goenv.sh && $(GO) test ./...

.PHONY: fmt
fmt: ## Format all Go sources
	source scripts/goenv.sh && $(GO) fmt ./...

.PHONY: fmt-check
fmt-check: ## Fail when a Go file is not gofmt-ed
	@out=$$(gofmt -l $$(find . -name '*.go' -not -path './.data/*')); \
	if [ -n "$$out" ]; then echo "not gofmt-ed:"; echo "$$out"; exit 1; fi

.PHONY: vet
vet: ## Run go vet
	source scripts/goenv.sh && $(GO) vet ./...

.PHONY: ascii-check
ascii-check: ## Fail when a first-party file contains non-ASCII characters
	@bad=$$(git ls-files -z | grep -zvE '^(web/static/vendor/|licenses/)' | xargs -0 grep -IlP '[^\x00-\x7F]' 2>/dev/null || true); \
	if [ -n "$$bad" ]; then \
		echo "non-ASCII content in first-party files (vendor assets and third-party license texts are exempt):"; \
		echo "$$bad"; \
		exit 1; \
	fi

.PHONY: check
check: fmt-check ascii-check vet test ## Format check, ASCII check, vet and tests

.PHONY: install
install: ## Build and install the user systemd service (needs no root)
	bash scripts/install.sh

.PHONY: uninstall
uninstall: ## Stop and remove the user systemd service (keeps config and data)
	systemctl --user disable --now acme-webui.service || true
	rm -f "$${XDG_CONFIG_HOME:-$$HOME/.config}/systemd/user/acme-webui.service"
	systemctl --user daemon-reload

.PHONY: clean
clean: ## Remove build output and the local database
	rm -rf bin .data
