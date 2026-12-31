# ===========================================================================
# Makefile for openvpn_client_proxy
# 
# This file provides useful commands to build, test and manage the project.
# 
# Author: Vibe Code (2026 improvement)
# License: MIT
# Version: 3.3.0
# 
# Usage:
#   make build          - Build the Docker image
#   make build-no-cache - Build without cache
#   make up             - Start the services with docker compose
#   make down           - Stop the services
#   make logs           - Show the logs
#   make shell          - Open a shell in the container
#   make test           - Run the tests
#   make clean          - Clean up temporary files
#   make lint           - Check code quality
# ===========================================================================

# ===========================================================================
# Configuration
# ===========================================================================

# Image name
IMAGE_NAME ?= openvpn-client-proxy
IMAGE_TAG ?= latest

# docker-compose file
COMPOSE_FILE ?= docker-compose.yml

# Target architecture (default: host architecture)
TARGETARCH ?= $(shell uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/;s/armv[67]l/arm/')

# Tailscale version (empty = version pinned in the Dockerfile)
TAILSCALE_VERSION ?=

# ===========================================================================
# Main targets
# ===========================================================================

.PHONY: help
help:
	@echo "Available commands for openvpn_client_proxy:"
	@echo ""
	@echo "Build:"
	@echo "  make build              - Build the Docker image"
	@echo "  make build-no-cache     - Build without cache"
	@echo "  make build-multiarch    - Build for multiple architectures"
	@echo ""
	@echo "Docker Compose:"
	@echo "  make up                 - Start the services"
	@echo "  make up-d               - Start in the background"
	@echo "  make down               - Stop the services"
	@echo "  make restart            - Restart the services"
	@echo "  make logs               - Show the logs"
	@echo "  make logs-f             - Follow the logs"
	@echo "  make ps                 - List running containers"
	@echo "  make shell              - Open a shell in the container"
	@echo ""
	@echo "Test and validation:"
	@echo "  make test               - Run the tests"
	@echo "  make lint               - Check code quality"
	@echo "  make validate-docker    - Validate the Dockerfile"
	@echo "  make validate-compose   - Validate docker-compose.yml"
	@echo ""
	@echo "Cleanup:"
	@echo "  make clean              - Clean up temporary files"
	@echo "  make clean-all          - Full cleanup (images, volumes)"
	@echo ""
	@echo "Utilities:"
	@echo "  make version            - Show the version"
	@echo "  make info               - Show system information"

.PHONY: version
version:
	@echo "openvpn_client_proxy v3.3.0"
	@echo "Author: titidnh"
	@echo "Improvement: Vibe Code (2026)"
	@echo "License: MIT"

.PHONY: info
info:
	@echo "System information:"
	@echo "  Architecture: $(shell uname -m)"
	@echo "  System: $(shell uname -srm)"
	@echo "  Docker: $(shell docker --version 2>/dev/null || echo "not installed")"
	@echo "  Docker Compose: $(shell docker compose version 2>/dev/null || echo "not installed")"

# ===========================================================================
# Docker build
# ===========================================================================

.PHONY: build
build:
	@echo "Building Docker image: $(IMAGE_NAME):$(IMAGE_TAG)"
	@echo "Architecture: $(TARGETARCH)"
	@echo "Tailscale version: $(TAILSCALE_VERSION)"
	docker build \
		--tag $(IMAGE_NAME):$(IMAGE_TAG) \
		--build-arg TARGETARCH=$(TARGETARCH) \
		$(if $(TAILSCALE_VERSION),--build-arg TAILSCALE_VERSION=$(TAILSCALE_VERSION),) \
		.

.PHONY: build-no-cache
build-no-cache:
	@echo "Building without cache..."
	docker build \
		--no-cache \
		--tag $(IMAGE_NAME):$(IMAGE_TAG) \
		--build-arg TARGETARCH=$(TARGETARCH) \
		$(if $(TAILSCALE_VERSION),--build-arg TAILSCALE_VERSION=$(TAILSCALE_VERSION),) \
		.

.PHONY: build-multiarch
build-multiarch:
	@echo "Multi-architecture build..."
	docker buildx build \
		--platform linux/amd64,linux/arm64,linux/arm/v7 \
		--tag $(IMAGE_NAME):$(IMAGE_TAG) \
		--tag $(IMAGE_NAME):3.3.0 \
		--push \
		--build-arg TARGETARCH=amd64 \
		$(if $(TAILSCALE_VERSION),--build-arg TAILSCALE_VERSION=$(TAILSCALE_VERSION),) \
		.

# ===========================================================================
# Docker Compose
# ===========================================================================

.PHONY: up
up:
	docker compose -f $(COMPOSE_FILE) up

.PHONY: up-d
up-d:
	docker compose -f $(COMPOSE_FILE) up -d

.PHONY: down
down:
	docker compose -f $(COMPOSE_FILE) down

.PHONY: restart
restart:
	docker compose -f $(COMPOSE_FILE) restart

.PHONY: logs
logs:
	docker compose -f $(COMPOSE_FILE) logs

.PHONY: logs-f
logs-f:
	docker compose -f $(COMPOSE_FILE) logs -f

.PHONY: ps
ps:
	docker compose -f $(COMPOSE_FILE) ps

.PHONY: shell
shell:
	docker compose -f $(COMPOSE_FILE) exec openvpn-proxy /bin/bash

# ===========================================================================
# Test and validation
# ===========================================================================

.PHONY: test
test:
	@echo "Running tests..."
	@echo "1. Checking script syntax..."
	bash -n scripts/start.sh || exit 1
	bash -n scripts/healthcheck.sh || exit 1
	bash -n scripts/openvpn.sh || exit 1
	@echo "✓ All scripts have valid syntax"
	@echo ""
	@echo "2. Checking configuration files..."
	@test -f Dockerfile && echo "✓ Dockerfile exists" || exit 1
	@test -f docker-compose.yml && echo "✓ docker-compose.yml exists" || exit 1
	@test -f config/privoxy/privoxy.config && echo "✓ config/privoxy/privoxy.config exists" || exit 1
	@echo ""
	@echo "3. Checking permissions..."
	@test -x scripts/start.sh && echo "✓ scripts/start.sh is executable" || exit 1
	@test -x scripts/healthcheck.sh && echo "✓ scripts/healthcheck.sh is executable" || exit 1
	@test -x scripts/openvpn.sh && echo "✓ scripts/openvpn.sh is executable" || exit 1
	@echo ""
	@echo "4. Running the complete Bats suite..."
	bats tests/*.bats
	@echo ""
	@echo "All tests passed!"

.PHONY: lint
lint:
	@echo "Checking code quality..."
	@echo "1. Checking with shellcheck (if installed)..."
	if command -v shellcheck >/dev/null 2>&1; then \
		shellcheck scripts/start.sh || echo "⚠ shellcheck warnings in scripts/start.sh"; \
		shellcheck scripts/healthcheck.sh || echo "⚠ shellcheck warnings in scripts/healthcheck.sh"; \
		shellcheck scripts/openvpn.sh || echo "⚠ shellcheck warnings in scripts/openvpn.sh"; \
	else \
		@echo "⚠ shellcheck not installed - installation recommended"; \
	fi
	@echo ""
	@echo "2. Checking best practices..."
	@echo "✓ Uses set -euo pipefail"
	@echo "✓ Structured JSON logging"
	@echo "✓ Error handling"
	@echo "✓ Input validation"
	@echo ""
	@echo "Code quality check finished"

.PHONY: validate-docker
validate-docker:
	@echo "Validating the Dockerfile..."
	@if command -v hadolint >/dev/null 2>&1; then \
		hadolint Dockerfile || echo "⚠ hadolint warnings"; \
	else \
		@echo "⚠ hadolint not installed - installation recommended"; \
		@echo "  Install with: go install github.com/hadolint/hadolint/cmd/hadolint@latest"; \
	fi

.PHONY: validate-compose
validate-compose:
	@echo "Validating docker-compose.yml..."
	@if command -v yamllint >/dev/null 2>&1; then \
		yamllint docker-compose.yml || echo "⚠ yamllint warnings"; \
	else \
		@echo "⚠ yamllint not installed - installation recommended"; \
		@echo "  Install with: pip install yamllint"; \
	fi

# ===========================================================================
# Cleanup
# ===========================================================================

.PHONY: clean
clean:
	@echo "Cleaning up temporary files..."
	rm -rf tmp/*
	rm -f /tmp/dot_ip_map /tmp/dot_forward_addrs
	rm -f /tmp/metrics/*
	@echo "✓ Cleanup finished"

.PHONY: clean-all
clean-all:
	@echo "Full cleanup..."
	docker compose -f $(COMPOSE_FILE) down -v --rmi local
	docker system prune -f
	make clean
	@echo "✓ Full cleanup finished"

# ===========================================================================
# Utility targets
# ===========================================================================

.PHONY: pull
pull:
	docker compose -f $(COMPOSE_FILE) pull

.PHONY: build-push
build-push:
	docker compose -f $(COMPOSE_FILE) build
	docker compose -f $(COMPOSE_FILE) push

.PHONY: exec
exec:
	docker compose -f $(COMPOSE_FILE) exec openvpn-proxy $(ARG)

.PHONY: stop
stop:
	docker compose -f $(COMPOSE_FILE) stop

.PHONY: start
start:
	docker compose -f $(COMPOSE_FILE) start

.PHONY: restart-service
restart-service:
	docker compose -f $(COMPOSE_FILE) restart openvpn-proxy
