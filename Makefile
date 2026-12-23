.DEFAULT_GOAL := build
.PHONY: build test vet check-format check-tooling check-floor check-release-workspace package package-host package-file validation-package-file verify-package verify-package-host verify-test-package

BIN := kandev-plugin-oidc
VERSION := $(shell awk '$$1 == "version:" {gsub(/"/, "", $$2); print $$2}' manifest.yaml)
ARCHIVE := $(BIN)-$(VERSION).tar.gz
DEV_ARCHIVE := .build/validation/$(BIN)-$(VERSION)-validation.tar.gz
KANDEV_TOOLING ?= $(CURDIR)/.build/kandev-tooling/apps/backend

build:
	GOWORK=off go build -trimpath -ldflags='-s -w' -o bin/$(BIN) ./server

test:
	GOWORK=off go test ./...
	node --test scripts/*.test.mjs

vet:
	GOWORK=off go vet ./...

check-format:
	@test -z "$$(gofmt -l server)" || { gofmt -l server; exit 1; }

check-tooling:
	@test "$$(git -C "$(KANDEV_TOOLING)" rev-parse HEAD)" = "$$(cat .kandev-tooling-ref)" || \
		{ echo 'Use the exact Kandev checkout pinned in .kandev-tooling-ref' >&2; exit 1; }

check-floor:
	node scripts/stage-candidate.mjs floor "$$SSO_FLOOR_RECORD" "$$SSO_FLOOR_SIGNATURE" "$$SSO_FLOOR_KEY" manifest.yaml

check-release-workspace:
	@resolved="$$(go env GOWORK)" || exit 1; \
		if [ -n "$$resolved" ] && [ "$$resolved" != "off" ]; then \
			echo "Packaging requires GOWORK=off without a development workspace (resolved GOWORK=$$resolved)" >&2; \
			exit 1; \
		fi
	@if [ -e go.work ] || [ -e go.work.sum ]; then \
		echo 'Production packaging does not accept a repository Go workspace' >&2; exit 1; \
	fi
	@if grep -Eq '^[[:space:]]*replace[[:space:]]' go.mod; then \
		echo 'Production packaging does not accept local Go module replacements' >&2; exit 1; \
	fi

package package-host: check-release-workspace check-tooling check-floor
	@set -eu; \
		stage="$$(mktemp -d)"; trap 'rm -rf "$$stage"' EXIT; \
		mkdir "$$stage/server"; cp manifest.yaml LICENSE "$$stage/"; \
		if [ "$@" = package-host ]; then \
			platforms="$$(go env GOOS)-$$(go env GOARCH)"; host='-platform-only'; \
		else \
			platforms='linux-amd64 linux-arm64 darwin-amd64 darwin-arm64 windows-amd64'; host=''; \
		fi; \
		for platform in $$platforms; do \
			ext=''; [ "$${platform%-*}" != windows ] || ext='.exe'; \
			CGO_ENABLED=0 GOOS="$${platform%-*}" GOARCH="$${platform#*-}" GOWORK=off \
				go build -trimpath -ldflags='-s -w' -o "$$stage/server/plugin-$$platform$$ext" ./server; \
		done; \
		cd "$(KANDEV_TOOLING)" && GOWORK=off go run ./cmd/plugin-pack -dir "$$stage" -out "$(CURDIR)/$(ARCHIVE)" $$host

verify-package: package
	@set -eu; tmp="$$(mktemp -d)"; trap 'rm -rf "$$tmp"' EXIT; \
		tar -xzf "$(ARCHIVE)" -C "$$tmp"; sh scripts/verify-package.sh "$$tmp" full

verify-package-host: package-host
	@set -eu; tmp="$$(mktemp -d)"; trap 'rm -rf "$$tmp"' EXIT; \
		tar -xzf "$(ARCHIVE)" -C "$$tmp"; \
		sh scripts/verify-package.sh "$$tmp" host "$$(go env GOOS)-$$(go env GOARCH)"

verify-test-package: check-release-workspace check-tooling
	@set -eu; \
		stage="$$(mktemp -d)"; trap 'rm -rf "$$stage"' EXIT; \
		mkdir "$$stage/server" "$$stage/verify"; cp manifest.yaml LICENSE "$$stage/"; \
		for platform in linux-amd64 linux-arm64 darwin-amd64 darwin-arm64 windows-amd64; do \
			ext=''; [ "$${platform%-*}" != windows ] || ext='.exe'; \
			CGO_ENABLED=0 GOOS="$${platform%-*}" GOARCH="$${platform#*-}" GOWORK=off \
				go build -trimpath -ldflags='-s -w' -o "$$stage/server/plugin-$$platform$$ext" ./server; \
		done; \
		(cd "$(KANDEV_TOOLING)" && GOWORK=off go run -trimpath ./cmd/plugin-pack -dir "$$stage" -out "$(CURDIR)/$(DEV_ARCHIVE)"); \
		tar -xzf "$(DEV_ARCHIVE)" -C "$$stage/verify"; \
		sh scripts/verify-package.sh "$$stage/verify" full; \
		(cd "$(KANDEV_TOOLING)" && GOWORK=off go run -trimpath ./cmd/plugin-package-verify \
			-archive "$(CURDIR)/$(DEV_ARCHIVE)" -expected-kind plugin \
			-expected-id kandev-plugin-oidc -expected-version "$(VERSION)")

package-file:
	@printf '%s\n' "$(ARCHIVE)"

validation-package-file:
	@printf '%s\n' "$(DEV_ARCHIVE)"
