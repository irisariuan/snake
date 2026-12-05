VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/irisariuan/snake/internal/engine.Version=$(VERSION)
BUILD   := CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "$(LDFLAGS)"

.PHONY: all arm64 armv7 web web-deps test ui-test integration ui-dev clean

all: arm64

# The web UI (web/: Astro + Tailwind) is built to a static page in
# internal/webui/build/site, which the binary embeds. Needs Node.js 22.
# A plain `go build` without it still works, with a placeholder page.
WEB_OUT  := internal/webui/build/site/index.html
WEB_SRC  := $(shell find web/src -type f 2>/dev/null) web/astro.config.mjs web/package.json
WEB_DEPS := web/node_modules/.package-lock.json

web: $(WEB_OUT)

$(WEB_OUT): $(WEB_SRC) $(WEB_DEPS)
	cd web && ASTRO_TELEMETRY_DISABLED=1 npm run build

# npm ci only when the lockfile changed.
$(WEB_DEPS): web/package-lock.json
	cd web && npm ci --no-audit --no-fund

web-deps: $(WEB_DEPS)

# RT-AX86U/AX88U/GT-AX6000/GT-BE98 and other 64-bit HND models
arm64: web
	GOARCH=arm64 $(BUILD) -o dist/snake-arm64 ./cmd/snake

# 32-bit ARM userspace (RT-AC68U, RT-AX58U, ...)
armv7: web
	GOARCH=arm GOARM=7 $(BUILD) -o dist/snake-armv7 ./cmd/snake

test: web
	@test -z "$$(gofmt -l .)" || { echo "gofmt needed:"; gofmt -l .; exit 1; }
	cd web && npm test
	go vet ./...
	SNAKE_REQUIRE_UI=1 go test ./...
	$(MAKE) ui-test

# Playwright smoke test of every UI screen against the ui-dev fake engine
# (web/e2e). Needs Chromium: `cd web && npx playwright install chromium`, or
# PW_CHROMIUM=/path/to/chromium. Reuses a running `make ui-dev` if there is one.
ui-test: web
	cd web && npx playwright test

# Applies real rules and runs a real OpenVPN client in a throwaway network
# namespace (root, needs iptables + ipset + iproute2, conntrack, python3 and
# dnsmasq; openvpn + openssl for the client). Runs every package that has
# `//go:build integration` tests, each in its own namespace.
INTEGRATION_PKGS := $(sort $(dir $(shell grep -rl --include='*_test.go' '^//go:build integration' internal)))

# Test binaries are built first, because the namespace has no network to
# download modules; each runs from its package directory, like `go test`.
integration:
	@mkdir -p dist/integration
	@for p in $(INTEGRATION_PKGS); do \
		bin=$(CURDIR)/dist/integration/$$(echo $$p | tr / _)test; \
		echo "== ./$$p"; \
		go test -c -tags integration -o $$bin ./$$p || exit 1; \
		(cd $$p && SNAKE_INTEGRATION=1 unshare -n $$bin -test.count=1 -test.run Integration -test.v) || exit 1; \
	done

# Serves the UI with a fake engine on http://127.0.0.1:18444 (token: testtoken).
ui-dev: web
	go test -tags uiharness -run UIHarness -timeout 0 -v ./internal/api

clean:
	rm -rf dist internal/webui/build/site
