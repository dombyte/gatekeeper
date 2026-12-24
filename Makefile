BINARY_NAME := gatekeeper

# Get version info
VERSION := $(shell git describe --tags --always 2>/dev/null || echo "dev")
COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
DATE := $(shell date -u +'%Y-%m-%dT%H:%M:%SZ')
GOVERSION := $(shell go version | awk '{print $$3}')

# Build flags for small binary
LDFLAGS := -s -w
BUILD_FLAGS := -trimpath -ldflags "-X main.Version=$(VERSION) -X main.Commit=$(COMMIT) -X main.BuildDate=$(DATE) -X main.GoVersion=$(GOVERSION) $(LDFLAGS)"

.PHONY: build
build:
	CGO_ENABLED=0 go build $(BUILD_FLAGS) -o $(BINARY_NAME) ./cmd/gatekeeper

.PHONY: clean
clean:
	rm -f $(BINARY_NAME)

.PHONY: all
all: build

.PHONY: run
run: build
	./$(BINARY_NAME) serve --config example/config.yaml

.PHONY: check
check:
	./scripts/pre-commit.sh

# Benchmark of gatekeeper itself, no Docker: micro-benchmarks, HTTP throughput and response
# times; writes docs/benchmarks (results, charts, README.md).
.PHONY: bench
bench:
	scripts/bench.sh

# End-to-end tests of the binary: real processes, real HTTP, race detector (not part of
# check; CI runs them in the e2e job). Writes docs/e2e/README.md; the report fails the
# target when a test fails.
.PHONY: e2e
e2e:
	go test -json -tags e2e -count=1 ./test/e2e/ | \
		go run ./test/bench e2e-report -out docs/e2e/README.md -version $(VERSION)

# Checks and benchmark through nginx, Traefik and Caddy (Docker Compose, not in CI); writes
# docs/e2e-proxy.
.PHONY: e2e-proxy
e2e-proxy:
	test/proxy/run.sh
