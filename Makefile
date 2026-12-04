IMAGE   ?= quay.io/ddn/exascaler-cosi-driver
PLATFORMS ?= linux/amd64,linux/arm64
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
CHART   := deploy/helm/exa-cosi
BIN     := bin/exa-cosi-driver

E2E_CMDS := cmd/exa-cosi-driver test/e2e/fake-s3ds test/e2e/bucketcheck

.PHONY: all build test vet fmt check image push helm-lint helm-template e2e-bin e2e lab lab-preflight lab-selftest clean

all: check build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $(BIN) ./cmd/exa-cosi-driver

# Unit tests, plus the lab suite against the in-memory fake (LAB_TARGET is
# forced so an exported lab configuration never reaches a real S3DS here).
test:
	LAB_TARGET=fake LAB_REPORT=/dev/null go test -race -count=1 -tags lab ./...

vet:
	go vet -tags lab ./...

fmt:
	gofmt -w cmd internal test

# Fails if any file is not gofmt-formatted, then runs vet and tests.
check: vet
	@test -z "$$(gofmt -l cmd internal test)" || { gofmt -l cmd internal test; echo "run 'make fmt'"; exit 1; }
	$(MAKE) test

# Static binaries for the in-cluster e2e test (no image registry needed).
e2e-bin:
	@mkdir -p bin
	@for c in $(E2E_CMDS); do \
	  echo "build $$c"; \
	  CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/$$(basename $$c) ./$$c || exit 1; \
	done

# KUBECTL="kubectl --context my-cluster" E2E_STORAGE_CLASS=standard make e2e
e2e: e2e-bin
	test/e2e/run.sh

# Acceptance and security suite against a real S3DS (see test/lab/README.md).
# Reads test/lab/lab.env; the report lands in test/lab/lab-report-<date>.md.
LAB_STAMP := $(shell date -u +%Y%m%dT%H%M%SZ)
lab:
	@test -f test/lab/lab.env || { echo "copy test/lab/lab.env.example to test/lab/lab.env and fill it in"; exit 1; }
	set -a && . test/lab/lab.env && set +a && \
	  LAB_TARGET=real LAB_REPORT=lab-report-$(LAB_STAMP).md LAB_DRIVER_LOG=driver.log \
	  go test -count=1 -timeout 60m -tags lab ./test/lab/ -v

# Read-only reachability, region and key checks against the lab S3DS.
lab-preflight:
	test/lab/preflight.sh

# The lab suite against the in-memory fake: validates the harness only.
lab-selftest:
	LAB_TARGET=fake LAB_REPORT=lab-report-selftest.md go test -race -count=1 -tags lab ./test/lab/ -v

image:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE):$(VERSION) .

# Multi-arch index (Go cross-compiles, no emulation). Needs a buildx builder
# that can push several platforms: docker buildx create --use
push:
	docker buildx build --platform $(PLATFORMS) --build-arg VERSION=$(VERSION) \
		-t $(IMAGE):$(VERSION) --push .

helm-lint:
	helm lint $(CHART)

helm-template:
	helm template exa-cosi $(CHART) --namespace exa-cosi

clean:
	go clean -testcache
	$(RM) $(BIN)
