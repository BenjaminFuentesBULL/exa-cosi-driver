IMAGE   ?= quay.io/ddn/exascaler-cosi-driver
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
CHART   := deploy/helm/exa-cosi
BIN     := bin/exa-cosi-driver

E2E_CMDS := cmd/exa-cosi-driver test/e2e/fake-s3ds test/e2e/bucketcheck

.PHONY: all build test vet fmt check image push helm-lint helm-template e2e-bin e2e clean

all: check build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $(BIN) ./cmd/exa-cosi-driver

test:
	go test -race -count=1 ./...

vet:
	go vet ./...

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

image:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE):$(VERSION) .

push: image
	docker push $(IMAGE):$(VERSION)

helm-lint:
	helm lint $(CHART)

helm-template:
	helm template exa-cosi $(CHART) --namespace exa-cosi

clean:
	go clean -testcache
	$(RM) $(BIN)
