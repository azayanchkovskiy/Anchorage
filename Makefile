BINARY  ?= bin/anchorage
IMAGE   ?= anchorage:latest
CONFIG  ?= config.example.yaml
VERSION ?= $(shell git describe --tags --always 2>/dev/null || echo dev)

.PHONY: all build test test-race test-pg run lint vet fmt docker docker-test compose-up compose-down compose-fs-up compose-fs-down compose-pg-up compose-pg-down compose-redis-up compose-redis-down test-redis clean

all: lint test build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $(BINARY) ./cmd/anchorage

test:
	go test ./...

test-race:
	go test -race ./...

# Whole suite against PostgreSQL (a schema per test), e.g.
#   docker run -d --rm --name anchorage-pgtest -e POSTGRES_PASSWORD=test -p 55432:5432 postgres:17
TEST_PG_DSN ?= postgres://postgres:test@localhost:55432/postgres?sslmode=disable
test-pg:
	ANCHORAGE_TEST_DIALECT=postgres ANCHORAGE_TEST_PG_DSN='$(TEST_PG_DSN)' go test ./...

# Whole suite with the Redis cache (in-process miniredis) attached to every
# test store: checks that every write path invalidates what it changes.
test-redis:
	ANCHORAGE_TEST_REDIS=miniredis go test ./...

run:
	go run ./cmd/anchorage -config $(CONFIG)

lint: vet

vet:
	go vet ./...

fmt:
	gofmt -w .

docker:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE) .

docker-test:
	docker build --target test .

compose-up:
	docker compose up -d --build

compose-down:
	docker compose down

compose-fs-up:
	docker compose -f docker-compose.fs.yml up -d --build

compose-fs-down:
	docker compose -f docker-compose.fs.yml down

compose-pg-up:
	docker compose -f docker-compose.yml -f docker-compose.postgres.yml up -d --build

compose-pg-down:
	docker compose -f docker-compose.yml -f docker-compose.postgres.yml down

compose-redis-up:
	docker compose -f docker-compose.yml -f docker-compose.redis.yml up -d --build

compose-redis-down:
	docker compose -f docker-compose.yml -f docker-compose.redis.yml down

clean:
	rm -rf bin

run-local:
	./scripts/run-local.sh

.PHONY: perf-doctor perf-smoke perf-baseline perf-transfer perf-postgres perf-compare
REF ?= v0.7.2
SEED ?= 1729

perf-doctor:
	go run ./cmd/anchorage-perf doctor

perf-smoke perf-baseline perf-transfer perf-postgres:
	go run ./cmd/anchorage-perf $(patsubst perf-%,%,$@) --ref "$(REF)" --seed "$(SEED)" --run "$(RUN)" --cell "$(CELL)" $(OPTIONS)

perf-compare:
	go run ./cmd/anchorage-perf compare --before "$(BEFORE)" --after "$(AFTER)"
