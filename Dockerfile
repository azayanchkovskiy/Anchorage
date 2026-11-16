# syntax=docker/dockerfile:1.7
#
# Сборка:
#   docker build -t anchorage:latest .
#   docker build --build-arg INSTALL_TRIVY=false -t anchorage:slim .      # без Trivy
#   docker build --target test .                                           # прогнать тесты
#   docker buildx build --platform linux/amd64,linux/arm64 -t <registry>/anchorage:1.0 --push .

ARG GO_VERSION=1.27
ARG ALPINE_VERSION=3.22

# ---- deps: скачивание модулей (кэшируется отдельно от исходников) ----
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine AS deps
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=auto
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

# ---- test: docker build --target test . ----
FROM deps AS test
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go vet ./... && go test -short -count=1 ./...

# ---- build: кросс-компиляция под TARGETOS/TARGETARCH (sqlite — pure Go, CGO не нужен) ----
FROM deps AS build
ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/anchorage ./cmd/anchorage

# ---- runtime ----
FROM alpine:${ALPINE_VERSION}
ARG VERSION=dev
ARG INSTALL_TRIVY=true
# Trivy ставится из закреплённого релиза GitHub; sha256 архива сверяется с
# checksums-файлом релиза. Для полностью закреплённой сборки передайте ещё
# TRIVY_SHA256 (ожидаемый sha256 архива для TARGETARCH).
ARG TRIVY_VERSION=0.75.0
ARG TRIVY_SHA256=
ARG TARGETARCH

LABEL org.opencontainers.image.title="Anchorage" \
      org.opencontainers.image.description="Реестр Docker-образов и пакетов PyPI/Composer/Go/npm со сканированием уязвимостей" \
      org.opencontainers.image.version="${VERSION}"

RUN apk add --no-cache ca-certificates tzdata \
 && if [ "$INSTALL_TRIVY" = "true" ]; then \
      set -eu; \
      case "${TARGETARCH:-amd64}" in \
        amd64) trivy_arch=64bit ;; \
        arm64) trivy_arch=ARM64 ;; \
        *) echo "unsupported TARGETARCH for trivy: ${TARGETARCH}" >&2; exit 1 ;; \
      esac; \
      tarball="trivy_${TRIVY_VERSION}_Linux-${trivy_arch}.tar.gz"; \
      base="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}"; \
      apk add --no-cache --virtual .trivy-deps curl; \
      tmp="$(mktemp -d)"; \
      curl -fsSL -o "$tmp/$tarball" "$base/$tarball"; \
      curl -fsSL -o "$tmp/checksums.txt" "$base/trivy_${TRIVY_VERSION}_checksums.txt"; \
      grep "  ${tarball}\$" "$tmp/checksums.txt" > "$tmp/expected.sha256"; \
      [ "$(grep -c . "$tmp/expected.sha256")" = 1 ]; \
      (cd "$tmp" && sha256sum -c expected.sha256); \
      if [ -n "$TRIVY_SHA256" ]; then echo "${TRIVY_SHA256}  $tmp/$tarball" | sha256sum -c -; fi; \
      tar -xzf "$tmp/$tarball" -C /usr/local/bin trivy; \
      chmod 0755 /usr/local/bin/trivy; \
      rm -rf "$tmp"; \
      apk del .trivy-deps; \
      trivy --version; \
    fi \
 && addgroup -S -g 10001 anchorage \
 && adduser -S -D -H -u 10001 -G anchorage anchorage \
 && mkdir -p /data \
 && chown anchorage:anchorage /data

COPY --from=build /out/anchorage /usr/local/bin/anchorage

ENV ANCHORAGE_LISTEN=:8080 \
    ANCHORAGE_DB_PATH=/data/anchorage.db \
    ANCHORAGE_STORAGE_FS_ROOT=/data/blobs \
    TRIVY_CACHE_DIR=/data/trivy-cache

USER anchorage
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
  CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/anchorage"]
