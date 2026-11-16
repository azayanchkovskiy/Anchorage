#!/usr/bin/env bash
# Собирает и запускает Anchorage локально с настройками из .env (хранилище — data/).
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; . ./.env; set +a
go build -o bin/anchorage ./cmd/anchorage
exec ./bin/anchorage
