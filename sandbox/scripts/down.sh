#!/usr/bin/env bash
set -euo pipefail
HERE="$(dirname "$0")"
docker compose -f "${HERE}/../docker-compose.yml" --profile target down -v
echo "Sandbox torn down."
