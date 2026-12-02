#!/usr/bin/env bash
# Build and start the sandbox, then verify isolation before anything else.
set -euo pipefail
HERE="$(dirname "$0")"
COMPOSE="docker compose -f ${HERE}/../docker-compose.yml"
$COMPOSE build
$COMPOSE up -d runner
echo "Verifying isolation..."
"${HERE}/verify_no_egress.sh"
echo "Sandbox is up and isolated. Exec in with: docker compose -f sandbox/docker-compose.yml exec runner bash"
