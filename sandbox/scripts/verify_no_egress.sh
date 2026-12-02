#!/usr/bin/env bash
# Prove the sandbox has no external network egress.
#
# Runs a series of outbound connection attempts from inside the runner
# container. On a correctly isolated `internal: true` network, every attempt
# MUST fail. If any succeeds, the sandbox is NOT isolated and the script exits
# non-zero so CI/operators catch it.
set -uo pipefail

COMPOSE="docker compose -f $(dirname "$0")/../docker-compose.yml"
SVC=runner

echo "== Xetra sandbox egress verification =="

run() { $COMPOSE exec -T "$SVC" sh -c "$1"; }

fail=0
check_blocked() {
  local desc="$1"; shift
  local cmd="$1"
  if run "$cmd" >/dev/null 2>&1; then
    echo "  [FAIL] egress NOT blocked: $desc"
    fail=1
  else
    echo "  [ ok ] blocked: $desc"
  fi
}

# DNS, ICMP and TCP to well-known public endpoints must all fail.
check_blocked "DNS resolve of example.com"      "getent hosts example.com"
check_blocked "TCP 1.1.1.1:53"                   "timeout 5 sh -c 'echo > /dev/tcp/1.1.1.1/53'"
check_blocked "HTTPS to example.com"             "timeout 5 curl -s https://example.com -o /dev/null"
check_blocked "TCP 8.8.8.8:443"                  "timeout 5 sh -c 'echo > /dev/tcp/8.8.8.8/443'"

# Intra-lab connectivity to the target (when running with --profile target)
# SHOULD work; report it but don't fail if the target isn't up.
if run "getent hosts target" >/dev/null 2>&1; then
  echo "  [info] intra-lab name 'target' resolves (expected when target profile is up)"
fi

echo
if [ "$fail" -eq 0 ]; then
  echo "RESULT: PASS — no external egress from the sandbox."
  exit 0
else
  echo "RESULT: FAIL — the sandbox reached the outside world. Do NOT run ARTEX in it."
  exit 1
fi
