#!/usr/bin/env bash
# Runner entrypoint. Installs the mounted Xetra (if present, read-only) so the
# `xetra` CLI is available inside the isolated lab, then runs the given command.
set -euo pipefail

if [ -d /opt/xetra ] && [ -f /opt/xetra/pyproject.toml ]; then
  pip install --no-cache-dir --user -e /opt/xetra >/dev/null 2>&1 || \
    echo "[runner] note: could not install mounted Xetra; using built-in deps only" >&2
fi

echo "[runner] Xetra sandbox runner ready. Network is internal-only (no egress)." >&2
echo "[runner] Mounted ARTEX (operator-supplied): $( [ -d /opt/artex ] && echo present || echo 'not mounted' )" >&2
exec "$@"
