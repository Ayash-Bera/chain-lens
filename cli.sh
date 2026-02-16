#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BINARY="$SCRIPT_DIR/chainlens/chainlens"

if [[ ! -f "$BINARY" ]]; then
  (cd "$SCRIPT_DIR/chainlens" && go build -o chainlens .) 2>&1 >&2 || {
    printf '{"ok":false,"error":{"code":"BUILD_FAILED","message":"go build failed"}}\n'
    exit 1
  }
fi

cd "$SCRIPT_DIR"
exec "$BINARY" "$@"
