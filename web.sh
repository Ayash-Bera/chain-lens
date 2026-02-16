#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BINARY="$SCRIPT_DIR/chainlens/chainlens"

PORT="${PORT:-3000}"

if [[ ! -f "$BINARY" ]]; then
  (cd "$SCRIPT_DIR/chainlens" && go build -o chainlens .) 2>&1 >&2 || {
    echo "Error: go build failed" >&2
    exit 1
  }
fi

cd "$SCRIPT_DIR"
exec "$BINARY" --web --port "$PORT"
