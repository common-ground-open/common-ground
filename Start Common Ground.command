#!/bin/sh
# Common Ground — macOS Double-Click Launcher (Zero Dependencies)
set -e
export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.nvm/current/bin:$PATH"
DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
cd "$DIR"

if ! command -v node >/dev/null 2>&1; then
  echo "Node.js 18+ not found — opening offline browser edition instead..."
  open "$DIR/app/common-ground-portable.html"
  exit 0
fi

exec node "$DIR/app/server.mjs" --open
