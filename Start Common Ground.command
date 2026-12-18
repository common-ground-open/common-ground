#!/bin/sh
# Common Ground — macOS Double-Click Launcher (Zero Dependencies)
set -e
EXTRA_PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.volta/bin:$HOME/.asdf/shims:$HOME/.local/share/mise/shims:$HOME/Library/Application Support/fnm/aliases/default/bin"
if [ -d "$HOME/.nvm/versions/node" ]; then
  LATEST_NVM="$(ls -1d "$HOME/.nvm/versions/node"/*/bin 2>/dev/null | sort | tail -n 1 || true)"
  if [ -n "$LATEST_NVM" ]; then EXTRA_PATH="$LATEST_NVM:$EXTRA_PATH"; fi
fi
export PATH="$EXTRA_PATH:$PATH"
DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
cd "$DIR"

if ! command -v node >/dev/null 2>&1 || ! node -e "process.exit(parseInt(process.versions.node,10)>=18?0:1)" >/dev/null 2>&1; then
  echo "Node.js 18+ not found — opening offline browser edition instead..."
  open "$DIR/app/common-ground-portable.html"
  exit 0
fi

exec node "$DIR/app/server.mjs" --open --app
