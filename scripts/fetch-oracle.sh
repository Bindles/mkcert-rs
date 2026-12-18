#!/usr/bin/env bash
# Build the pinned Go mkcert v1.4.4 binary that the parity tests compare against.
# Requires git and Go (>= 1.18). Output: $ORACLE_DIR/mkcert (or mkcert.exe on Windows).
set -euo pipefail

VERSION="v1.4.4"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ORACLE_DIR="${ORACLE_DIR:-$ROOT/oracle}"
SRC_DIR="$ORACLE_DIR/src"

mkdir -p "$ORACLE_DIR"
if [ ! -d "$SRC_DIR/.git" ]; then
  git clone --depth 1 --branch "$VERSION" https://github.com/FiloSottile/mkcert.git "$SRC_DIR"
fi

BIN="$ORACLE_DIR/mkcert"
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) BIN="$ORACLE_DIR/mkcert.exe" ;;
esac

(cd "$SRC_DIR" && go build -ldflags "-X main.Version=$VERSION" -o "$BIN" .)
echo "Oracle built: $BIN"
echo "Run: ORACLE_BIN=\"$BIN\" scripts/run-parity.sh"
