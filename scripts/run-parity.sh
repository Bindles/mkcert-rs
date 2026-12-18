#!/usr/bin/env bash
# Run the parity suite against the Go oracle.
# Requires ORACLE_BIN (see scripts/fetch-oracle.sh), python3 and openssl.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
: "${ORACLE_BIN:?set ORACLE_BIN to the Go mkcert v1.4.4 binary (scripts/fetch-oracle.sh)}"

cd "$ROOT"
cargo build
ORACLE_BIN="$ORACLE_BIN" cargo test

# Wider differential matrix (32 scenarios incl. CSR, PKCS #12 via Go decoder).
P12DUMP="${P12DUMP:-}"
if [ -z "$P12DUMP" ] && [ -d "$ROOT/tests/fixtures/p12dump" ] && command -v go >/dev/null 2>&1; then
  P12DUMP="$ROOT/target/p12dump"
  mkdir -p "$ROOT/target"
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) P12DUMP="$P12DUMP.exe" ;;
  esac
  (cd "$ROOT/tests/fixtures/p12dump" && go build -o "$P12DUMP" .)
fi

BIN="$ROOT/target/debug/mkcert"
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) BIN="$BIN.exe" ;;
esac

WORK="${PARITY_WORK_DIR:-$ROOT/target/parity-work}"
mkdir -p "$WORK"
P12DUMP="$P12DUMP" python3 "$ROOT/tests/fixtures/parity_check.py" "$BIN" "$ORACLE_BIN" "$WORK"
