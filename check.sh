#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
POC_DIR="$(cd "$(dirname "$0")" && pwd)"
PUTTY_SRC_DIR="${PUTTY_SRC_DIR:-$ROOT_DIR/putty}"
PUTTY_BUILD_DIR="${PUTTY_BUILD_DIR:-$PUTTY_SRC_DIR/build}"
PUTTY_TESTCRYPT="${PUTTY_TESTCRYPT:-$PUTTY_BUILD_DIR/testcrypt}"

if [[ ! -d "$PUTTY_SRC_DIR" ]]; then
  echo "PuTTY source directory not found: $PUTTY_SRC_DIR" >&2
  exit 1
fi

if [[ ! -x "$PUTTY_TESTCRYPT" ]]; then
  echo "[*] testcrypt missing, building PuTTY target 'testcrypt'..." >&2
  if ! command -v cmake >/dev/null 2>&1; then
    echo "cmake not found in PATH" >&2
    exit 1
  fi
  if ! cmake -S "$PUTTY_SRC_DIR" -B "$PUTTY_BUILD_DIR" -DCMAKE_BUILD_TYPE=Release; then
    echo "[*] reconfiguring with a fresh CMake cache..." >&2
    cmake -E rm -f "$PUTTY_BUILD_DIR/CMakeCache.txt"
    cmake -E rm -rf "$PUTTY_BUILD_DIR/CMakeFiles"
    cmake -S "$PUTTY_SRC_DIR" -B "$PUTTY_BUILD_DIR" -DCMAKE_BUILD_TYPE=Release
  fi
  if command -v nproc >/dev/null 2>&1; then
    JOBS="$(nproc)"
  else
    JOBS="2"
  fi
  cmake --build "$PUTTY_BUILD_DIR" --target testcrypt --parallel "$JOBS"
fi

if [[ ! -x "$PUTTY_TESTCRYPT" ]]; then
  echo "build finished but testcrypt is still missing: $PUTTY_TESTCRYPT" >&2
  exit 1
fi

export PUTTY_TESTCRYPT
python3 "$POC_DIR/poc.py"
