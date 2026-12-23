#!/usr/bin/env bash
# One-command demo: fuzz the vulnerable vault (expect a caught bug with a
# shrunk counterexample), then the fixed vault (expect a clean pass).
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
cargo +stable run -p siege-cli -- demo --seed "${SEED:-42}"
