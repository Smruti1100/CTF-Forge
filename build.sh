#!/usr/bin/env bash
# Rebuilds the WASM engine and the server.
set -euo pipefail
cd "$(dirname "$0")"
wasm-pack build crates/wasm --release --target web --out-dir ../../web/pkg --no-typescript
rm -f web/pkg/.gitignore web/pkg/package.json
cargo build --release -p ctf-forge-server
