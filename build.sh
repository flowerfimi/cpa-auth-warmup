#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

mkdir -p dist

echo "Running unit tests..."
go test -v ./internal/...

echo "Building cpa-auth-warmup.so (CGO c-shared)..."
CGO_ENABLED=1 go build -buildmode=c-shared -o dist/cpa-auth-warmup.so .

echo "Build complete: $SCRIPT_DIR/dist/cpa-auth-warmup.so"
ls -lh dist/cpa-auth-warmup.so
