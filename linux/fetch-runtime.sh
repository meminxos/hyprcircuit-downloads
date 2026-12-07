#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
URL="https://github.com/meminxos/hyprcircuit-downloads/releases/download/runtime-v1/runtime-linux-x64.tar.gz"

cd "$ROOT"
curl -L --fail -o /tmp/runtime-linux-x64.tar.gz "$URL"
tar -xzf /tmp/runtime-linux-x64.tar.gz
chmod +x bin-linux/x64/xray bin-linux/x64/yggstack
echo "runtime ready: $ROOT/bin-linux/x64"
