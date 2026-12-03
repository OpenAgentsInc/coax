#!/usr/bin/env bash
# Firm reason: 5 (thin wrapper delegating to coax/build.sh)
set -euo pipefail
exec "$(cd "$(dirname "$0")" && pwd -P)/coax/build.sh" "$@"
