#!/usr/bin/env bash
# The gate is tools/gate.sh, where every command stands; this name is kept for those who call it.
#   scripts/check.sh [<step> ...]   the same as tools/gate.sh: every step, or those named
#   scripts/check.sh --cargo-only   without the release build, when the release keeper owns it
set -euo pipefail
cd "$(dirname "$0")/.."
[ "${1:-}" != --cargo-only ] || set -- fmt clippy test
exec tools/gate.sh "$@"
