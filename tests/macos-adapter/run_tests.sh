#!/bin/bash
#
# macOS AArch64 process-control adapter tests.
#
# Builds the C debuggee with clang and the test driver with Blaise, then
# runs the driver against the debuggee.  The debuggee needs no Pascal
# compiler and no OPDF, so it isolates TMacOSMachAdapter from the rest of
# the toolchain.
#
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUT="$SCRIPT_DIR/target"

# Blaise lives beside the debugger repo by default; override with BLAISE_ROOT
# or BLAISE, as the integration-blaise suite does.
BLAISE_ROOT="${BLAISE_ROOT:-/nas/data/devel/new-pascal-compiler}"
BLAISE="${BLAISE:-$BLAISE_ROOT/compiler/target/blaise}"

if [ "$(uname -s)-$(uname -m)" != "Darwin-arm64" ]; then
    echo "SKIPPED: macOS arm64 only"
    exit 0
fi

if [ ! -x "$BLAISE" ]; then
    echo "ERROR: Blaise compiler not found: $BLAISE (set BLAISE or BLAISE_ROOT)"
    exit 1
fi

mkdir -p "$OUT"
clang -O0 -o "$OUT/target" "$SCRIPT_DIR/target.c"
# task_for_pid needs the debuggee's consent, as Blaise --debug-opdf gives it
codesign -s - -f --entitlements "$SCRIPT_DIR/get-task-allow.plist" "$OUT/target" 2>/dev/null
(cd "$OUT" && "$BLAISE" --source "$SCRIPT_DIR/test_macos_adapter.pas" \
    --output "$OUT/test_macos_adapter" \
    --unit-path "$PROJECT_ROOT/opdf-lib/src/main/pascal" \
    --unit-path "$PROJECT_ROOT/pdr-core/src/main/pascal" \
    --unit-path "$PROJECT_ROOT/pdr-adapters/src/main/pascal") > "$OUT/compile.log" 2>&1 \
    || { cat "$OUT/compile.log"; exit 1; }

"$OUT/test_macos_adapter" "$OUT/target"
