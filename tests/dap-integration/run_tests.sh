#!/bin/bash
#
# pdr-dap end-to-end tests: build Blaise programs with OPDF debug
# information and drive pdr-dap over the Debug Adapter Protocol.
#
#   BLAISE=<blaise> [PDR_DAP=<pdr-dap>] tests/dap-integration/run_tests.sh
#
# Needs python3 (the DAP client) and a built pdr-dap (pasbuild compile).
#
# Another platform: PDR_TARGET is a Blaise --target for the programs, which
# are cross-compiled here; PDR_DAP a command that runs pdr-dap there over
# its standard input and output; and PDR_STAGE a command that copies files
# there and prints their paths there (scripts/windows-pdr-dap.sh, run with
# no arguments and with 'stage', for the Windows test VM).

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
BLAISE_ROOT="${BLAISE_ROOT:-/nas/data/devel/new-pascal-compiler}"
BLAISE="${BLAISE:-$BLAISE_ROOT/compiler/target/blaise}"
STDLIB_UNITS="$BLAISE_ROOT/stdlib/src/main/pascal"
ADAPTER="${PDR_DAP:-$PROJECT_ROOT/pdr-dap/target/pdr-dap}"
SOURCE="$PROJECT_ROOT/tests/integration-blaise/test_11_callstack.pas"
WORK="$SCRIPT_DIR/target"
PDR_TARGET="${PDR_TARGET:-}"
PDR_STAGE="${PDR_STAGE:-}"
TARGET_ARGS=()
EXE_SUFFIX=""
if [ -n "$PDR_TARGET" ]; then
    TARGET_ARGS=(--target "$PDR_TARGET")
    [[ "$PDR_TARGET" == windows-* ]] && EXE_SUFFIX=".exe"
    [ -n "$PDR_STAGE" ] || { echo "PDR_TARGET needs PDR_STAGE"; exit 1; }
fi

# Where the debugger sees a file: here, or staged on the target.
there() {
    if [ -n "$PDR_STAGE" ]; then "$PDR_STAGE" stage "$1"; else echo "$1"; fi
}

[ -x "$ADAPTER" ] || { echo "pdr-dap not built: $ADAPTER"; exit 1; }
[ -x "$BLAISE" ] || { echo "Blaise compiler not found: $BLAISE"; exit 1; }
mkdir -p "$WORK"
"$BLAISE" --source "$SOURCE" --output "$WORK/test_11_callstack" \
    --backend native --debug-opdf "${TARGET_ARGS[@]}" --unit-path "$STDLIB_UNITS" > "$WORK/compile.log" 2>&1 \
    || { cat "$WORK/compile.log"; exit 1; }
python3 -I "$SCRIPT_DIR/dap_session_test.py" "$ADAPTER" "$(there "$WORK/test_11_callstack$EXE_SUFFIX")" "$(there "$SOURCE")"

# Pause while continue is blocked, then disconnect while paused.
LOOP_SOURCE="$SCRIPT_DIR/programs/dap_loop.pas"
"$BLAISE" --source "$LOOP_SOURCE" --output "$WORK/dap_loop" \
    --backend native --debug-opdf "${TARGET_ARGS[@]}" --unit-path "$STDLIB_UNITS" > "$WORK/compile-loop.log" 2>&1 \
    || { cat "$WORK/compile-loop.log"; exit 1; }
python3 -I "$SCRIPT_DIR/dap_pause_test.py" "$ADAPTER" "$(there "$WORK/dap_loop$EXE_SUFFIX")"

# A routine's parameters in an "Arguments" scope, apart from its locals.
SCOPES_SOURCE="$PROJECT_ROOT/tests/integration-blaise/test_42_step_into_managed.pas"
"$BLAISE" --source "$SCOPES_SOURCE" --output "$WORK/test_42_step_into_managed" \
    --backend native --debug-opdf "${TARGET_ARGS[@]}" --unit-path "$STDLIB_UNITS" > "$WORK/compile-scopes.log" 2>&1 \
    || { cat "$WORK/compile-scopes.log"; exit 1; }
python3 -I "$SCRIPT_DIR/dap_scopes_test.py" "$ADAPTER" "$(there "$WORK/test_42_step_into_managed$EXE_SUFFIX")" "$(there "$SCOPES_SOURCE")"

# A virtual property getter dispatches on the runtime class; a descendant
# lists its inherited properties (GitHub issue #10).
PROPS_SOURCE="$PROJECT_ROOT/tests/integration-blaise/test_48_virtual_property_getter.pas"
"$BLAISE" --source "$PROPS_SOURCE" --output "$WORK/test_48_virtual_property_getter" \
    --backend native --debug-opdf "${TARGET_ARGS[@]}" --unit-path "$STDLIB_UNITS" > "$WORK/compile-props.log" 2>&1 \
    || { cat "$WORK/compile-props.log"; exit 1; }
python3 -I "$SCRIPT_DIR/dap_property_test.py" "$ADAPTER" "$(there "$WORK/test_48_virtual_property_getter$EXE_SUFFIX")" "$(there "$PROPS_SOURCE")"

# A watch expression may follow an array index with a field access or a
# further index, and a field access with an index.
INDEX_SOURCE="$PROJECT_ROOT/tests/integration-blaise/test_49_index_then_field.pas"
"$BLAISE" --source "$INDEX_SOURCE" --output "$WORK/test_49_index_then_field" \
    --backend native --debug-opdf "${TARGET_ARGS[@]}" --unit-path "$STDLIB_UNITS" > "$WORK/compile-index.log" 2>&1 \
    || { cat "$WORK/compile-index.log"; exit 1; }
python3 -I "$SCRIPT_DIR/dap_index_test.py" "$ADAPTER" "$(there "$WORK/test_49_index_then_field$EXE_SUFFIX")" "$(there "$INDEX_SOURCE")"
