#!/bin/bash
#
# Blaise Integration Test Runner for PDR Debugger (Launch Mode)
#
# Companion to ../integration (the FPC suite).  Programs here are compiled
# with the Blaise compiler (--backend native --debug-opdf), so this suite
# exercises the toolchain Blaise actually ships and drives the OPDF format
# forward.  New OPDF features are tested HERE; the FPC suite is frozen as an
# interop conformance backstop for the legacy type zoo Blaise deliberately
# dropped (ShortString/AnsiString/WideString/UnicodeString, stack objects).
#
# Each test is a triple:
#   <name>.pas       — a Blaise program (0-based strings, single UTF-8 string
#                      type, no inline var, Self.Method for recursion)
#   <name>.commands  — pdr commands piped on stdin
#   <name>.expected  — filtered, lower-cased, address-normalised baseline
#
# The .expected baselines are written for Blaise semantics; they are NOT
# copies of the FPC suite's baselines (0-based indexing, one string type,
# etc. change the printed output even for an "equivalent" program).
#

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

# Blaise lives beside the debugger repo by default; override with BLAISE_ROOT.
BLAISE_ROOT="${BLAISE_ROOT:-/nas/data/devel/new-pascal-compiler}"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

# Counters
PASSED=0
FAILED=0

PDR_BIN="${PDR_BIN:-$PROJECT_ROOT/pdr-cli/target/pdr}"
BLAISE="${BLAISE:-$BLAISE_ROOT/compiler/target/blaise}"
STDLIB_UNITS="$BLAISE_ROOT/stdlib/src/main/pascal"

# Another platform: PDR_TARGET is a Blaise --target, and PDR_RUNNER a command
# that runs pdr there, called as
#   $PDR_RUNNER <commands-file> <program> [program args]
# printing pdr's standard output (scripts/windows-pdr-run.sh for the Windows
# test VM).  The programs are cross-compiled here.
PDR_TARGET="${PDR_TARGET:-}"
PDR_RUNNER="${PDR_RUNNER:-}"
# Tests to skip, by name and space-separated, where the platform lacks what
# they need: hardware watchpoints (test_22_watchpoint) for an x64 program
# under emulation on Windows on Arm, as in the Windows test VM.
PDR_SKIP_TESTS="${PDR_SKIP_TESTS:-}"
SKIPPED=0
TARGET_ARGS=()
EXE_SUFFIX=""
if [ -n "$PDR_TARGET" ]; then
    TARGET_ARGS=(--target "$PDR_TARGET")
    [[ "$PDR_TARGET" == windows-* ]] && EXE_SUFFIX=".exe"
    if [ -z "$PDR_RUNNER" ]; then
        echo -e "${RED}ERROR: PDR_TARGET needs PDR_RUNNER, the command that runs pdr there${NC}"
        exit 1
    fi
fi

echo "=== PDR Blaise Integration Test Runner (Launch Mode) ==="
echo

if [ -z "$PDR_RUNNER" ] && [ ! -f "$PDR_BIN" ]; then
    echo -e "${RED}ERROR: PDR binary not found: $PDR_BIN${NC}"
    exit 1
fi

if [ ! -x "$BLAISE" ]; then
    echo -e "${RED}ERROR: Blaise compiler not found: $BLAISE${NC}"
    echo "Set BLAISE or BLAISE_ROOT, or build it (pasbuild compile -m blaise-compiler)."
    exit 1
fi

# Filter non-deterministic output.
# pdr runs in --source mode (see run_test), which suppresses the banner and the
# '(pdr) ' prompt, so no prompt-stripping is needed here — only address
# normalisation and selecting result lines.
filter_output() {
    sed -E 's/ \(0x[0-9A-Fa-f ]+\)//' | \
    sed -E 's/\(\$[0-9A-Fa-f]+\)/(<ptr>)/' | \
    grep -E '^(([A-Za-z(][A-Za-z0-9_.]+(\[[A-Za-z0-9_]+\](\.[A-Za-z0-9_]+)*)* = |[-A-Za-z(][A-Za-z0-9_.]+[A-Za-z0-9_. +*/()<>-]*= (-?[0-9]|True|False|nil|'"'"'|\$))|(\[INFO\] )?[Ss]tepped to line:|(\[INFO\] )?[Rr]eturned to:|\[CALLSTACK\]|#[0-9]+ |Exception: [A-Za-z]+ —|Runtime error [0-9]+: |  (raised )?at [A-Za-z0-9_./-]+:[0-9]+$|(=>|  ) +[0-9]+($|  ))' | \
    grep -v '<unknown>' | \
    sed 's/^\[INFO\] //' || true
}

run_test() {
    local test_name=$1
    local test_base="${test_name%.pas}"

    echo -e "${YELLOW}Running: $test_base${NC}"

    if [[ " $PDR_SKIP_TESTS " == *" $test_base "* ]]; then
        echo -e "${YELLOW}  SKIPPED: listed in PDR_SKIP_TESTS${NC}"
        SKIPPED=$((SKIPPED + 1))
        return 0
    fi

    # Compile with Blaise (native backend, OPDF debug info embedded).
    # Blaise links the executable directly — no separate QBE/gcc step.
    echo "  [1/3] Compiling (Blaise)..."
    if ! "$BLAISE" \
            --source "$test_name" \
            --output "$test_base" \
            --backend native --debug-opdf "${TARGET_ARGS[@]}" \
            --unit-path "$STDLIB_UNITS" \
            > "$test_base.compile.log" 2>&1; then
        echo -e "${RED}  FAILED: Compilation${NC}"
        cat "$test_base.compile.log"
        FAILED=$((FAILED + 1))
        return 1
    fi

    # Run PDR with commands via --source (batch-style): pdr suppresses the
    # banner and '(pdr) ' prompt in this mode, and collects multi-line blocks
    # like 'commands N ... end' from the script.  Read stdout ONLY (status and
    # diagnostics go to stderr): merging them with 2>&1 risks splicing a
    # partial stderr line into a result line, since the two streams buffer
    # independently.
    #
    # An optional <name>.args holds the program's arguments (one line, split
    # on whitespace), passed after the binary; pdr then starts the program
    # itself, so such a test's commands begin without 'run'.
    #
    # pdr must exit with status 0: a crash in pdr (an unhandled exception
    # exits with 217) fails the test even when the filtered output matches.
    echo "  [2/3] Running PDR..."
    if [ -f "$test_base.commands" ]; then
        local prog_args=()
        if [ -f "$test_base.args" ]; then
            read -r -a prog_args < "$test_base.args"
        fi
        if [ -n "$PDR_RUNNER" ]; then
            "$PDR_RUNNER" "$test_base.commands" "$test_base$EXE_SUFFIX" "${prog_args[@]}" 2>/dev/null \
                | filter_output > "$test_base.actual"
        else
            "$PDR_BIN" --source "$test_base.commands" "$test_base" "${prog_args[@]}" 2>/dev/null \
                | filter_output > "$test_base.actual"
        fi
        local pdr_status=${PIPESTATUS[0]}
        if [ "$pdr_status" -ne 0 ]; then
            echo -e "${RED}  ✗ FAILED: pdr exited with status $pdr_status${NC}"
            FAILED=$((FAILED + 1))
            return 1
        fi
    else
        echo -e "${YELLOW}  No commands file${NC}"
        return 0
    fi

    # Compare (case-insensitive for Pascal, address-normalized).
    echo "  [3/3] Comparing output..."
    if [ -f "$test_base.expected" ]; then
        if diff -u <(sed -E 's/@\$[0-9A-Fa-f]+/@$<addr>/g' "$test_base.expected" | tr '[:upper:]' '[:lower:]') \
                   <(sed -E 's/@\$[0-9A-Fa-f]+/@$<addr>/g' "$test_base.actual" | tr '[:upper:]' '[:lower:]') > "$test_base.diff"; then
            echo -e "${GREEN}  ✓ PASSED${NC}"
            PASSED=$((PASSED + 1))
            return 0
        else
            echo -e "${RED}  ✗ FAILED${NC}"
            cat "$test_base.diff"
            FAILED=$((FAILED + 1))
            return 1
        fi
    else
        echo -e "${YELLOW}  SKIPPED: No expected file${NC}"
        return 0
    fi
}

cd "$SCRIPT_DIR"

if [ $# -eq 1 ]; then
    TEST_NAME=$1
    [[ ! "$TEST_NAME" =~ \.pas$ ]] && TEST_NAME="${TEST_NAME}.pas"
    run_test "$TEST_NAME"
else
    for test_file in test_*_*.pas; do
        [ -f "$test_file" ] && run_test "$test_file" && echo
    done
fi

echo "==================================="
echo -e "Passed: ${GREEN}$PASSED${NC}"
echo -e "Failed: ${RED}$FAILED${NC}"
[ $SKIPPED -gt 0 ] && echo -e "Skipped: ${YELLOW}$SKIPPED${NC}"
echo "==================================="

[ $FAILED -eq 0 ] && exit 0 || exit 1
