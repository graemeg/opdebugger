#!/bin/bash
#
# windows-pdr-dap.sh -- pdr-dap in the Windows test VM, for the DAP suite's
# PDR_DAP and PDR_STAGE hooks.
#
#   scripts/windows-pdr-dap.sh                 run pdr-dap.exe in the guest
#   scripts/windows-pdr-dap.sh stage <file>... copy files into the guest
#
# With no arguments it copies pdr-dap.exe (PDR_WIN_PDR_DAP) into a work
# directory in the guest when it changed, then runs it over ssh: the
# protocol passes through ssh's standard input and output, and pdr-dap's
# standard error (its messages and the debuggee's output) comes back as
# ssh's.
#
# 'stage' copies files into the same directory and prints each one's path
# in the guest, one a line, for a launch request or a breakpoint's source.
#
# The guest is the Windows 11 ARM64 VM that Blaise's scripts/windows-vm.sh
# drives (x64 programs run under Windows' emulation).  Environment:
#
#   PDR_WIN_PDR_DAP   the Windows pdr-dap.exe to run (required to run it)
#   PDR_WIN_KEY       ssh key (default ~/.ssh/blaise_windows)
#   PDR_WIN_PORT      ssh port (default 2222)
#   PDR_WIN_USER      guest user (default blaise)
#   PDR_WIN_DIR       guest work directory (default C:/blaise-test/pdr-dap)
#
set -e

KEY="${PDR_WIN_KEY:-$HOME/.ssh/blaise_windows}"
PORT="${PDR_WIN_PORT:-2222}"
USER_HOST="${PDR_WIN_USER:-blaise}@127.0.0.1"
DIR="${PDR_WIN_DIR:-C:/blaise-test/pdr-dap}"
WINDIR="${DIR//\//\\}"
SSH_OPTS=(-i "$KEY" -p "$PORT" -o BatchMode=yes -o StrictHostKeyChecking=no
          -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
SCP_OPTS=(-q -i "$KEY" -P "$PORT" -o BatchMode=yes -o StrictHostKeyChecking=no
          -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

make_dir() {
    ssh "${SSH_OPTS[@]}" "$USER_HOST" "if not exist \"$WINDIR\" mkdir \"$WINDIR\"" \
        < /dev/null > /dev/null
}

if [ "$1" = "stage" ]; then
    shift
    make_dir
    scp "${SCP_OPTS[@]}" "$@" "$USER_HOST:$DIR/" < /dev/null
    for F in "$@"; do echo "$DIR/$(basename "$F")"; done
    exit 0
fi

if [ -z "$PDR_WIN_PDR_DAP" ]; then
    echo "usage: PDR_WIN_PDR_DAP=<pdr-dap.exe> $0 [stage <file>...]" >&2
    exit 2
fi

# pdr-dap.exe only when it changed: compare sizes and the modification time.
# ssh must not read the protocol stream before pdr-dap does.
STAMP="$(stat -f '%z-%m' "$PDR_WIN_PDR_DAP" 2>/dev/null || stat -c '%s-%Y' "$PDR_WIN_PDR_DAP")"
if [ "$(cat "${PDR_WIN_PDR_DAP}.staged" 2>/dev/null)" != "$STAMP" ]; then
    make_dir
    scp "${SCP_OPTS[@]}" "$PDR_WIN_PDR_DAP" "$USER_HOST:$DIR/pdr-dap.exe" < /dev/null
    echo "$STAMP" > "${PDR_WIN_PDR_DAP}.staged"
fi
exec ssh "${SSH_OPTS[@]}" "$USER_HOST" "cd /d \"$WINDIR\" && pdr-dap.exe"
