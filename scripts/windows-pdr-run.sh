#!/bin/bash
#
# windows-pdr-run.sh -- run one pdr session in the Windows test VM, for the
# integration suites' PDR_RUNNER hook.
#
#   scripts/windows-pdr-run.sh <commands-file> <program.exe> [program args]
#
# Copies pdr.exe (PDR_WIN_PDR), the commands file, the program and its
# source (the .pas beside the commands file, for source listings) into a
# work directory in the guest, runs
#
#   pdr.exe --source <commands> <program.exe> [args]
#
# there, and prints pdr's standard output with CRLF line ends turned into
# LF.  pdr's standard error is passed through; the exit status is pdr's.
#
# The guest is the Windows 11 ARM64 VM that Blaise's scripts/windows-vm.sh
# drives (x64 programs run under Windows' emulation).  Environment:
#
#   PDR_WIN_PDR       the Windows pdr.exe to run (required)
#   PDR_WIN_KEY       ssh key (default ~/.ssh/blaise_windows)
#   PDR_WIN_PORT      ssh port (default 2222)
#   PDR_WIN_USER      guest user (default blaise)
#   PDR_WIN_DIR       guest work directory (default C:/blaise-test/pdr-it)
#
set -e

KEY="${PDR_WIN_KEY:-$HOME/.ssh/blaise_windows}"
PORT="${PDR_WIN_PORT:-2222}"
USER_HOST="${PDR_WIN_USER:-blaise}@127.0.0.1"
DIR="${PDR_WIN_DIR:-C:/blaise-test/pdr-it}"
WINDIR="${DIR//\//\\}"
SSH_OPTS=(-i "$KEY" -p "$PORT" -o BatchMode=yes -o StrictHostKeyChecking=no
          -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
SCP_OPTS=(-q -i "$KEY" -P "$PORT" -o BatchMode=yes -o StrictHostKeyChecking=no
          -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

if [ $# -lt 2 ] || [ -z "$PDR_WIN_PDR" ]; then
    echo "usage: PDR_WIN_PDR=<pdr.exe> $0 <commands-file> <program.exe> [args]" >&2
    exit 2
fi

CMDS=$1; PROG=$2; shift 2
SRC="${CMDS%.commands}.pas"

ssh "${SSH_OPTS[@]}" "$USER_HOST" "if not exist \"$WINDIR\" mkdir \"$WINDIR\"" >/dev/null
FILES=("$CMDS" "$PROG")
[ -f "$SRC" ] && FILES+=("$SRC")
# pdr.exe only when it changed: compare sizes and the modification time
STAMP="$(stat -f '%z-%m' "$PDR_WIN_PDR" 2>/dev/null || stat -c '%s-%Y' "$PDR_WIN_PDR")"
if [ "$(cat "${PDR_WIN_PDR}.staged" 2>/dev/null)" != "$STAMP" ]; then
    FILES+=("$PDR_WIN_PDR")
    echo "$STAMP" > "${PDR_WIN_PDR}.staged"
fi
scp "${SCP_OPTS[@]}" "${FILES[@]}" "$USER_HOST:$DIR/"

ARGS=""
for A in "$@"; do ARGS="$ARGS \"$A\""; done
set +e
ssh "${SSH_OPTS[@]}" "$USER_HOST" \
    "cd /d \"$WINDIR\" && pdr.exe --source \"$(basename "$CMDS")\" \"$(basename "$PROG")\"$ARGS" \
    | tr -d '\r'
exit "${PIPESTATUS[0]}"
