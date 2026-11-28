#!/bin/bash
# linux-qemu.sh — a Debian 12 amd64 VM under QEMU full-system emulation
# (TCG), for running pdr against a real x86-64 Linux kernel from an Apple
# Silicon Mac.  OrbStack's x86-64 machines run under Rosetta, which does not
# implement ptrace (every PTRACE_POKETEXT/GETREGS fails), so pdr can be BUILT
# there but must be TESTED here.
#
#   scripts/linux-qemu.sh setup     download the Debian genericcloud image,
#                                   generate an ssh key and a NoCloud seed,
#                                   create an overlay disk and boot it until
#                                   ssh answers
#   scripts/linux-qemu.sh start     boot the VM (headless, daemonised)
#   scripts/linux-qemu.sh stop      shut the VM down (poweroff, then kill)
#   scripts/linux-qemu.sh status    is it running, does ssh answer
#   scripts/linux-qemu.sh ssh [cmd] shell (or one command) in the VM, as the
#                                   image's default `debian` user (sudo
#                                   without a password)
#   scripts/linux-qemu.sh destroy   stop the VM and delete its overlay disk
#                                   (the downloaded base image is kept)
#
# Running the suites: stage a tree holding a Linux Blaise (compiler/target/
# blaise plus compiler/src/main/pascal and stdlib/src/main/pascal), this
# repository and the Linux pdr-cli/target/pdr and pdr-dap/target/pdr-dap
# (built on any x86-64 Linux, e.g. an OrbStack machine), then:
#
#   tar cz -C <stage> . | scripts/linux-qemu.sh ssh \
#     'mkdir -p ~/work && tar xz -C ~/work && cd ~/work/opdebugger &&
#      BLAISE_ROOT=~/work/blaise BLAISE=~/work/blaise/compiler/target/blaise \
#        bash tests/integration-blaise/run_tests.sh'
#
# The seed is attached as a virtio disk, not a CD-ROM: Debian's cloud kernel
# has no driver for QEMU's emulated SATA CD-ROM, so cloud-init would never
# see it (and fall back to DataSourceNone, leaving no ssh host keys).
#
# Needs qemu-system-x86_64 + qemu-img (brew install qemu) and hdiutil
# (macOS) for the seed image.
#
# Environment: PDR_LINUX_VM_DIR (default ~/.cache/pdr-linux-qemu),
#              PDR_LINUX_SSH_PORT (host port forwarded to guest 22, default
#              2224), PDR_LINUX_CPUS (default 4), PDR_LINUX_MEM (MiB,
#              default 4096).
set -euo pipefail

DIR=${PDR_LINUX_VM_DIR:-$HOME/.cache/pdr-linux-qemu}
PORT=${PDR_LINUX_SSH_PORT:-2224}
CPUS=${PDR_LINUX_CPUS:-4}
MEM=${PDR_LINUX_MEM:-4096}
IMG_URL=https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2
BASE=$DIR/debian-12-genericcloud-amd64.qcow2
DISK=$DIR/disk.qcow2
SEED=$DIR/seed.iso
KEY=$DIR/id_ed25519
PIDFILE=$DIR/qemu.pid
CONSOLE=$DIR/console.log

die() { echo "linux-qemu: $*" >&2; exit 1; }
command -v qemu-system-x86_64 >/dev/null || die "qemu-system-x86_64 not found: brew install qemu"

SSH_OPTS=(-i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
          -o LogLevel=ERROR -o ConnectTimeout=10 -o ServerAliveInterval=30)
vm_ssh() { ssh "${SSH_OPTS[@]}" -p "$PORT" debian@localhost "$@"; }
running() { [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; }
ssh_up() { vm_ssh -o ConnectTimeout=5 -o BatchMode=yes true >/dev/null 2>&1; }

# wait_ssh <timeout-seconds>
wait_ssh() {
  local t0=$SECONDS
  echo ">> waiting for ssh on localhost:$PORT (console: $CONSOLE)"
  until ssh_up; do
    running || die "the VM exited during boot (see $CONSOLE)"
    (( SECONDS - t0 > $1 )) && die "ssh did not answer within $1s (see $CONSOLE)"
    sleep 5
  done
  echo ">> ssh up after $((SECONDS - t0))s"
}

make_seed() {
  [ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N '' -C pdr-linux-qemu -f "$KEY"
  local d="$DIR/seed"
  rm -rf "$d" "$SEED"; mkdir -p "$d"
  printf 'instance-id: pdr-linux-qemu\nlocal-hostname: pdr-linux\n' > "$d/meta-data"
  printf '#cloud-config\nssh_authorized_keys:\n  - %s\n' "$(cat "$KEY.pub")" > "$d/user-data"
  : > "$d/vendor-data"
  hdiutil makehybrid -quiet -iso -joliet -iso-volume-name cidata \
    -joliet-volume-name cidata -default-volume-name cidata -o "$SEED" "$d"
}

start_vm() {
  if running; then echo "already running (pid $(cat "$PIDFILE"))"; return; fi
  [ -f "$DISK" ] || die "no VM disk: run scripts/linux-qemu.sh setup"
  : > "$CONSOLE"
  echo ">> booting Debian 12 ($CPUS cpus, ${MEM}M, TCG) -- ssh localhost:$PORT"
  qemu-system-x86_64 \
    -machine q35 -accel tcg,thread=multi -cpu max -smp "$CPUS" -m "$MEM" \
    -drive file="$DISK",if=virtio,format=qcow2 \
    -drive file="$SEED",if=virtio,format=raw,readonly=on \
    -netdev user,id=net0,hostfwd=tcp:127.0.0.1:"$PORT"-:22 \
    -device virtio-net-pci,netdev=net0 \
    -display none -serial file:"$CONSOLE" \
    -pidfile "$PIDFILE" -daemonize
}

stop_vm() {
  running || { echo "not running"; return; }
  vm_ssh 'sudo poweroff' >/dev/null 2>&1 || true
  local i
  for i in $(seq 1 30); do running || break; sleep 1; done
  if running; then kill "$(cat "$PIDFILE")" || true; fi
  rm -f "$PIDFILE"
  echo ">> stopped"
}

cmd=${1:-}; shift || true
case "$cmd" in
  setup)
    command -v qemu-img >/dev/null || die "qemu-img not found: brew install qemu"
    mkdir -p "$DIR"
    if [ ! -f "$BASE" ]; then
      echo ">> downloading $(basename "$BASE")"
      curl -fL --progress-bar -C - -o "$BASE.part" "$IMG_URL"
      mv "$BASE.part" "$BASE"
      chmod a-w "$BASE"
    fi
    make_seed
    [ -f "$DISK" ] || qemu-img create -q -f qcow2 -F qcow2 -b "$BASE" "$DISK" 20G
    start_vm
    wait_ssh 1800
    vm_ssh 'uname -a'
    ;;
  start)   start_vm; wait_ssh 1800 ;;
  stop)    stop_vm ;;
  status)
    if running; then
      echo "running (pid $(cat "$PIDFILE"))"
      if ssh_up; then echo "ssh answers on localhost:$PORT"; else echo "ssh not answering"; fi
    else
      echo "not running"; exit 1
    fi
    ;;
  ssh)     vm_ssh "$@" ;;
  destroy) stop_vm; rm -f "$DISK"; echo ">> overlay disk removed (base image kept)" ;;
  *)       echo "usage: $0 setup|start|stop|status|ssh [cmd]|destroy" >&2; exit 2 ;;
esac
