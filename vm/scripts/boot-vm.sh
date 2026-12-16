#!/usr/bin/env bash
# boot-vm.sh — starts this box's VM in the background, host-only
# networking (QEMU user-mode NAT). Only SSH (for build/provisioning) is
# forwarded to the host -- the box's own SecureMail service is reached
# by SSHing in and testing against localhost there, or (for real play,
# once this VM is exported as an OVA) via whatever networking the
# importing hypervisor is configured with.
set -euo pipefail
cd "$(dirname "$0")/.."

DISK="disks/iv-expert-securemail.qcow2"
SEED="seed/seed.img"
PIDFILE="disks/vm.pid"
MONITOR="disks/monitor.sock"
LOG="logs/vm-console.log"
SSH_PORT=2216
# securemaild's own port is ALSO forwarded to the host -- unlike
# SSH-only forwarding on earlier boxes, this box's padding-oracle
# attack is far less painful to drive directly from the host (plain
# python3, no SSH-layer shell-quoting of raw binary ciphertext) than
# through an SSH-wrapped heredoc. Purely a build/test-rig convenience;
# the exported OVA's real networking is whatever the importing
# hypervisor is configured with (see vm/README.md).
SVC_PORT=7435

if [ ! -f "$DISK" ] || [ ! -f "$SEED" ]; then
  echo "Missing $DISK or $SEED. Run ./scripts/create-disk.sh first." >&2
  exit 1
fi

if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
  echo "VM already running (pid $(cat "$PIDFILE"))." >&2
  exit 1
fi

mkdir -p logs

ACCEL="tcg"
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
  ACCEL="kvm"
fi
echo "Using acceleration: $ACCEL"

qemu-system-x86_64 \
  -name iv-expert-securemail \
  -machine type=q35,accel=$ACCEL \
  -cpu max \
  -m 1024 \
  -smp 2 \
  -drive file="$DISK",if=virtio,format=qcow2,discard=unmap,detect-zeroes=unmap \
  -drive file="$SEED",if=virtio,format=raw \
  -netdev user,id=net0,hostfwd=tcp:127.0.0.1:$SSH_PORT-:22,hostfwd=tcp:127.0.0.1:$SVC_PORT-:$SVC_PORT \
  -device virtio-net-pci,netdev=net0 \
  -display none \
  -serial file:"$LOG" \
  -monitor unix:"$MONITOR",server,nowait \
  -pidfile "$PIDFILE" \
  -daemonize

echo "VM starting (pid $(cat "$PIDFILE"))."
echo "Console log: vm/$LOG"
echo "SSH (build/provisioning only): ssh -i keys/ctfbuilder_ed25519 -p $SSH_PORT ctfbuilder@127.0.0.1"
echo "SecureMail (securemaild, forwarded for build/test): 127.0.0.1:$SVC_PORT"
echo "Stop with: ./scripts/stop-vm.sh"
