#!/usr/bin/env bash
# export-vm.sh — strips build-only tooling out of the guest (it only
# ever needed gcc/libc6-dev/libssl-dev to compile securemaild once),
# fstrims the filesystem so those freed blocks actually get released
# back to the qcow2 image, then snapshots the provisioned, verified
# state and flattens it into one standalone qcow2. Flags here are
# STATIC (release-secret-derived, baked in at provision time) -- no
# per-deployment secret to wipe, unlike the orchestrator's own
# per-team Docker build.
set -euo pipefail
cd "$(dirname "$0")/.."

DISK="disks/iv-expert-securemail.qcow2"
OUT_DIR="dist"
OUT_IMAGE="$OUT_DIR/iv-expert-securemail-ctf.qcow2"
KEY="keys/ctfbuilder_ed25519"
PORT=2216
HOST="ctfbuilder@127.0.0.1"
SSH_OPTS=(-i "$KEY" -p "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10)

if [ ! -f "$DISK" ]; then
  echo "Missing $DISK. Build the VM first." >&2
  exit 1
fi

echo "== Removing build-only tooling from the guest (gcc/libc6-dev/libssl-dev) =="
ssh "${SSH_OPTS[@]}" "$HOST" '
  # securemaild dynamically links libssl3/libcrypto3 at runtime but apt
  # only knows about libssl-dev (its build-time -dev package) as the
  # "manually installed" anchor -- mark the runtime libs manual FIRST so
  # autoremove below does not treat them as orphaned and remove them too.
  sudo apt-mark manual libssl3 >/dev/null 2>&1 || true
  sudo apt-get purge -y gcc gcc-12 cpp cpp-12 libc6-dev libssl-dev >/dev/null 2>&1 || true
  sudo apt-get autoremove -y >/dev/null 2>&1 || true
  sudo apt-get clean
  sudo rm -rf /var/lib/apt/lists/* /tmp/*
  sudo journalctl --rotate >/dev/null 2>&1 || true
  sudo journalctl --vacuum-time=1s >/dev/null 2>&1 || true
'

echo "== fstrim so freed blocks are actually released back to the qcow2 image =="
ssh "${SSH_OPTS[@]}" "$HOST" 'sudo fstrim -av'

echo "== Stopping the VM (export needs the disk's write lock) =="
./scripts/stop-vm.sh

mkdir -p "$OUT_DIR"
echo "== Flattening into a standalone, compressed image =="
rm -f "$OUT_IMAGE"
qemu-img convert -O qcow2 -c "$DISK" "$OUT_IMAGE"

echo "== Checksumming =="
(cd "$OUT_DIR" && sha256sum "$(basename "$OUT_IMAGE")" > SHA256SUMS)

echo
echo "Done. Next: ./scripts/export-ova.sh"
ls -lh "$OUT_DIR"
