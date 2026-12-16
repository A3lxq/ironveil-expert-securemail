#!/usr/bin/env bash
# box.sh — full build from a clean checkout: create the disk, boot,
# wait for cloud-init, provision, verify, export, and build the OVA,
# all in one command. Delegates to the real per-step scripts rather
# than duplicating their logic.
#
# Assumes: vm/images/ubuntu-24.04-server-cloudimg-amd64.img and
# vm/keys/ctfbuilder_ed25519[.pub] already present (see README.md),
# and organizer/release-secret.txt already generated
# (openssl rand -hex 32 > organizer/release-secret.txt).
set -euo pipefail
cd "$(dirname "$0")/.."

BASE_IMAGE="images/ubuntu-24.04-server-cloudimg-amd64.img"
KEY="keys/ctfbuilder_ed25519"
SECRET_FILE="../organizer/release-secret.txt"

if [ ! -f "$BASE_IMAGE" ]; then
  echo "Missing $BASE_IMAGE." >&2
  exit 1
fi
if [ ! -f "$KEY" ]; then
  echo "Missing $KEY." >&2
  exit 1
fi
if [ ! -f "$SECRET_FILE" ]; then
  echo "Missing $SECRET_FILE -- generate one: openssl rand -hex 32 > $SECRET_FILE" >&2
  exit 1
fi

echo "== [1/6] Creating VM disk =="
./scripts/create-disk.sh --force

echo "== [2/6] Booting VM =="
./scripts/boot-vm.sh

echo "== [3/6] Provisioning (waits for SSH + cloud-init internally) =="
./scripts/provision.sh

echo "== [4/6] Verifying all flags end-to-end =="
./scripts/verify.sh

echo "== [5/6] Exporting standalone qcow2 =="
./scripts/export-vm.sh

echo "== [6/6] Building the OVA =="
./scripts/export-ova.sh

echo
echo "Build complete: dist/*.ova"
echo "Next: upload to this repo's GitHub Releases, then clean up local"
echo "build artifacts (disks/, seed/, dist/) before starting another box."
