# VM / OVA -- SecureMail

Guest OS: **Ubuntu Server 24.04 LTS** (official cloud image), via
QEMU/KVM + cloud-init (NoCloud). Native build -- securemaild is
compiled from the same `securemaild.c` this box's own Dockerfile
compiles, run as a systemd service instead of a container process.

Flags are **static**, baked in once at provisioning time from a fixed
release secret (not a per-deployment secret like the Docker build
uses) -- every copy of the exported OVA has the same flags. The
release secret itself is never committed; `organizer/release-secret.txt`
(gitignored) holds it, and `organizer/verify.py` uses it to check
submissions.

## Layout

```
vm/
    images/            base cloud image (symlinked to the shared
                       _shared-vm-cache base image, gitignored)
    cloud-init/        user-data.yaml, meta-data.yaml, network-config.yaml
                       (committed -- this IS the reproducible setup)
    seed/              generated cloud-init seed.img (gitignored)
    disks/             the VM's writable qcow2 disk (gitignored, large)
    keys/              build-only SSH keypair (gitignored -- never shared
                       with players; regenerate your own if rebuilding)
    scripts/
        box.sh                full build in one command (create -> boot
                               -> provision -> verify -> export -> OVA)
        create-disk.sh         build the disk + seed from the base image
        boot-vm.sh             start the VM (host-only networking; also
                               forwards securemaild's own port to the
                               host, purely for build/test convenience)
        stop-vm.sh             clean shutdown
        provision.sh           (host) deploy the challenge via SSH
        remote-provision.sh    (runs inside the VM) compiles securemaild.c
                               and sets up the OS-level foothold chain --
                               a direct translation of docker/entrypoint.sh
        verify.sh               proves all 10 flags work (oracle attacks
                               driven from the host against the forwarded
                               service port; foothold/root over SSH)
        export-vm.sh            strips build-only tooling, fstrims, then
                               snapshots + flattens to a standalone qcow2
        export-ova.sh            package that into a standard OVA
```

`../scripts/padding_oracle_attack.py` (one level up, alongside
`check-flag-leak.sh`) is the real CBC padding-oracle attack `verify.sh`
runs against the live service -- the same technique a player runs, no
key or IV ever used or guessed.

## Build from source

```
cd vm
# put ubuntu-24.04-server-cloudimg-amd64.img in images/ first
# put your own ed25519 keypair in keys/ctfbuilder_ed25519[.pub],
# and reference the .pub in cloud-init/user-data.yaml
# generate a release secret: openssl rand -hex 32 > ../organizer/release-secret.txt
./scripts/box.sh
```

Or run the individual steps by hand (same sequence `box.sh` runs):
`create-disk.sh` -> `boot-vm.sh` -> `provision.sh` -> `verify.sh` ->
`export-vm.sh` -> `export-ova.sh`.

Before committing or uploading, run `../scripts/check-flag-leak.sh`
from the repo root to confirm no real flag value ever landed in the
tracked source tree.

## Using the pre-built OVA

Download the `.ova` from this repo's Releases page, then File > Import
Appliance in VirtualBox (or Open in VMware Workstation/Fusion). Power
it on and wait for boot (a minute or so) -- everything is already set
up, nothing to configure. Find its IP (depends on your chosen
networking mode) and connect to SecureMail on port 7435, or SSH on 22.

**This is an intentionally vulnerable machine. Import it only on an
isolated network.**
