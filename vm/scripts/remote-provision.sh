#!/usr/bin/env bash
# remote-provision.sh — runs INSIDE the guest (invoked by provision.sh
# over SSH as ctfbuilder, with sudo). Native build: compiles the same
# securemaild.c this box's own Docker build compiles, no Docker anywhere
# -- a direct translation of docker/entrypoint.sh. Idempotent.
#
# Flags are STATIC (same convention as every other VM on this
# platform): derived once from a fixed release secret at provisioning
# time, baked into this image -- not per-deployment-secret like the
# Docker build. Reuses the box's own real flags/generate_flags.py
# verbatim (scp'd in by provision.sh), so there's exactly one place
# the HMAC formula lives, not two.
set -euo pipefail

: "${RELEASE_SECRET:?RELEASE_SECRET must be passed in (never hardcode it here -- this script is public)}"
export CTF_SECRET="$RELEASE_SECRET"
SVC_PASSWORD="CBC-Oracle-Fatal1"  # fixed/narrative -- same value the UNWRAP padding-oracle attack leaks out of the INBOX envelope (matches the Docker build exactly)

flag() { python3 /tmp/generate_flags.py "$1"; }

echo "[*] Initializing Ironveil Systems SecureMail relay service..."

echo "== Compiling securemaild =="
sudo gcc -O2 -o /opt/securemaild /tmp/securemaild.c -lssl -lcrypto
sudo strip /opt/securemaild

echo "== Binary-patching flag 2 into the compiled securemaild =="
sudo python3 - "$(flag 2)" <<'PYEOF'
import sys
real_flag = sys.argv[1].encode()
assert len(real_flag) == 15, f"flag must be exactly 15 bytes, got {len(real_flag)}"
placeholder = b"HLC{XXXXXXXXXX}"
with open("/opt/securemaild", "rb") as f:
    data = f.read()
assert placeholder in data, "placeholder not found in binary -- build changed?"
data = data.replace(placeholder, real_flag)
with open("/opt/securemaild", "wb") as f:
    f.write(data)
PYEOF
sudo chmod 755 /opt/securemaild

echo "== svc_securemail account (also the SSH foothold) =="
sudo id -u svc_securemail >/dev/null 2>&1 || sudo useradd -m -s /bin/bash svc_securemail
echo "svc_securemail:${SVC_PASSWORD}" | sudo chpasswd

echo "== svc_securemail's home: SSH foothold (flag 6) + privesc hint (flag 7) =="
HOME_DIR="/home/svc_securemail"
flag 6 | sudo tee "$HOME_DIR/user.txt" >/dev/null

sudo tee "$HOME_DIR/notes.txt" >/dev/null <<EOF
To-do:
- Flagged this again in the audit thread: UNWRAP was only ever meant
  to let relay nodes fail fast on a torn envelope before attempting a
  full decode. Nobody on the crypto team seems to realize that a
  distinguishable valid/invalid-padding reply against the REAL key is
  a complete decryption oracle on its own -- no MAC, nothing.
- IT gave me passwordless sudo on 'less' ages ago so I can tail ops
  logs without bugging ops for root. Never got around to asking for
  anything narrower.

Flag 7: $(flag 7)
EOF
sudo chown -R svc_securemail:svc_securemail "$HOME_DIR"
sudo chmod 600 "$HOME_DIR/user.txt"
sudo chmod 644 "$HOME_DIR/notes.txt"

echo "== A root-only log, reachable via the 'less' GTFOBins trick (flag 8) =="
sudo mkdir -p /var/log
sudo tee /var/log/securemail_ops.log >/dev/null <<EOF
[ops] UNWRAP still answers for ANY attacker-supplied envelope under the real key
[ops] svc_securemail password unchanged since provisioning

Flag 8: $(flag 8)
EOF
sudo chown root:root /var/log/securemail_ops.log
sudo chmod 600 /var/log/securemail_ops.log

echo "== sudoers: svc_securemail may run 'less' as root, no password =="
echo "svc_securemail ALL=(ALL) NOPASSWD: /usr/bin/less" | sudo tee /etc/sudoers.d/svc_securemail >/dev/null
sudo chmod 440 /etc/sudoers.d/svc_securemail

echo "== Post-escalation checkpoint (flag 9) + final root flag (flag 10) =="
sudo mkdir -p /root
sudo tee /root/audit_notes.txt >/dev/null <<EOF
SecureMail was the one piece of this stack the crypto team was
actually proud of -- real AES-CBC, real PKCS#7, nothing homebrewed
about the primitives themselves. Beacon's fixed key+nonce and
VaultToken's ECB mode were both cipher-usage mistakes a textbook would
have caught on page one. This one is subtler and worse: the primitives
are correct and an operational "diagnostic" endpoint still turns the
whole scheme into a decryption oracle for anyone who can tell two error
messages apart. No MAC, anywhere, would have caught this before it
shipped.

Flag 9: $(flag 9)
EOF
sudo chmod 600 /root/audit_notes.txt

flag 10 | sudo tee /root/root.txt >/dev/null
sudo chmod 600 /root/root.txt

echo "== systemd unit for securemaild =="
sudo tee /etc/systemd/system/securemaild.service >/dev/null <<EOF
[Unit]
Description=Ironveil SecureMail relay daemon
After=network.target

[Service]
Environment=CTF_SECRET=${RELEASE_SECRET}
ExecStart=/opt/securemaild
Restart=always
User=root

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable securemaild
sudo systemctl restart securemaild

echo "== Enabling SSH password auth for svc_securemail only (everyone else stays key-only) =="
sudo tee /etc/ssh/sshd_config.d/90-svc-securemail-password-auth.conf >/dev/null <<'EOF'
Match User svc_securemail
    PasswordAuthentication yes
EOF
sudo chmod 644 /etc/ssh/sshd_config.d/90-svc-securemail-password-auth.conf
sudo sshd -t

# Same sshd socket-activation gotcha confirmed elsewhere on this
# platform: kill any stray listener before restarting, or roughly half
# of new connections can be served by a stale process running an old
# sshd_config.
sudo pkill -9 -f 'sshd: /usr/sbin/sshd -D \[listener\]' 2>/dev/null || true
sleep 1
sudo systemctl restart ssh
sudo systemctl enable ssh

echo "Done."
