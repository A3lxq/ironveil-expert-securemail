#!/bin/bash
set -e

: "${CTF_SECRET:?CTF_SECRET must be set}"
export CTF_SECRET

flag() { python3 /opt/generate_flags.py "$1"; }

SVC_PASSWORD="CBC-Oracle-Fatal1"  # fixed/narrative -- same value the UNWRAP padding-oracle attack leaks out of the INBOX envelope

echo "[*] Initializing Ironveil Systems SecureMail relay service..."

# --- Binary-patch flag 2 into the compiled securemaild, now that --------
# --- CTF_SECRET is actually known (it wasn't at image-build time) -----
python3 - "$(flag 2)" <<'PYEOF'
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
chmod 755 /opt/securemaild

# --- Linux account (also the SSH foothold) ------------------------------
if ! id svc_securemail &>/dev/null; then
    useradd -m -s /bin/bash svc_securemail
fi
echo "svc_securemail:${SVC_PASSWORD}" | chpasswd

mkdir -p /run/sshd

# --- svc_securemail's home: SSH foothold (flag 6) + privesc hint (flag 7) -
HOME_DIR="/home/svc_securemail"
echo "$(flag 6)" > "$HOME_DIR/user.txt"

cat << EOF > "$HOME_DIR/notes.txt"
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
chown -R svc_securemail:svc_securemail "$HOME_DIR"
chmod 600 "$HOME_DIR/user.txt"
chmod 644 "$HOME_DIR/notes.txt"

# --- A root-only log, reachable via the 'less' GTFOBins trick before --
# --- going for a full root shell (flag 8) -------------------------------
mkdir -p /var/log
cat << EOF > /var/log/securemail_ops.log
[ops] UNWRAP still answers for ANY attacker-supplied envelope under the real key
[ops] svc_securemail password unchanged since provisioning

Flag 8: $(flag 8)
EOF
chown root:root /var/log/securemail_ops.log
chmod 600 /var/log/securemail_ops.log

# --- sudoers: svc_securemail may run 'less' as root, no password ------
cat << 'EOF' > /etc/sudoers.d/svc_securemail
svc_securemail ALL=(ALL) NOPASSWD: /usr/bin/less
EOF
chmod 440 /etc/sudoers.d/svc_securemail

# --- Post-escalation checkpoint (flag 9) + final root flag (flag 10) --
mkdir -p /root
cat << EOF > /root/audit_notes.txt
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
chmod 600 /root/audit_notes.txt

echo "$(flag 10)" > /root/root.txt
chmod 600 /root/root.txt

ssh-keygen -A
service ssh start
exec /opt/securemaild
