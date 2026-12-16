# Ironveil Systems -- SecureMail

![banner](banner.jpeg)

**Difficulty: Expert tier.** The fifth box of **Ironveil Systems**, an
8-tier reverse-engineering/cryptography game -- a separate ladder from
[The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, telling one escalating applied-crypto/RE audit of Ironveil's
proprietary, never-independently-reviewed in-house protocols, climbing
toward a full protocol-and-binary compromise in later tiers.

This box: a custom TCP service ("SecureMail") that encrypts every
ops-mail envelope with real AES-128-CBC and real PKCS#7 padding -- a
textbook-correct primitive, for once. The flaw isn't the cipher. It's
a diagnostic command (`UNWRAP`) meant to let relay nodes fail fast on a
torn envelope: it decrypts attacker-supplied ciphertext under the
*real* production key and reports only whether the trailing padding
came out well-formed. That single valid/invalid signal, against the
real key, with no MAC anywhere in the protocol to refuse to answer, is
a complete decryption oracle. Reverse-engineer the stripped binary
(`objdump`/Ghidra/radare2, or just `strings`) to confirm the cipher
mode and find where that signal comes from, then run a real,
byte-by-byte CBC padding-oracle attack against the live service:
first on a minimal one-block warm-up envelope, then on the full
multi-block "ops mail" envelope that leaks an operator credential.
No brute force, no key recovery, ever -- a classic CBC padding oracle
defeats the cipher without the attacker learning a single key byte.
The recovered credential is used for an SSH foothold and a
sudo/GTFOBins (`less`) privilege escalation. 10 real flags, no decoys.

> "The math was finally right. It didn't matter." -- see
> [`STORY.md`](STORY.md) for the full case file.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source
(`docker/Dockerfile`, `docker/securemaild.c`, `docker/entrypoint.sh`,
the per-team `CTF_SECRET`/HMAC flag scheme) which the orchestrator
pulls in as a git submodule under its own
`boxes-src/ironveil-expert-securemail/`.

To build and run it standalone for testing (from this repo's root):
```bash
docker build -t ctf-boxes/ironveil-expert-securemail:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 7435:7435 -p 22:22 \
    ctf-boxes/ironveil-expert-securemail:latest
```

You'll need a disassembler (Ghidra, radare2) or `objdump -d`/`-s` (and
plain `strings`) to confirm the cipher is AES-128-CBC/PKCS#7 and to
locate the `UNWRAP` padding-check branch, and a way to speak the raw
TCP protocol (`nc`, or `scripts/padding_oracle_attack.py` as a worked
reference) to run the actual padding-oracle attack and recover
plaintext -- no exotic cryptanalysis, just the standard byte-at-a-time
CBC padding-oracle algorithm, applied for real against a live oracle.

## Flag format

`HLC{xxxxxxxxxx}` — submit exactly as found.

## Rules

- No decoy flags: everything matching the flag format is real and counts.
- Some things in this box are honeypots — red herrings that cost you time,
  not flags. Nothing shaped like a flag is fake.
- Don't attack this box over a shared or public network.

## More

- [`STORY.md`](STORY.md) — the in-universe case file
