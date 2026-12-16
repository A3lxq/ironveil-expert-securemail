# Case File 5: SecureMail

Beacon closed with the worst finding of the engagement so far: a fixed
key and a fixed nonce, baked into the same binary, reused for every
message that daemon ever sent. Wren Castellano's note in the audit log
was blunt -- *the primitives were right there, nobody checked how they
were used.* They expected SecureMail to be more of the same. It wasn't.

SecureMail is the ops-mail relay behind Ironveil's encrypted radio
gear -- the thing that actually moves operator credentials and
authorization tokens between field units and base. It's AES, real
AES-128, in CBC mode with real PKCS#7 padding. Wren read the
disassembly expecting to find a hardcoded key sitting in `.rodata` next
to a reused IV, same as the last four boxes. They found a key, yes --
every build has one -- but the IV is drawn fresh per envelope, and
nothing about the cipher usage itself is wrong. For about a day, this
looked like the first clean primitive in Ironveil's entire stack.

Then Wren found UNWRAP.

It's a diagnostic command, and on paper a reasonable one: relay nodes
that receive a torn or corrupted envelope can ask the daemon to check
*whether it would even decrypt* before spending the cycles on a full
decode. UNWRAP takes an IV and a ciphertext, runs it through AES-CBC
under the real production key, and reports back one of exactly two
things -- the trailing PKCS#7 padding was well-formed, or it wasn't.
Nothing else. No plaintext, ever, on any path.

That is, on its own, already fatal. A padding oracle doesn't need the
key, and it doesn't need the daemon to ever show you a single
decrypted byte. It needs exactly what UNWRAP gives for free: a
yes/no answer, against the real key, for ciphertext the attacker
fully controls. Wren didn't touch the key once. They crafted their own
fake sixteen-byte block, paired it with one real ciphertext block at a
time, and asked UNWRAP whether the result padded correctly -- then
adjusted a single byte and asked again, two hundred and fifty-six
times at most, until it said yes. That's one recovered intermediate
byte. Sixteen of those is one recovered block. Enough blocks is the
whole envelope, byte for byte, with the key never once entering the
math on Wren's side of the wire.

Nobody on the crypto team thought of UNWRAP as cryptography. It was a
health check. That's exactly the problem with rolling your own
protocol around a textbook-correct cipher: the primitive being right
buys you nothing if anything else touching ciphertext under the same
key can be made to answer a single bit of true-or-false about it.
CBC-with-padding has no integrity check built in -- no MAC, nothing --
which means the cipher itself has no way to refuse to answer. Someone
has to refuse for it. Nobody did.

The audit note Wren filed reads almost like praise, and that's what
makes it worse than Beacon: *the math was finally right. It didn't
matter.*
