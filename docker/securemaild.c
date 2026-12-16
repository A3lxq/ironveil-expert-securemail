/*
 * securemaild -- Ironveil Systems "SecureMail" encrypted-radio/relay mail
 * daemon, v1. Rolled in-house, same as everything else here: envelopes
 * are AES-128-CBC with PKCS#7 padding -- a real, textbook-correct block
 * cipher mode choice. The bug isn't the cipher. It's that the one
 * diagnostic command built to let relay nodes "fail fast" on a torn
 * envelope -- UNWRAP -- reports whether an arbitrary attacker-supplied
 * ciphertext unpads cleanly, with a DIFFERENT reply for good padding vs.
 * bad padding, against the real production key. That is a full CBC
 * padding oracle: an attacker who can distinguish those two replies can
 * decrypt ANY ciphertext encrypted under this key, one byte at a time,
 * per block, without ever learning the key or needing the server to
 * decrypt anything *for* them.
 *
 * SAMPLE and INBOX each hand out one such envelope (fixed at process
 * startup, served identically to every connection): SAMPLE is a single
 * ciphertext block -- the minimal case, meant as a worked warm-up.
 * INBOX is the real target: a multi-block "ops mail" envelope holding a
 * live operator credential. Both are only ever handed out as
 * ciphertext; this daemon never once prints a decrypted envelope's
 * plaintext over the wire -- UNWRAP's padding-valid/padding-invalid
 * signal is the ONLY leak, and it is enough.
 *
 * CTF_SECRET/CTF_BOX_ID are read once at startup and used to derive
 * flags via the same HMAC-SHA256 scheme as flags/generate_flags.py.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#define PORT 7435
#define BLOCK 16
#define MAX_HEX 4096

/* Fixed, in-binary AES-128 key. Never derived from CTF_SECRET or
 * anything else -- identical across every deployment of this image.
 * Nobody needs to recover this value to break the protocol; the
 * padding oracle below makes key recovery unnecessary. */
static const unsigned char MAIL_KEY[16] = {
    0x9d, 0x3c, 0x5a, 0x11, 0xf0, 0x82, 0x4e, 0x67,
    0xab, 0x2d, 0x90, 0xc4, 0x1b, 0x56, 0xe3, 0x7f
};

/* Left in from a pre-audit debug build -- never referenced by any real
 * logic, but still linked into .rodata, so `strings` on the binary
 * finds it with zero reversing required. Confirms the cipher mode and
 * padding scheme in the engineers' own words. The flag substring is
 * exactly 15 bytes ("HLC{" + 10 hex chars + "}"), same binary-patch
 * trick as beacond/keycycled/vaulttokend: entrypoint.sh patches it in
 * place once CTF_SECRET is actually known. */
static const char *DEBUG_BUILD_TAG =
    "cipher=aes-128-cbc padding=pkcs7 mac=none leak=unwrap-padding-branch HLC{XXXXXXXXXX}";

static char CTF_SECRET[256];
static char BOX_ID[128] = "ironveil-expert-securemail";
static time_t START_TIME;

/* The two envelopes, encrypted once at startup under MAIL_KEY and
 * served byte-identical to every connection for the life of the
 * process. */
static unsigned char sample_iv[BLOCK];
static unsigned char sample_ct[BLOCK];                 /* 1 block   */
static unsigned char inbox_iv[BLOCK];
static unsigned char inbox_ct[BLOCK * 8];               /* up to 8 blocks */
static size_t inbox_ct_len;

static void hlc_flag(int n, char *out, size_t outsz) {
    unsigned char *digest;
    unsigned int len;
    char msg[160];
    snprintf(msg, sizeof(msg), "%s:%d", BOX_ID, n);
    digest = HMAC(EVP_sha256(), CTF_SECRET, (int)strlen(CTF_SECRET),
                  (unsigned char *)msg, strlen(msg), NULL, &len);
    char hex[65];
    for (unsigned int i = 0; i < len; i++) sprintf(hex + i * 2, "%02x", digest[i]);
    hex[len * 2] = '\0';
    snprintf(out, outsz, "HLC{%.10s}", hex);
}

static void send_line(int fd, const char *s) {
    write(fd, s, strlen(s));
}

static void hex_encode(const unsigned char *bin, size_t n, char *out) {
    for (size_t i = 0; i < n; i++) sprintf(out + i * 2, "%02x", bin[i]);
    out[n * 2] = '\0';
}

static int hex_decode(const char *hex, unsigned char *out, size_t outsz) {
    size_t hl = strlen(hex);
    if (hl != outsz * 2) return -1;
    for (size_t i = 0; i < outsz; i++) {
        unsigned int b;
        if (sscanf(hex + i * 2, "%2x", &b) != 1) return -1;
        out[i] = (unsigned char)b;
    }
    return 0;
}

/* PKCS#7-pad `in` (n bytes) up to a multiple of BLOCK, writing into
 * `out` (caller-sized buffer), and encrypt in place under MAIL_KEY
 * with the given 16-byte IV. Returns the padded/ciphertext length. */
static size_t cbc_encrypt_padded(const unsigned char *in, size_t n,
                                  const unsigned char *iv, unsigned char *out) {
    size_t padlen = BLOCK - (n % BLOCK);
    size_t total = n + padlen;
    unsigned char padded[BLOCK * 8];
    memcpy(padded, in, n);
    memset(padded + n, (int)padlen, padlen);

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_CIPHER_CTX_set_padding(ctx, 0);
    int len1 = 0, len2 = 0;
    EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, MAIL_KEY, iv);
    EVP_EncryptUpdate(ctx, out, &len1, padded, (int)total);
    EVP_EncryptFinal_ex(ctx, out + len1, &len2);
    EVP_CIPHER_CTX_free(ctx);
    return total;
}

/* The padding-oracle leak point: decrypts attacker-chosen `iv` + `ct`
 * (ctlen a multiple of BLOCK, >=BLOCK) under the real MAIL_KEY and
 * reports ONLY whether the final plaintext block ends in valid PKCS#7
 * padding. The plaintext itself is never returned to the caller --
 * this signal alone is a complete CBC padding oracle. */
static int unwrap_padding_valid(const unsigned char *iv, const unsigned char *ct, size_t ctlen) {
    unsigned char pt[MAX_HEX / 2];
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_CIPHER_CTX_set_padding(ctx, 0);
    int len1 = 0, len2 = 0;
    EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, MAIL_KEY, iv);
    EVP_DecryptUpdate(ctx, pt, &len1, ct, (int)ctlen);
    EVP_DecryptFinal_ex(ctx, pt + len1, &len2);
    EVP_CIPHER_CTX_free(ctx);

    unsigned char *last_block = pt + ctlen - BLOCK;
    unsigned char p = last_block[BLOCK - 1];
    if (p == 0 || p > BLOCK) return 0;
    for (int i = 0; i < p; i++) {
        if (last_block[BLOCK - 1 - i] != p) return 0;
    }
    return 1;
}

static void handle_client(int fd) {
    char f1[64], f3[64];
    hlc_flag(1, f1, sizeof(f1));
    hlc_flag(3, f3, sizeof(f3));

    char banner[768];
    snprintf(banner, sizeof(banner),
        "=== IRONVEIL SECUREMAIL v1 ===\n"
        "Encrypted ops-mail relay daemon. Authorized staff only.\n"
        "Cipher: AES-128-CBC / PKCS#7 (in-house, first external audit in progress).\n"
        "Recon flag: %s\n"
        "Commands: HELP, STATUS, SAMPLE, INBOX, UNWRAP <hex>\n",
        f1);
    send_line(fd, banner);

    char buf[MAX_HEX + 64];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        if (n <= 0) break;
        while (n > 0 && (buf[n-1] == '\n' || buf[n-1] == '\r')) n--;
        buf[n] = '\0';

        char reply[2048];
        char cmd[32] = {0}, arg[MAX_HEX] = {0};
        sscanf(buf, "%31s %4095[^\n]", cmd, arg);

        if (strcmp(cmd, "HELP") == 0) {
            snprintf(reply, sizeof(reply),
                "STATUS                -- service health + uptime\n"
                "SAMPLE                -- fetch a single-block test envelope (hex IV + ciphertext)\n"
                "INBOX                 -- fetch the latest ops-mail envelope (hex IV + ciphertext)\n"
                "UNWRAP <hex>          -- envelope pre-check: IV(32 hex)+ciphertext(32*k hex),\n"
                "                         reports ONLY whether the trailing padding is well-formed\n");
        } else if (strcmp(cmd, "STATUS") == 0) {
            long uptime = (long)(time(NULL) - START_TIME);
            snprintf(reply, sizeof(reply),
                "Status: NOMINAL.\nuptime_seconds: %ld\nFlag: %s\n", uptime, f3);
        } else if (strcmp(cmd, "SAMPLE") == 0) {
            char hex[(BLOCK + BLOCK) * 2 + 1];
            char ivhex[BLOCK * 2 + 1], cthex[BLOCK * 2 + 1];
            hex_encode(sample_iv, BLOCK, ivhex);
            hex_encode(sample_ct, BLOCK, cthex);
            snprintf(hex, sizeof(hex), "%s%s", ivhex, cthex);
            snprintf(reply, sizeof(reply), "envelope: %s\nblocks: 1\n", hex);
        } else if (strcmp(cmd, "INBOX") == 0) {
            char ivhex[BLOCK * 2 + 1];
            char cthex[BLOCK * 8 * 2 + 1];
            hex_encode(inbox_iv, BLOCK, ivhex);
            hex_encode(inbox_ct, inbox_ct_len, cthex);
            snprintf(reply, sizeof(reply), "envelope: %s%s\nblocks: %zu\n", ivhex, cthex, inbox_ct_len / BLOCK);
        } else if (strcmp(cmd, "UNWRAP") == 0) {
            size_t alen = strlen(arg);
            if (alen < (BLOCK * 2) * 2 || alen % (BLOCK * 2) != 0 || alen > MAX_HEX) {
                snprintf(reply, sizeof(reply),
                    "ERR usage: UNWRAP <hex> (32 hex IV + 32*k hex ciphertext, k>=1)\n");
            } else {
                unsigned char raw[MAX_HEX / 2];
                if (hex_decode(arg, raw, alen / 2) != 0) {
                    snprintf(reply, sizeof(reply), "ERR malformed hex\n");
                } else {
                    unsigned char *iv = raw;
                    unsigned char *ct = raw + BLOCK;
                    size_t ctlen = alen / 2 - BLOCK;
                    if (unwrap_padding_valid(iv, ct, ctlen)) {
                        snprintf(reply, sizeof(reply), "OK: envelope padding valid\n");
                    } else {
                        snprintf(reply, sizeof(reply), "ERR: envelope padding invalid (trailer corrupt)\n");
                    }
                }
            }
        } else {
            snprintf(reply, sizeof(reply), "ERR UNKNOWN COMMAND\n");
        }
        write(fd, reply, strlen(reply));
    }
    close(fd);
}

int main(void) {
    const char *secret = getenv("CTF_SECRET");
    if (!secret) { fprintf(stderr, "CTF_SECRET must be set\n"); return 1; }
    snprintf(CTF_SECRET, sizeof(CTF_SECRET), "%s", secret);
    fprintf(stderr, "build tag: %s\n", DEBUG_BUILD_TAG);

    START_TIME = time(NULL);

    /* Build the two envelopes once, at startup, under the real key. */
    char f4[64], f5[64];
    hlc_flag(4, f4, sizeof(f4));
    hlc_flag(5, f5, sizeof(f5));

    RAND_bytes(sample_iv, BLOCK);
    cbc_encrypt_padded((const unsigned char *)f4, strlen(f4), sample_iv, sample_ct);

    char ops_msg[BLOCK * 8];
    int oplen = snprintf(ops_msg, sizeof(ops_msg),
        "ADMIN CREDENTIALS -- OPS MAIL RELAY\n"
        "User: svc_securemail\n"
        "Pass: CBC-Oracle-Fatal1\n"
        "Flag: %s\n", f5);
    RAND_bytes(inbox_iv, BLOCK);
    inbox_ct_len = cbc_encrypt_padded((const unsigned char *)ops_msg, (size_t)oplen, inbox_iv, inbox_ct);

    signal(SIGCHLD, SIG_IGN);

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(PORT);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) { perror("bind"); return 1; }
    if (listen(srv, 16) < 0) { perror("listen"); return 1; }

    fprintf(stderr, "securemaild listening on :%d\n", PORT);
    for (;;) {
        int fd = accept(srv, NULL, NULL);
        if (fd < 0) continue;
        pid_t pid = fork();
        if (pid == 0) {
            close(srv);
            handle_client(fd);
            _exit(0);
        }
        close(fd);
    }
    return 0;
}
