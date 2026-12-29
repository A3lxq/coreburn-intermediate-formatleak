/*
 * coreburnd -- Fenwick Systems legacy field-logging daemon,
 * intermediate tier. Two distinct bugs this time, on purpose:
 *
 *   NOTE <len>\n<data>  -- a genuine format-string vulnerability.
 *   Your data is handed straight to dprintf() as the FORMAT STRING
 *   itself, with no arguments of its own -- any %p/%x/%s you put in
 *   it reads whatever the ABI's calling convention happens to leave
 *   in the registers/stack slots a real vararg would have occupied.
 *   That's an arbitrary-READ primitive: use it to prove you can read
 *   memory nothing handed you on purpose (flag 3 -- see PROVE below),
 *   the same core lesson this tier's name promises, before the
 *   write-side (format-string arbitrary WRITE, via %n) shows up at
 *   veteran once canary+PIE are both on and a read-only leak alone
 *   stops being enough.
 *
 *   ECHO <len>\n<data>  -- the same fixed-64-byte stack buffer
 *   overflow as the beginner tier. Mitigations on this build are
 *   STILL just NX (no canary, no PIE, same as beginner) -- so the
 *   exact same ret2libc chain beginner tier used (pop rdi; ret ->
 *   ready-made shell command string -> system@plt) is still valid
 *   here and is how flag 4's real shell happens. The new lesson this
 *   tier teaches is the format-string read primitive, not a new way
 *   to pop a shell -- that stays identical until the mitigation set
 *   itself changes at veteran.
 *
 * PROVE <hex> -- submit whatever 8-byte value you read off the stack
 * via NOTE. The server planted a fixed, well-known, impossible-to-
 * guess-by-coincidence sentinel immediately before the vulnerable
 * dprintf() call specifically so a correct submission proves you
 * actually walked the format string to the right position, not that
 * you got lucky.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <ucontext.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>

#define PORT 7603
#define SENTINEL 0x1337133713371337ULL

static const char *DEBUG_BUILD_TAG = "DBG_BUILD=HLC{XXXXXXXXXX}";
static const char *SHELL_CMD = "/bin/sh -i <&4 >&4 2>&4";

static char CTF_SECRET[256];
static char BOX_ID[128] = "coreburn-intermediate-formatleak";
static char FLAG_PREFIX[16] = "HLC";
static int g_client_fd = -1;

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
    snprintf(out, outsz, "%s{%.10s}", FLAG_PREFIX, hex);
}

static void send_line(int fd, const char *s) { write(fd, s, strlen(s)); }

__attribute__((naked)) static void pop_rdi_gadget(void) {
    __asm__(
        "pop %rdi\n\t"
        "ret\n\t"
    );
}

static void __attribute__((used)) keep_system_symbol(void) {
    if (getenv("NEVER_SET_THIS_COREBURN_INTERMEDIATE_SENTINEL")) system("/bin/true");
}

/* VULN 1: format-string arbitrary read. `data` becomes dprintf's own
 * format string, unmodified -- no "%s" wrapper, no arguments. A fixed
 * sentinel value sits in a local right above the call specifically so
 * a correct %N$p submission to PROVE can be checked server-side. */
static void vuln_note(int fd, const char *data, size_t len) {
    char buf[300];
    size_t n = len < sizeof(buf) - 1 ? len : sizeof(buf) - 1;
    memcpy(buf, data, n); /* VULN: buf then gets used as dprintf's OWN format string below */
    buf[n] = '\0';
    volatile unsigned long long sentinel = SENTINEL; /* volatile forces a real
        store to this stack slot -- otherwise an unread local is dead-store-
        eliminated even at -O0, and there'd be nothing on the stack to find */
    send_line(fd, "note: ");
    dprintf(fd, buf); /* VULN: attacker-controlled format string, no args supplied */
    send_line(fd, "\n");
}

/* The same fixed-64-byte stack buffer overflow as the beginner tier
 * -- unchanged bug, unchanged offset, unchanged ret2libc technique
 * (mitigations haven't changed since beginner tier either). */
static void vuln_echo(const char *data, size_t len) {
    char name[64];
    memcpy(name, data, len); /* VULN: len is attacker-controlled, no bound check */
    send_line(g_client_fd, "echo: ");
    write(g_client_fd, name, len < 64 ? len : 64);
    send_line(g_client_fd, "\n");
}

static int readn(int fd, char *out, size_t want) {
    size_t got = 0;
    while (got < want) {
        ssize_t n = read(fd, out + got, want - got);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

static ssize_t read_until(int fd, char *out, size_t cap, char stop) {
    size_t i = 0;
    while (i + 1 < cap) {
        ssize_t n = read(fd, out + i, 1);
        if (n <= 0) return -1;
        i++;
        if (out[i - 1] == stop) break;
    }
    out[i] = '\0';
    return (ssize_t)i;
}

static void handle_client(int fd) {
    g_client_fd = fd;

    char f1[64];
    hlc_flag(1, f1, sizeof(f1));

    char banner[768];
    snprintf(banner, sizeof(banner),
        "=== FENWICK SYSTEMS coreburnd (intermediate/formatleak build) ===\n"
        "Recon flag: %s\n"
        "NX only on this build (no canary, no PIE). Challenge binary: GET /coreburnd on the file port.\n"
        "Commands: HELP, NOTE <len>\\n<len raw bytes>, PROVE <hex>, ECHO <len>\\n<len raw bytes>\n",
        f1);
    send_line(fd, banner);

    char line[128];
    static char payload[8192];
    for (;;) {
        ssize_t n = read_until(fd, line, sizeof(line), '\n');
        if (n <= 0) break;
        while (n > 0 && (line[n-1] == '\n' || line[n-1] == '\r')) line[--n] = '\0';

        if (strncmp(line, "HELP", 4) == 0) {
            send_line(fd, "NOTE <len> followed by exactly <len> raw bytes -- that data becomes dprintf's\n"
                          "OWN format string. %p/%x read; %n writes (careful). No args of your own are\n"
                          "ever supplied, so every conversion pulls whatever the ABI left lying around.\n"
                          "PROVE <hex> -- submit a value you read via NOTE to earn flag 3.\n"
                          "ECHO <len> followed by exactly <len> raw bytes (the beginner tier's own bug,\n"
                          "unchanged -- still ret2libc, same mitigations).\n");
        } else if (strncmp(line, "PROVE ", 6) == 0) {
            unsigned long long got = strtoull(line + 6, NULL, 16);
            if (got == SENTINEL) {
                char f3[64];
                hlc_flag(3, f3, sizeof(f3));
                char msg[128];
                snprintf(msg, sizeof(msg), "CHECKPOINT: arbitrary read confirmed. Flag 3: %s\n", f3);
                send_line(fd, msg);
            } else {
                send_line(fd, "ERR that's not the sentinel\n");
            }
        } else if (strncmp(line, "NOTE ", 5) == 0) {
            long want = atol(line + 5);
            if (want <= 0 || (size_t)want > sizeof(payload)) { send_line(fd, "ERR bad length\n"); continue; }
            if (readn(fd, payload, (size_t)want) < 0) break;
            vuln_note(fd, payload, (size_t)want);
        } else if (strncmp(line, "ECHO ", 5) == 0) {
            long want = atol(line + 5);
            if (want <= 0 || (size_t)want > sizeof(payload)) { send_line(fd, "ERR bad length\n"); continue; }
            if (readn(fd, payload, (size_t)want) < 0) break;
            vuln_echo(payload, (size_t)want);
        } else {
            send_line(fd, "ERR unknown command\n");
        }
    }
    close(fd);
}

int main(void) {
    const char *secret = getenv("CTF_SECRET");
    if (!secret) { fprintf(stderr, "CTF_SECRET must be set\n"); return 1; }
    snprintf(CTF_SECRET, sizeof(CTF_SECRET), "%s", secret);
    const char *prefix = getenv("FLAG_PREFIX");
    if (prefix) snprintf(FLAG_PREFIX, sizeof(FLAG_PREFIX), "%s", prefix);
    fprintf(stderr, "build tag: %s\n", DEBUG_BUILD_TAG);
    fprintf(stderr, "shell cmd: %s\n", SHELL_CMD);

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

    fprintf(stderr, "coreburnd listening on :%d\n", PORT);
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
