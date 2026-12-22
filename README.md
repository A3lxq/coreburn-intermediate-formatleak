# Fenwick Systems -- coreburnd (intermediate/formatleak build)

![banner](banner.jpeg)

**Difficulty: Intermediate tier.** The third box of **Coreburn**, an
8-tier binary-exploitation/pwn ladder -- a separate ladder from
[The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, auditing "Fenwick Systems," a legacy C-services vendor that
never modernized, one network service per tier, mitigations toggled
on deliberately as the ladder climbs.

This box: two distinct bugs. `NOTE` hands your data straight to
`dprintf()` as the format string itself, with no arguments supplied --
a genuine format-string vulnerability, usable as an arbitrary-READ
primitive (`%p`/`%x` read whatever the ABI left lying around; `%n`
writes, if you're careless with it). `ECHO` is the exact same
fixed-64-byte stack buffer overflow the beginner tier shipped,
unchanged. 10 real scoring flags, no decoys.

**Mitigations compiled into this build:** NX only, same as the
beginner tier (no canary, no PIE). `-fno-stack-protector -no-pie`.
The new lesson this tier teaches is the format-string read primitive
itself -- the mitigation set hasn't changed, so the same ret2libc
chain the beginner tier used is still exactly how you get a shell
here too.

**Flag 3's checkpoint works differently on this tier.** Earlier tiers
proved RIP control via a crash with a known marker address. This one
has nothing to crash: send `NOTE` a payload containing `%N$p` for
various `N` until one of them prints `0x1337133713371337` -- a fixed
sentinel the server plants on the stack immediately before the
vulnerable `dprintf()` call specifically so this is checkable. Submit
it back with `PROVE <hex>` to earn the flag. That's the whole
checkpoint: prove you can read memory nothing handed you on purpose.

> "The format-string bug in NOTE was flagged in review and closed as
> 'low severity, needs local access.' Nobody checked whether that was
> true." — see [`STORY.md`](STORY.md) for the full case file.

## The service

Connect with `nc <host> <port>`. Commands:

- `HELP` -- usage text.
- `NOTE <len>\n<len raw bytes>` -- your data becomes `dprintf`'s own
  format string. No arguments of your own are ever supplied.
- `PROVE <hex>` -- submit a value you read via `NOTE` to earn flag 3.
- `ECHO <len>\n<len raw bytes>` -- the beginner tier's own fixed-64-byte
  buffer overflow, unchanged. Still ret2libc, same gadget/string/PLT
  courtesy as that tier (a provided `pop_rdi_gadget`, a ready-made
  interactive-shell command string, `system@plt`) -- this tier's new
  material is the format-string bug, not a new way to pop a shell.

The compiled service binary (with your deployment's own flag 2 already
patched in) is downloadable read-only from the second exposed port,
e.g. `GET /coreburnd`, so you can disassemble it offline before
touching the live service.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source
(`docker/Dockerfile`, `docker/coreburnd.c`, `docker/entrypoint.sh`,
the per-team `CTF_SECRET`/HMAC flag scheme) which the orchestrator
pulls in as a git submodule under its own
`boxes-src/coreburn-intermediate-formatleak/`.

To build and run it standalone for testing (from this repo's root):
```bash
docker build -t ctf-boxes/coreburn-intermediate-formatleak:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 7603:7603 -p 7703:7703 \
    ctf-boxes/coreburn-intermediate-formatleak:latest
```

`docker/exploit_test.py <port> <path-to-downloaded-binary>` is a
reference solve script exercising the full intended path (format-
string leak → checkpoint → ret2libc shell → OS-foothold chain) end to
end against a running instance.

## More

- [`STORY.md`](STORY.md) — the in-universe case file
