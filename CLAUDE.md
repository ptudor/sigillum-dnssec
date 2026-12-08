# daemon/dnssec

DNSSEC tooling: a zone-signing daemon and a browser-based validation/troubleshooting tool.

Split out of TudorDNS-Golang on 2026-07-09 with filtered history. The full pre-split history remains frozen at `git@ptudor.net:/git/TudorDNS-Golang`.

**Package layout standard:** `GO-LAYOUT-STANDARD.md` (this dir) is the reusable recipe + prompt for decomposing a flat `package main` Go daemon into `internal/` packages. `signer` is the worked exemplar; apply the same to other daemons (mail, dns, …).

## Projects

### signer (sigillum-signer)
Minimal, opinionated DNSSEC signing daemon for sysadmins managing zones on NSD or BIND.

**Architecture**: Zone Files → sigillum-signer (watches/signs) → Signed Zone Files → NSD/BIND

- Automatic signing on zone file changes or before signature expiry
- Automatic ZSK rollover (pre-publish method); semi-automatic KSK rollover with DS record guidance
- ED25519 by default (ECDSA P-256/P-384 also supported; RSASHA256/RSASHA512 for zones taken over from other signers; MLDSA44, post-quantum algorithm 18, opt-in); an optional permanent second KSK/ZSK algorithm pair; NSEC or NSEC3 denial of existence
- `import --keys-dir` anchors takeover at the KSK named by the parent's DS, then chooses a compatible ZSK; an incompatible served deployment is reported rather than preserved
- Web dashboard for status and DS record copying; post-sign hooks for DNS server reload

**Commands**: `serve`, `sign`, `add`, `remove`, `import`, `status`, `ds`, `dnskey`, `rollover`, `parallel`

Uses `github.com/miekg/dns` and `github.com/pelletier/go-toml/v2` (same TOML library as the other daemons; despite older notes, no project here is on BurntSushi).

### validator
Web-based DNSSEC troubleshooting and validation tool with a polished UI — think DNSViz or `drill`, but in the browser, with real-time streaming results and comprehensive diagnostics.

## Post-quantum (ML-DSA-44, algorithm 18)

`docs/post-quantum.md` is the operator-facing description. For anyone changing the code:

- `github.com/miekg/dns` v1 implements neither signing nor verification for algorithm 18. Both go through `internal/mldsa44` (built on the standard library's `crypto/mldsa`, Go 1.27+), which also builds the RFC 4034 §3.1.8.1 signed data itself. Every signature check must call the dispatcher — `signerpkg.VerifyRRSIG` in the signer, `verifyRRSIG` in the validator — never `(*dns.RRSIG).Verify` directly.
- `signer/internal/mldsa44` and `validator/internal/mldsa44` are identical copies (the modules are separate). Change one, copy it over the other; `make check-shared` (also run by `make test` and CI) fails when they differ.
- The tests are anchored on the example in draft-westerbaan-dnssec-mldsa (reproduced byte for byte), a differential comparison with the library's own canonicalisation, and dnspython as an outside implementation (`SIGILLUM_MLDSA_INTEROP=1`, CI job `mldsa-interop`).
- The validator's verdict still follows RFC 6840 §5.11 (any one valid path). `validator/internal/validator/pqpaths.go` adds the per-family analysis reported as `post_quantum`; it has its own work budget and never changes a verdict.
- Permanent multi-algorithm signing is state, not a never-ending algorithm rollover: `ZoneState.ParallelKSK/ParallelZSK` name the tag-addressed second pair, ordinary KSK/ZSK rollovers select a `RolloverState.KeySet`, and signing/self-verification require both roles for every advertised algorithm. `parallel disable` retires the second pair; `rollover algorithm` to the second pair's algorithm retires the first instead (`adoptParallelPair` promotes the existing pair into the live slots and runs the ordinary algorithm rollover, generating nothing). `rollover cancel` is the inverse move: the rollover's new pair becomes the parallel pair, and is then removed unless the rollover had adopted it.
- The second pair's DS is optional and never required by anything (`ZoneState.ParallelDS`). It enters the desired DS set only at `SafeAfter` (stamped by `CheckParallelDS` from the confirmed publication of the dual-signed zone) and never while `Withheld`. Registrar code must submit it alone first (`settleParallelDS`) so a refusal (`registrar.ErrDSRejected`) withholds it instead of failing the larger update.
- DNSSEC queries advertise a 1232-byte EDNS payload size in both programs; large answers arrive over TCP.

## Common patterns

| Pattern | Implementation |
|---------|----------------|
| **Logging** | Structured logging via `log/slog` (JSON or text) |
| **Metrics** | Prometheus + expvar endpoints |
| **Graceful Shutdown** | SIGINT/SIGTERM with request draining |
| **Configuration** | TOML config file (preferred) or environment variables |
| **Health Checks** | `/health` and `/healthz` endpoints |

Canonical component names are `sigillum-signer` and `sigillum-validator` for executables, packages, service accounts, and services. Linux configurations live at `/etc/{component}/config.toml`; FreeBSD configurations live at `/usr/local/etc/{component}/config.toml`. See `docs/linux-packages.md` and the component guides for state paths and activation.

## Build commands

The root Makefile iterates every project; each project Makefile has the same targets individually.

```bash
make build              # Build all for current platform
make build-freebsd      # FreeBSD amd64
make build-linux        # Linux amd64
make build-darwin-arm64 # macOS Apple Silicon
make test               # Run tests in all projects
make clean              # Remove build artifacts
make deps               # go mod tidy in all projects
```

See each project's own `CLAUDE.md` and README for deployment details.
