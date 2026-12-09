# Changelog

## 1.3.0 — 2026-12-08

Post-quantum DNSSEC: ML-DSA-44, algorithm 18 (`MLDSA44`), in both programs.
[docs/post-quantum.md](docs/post-quantum.md) explains what it costs a zone
today and how to use it.

- Signer: `MLDSA44` is a signing algorithm — for new zones through
  `add --algorithm MLDSA44` (or `algorithm = "MLDSA44"`), for existing ones
  through `rollover algorithm` (to it and back), and for keys taken over with
  `import --keys-dir`. It is opt-in and ED25519 remains the default. Private
  keys are stored as the 32-byte seed in the usual BIND-format file. `add`,
  `parallel enable` and `rollover algorithm` print mode-specific notices about
  what the algorithm asks of the zone's nameservers, parent and resolvers.
- Signer: Dynadot DNSSEC writes use the textual enum values required by the
  REST v2 API (`ed25519`, `sha256`, and their peers), rather than IANA numbers
  that the live API reports as a missing algorithm. As tested on 2026-12-09
  UTC, the control panel omits algorithm 18 and full-shape API requests using
  either IANA-mnemonic spelling, `mldsa44` or `MLDSA44`, both return HTTP 400
  (`The required parameter algorithm is missing.`). The integration retains
  lowercase `mldsa44` as an experimental future-compatibility probe; the
  current rejection follows the existing optional parallel-DS withholding
  path.
- Signer: `add --algorithm <name>` persists a per-zone algorithm override, so
  an ML-DSA-44-only test child does not change the global default. `add` and
  `import` also preflight the directory-level create/remove access required
  for atomic configuration replacement. A failed add removes both the live
  and immutable tag-named copies of keys minted by that transaction.
- Signer: `parallel enable <zone> MLDSA44` adds a permanent second KSK/ZSK
  pair without replacing the classical pair. Every authoritative RRset is
  signed by both algorithms; a missing key fails the signing pass closed.
  Desired registrar DS sets retain both KSKs, both ZSKs roll independently,
  and `rollover start --key-set parallel` rolls the second KSK. `parallel
  disable` removes its DS, waits out the observed parent DS TTL while both
  pairs keep signing, then retires the keys after the single-signed generation
  is confirmed served. To retire the classical pair instead, `rollover
  algorithm <zone> MLDSA44` adopts the existing parallel pair rather than
  generating keys and retires the classical one by the ordinary algorithm
  rollover, which removes the classical DS only after `rollover complete` has
  seen the ML-DSA-44 DS at every parent server.
- Signer: the DS of a permanent second pair is optional and handled as such.
  It is left out of the set wanted at the parent until the pair's keys and
  signatures have propagated, so `registrar push` cannot publish it early and
  `registrar verify` does not report it missing. Registrar automation then
  offers it once. A registrar that refuses the record (an algorithm it does
  not know) leaves it recorded as withheld: the zone keeps both signatures and
  stays healthy, and other DS updates proceed without it. `parallel ds <zone>
  [publish|withhold]` shows and changes that, and status output reports it as
  `parallel_ds`.
- Signer: `rollover cancel <zone>` undoes an algorithm rollover that has not
  begun removing the old DS. The old pair is the zone's pair again; a pair the
  rollover generated is retired after its DS is known to be gone for one
  parent DS TTL, and a pair it had adopted from parallel signing becomes the
  parallel pair again.
- Validator: algorithm 18 is verified from the DS record to the answer. For a
  zone whose DS RRset names it, the result carries a `post_quantum` object (on
  the zone and on `record_validation`) saying whether the zone and the answer
  authenticate through the post-quantum algorithm alone and through the
  classical one alone, with a warning when resolvers that require the
  post-quantum path, or resolvers that do not implement it, would reject what
  the RFC 6840 verdict accepts. The verdict itself is unchanged.
- Validator: algorithm numbers are shown with their IANA mnemonics, including
  17 (`SM2SM3`), 19 (`MTLMLDSA44`) and 23 (`ECC-GOST12`), which remain
  unsupported and make a zone that offers nothing else insecure, as before.
- Validator UI: at mobile widths the domain field occupies its own row instead
  of collapsing beside the record type, validation mode and submit button.
- Both programs advertise a 1232-byte EDNS UDP payload size in DNSSEC queries
  instead of 4096. A larger answer is truncated and fetched over TCP, as
  current resolvers do, rather than arriving as IP fragments. Servers that do
  not answer on TCP port 53 are now seen failing for such answers; the
  validator reports "the UDP answer was truncated and the retry over TCP
  failed".
- Building either module now requires Go 1.27 or later (`crypto/mldsa`).
- New `internal/mldsa44` package, kept as identical copies in both modules;
  `make check-shared` (run by `make test` and CI) fails when they differ. CI
  gains an `mldsa-interop` job in which dnspython verifies zones the signer
  produced and the signer takes over keys and zones dnspython produced.
- Post-quantum guidance reflects the December 2026 call to accelerate
  migration: deploy permanent classical-plus-ML-DSA-44 signing where its TCP
  and operational costs are acceptable, prove the full chain first through a
  delegated test child, and monitor both algorithm paths. Ordinary DNSSEC
  validators accept either valid path, so dual signatures preserve
  compatibility but do not by themselves enforce downgrade resistance.

- Signer: a letter written as a decimal escape in a domain name inside a
  record's data (`\077ail.example.com.` as an MX target, for example) was
  signed in upper case. Validators read "Mail" from the wire, fold it to lower
  case as RFC 4034 §6.2 requires, and rejected the signature over that RRset,
  while the signer's own post-sign check accepted it. NS, CNAME, SOA, PTR, MX,
  SRV, NAPTR, DNAME and the other record types that section lists were
  affected, under every algorithm except ML-DSA-44; names written with plain
  letters, in any case, and owner names were not. Signing the zone again
  (`sigillum-signer resign`, or the next scheduled pass) repairs it.
- Signer: Windows is explicitly not a build target. The Windows build had
  long failed with a compile error in `internal/fsutil`, and the stubs kept
  for it would have deadlocked `serve` had it compiled. The stubs are removed
  and `internal/fsutil` carries a build constraint, so a Windows build stops
  with one message, "build constraints exclude all Go files". Nothing changes
  on Linux, FreeBSD or macOS (RM51X-035).
- Signer: generated keys whose rare 16-bit key tag is zero are discarded and
  regenerated. The classical signing backend rejects tag zero, so previously
  such a key could make initial signing fail with `dns: bad key` even though
  the generator and its tests require non-zero key identities.

- Build both services with Go 1.27.4 and update `golang.org/x/net` to
  v0.62.0, addressing the standard-library and network-module advisories
  reported by the scheduled security checks.
- Update the Prometheus client and support modules, the Go system library,
  and the signer's flag parser; regenerate compiled dependency notices.
- Update GoReleaser to v2.20.0, its SHA-pinned Action to v7.3.0, and
  `govulncheck` to v1.9.0. Security checks now scan imported packages and
  reachable code on macOS as well as Linux and FreeBSD, alongside the
  existing module checks.

## 1.2.0 — 2026-10-07

Fixes for the six High findings of the October 2026 review
(`review/2026/10/REVIEW_MYTHOS51_XHIGH.md`); see
`review/2026/10/HANDOVER_MYTHOS51_XHIGH.md` for the remaining work.

- Signer: a KSK or algorithm rollover changes the parent's DS set only after
  the DNSKEY RRset carrying the new key has propagated to every authoritative
  server and out of resolver caches (one DNSKEY TTL, plus the largest signed
  RRset TTL for an algorithm rollover). The old DS is removed, and the
  new-algorithm DS added, by the daemon at that point; a failed registrar
  update is retried every cycle and a KSK rollover does not end before it
  succeeded. `rollover algorithm` no longer publishes a DS at start.
  New persisted field `ds_add_pushed_at`; `phase_horizon` now also serves
  KSK and algorithm rollovers (RM51X-001, RM51X-016).
- Signer: parent-DS and publication probes cover every nameserver by
  identity. An address this host has no route to (the other address family
  on a single-stack host) is skipped when the same nameserver answers
  elsewhere and is reported; a timeout or refusal still fails. A probe that
  blocks an algorithm rollover phase is logged at Warn and shown in status
  (RM51X-002).
- Signer: owner names whose first label merely starts with `*` (`*foo`,
  `**`) are signed with their full label count; the post-sign check rejects
  a wildcard count on an ordinary owner. The canonical spelling escapes such
  asterisks, so the RRSIG and NSEC owners for those names are written as
  `\*foo` in the signed file (wire-identical) (RM51X-003).
- Packages: the state directory is created on first installation only;
  upgrades never apply ownership or modes to anything under it, closing a
  symlink redirection of root's chown/chmod and preserving a `signed/`
  directory re-grouped for the nameserver (RM51X-004, RM51X-020).
- Validator: a zone whose ancestor could not be authenticated is reported
  indeterminate with the ancestor named, instead of being verified under the
  grandparent's stale keys (bogus) or the parent's unauthenticated served
  keys (secure). An unsigned child of an indeterminate parent is not laundered
  into insecure (RM51X-005).
- Validator: an NXDOMAIN carrying a signed CNAME (or DNAME) at the queried
  name is validated as an alias answer whose target is proven absent on its
  own hop, so dangling aliases in correctly signed zones no longer read bogus
  (RM51X-006).

- Update `github.com/prometheus/common` to v0.72.0 and refresh compiled
  dependency notices.
- Update GoReleaser to v2.18.2, `govulncheck` to v1.8.0, and the pinned
  artifact-upload Action to v7.0.2. The release toolchain remains Go 1.27.1.
- Keep dependency alerts and scheduled security checks while disabling
  automatic dependency-update pull requests.
- Update the signer's `golang.org/x/net` to v0.59.0 and `golang.org/x/sys`
  to v0.48.0. Building either Sigillum module now requires Go 1.26 or later;
  release binaries continue to use Go 1.27.1.

## 1.1.1 — 2026-09-16

- Sign release RPMs, DEBs, and the `checksums.txt` manifest with the project's
  OpenPGP release key, `8C4F 58EF B945 4902 267D 9B3E 426C 4AA2 1A40 0728`,
  published in `packaging/release-signing-key.asc`. `rpm` and DNF verify the
  packages once the key is imported. APT does not check a local DEB's signature,
  so DEBs and archives are authenticated through the signed manifest.
- The release workflow refuses to build unless its signing secret matches the
  published key, and verifies every signature, including a DNF installation with
  signature checking enforced, before attestation and publication.
- CI and `make snapshot` sign with a throwaway key, so every build exercises the
  signing path. Both executables are unchanged from 1.1.0.

## 1.1.0 — 2026-09-15

- `sigillum-signer import --keys-dir` takes over a zone signed by another tool:
  every BIND-style key pair in the directory is listed, the parent's DS records
  and the zone's authoritative servers are consulted, and the parent-trusted
  KSK fixes the algorithm before a compatible ZSK is chosen (or checked, with
  `--ksk`/`--zsk` key tags). A conflicting served deployment is reported rather
  than preserved, even when a validating resolver returns SERVFAIL for it; an
  SOA-serial rollback is refused. `--dry-run` shows the inventory and plan
  without creating a state lock; `--offline` skips the network checks, and a
  KSK the parent does not name is
  refused without `--force`.
- Sign with RSASHA256 and RSASHA512 keys, including legacy 512-bit takeover
  keys, so a zone taken over with RSA keys keeps its algorithm through ordinary
  rollovers (RSA keys the signer mints are 2048-bit); RSA private keys use
  BIND's multi-field layout on disk. RSASHA1
  and RSASHA1-NSEC3-SHA1 keys are read and listed but never signed with.
- The parent DS probe reports the DS records the parent holds.
- Coordinate publication hooks with committed state and the exact signed output;
  bound hook dispatch, preserve concurrent CLI state updates, and require a
  restart when changing the signer's `data_dir`.
- Check every authoritative nameserver during publication and parent-DS probes;
  keep registrar DS updates aligned with the rollover phase and report failed
  CLI deployment hooks with a nonzero exit status.
- Detect source changes by content digest, bound zone input size and record
  count, refresh signatures by their actual expiry, and fix NSEC3 signing for
  mixed-case zone names.
- Select validator responses by authenticated DNSSEC evidence, bound
  authoritative query fanout, and release streaming resources on flush failure.
- Stop zone discovery at its context deadline even when a socket timeout arrives
  before the context's cancellation signal; never return a guessed chain for
  an expired discovery.
- Embed reviewed, pinned root anchors for offline validator startup and add an
  atomic last-known-good cache that remains separate from operator anchor files.
- Tighten integration URL, redirect, outbound-address, response-size, timing,
  and typed-environment validation. Invalid configurations now fail explicitly.
- Update the validator's `golang.org/x/net` dependency to v0.59.0 and refresh
  compiled dependency notices; add `make update-notices` to automate the refresh.
- Add BIND RSA import and rollover interoperability checks to CI alongside the
  native race tests, cross-builds, package lifecycle tests, and security scans.

## 1.0.0 — 2026-09-06

- First public release of Sigillum: automatic DNSSEC zone signing, key lifecycle
  management, and a streaming browser validator for the chain of trust.
- Publish static Linux, FreeBSD, and macOS binaries for amd64 and arm64, unsigned
  Linux RPMs and DEBs, SHA-256 manifests, and GitHub build attestations.
- Use canonical Go module paths beneath `github.com/ptudor/sigillum-dnssec`.
  Align executable, package, service, account, configuration, and state names as
  `sigillum-signer` and `sigillum-validator`; rename their metric namespaces too.
- Ship Linux service accounts, loopback configuration, systemd units, and package
  scripts that preserve configuration and require explicit service activation.
- Use `9.9.9.9` when no explicit or system DNS resolver is available.
- Provide validator `-version` and offline `-check` commands.
- Update DNS, TOML, Prometheus, Cobra, networking, and protobuf dependencies;
  resolve the reported dependency advisories, update pinned GitHub Actions, and
  build with Go 1.27.1.
- Preserve the out-of-zone denial-chain regression check with the DNS library’s
  earlier signature rejection.
- License the project under MIT and include dependency notices in archives and
  package copyright files, including on minimal Debian installations.
- Add native race tests, cross-builds, Debian/Fedora package lifecycle tests,
  scheduled vulnerability scans, and full-history secret scans in GitHub Actions.
