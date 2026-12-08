# Post-quantum DNSSEC

Sigillum implements one post-quantum algorithm: **ML-DSA-44**, DNSSEC algorithm
number 18 (mnemonic `MLDSA44`).

- The **validator** verifies it like any other algorithm and, for zones that
  use it, reports how each kind of resolver sees the zone.
- The **signer** can generate, sign with, import and roll to and from it. It
  is opt-in. ED25519 stays the default. Use ML-DSA-44 on a dedicated public
  test zone now; do not replace a production zone's classical signing with it
  alone.

This page explains what that buys, what it costs, and how to use it. It
describes the situation in December 2026; the standard and its deployment are
moving, so dated statements are marked as such.

## What should a production zone do today?

Do not switch an existing production zone to ML-DSA-44 alone. Do start public
testing now, and plan to add post-quantum signing alongside classical signing.

### December 2026 changed the urgency

On December 2, the
[NSA called for an immediate acceleration of post-quantum migration](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/).
On December 5,
[OpenAI and Anthropic said](https://openai.com/index/joint-statement-recent-advances-cryptography/)
that their unreleased models had found weaknesses in some classical
cryptography and moved their own migration forward. They also said the
findings do not affect NIST's post-quantum standards and are not an immediate
public threat. The UK's
[NCSC separately assessed](https://www.ncsc.gov.uk/sites/default/files/2026-12/NCSC-statement-on-recent-post-quantum-cryptography-research_0.pdf)
that the newly published lattice work does not threaten ML-KEM or ML-DSA.
OpenSSH-current now
[prefers its hybrid ML-DSA-44/Ed25519 signature](https://marc.info/?l=openbsd-cvs&m=179629067868097&w=2)
ahead of classical signatures.

Those events shorten the reasonable preparation timeline. They do not change
one important difference between DNSSEC and encrypted traffic: DNSSEC
authenticates public data and provides no confidentiality. A captured RRSIG
cannot be used to validate a later forgery after it expires, so the
"harvest now, decrypt later" risk driving urgent encryption migrations does
not apply to DNSSEC signatures. The relevant risk is that an unexpected
cryptanalytic advance leaves too little time to deploy a replacement before
real-time forgeries become practical.

The practical response for this release is:

1. Keep production zones on a widely validated classical algorithm unless
   the consequences below are acceptable.
2. Run a stable public ML-DSA-44 test zone now. A classically signed parent
   can publish the test child's algorithm 18 DS, giving capable validators a
   complete chain without requiring the registry to accept algorithm 18 for
   the parent.
3. Verify authoritative TCP service, registrar capabilities, monitoring,
   signing time, and operational recovery before an emergency forces the
   migration.
4. Move production zones to permanent classical-plus-post-quantum signing when
   that mode is available. Sigillum 1.3.0 supports both algorithms during a
   rollover, but not as a permanent steady state.

### Why ML-DSA-44-only remains a bad production default

Replacing classical signing rather than augmenting it has three immediate
costs:

- **Most resolvers do not validate it yet.** A validator that does not
  implement an algorithm treats a zone signed only with that algorithm as
  unsigned (RFC 4035 §5.2). Names still resolve, but the zone has given up the
  protection ED25519 gives it at almost every validating resolver.
- **Every answer needs TCP.** A signature is 2420 bytes and a key 1312 bytes;
  ED25519's are 64 and 32. One signed answer no longer fits in the 1232-byte
  UDP response resolvers ask for, so each one is truncated and fetched again
  over TCP. A server that does not answer on TCP port 53 stops serving the
  zone to validating resolvers.
- **The parent has to accept the DS record.** Registries and registrars
  commonly accept only a list of algorithm numbers they know.

A dedicated test child avoids putting primary names behind those tradeoffs
while proving that the implementation works through a real DNS delegation.
The signer's algorithm rollover remains the migration path for a production
zone once a permanent dual-signing steady state is available.

## Where the standard stands

| | |
| --- | --- |
| Algorithm 18, `MLDSA44` | ML-DSA-44 (FIPS 204), specified for DNSSEC by [draft-westerbaan-dnssec-mldsa](https://datatracker.ietf.org/doc/draft-westerbaan-dnssec-mldsa/). In the IANA registry since summer 2026, with "MAY" in every column. **Implemented here.** |
| Algorithm 19, `MTLMLDSA44` | ML-DSA-44 in Merkle Tree Ladder mode, [draft-kaizer-dnsop-ml-dsa-mtl-dnssec](https://datatracker.ietf.org/doc/draft-kaizer-dnsop-ml-dsa-mtl-dnssec/). Registered, **not implemented here**: the validator names it and treats it as an algorithm it does not support. |
| Other post-quantum schemes | FN-DSA (Falcon), SLH-DSA and others have no DNSSEC algorithm number. Nothing to implement. |

The registry is at
<https://www.iana.org/assignments/dns-sec-alg-numbers>. The ML-DSA-44 draft is
an individual Internet-Draft, not yet an RFC; the number was assigned under
the registry's "Specification Required" procedure. The wire format is simple
and fixed by the registration: the DNSKEY holds the 1312-byte public key, the
RRSIG the 2420-byte signature, and signatures are "pure" ML-DSA with an empty
context string.

Software that validates or signs algorithm 18 is listed, by its community, at
<https://github.com/paulehoffman/ml-dsa-in-dnssec>. In December 2026 that list
has one large public resolver, PowerDNS (in development builds), dnspython and
a few others. BIND, Unbound and Knot Resolver are not on it. An authoritative
server such as NSD needs no support: it serves the records as data.

## Signer

### Turning it on

`MLDSA44` is an algorithm name like the others.

A new zone takes the configured algorithm when it is added:

```toml
[dnssec]
algorithm = "MLDSA44"
```

An existing zone changes algorithm through the rollover, never by editing the
configuration:

```sh
sigillum-signer rollover algorithm example.com MLDSA44
```

The rollover is the same conservative sequence used between classical
algorithms (RFC 6781 §4.1.4). The zone is signed with both algorithms; the new
DS is added once the new keys and signatures are served and cached data
without them has expired; the old DS is removed; the old keys are retired.
`sigillum-signer status` says what the next step is and when. While both
algorithms are in the zone every answer carries both signatures, and resolvers
of both kinds can validate it.

Going back is the same command with a classical algorithm:

```sh
sigillum-signer rollover algorithm example.com ED25519
```

`add` and `rollover algorithm` print a short notice when the algorithm is
`MLDSA44`, repeating the three costs above.

### Before you rely on it

1. **TCP.** Query each authoritative server over TCP from outside your
   network: `dig +tcp +dnssec @ns1.example.com example.com DNSKEY`. With two
   ML-DSA-44 keys the DNSKEY answer is about 5 KB; during a key rollover it
   is between 6 and 9 KB.
2. **The parent.** Ask your registrar whether it accepts a DS record with
   algorithm 18. The Dynadot integration sends the algorithm number as it is;
   whether Dynadot accepts 18 has not been tested. A refused DS is reported in
   status and never interrupts signing.
3. **Resolvers.** Decide whether "unsigned at most resolvers" is acceptable
   for this zone. The validator shows what each kind of resolver concludes.

### Keys and files

A private key is the 32-byte seed the key pair is derived from, stored in the
same BIND-format file as every other key:

```
Private-key-format: v1.3
Algorithm: 18 (MLDSA44)
PrivateKey: <base64 of the 32-byte seed>
Created: 20261207203246
```

This is the form the draft's example uses, and the form dnspython and the
successor of the Go DNS library read and write. `import --keys-dir` takes over
ML-DSA-44 keys in this form. A file that holds the 2560-byte expanded private
key instead of the seed cannot be used, and `import` says so.

A signed zone is about twelve times the size of its ED25519 equivalent, and
signing takes about four times as long: on a current laptop a zone of 5,000
names signs in about five seconds and produces a 34 MB file. Each record is
one line; a signature line is about 3,300 characters. NSD 4.15 and BIND 9.18
load these files (`nsd-checkzone`, `named-checkzone`).

Signing is hedged, as FIPS 204 recommends: signing the same data twice gives
two different signatures.

### What the signer does not do

- **Sign with two algorithms permanently.** Outside an algorithm rollover a
  zone has one algorithm. Keeping ED25519 and ML-DSA-44 side by side for years
  is the cautious way to deploy a post-quantum algorithm, and it is a natural
  next step for this signer, but it is not built.
- **Other parameter sets or modes.** Only ML-DSA-44 has an algorithm number.
- **FIPS 140-3 module v1.0.0 builds.** The frozen module predates ML-DSA.
  Built against it, the signer reports an error for `MLDSA44`; the default
  build is not affected.

## Validator

### Verification

Algorithm 18 is validated like every other supported algorithm, from the
parent's DS record to the answer. A zone signed correctly with it is `secure`;
a zone whose ML-DSA-44 signatures do not verify is `bogus`.

A delegation whose DS RRset names only algorithms the validator does not
implement — algorithm 19, for example — is `insecure`, with a warning naming
the algorithm, as RFC 4035 §5.2 requires. The same applies to algorithm 18 in
a validator built against the FIPS 140-3 module v1.0.0, which cannot compute
ML-DSA.

### What each kind of resolver sees

The verdict follows RFC 6840 §5.11: one valid path from the DS RRset to the
data is enough. During a move to a post-quantum algorithm that rule hides two
faults that real resolvers turn into outages. So for every zone whose DS RRset
names ML-DSA-44, the validator also checks each algorithm family on its own
and reports the result beside the verdict.

| Situation | Verdict | Warning |
| --- | --- | --- |
| DS names only ML-DSA-44 | `secure` | Resolvers that do not implement it treat the zone as unsigned. |
| DS names both; both paths valid | `secure` | none |
| DS names both; only the classical path is valid | `secure` | Resolvers that require the post-quantum path once the DS advertises it (downgrade protection) treat the zone as bogus. |
| DS names both; only the ML-DSA-44 path is valid | `secure` | Resolvers that do not implement ML-DSA-44 treat the zone as bogus. |

The same check is made for the answer itself — a positive answer, an alias, a
wildcard or a denial — because a zone can have a correctly signed DNSKEY RRset
and still serve records signed with only one of its algorithms.

In the JSON result the analysis is the `post_quantum` object, on a zone and on
its `record_validation`:

```json
"post_quantum": {
  "post_quantum": { "algorithms": ["MLDSA44"], "valid": false,
                    "error": "cryptographic RRset verification failed: ML-DSA-44 signature does not verify: mldsa: invalid signature" },
  "classical":    { "algorithms": ["ECDSAP256SHA256"], "valid": true }
}
```

`classical` is absent when the DS RRset names no classical algorithm. The
object is absent for zones whose DS RRset names no post-quantum algorithm; for
those zones nothing about the result has changed.

The analysis never changes the verdict, and it has its own small work budget,
separate from the one that bounds the verdict's cryptographic work.

It covers each zone's DNSKEY RRset and the queried answer. It does not examine
the signatures over the DS RRset a dual-signed parent serves for its child.

### Transport

Both programs now advertise a 1232-byte UDP payload size in their DNSSEC
queries (they advertised 4096 before). An answer that does not fit comes back
truncated and is fetched over TCP, the way current resolvers do it, instead of
arriving as IP fragments that many networks drop. For the validator this also
means a zone whose servers do not answer over TCP is seen failing as it fails
for resolvers; the error says the UDP answer was truncated and the TCP retry
failed. With ML-DSA-44 every signed answer is in that size range.

## Other cryptography in these programs

- **TLS.** Outbound HTTPS — the registrar API, trust-anchor downloads, RDAP,
  heartbeats — uses Go's defaults, which since Go 1.24 include the hybrid
  X25519MLKEM768 key exchange. Nothing here needs configuring.
- **Digests and MACs.** DS digests are SHA-256 or SHA-384 and the registrar
  request signature is HMAC-SHA256. Quantum computers do not threaten these at
  their current sizes.
- **Root trust anchors.** The root zone is signed with RSA. The validator's
  pinned anchors change when the root's keys do.
- **Release signatures.** Packages and checksums are signed with an RSA
  OpenPGP key. That is a property of the release process, not of the programs.

## How this was checked

- The example in the draft (key pair, key tag, DS digest and signature) is
  reproduced byte for byte by the tests of `internal/mldsa44`.
- The signed data ML-DSA-44 covers is built by this project, because the Go
  DNS library does not implement the algorithm. The tests compare that
  construction with the library's own, across record types, for the algorithms
  the library does implement.
- dnspython, which shares no code with this project, verifies zones the signer
  produces, and the signer and validator code verifies and takes over zones and
  keys dnspython produces. CI runs this as the `mldsa-interop` job; locally:
  `SIGILLUM_MLDSA_INTEROP=1 SIGILLUM_PYTHON=/path/to/python go test -run TestMLDSA44DnspythonInterop .`
  in `signer/`.
- The validator was run against the public ML-DSA-44 test zones listed in the
  tracker above, signed by three other implementations, including the
  deliberately broken ones.
- `signer/internal/mldsa44` and `validator/internal/mldsa44` are identical
  copies of one package (the two programs are separate Go modules);
  `make check-shared` fails when they differ.
