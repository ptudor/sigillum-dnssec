# Post-quantum DNSSEC

Sigillum implements one post-quantum algorithm: **ML-DSA-44**, DNSSEC algorithm
number 18 (mnemonic `MLDSA44`).

- The **validator** verifies it like any other algorithm and, for zones that
  use it, reports how each kind of resolver sees the zone.
- The **signer** can generate, sign with, import and roll to and from it. It
  can also keep a classical and ML-DSA-44 KSK/ZSK pair active permanently,
  with complete signatures and independent rollover. It is opt-in. ED25519
  stays the default.

This page explains what that buys, what it costs, and how to use it. It
describes the situation in December 2026; the standard and its deployment are
moving, so dated statements are marked as such.

## What should a production zone do today?

Do not switch an existing production zone to ML-DSA-44 alone. Add ML-DSA-44
alongside the existing classical pair where the TCP, storage and signing costs
are acceptable. Start with a delegated test child, then use the same permanent
parallel mode on production zones.

### December 2026 changed the urgency

On December 2, the
[NSA called for an immediate acceleration of post-quantum migration](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/).
Its advisory, PP-26-4956, is guidance for owners, operators and vendors of US
National Security Systems (NSS); it is not a DNSSEC profile or a claim that
every Internet system must implement the CNSA suites.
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

### CNSA 1.0, CNSA 2.0 and Sigillum

The NSA advisory contrasts CNSA 1.0 with CNSA 2.0. Neither ED25519 nor
ML-DSA-44 appears in either suite. Sigillum is not an NSS product and does not
claim CNSA compliance; ED25519 remains its interoperability-oriented default.

| Sigillum choice | Relationship to the NSA suites |
| --- | --- |
| `ED25519` | Supported and still the default, but EdDSA is not approved in CNSA 1.0 or 2.0 and is among the algorithms the advisory tells NSS operators to inventory for replacement. |
| `ECDSAP384SHA384` | The closest supported classical choice: CNSA 1.0 names ECDSA P-384 with SHA-384. This correspondence alone is not a product-level compliance claim. |
| `RSASHA256` / `RSASHA512` | Sigillum mints 2048-bit RSA keys, below CNSA 1.0's 3072-bit minimum, and DNSSEC has no RSA/SHA-384 algorithm here. |
| `MLDSA44` | It is in the FIPS 204 family, but CNSA 2.0 requires ML-DSA-87. ML-DSA-87 has no DNSSEC algorithm number, so Sigillum cannot offer it for DNSSEC. |

For a DNSSEC experiment informed by those suites, an
`ECDSAP384SHA384` primary pair plus an `MLDSA44` parallel pair is the closest
combination Sigillum can deploy. It combines the CNSA 1.0 classical signature
choice with the only ML-DSA parameter set currently registered for DNSSEC. It
is not CNSA 2.0 compliant, and parallel DNSSEC signing is Sigillum's engineering
recommendation rather than an NSA prescription. Ordinary DNSSEC still accepts
either valid path.

The practical response for this release is:

1. Enable permanent signing with the existing classical algorithm plus
   ML-DSA-44. This preserves the path current resolvers use while putting real
   post-quantum keys and signatures on every authoritative RRset.
2. Verify TCP service, transfer and reload time, storage, monitoring and
   recovery on every authoritative server before publishing an algorithm 18
   DS. The enable command prints the earliest cache-safe DS publication time.
3. Publish the ML-DSA-44 DS wherever the parent accepts it. A classically
   signed parent can publish an algorithm 18 DS for a delegated test child,
   giving capable validators a complete public chain without requiring the
   registry to accept algorithm 18 for the parent.
4. Monitor the classical and post-quantum paths separately. A normal DNSSEC
   verdict accepts either valid path; it does not make the two signatures an
   AND-composed hybrid.

### Why ML-DSA-44-only remains a bad production default

Replacing classical signing rather than augmenting it has three immediate
costs:

- **Most resolvers do not validate it yet.** A validator that does not
  implement an algorithm treats a zone signed only with that algorithm as
  unsigned (RFC 4035 §5.2). Names still resolve, but the zone has given up the
  protection its existing classical algorithm gives it at current validating
  resolvers.
- **Every answer needs TCP.** A signature is 2420 bytes and a key 1312 bytes;
  ED25519's are 64 and 32. One signed answer no longer fits in the 1232-byte
  UDP response resolvers ask for, so each one is truncated and fetched again
  over TCP. A server that does not answer on TCP port 53 stops serving the
  zone to validating resolvers.
- **The parent has to accept the DS record.** Registries and registrars
  commonly accept only a list of algorithm numbers they know.

A dedicated test child proves the complete delegated path before a registrar
is involved. Permanent parallel signing can also be enabled while its DS is
unpublished: that proves public authoritative serving and interoperability,
but not a post-quantum chain of trust. The classical DS continues to secure the
zone in that state.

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

`MLDSA44` is an algorithm name like the others. Add a single-algorithm test
child without changing the default for the signer's other zones:

```sh
sigillum-signer add mldsa44.example /path/to/mldsa44.example.db --algorithm MLDSA44
```

The command records `algorithm = "MLDSA44"` in that zone's configuration, so
future keys for it keep the override while ED25519 remains the global default.

For a production zone, keep its existing algorithm and add ML-DSA-44 as a
permanent parallel pair:

```sh
sigillum-signer parallel enable example.com MLDSA44
```

The command stages and verifies a second KSK/ZSK pair transactionally, records
it in persistent state and publishes a zone in which every authoritative RRset
has both signatures. If either parallel private key later becomes unreadable,
signing fails closed and the last complete signed zone stays in place.

The command does not publish a DS. It prints the parallel DS and the earliest
cache-safe publication time: first the dual-signed generation must be confirmed
served, then every cache that may hold the preceding DNSKEY RRset or data
signature must expire. That time is recorded, and until it has passed the DS
is in no set the signer wants at the parent: `registrar push` does not send
it and `registrar verify` does not report its absence. `sigillum-signer ds
example.com` and the dashboard show both permanent KSKs and say, above the
second one, whether it may be published yet.

### The second DS is optional

A zone signed by both algorithms is complete without a DS for the second one.
It validates through its classical DS, and the ML-DSA-44 keys and signatures
are served and can be checked directly. Publishing the second DS is what gives
capable validators a post-quantum chain of trust, so it is worth doing where
the parent accepts it, and nothing breaks where it does not.

With registrar automation the signer offers the DS to the registrar once the
safe time has passed. If the registrar refuses the record, for example because
it does not know algorithm 18, the DS is recorded as withheld with the
registrar's answer and is not offered again. The zone keeps both signatures,
its status stays healthy, and other DS updates (a KSK rollover of the
classical pair, for instance) proceed without it. A registrar that cannot be
reached is simply asked again on the next cycle.

```sh
sigillum-signer parallel ds example.com            # what is the state, and the DS record
sigillum-signer parallel ds example.com withhold   # keep the DS away from the parent
sigillum-signer parallel ds example.com publish    # want it there (again)
```

`withhold` records the decision and, with registrar automation, removes the
DS from the registrar if it is there. `publish` lifts it; use it when a
registrar that refused algorithm 18 starts accepting it. Status output carries
the same information as `parallel_ds`.

The two ZSKs roll automatically and independently, serialized through the
same crash-safe pre-publication state machine. KSK rollover defaults to the
primary pair; select the parallel pair explicitly:

```sh
sigillum-signer rollover start example.com --key-set parallel
```

To retire the parallel pair, remove its DS safely and wait out the parent DS
TTL before removing its keys:

```sh
sigillum-signer parallel disable example.com
```

The command first captures the live parent DS TTL. With registrar automation
it then installs the primary-only DS set and watches every parent server.
Otherwise it tells the operator to remove every DS for the parallel algorithm
and observes that change. Both algorithms keep signing until the DS is absent
and one complete parent DS TTL has elapsed; the single-signed generation is
then published and confirmed before the transition ends. `--force` skips the
parent check and is dangerous.

### Dropping the classical pair

`parallel disable` always retires the second pair. To keep ML-DSA-44 and
retire the classical pair instead, roll the zone to the algorithm it already
carries:

```sh
sigillum-signer rollover algorithm example.com MLDSA44
```

On a zone whose parallel pair is ML-DSA-44 this generates no keys. The
existing pair becomes the zone's pair, so a DS already published for it stays
valid, and the classical pair is retired by the same RFC 6781 sequence as any
algorithm rollover. It is refused while the ML-DSA-44 DS is withheld: the
rollover ends with that DS as the zone's only one. `rollover complete` checks that the ML-DSA-44 DS is at
every parent server; only then is the classical DS removed, and both
algorithms keep signing until one parent DS TTL after it is gone. Without
`--force`, the classical DS is not removed while it is the zone's only DS.

Afterwards the zone is ML-DSA-44-only, with the consequences described under
"Why ML-DSA-44-only remains a bad production default": most resolvers treat it
as unsigned. A classical pair can be added back with
`sigillum-signer parallel enable example.com ED25519`.

### Changing the algorithm of a zone without a parallel pair

The same command on a single-algorithm zone is the conservative RFC 6781
algorithm rollover: it generates a new pair, adds the new DS, removes the old
DS and eventually retires the old keys. Used with `MLDSA44` it also ends in an
ML-DSA-44-only zone, which is not the recommended production use.

Going back is the same command with a classical algorithm:

```sh
sigillum-signer rollover algorithm example.com ED25519
```

On a zone that has a parallel pair, `rollover algorithm` with a third
algorithm replaces the primary pair and leaves the parallel pair in place.

### Cancelling an algorithm rollover

Until the old DS starts to be removed, an algorithm rollover can be undone:

```sh
sigillum-signer rollover cancel example.com
```

Both pairs sign the zone in those phases (`algo_ds_add_wait` and
`algo_ds_propagation_wait`), so cancelling changes nothing a resolver sees at
that moment. The old pair is the zone's pair again. What happens to the other
pair depends on where it came from:

- If the rollover had adopted the zone's permanent parallel pair, that pair is
  the parallel pair again and the zone is dual-signed as before.
- If the rollover generated the pair, it is retired the way `parallel disable`
  retires one: its DS is taken off the parent if it got there, and its keys
  leave the zone one parent DS TTL after the DS is known to be gone.

Later phases cannot be cancelled, because the old DS may already be gone. Let
such a rollover finish and reverse it with another `rollover algorithm`.

`add` and `rollover algorithm` print the delegated-trust warning when they use
`MLDSA44`, including the consequence if it is the only algorithm. `parallel
enable` prints a mode-specific notice instead: TCP is still required, but the
primary trust path remains in place and the second DS is optional.

### Before you rely on it

1. **TCP.** Query each authoritative server over TCP from outside your
   network: `dig +tcp +dnssec @ns1.example.com example.com DNSKEY`. With two
   ML-DSA-44 keys the DNSKEY answer is about 5 KB; during a key rollover it
   is between 6 and 9 KB.
2. **The parent.** Ask your registrar whether it accepts a DS record with
   algorithm 18. As tested on 2026-12-09 UTC, Dynadot's control panel does not
   offer algorithm 18. Its REST v2 API requires textual enum values for DNSSEC
   writes but does not document one for algorithm 18; full-shape requests with
   both IANA-mnemonic spellings, `mldsa44` and `MLDSA44`, returned HTTP 400
   (`The required parameter algorithm is missing.`). The integration retains
   lowercase `mldsa44` as an experimental future-compatibility probe. Until
   Dynadot adds support, rejection records the optional parallel DS as
   withheld and never interrupts signing or the primary trust path.
3. **Resolvers.** Parallel signing preserves the classical path, but a normal
   validator accepts either valid algorithm. Decide whether monitoring both
   paths is sufficient or whether your validating policy must require the
   ML-DSA-44 path whenever the DS advertises it.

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

In the ML-DSA-44-only benchmark, a signed zone is about twelve times the size
of its ED25519-only equivalent, and signing takes about four times as long: on
a current laptop a zone of 5,000 names signs in about five seconds and produces
a 34 MB file. These figures do not describe permanent parallel mode, whose
output carries both signature sets and should be measured for the actual zone.
Each record is one line; an ML-DSA-44 signature line is about 3,300 characters.
NSD 4.15 and BIND 9.18 load these files (`nsd-checkzone`, `named-checkzone`).

Signing is hedged, as FIPS 204 recommends: signing the same data twice gives
two different signatures.

### What the signer does not do

- **Turn DNSSEC's either-path rule into an AND-composed hybrid.** The signer
  guarantees complete signatures for every active algorithm, but ordinary
  validators may authenticate through either one. Requiring ML-DSA-44 when
  its DS is advertised is a validator policy, not something the authoritative
  signature format can force.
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

It also means parallel signing is compatibility-safe but not automatically a
cryptographic AND. An attacker able to forge the classical algorithm can strip
the ML-DSA-44 signatures and satisfy a validator that accepts any one path.
Publishing both DS records is necessary for a post-quantum path; downgrade
resistance additionally requires validator policy that rejects a missing or
invalid ML-DSA-44 path once algorithm 18 is advertised. The ML-DSA DNSSEC
draft calls out this downgrade explicitly in its security considerations.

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
  X25519MLKEM768 key exchange. That is useful hybrid protection, but it is not
  CNSA 2.0's ML-KEM-1024, and X25519 is not one of that advisory's P-384/P-521
  classical curves. The default therefore is not a CNSA 2.0 configuration.
- **Digests and MACs.** DS records printed for manual entry use SHA-256.
  Automated registrar DS sets use SHA-256 by default and can be configured as
  SHA-384 with `[registrar] digest_type = 4`. CNSA 1.0/2.0 name SHA-384 or
  SHA-512; choosing a SHA-384 DS does not cure the signature-algorithm gaps
  above or turn Sigillum into a CNSA profile. Registrar requests are
  authenticated with HMAC-SHA256.
- **Root trust anchors.** The root zone is signed with RSA. The validator's
  pinned anchors change when the root's keys do.
- **Release signatures.** Packages and checksums are signed with a 4096-bit RSA
  OpenPGP key. Its modulus meets the CNSA 1.0 RSA size floor, but that is a
  property of the release process, not a CNSA 2.0 claim about the programs.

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
