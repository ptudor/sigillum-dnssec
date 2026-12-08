# sigillum-signer

A minimal, opinionated DNSSEC signing daemon for sysadmins who just want zones signed.

Part of [Sigillum](../README.md). Start there for release downloads, Linux RPM/DEB
packages, and an isolated local signing demonstration. This document is the
detailed signer reference; [Linux package operations](../docs/linux-packages.md)
cover the packaged service account and permissions.

## Why This Exists

**sigillum-signer** is for a sysadmin managing a small set of domains on a single
server, using NSD or a similar authoritative server, who wants a focused tool for
signing BIND-style zone files and managing their keys.

## Features

- **Automatic signing** — watches zone files, re-signs on changes or before expiry
- **Automatic ZSK rollover** — pre-publish method, no human intervention
- **Semi-automatic KSK rollover** — generates keys, tells you what DS to publish
- **ED25519 by default** — smaller signatures, faster validation (ECDSA P-256/P-384 also supported)
- **Post-quantum, opt-in** — permanent classical-plus-ML-DSA-44 signing or an
  ML-DSA-44-only test zone; see [Post-quantum DNSSEC](../docs/post-quantum.md)
- **NSEC or NSEC3** — configurable denial of existence
- **Web dashboard** — see status, copy DS records for registrars
- **JSON status output** — for scripting and monitoring
- **Post-sign hooks** — reload NSD/BIND after signing

## Quick Start

See [QUICKSTART.md](QUICKSTART.md) for a complete walkthrough.

```bash
# Build
make build

# Add a domain (generates keys, signs zone)
./sigillum-signer add example.com /etc/nsd/zones/example.com.zone --config /etc/sigillum-signer/config.toml

# Copy the DS record to your registrar, then run as daemon
./sigillum-signer serve --config /etc/sigillum-signer/config.toml
```

## Installation

### From Source

```bash
git clone https://github.com/ptudor/sigillum-dnssec.git
cd sigillum-dnssec/signer
make build

# Or for a specific platform
make build-linux        # Linux x86_64
make build-linux-arm64  # Linux ARM64
make build-freebsd      # FreeBSD
make build-darwin-arm64 # macOS Apple Silicon
```

The signer builds for Linux, FreeBSD and macOS. There is no Windows build:
private keys are protected by Unix file ownership and permissions, and the
state lock, hook termination and syslog use Unix facilities.

### Directory Setup

```bash
# Create directories
sudo mkdir -p /etc/sigillum-signer
sudo mkdir -p /var/lib/sigillum-signer/{keys,signed}

# Set permissions (run daemon as dedicated user)
sudo useradd -r -s /bin/false sigillum-signer
sudo chown -R sigillum-signer:sigillum-signer /var/lib/sigillum-signer
sudo chmod 700 /var/lib/sigillum-signer/keys
```

## Configuration

Create `/etc/sigillum-signer/config.toml`:

```toml
# Where to write signed zone files
output_dir = "/var/lib/sigillum-signer/signed"

# Where to store keys and state
data_dir = "/var/lib/sigillum-signer"

# How often to check for zone changes
poll_interval = "5m"

[dnssec]
algorithm = "ED25519"           # or ECDSAP256SHA256, ECDSAP384SHA384 (RSASHA256/RSASHA512 for migrated zones; MLDSA44 is post-quantum, see docs/post-quantum.md)
ksk_lifetime = "5y"             # How long before KSK rollover reminder
zsk_lifetime = "90d"            # ZSK rolls automatically
signature_validity = "14d"     # How long signatures are valid (1h–366d; the whole window must fit RFC 1982 serial arithmetic)
signature_refresh = "3d"       # Re-sign when this much validity remains (>= 1m and >= 2 × poll_interval)
nsec_version = "nsec3"          # "nsec" or "nsec3"
nsec3_iterations = 0            # RFC 9276 recommends 0
nsec3_salt = ""                 # Empty salt recommended
dnskey_ttl = 0                  # 0 = use SOA TTL (recommended)
rollover_prepublish = "14d"     # Days before expiry to prepublish new key
rollover_switch = "7d"          # Days to wait before switching to new key
serial_policy = "keep"          # "keep" or "epoch" — see Serial Management
# publication = "hook"          # what confirms a zone is served: "hook", "immediate" or "probe" (see Key Rollover)
# parent_ds_ttl = "24h"         # parent DS TTL assumed by `rollover complete --force`

[web]
enabled = true
listen = "127.0.0.1:8053"

# Optional registrar API integration (opt-in). `digest_type` is registrar-agnostic
# and belongs under [registrar] itself — NOT under [registrar.dynadot]. Each
# registrar adapter is its own sub-table; a zone binds to one via `registrar = "…"`.
[registrar]
# digest_type = 2               # DS digest: 2 (SHA-256, default) or 4 (SHA-384)

[registrar.dynadot]
enabled = false
api_key = ""                    # required; keep the config file mode 0640 or stricter
api_secret = ""                 # required; HMAC-SHA256 key for X-Signature
sandbox = false                 # true → api-sandbox.dynadot.com
timeout = "30s"
auto_publish = true             # push DS automatically on add/rollover events

# Zone definitions
[zones]
[zones."example.com"]
path = "/etc/nsd/zones/example.com.zone"

[zones."example.org"]
path = "/etc/nsd/zones/example.org.zone"
ksk_lifetime = "5y"             # Per-zone override
algorithm = "ECDSAP256SHA256"   # Algorithm for keys generated in the future; existing keys are NOT migrated — use `rollover algorithm`
serial_policy = "epoch"         # Per-zone override — zone MUST use epoch serials

[hooks]
post_sign = "systemctl reload nsd"
```

## Serial Management

By default (`serial_policy = "keep"`) the signed zone carries the unsigned
zone's SOA serial unchanged. That is fine when NSD reads the signed files
directly on one host, but it has a gap: **signature refreshes don't change
the serial**, so AXFR/IXFR secondaries never transfer the refreshed RRSIGs
and will eventually serve expired signatures.

`serial_policy = "epoch"` (global in `[dnssec]`, or per-zone) fixes this.
On every signing event the published serial becomes:

```
max( current unix time, unsigned serial + 1, last published serial + 1 )
```

so each signature refresh, rollover phase, and zone change is visible to
secondaries as a strictly increasing serial.

**Zones under the epoch policy MUST use unix epoch serials in the unsigned
file** (e.g. `date +%s` → `1781042000`). The published serial is derived
from the clock, so the unsigned serial must never be ahead of it:

- Date-format serials (`2026060901`) are **rejected** — they are larger
  than the current epoch, and publishing time-based serials beneath them
  would move the zone backwards.
- Sequential serials (`1`, `2`, …) are **rejected** — bump them once to
  the current epoch and continue from there.

A zone that fails the epoch check does not get re-signed (the error appears
in `status` output and the `/health` endpoint); the previously signed output
keeps serving until you fix the serial. The `status` command and dashboard
show both values: `serial` is the unsigned file's serial (used for change
detection), `published_serial` is what the world sees.

## Commands

### Daemon Mode

```bash
# Run in foreground
sigillum-signer serve --config /etc/sigillum-signer/config.toml

# With web UI on custom port (loopback only — the dashboard is unauthenticated;
# a non-loopback --web address is refused unless web.allow_remote = true)
sigillum-signer serve --config /etc/sigillum-signer/config.toml --web 127.0.0.1:8080
```

### One-Shot Signing

```bash
# Sign all zones and exit
sigillum-signer sign --config /etc/sigillum-signer/config.toml
```

### Domain Management

```bash
# Add a new domain (generates fresh keys)
sigillum-signer add example.com /path/to/zone.db --config config.toml

# Override the default algorithm for this zone only
sigillum-signer add mldsa44.example /path/to/mldsa44.example.db --algorithm MLDSA44 --config config.toml

# Force re-sign a domain (bypasses change detection)
sigillum-signer resign example.com --config config.toml

# Remove a domain from state AND the config file (keys are NOT deleted).
# A running daemon still holds the old config in memory — send it SIGHUP to reload.
sigillum-signer remove example.com --config config.toml
```

### Updating Zone Files

The daemon signs a zone again when its unsigned file changes. Whatever
produces that file — an editor, a generator, a deployment script — must
replace it **atomically**: write the new content to a temporary file in the
same directory, `fsync` it, then `rename` it over the zone path. The signer
reads each zone through a single file descriptor and refuses a file that
changes while it is being read, but no metadata check can tell a complete
small zone from a paused in-place rewrite that has so far written only a
valid SOA/NS prefix. In-place writes (`>` redirection, editors that save in
place) risk publishing such a prefix, with authenticated denial of existence
for every record that had not been written yet. Pipes, devices and
directories are rejected as zone sources.

```bash
# Safe: atomic replacement
generate-zone > /etc/sigillum-signer/zones/example.com.db.tmp && \
  mv /etc/sigillum-signer/zones/example.com.db.tmp /etc/sigillum-signer/zones/example.com.db
```

Changing a zone's `path` in the config (then `SIGHUP`, `sign` or `resign`)
signs the new file on the next pass regardless of its timestamp or size; the
previous signed output is kept until the new source parses and publishes. A
signed output that goes missing from `output_dir` is regenerated on the next
cycle, and a changed `output_dir` is populated on the next cycle after reload.

### Migrating from another signer

If a zone is already signed with keys from another tool (`dnssec-keygen` /
`dnssec-signzone`, `ldns-keygen` / `ldns-signzone`, or an earlier setup of
your own), `import` takes it over without changing the DS at the registrar.
The KSK named by that DS determines the algorithm. The importer then chooses
a usable ZSK of the same algorithm, preferring the one served today when it is
part of that chain. If the current deployment conflicts with the parent DS,
the recoverable key pair wins and the conflict is reported instead of kept.

Point `--keys-dir` at the other tool's key directory and look at the plan
first:

```bash
sigillum-signer import example.com /path/to/zone.db \
  --keys-dir /var/named/keys/example.com --dry-run --config config.toml
```

Every `Kexample.com.+<alg>+<tag>.key`/`.private` pair in the directory is
listed with its role, algorithm, size and creation date, whether the parent
holds its DS, and whether the zone's authoritative servers publish it or sign
with it today:

```
Keys for example.com in /var/named/keys/example.com:
  TAG    ROLE  ALGORITHM  BITS  CREATED     PARENT DS  SERVED   STATUS
  12345  ZSK   RSASHA512  2048  2025-11-12             signing  ok
  47561  KSK   RSASHA512  2048  2025-11-11  present    signing  ok
  42493  KSK   RSASHA1    2048  2018-08-19  absent     no       unusable
  19809  KSK   RSASHA512  2048  2017-07-08  absent     no       ok
  42493 (RSASHA1): ksk key for example.com uses RSASHA1 (algorithm 5): SHA-1 signatures are no longer treated as secure by validating resolvers (RFC 8624 §3.1), so this signer will not sign with it; …
  Parent: DS 47561/RSASHA512/SHA256
  Served (2 servers): DNSKEY 47561, 12345 (TTL 3600); SOA serial 1762900000 signed by 12345; DNSKEY signed by 47561

Plan for example.com:
  KSK 47561 (RSASHA512, 2048 bits): its DS is at every parent server
  ZSK 12345 (RSASHA512, 2048 bits): it signs the served zone

SOA handoff: 1762900100 (epoch policy) advances served serial 1762900000
```

Drop `--dry-run` to import. The chosen KSK must have its DS at every parent
server; when the parent names a different key the import refuses (pass
`--force` only when you are changing the DS at the parent yourself). `--ksk
<tag>` and `--zsk <tag>` override the choice, and are held to the same checks.
`--offline` skips the network checks, in which case the choice must be
unambiguous or explicit. When the parent probe itself fails (no delegation
yet, no network), the error says so and `--offline` is the way through.
The first signed SOA serial must also advance every serial observed at the
authoritative servers. An older unix-epoch source serial works with
`serial_policy = "epoch"`; under `keep`, update the source serial first.

Without `--keys-dir`, `--ksk` and `--zsk` name the two key files directly, as
base names without the `.key`/`.private` extension:

```bash
sigillum-signer import example.com /path/to/zone.db \
  --ksk /path/to/Kexample.com.+015+12345 \
  --zsk /path/to/Kexample.com.+015+67890 \
  --config config.toml
```

Imported RSASHA256 and RSASHA512 keys are used as they are, including legacy
512-bit takeover keys, and the zone keeps its algorithm through ordinary
rollovers (RSA keys the signer mints are 2048-bit). Keys using SHA-1
(RSASHA1, RSASHA1-NSEC3-SHA1) are listed but
refused: validating resolvers no longer treat SHA-1 signatures as secure, so
signing with them buys nothing.

The key files sigillum-signer writes are in the same BIND private-key format
(`Private-key-format: v1.3`) — RSA keys in the multi-field layout, ED25519 keys
as the 32-byte seed that BIND, ldns and RFC 8080 use, ML-DSA-44 keys as the
32-byte seed of the draft's example — so they can be read back
by those tools for recovery or migration; the DNSKEY and DS never change. Files
written by older versions stored Go's 64-byte expanded ED25519 key and remain
readable by sigillum-signer; they are not rewritten in place. A key passes
through the seed serialization when it is imported or when a rollover stages
its successor, so to hand a legacy file to another tool, convert its
`PrivateKey:` value to the first 32 bytes (the seed) — the DNSKEY and DS stay
the same.

The import command will:
1. List every key pair found and validate each one (owner, flags, algorithm,
   private/public correspondence, and a test signature)
2. Check the parent's DS records and what the zone's authoritative servers
   serve, unless `--offline`
3. Choose, or check, the KSK and ZSK and show the plan
4. Sign the zone with exactly those keys, keep them in its own key store,
   register the zone in config.toml and state, and print the DS to verify

`import` never pushes a DS to a registrar: the parent already holds the right
one, and that is what the takeover preserves.

### Key Information

```bash
# Get DS record for registrar
sigillum-signer ds example.com --config config.toml

# Get DNSKEY records
sigillum-signer dnskey example.com --config config.toml

# Check status
sigillum-signer status --config config.toml
sigillum-signer status --domain example.com --config config.toml
```

### Key Rollover

ZSK rollover is fully automatic. KSK rollover requires DS updates at your registrar:

```bash
# Start KSK rollover (generates new key, shows new DS)
sigillum-signer rollover start example.com --config config.toml

# After publishing the new DS at the registrar, record that it has propagated
sigillum-signer rollover complete example.com --config config.toml

# Check rollover status
sigillum-signer rollover status example.com --config config.toml
```

`rollover complete` checks that the new DS is present at **every** parent
nameserver, then keeps both KSKs signing until the parent's DS TTL has
elapsed — a resolver that fetched the old-only DS set just before your change
holds it that long and would fail if the old key vanished earlier. The daemon
(or the next `sign`) retires the old KSK automatically after that wait. The
**old DS** may leave the parent only once the DNSKEY RRset carrying the new
KSK has propagated: confirmed served by every authoritative server, plus one
DNSKEY TTL so no resolver still holds the old-only key set against a new-only
DS set (RFC 6781 §4.1.2). Registrar automation removes it at that point
(retrying until it succeeds) and `status` tells you when it is safe to do by
hand; the rollover ends once the retired zone is confirmed served and the old
DS may go. Pass `--force` to skip the probe and start the wait now using
`parent_ds_ttl`.

Every probe (parent DS checks, `publication = "probe"`, `import`) must hear
from every delegated nameserver. On a host with one address family, a
nameserver's addresses in the family you lack are skipped as long as that
nameserver answers over the family you have; the skipped addresses are named
in the output. A timeout or refusal is never skipped, and a nameserver with
no reachable address fails the probe.

Rollover timers count from *confirmed* publication, not from the file write:
with a post-sign hook the hook must succeed for that generation (the daemon
re-runs a failed hook every cycle and after restarts); without one the write
counts (`publication = "immediate"`); `publication = "probe"` asks every
authoritative server for the published serial. Cache lifetimes of earlier,
longer-TTL generations are remembered, so lowering a TTL just before a
rollover never shortens the wait.

### Permanent Parallel Signing

Keep a classical pair and a second algorithm pair active as a steady state:

```bash
# Add ML-DSA-44 without replacing the current algorithm
sigillum-signer parallel enable example.com MLDSA44 --config config.toml

# Roll the second KSK when status says it is due
sigillum-signer rollover start example.com --key-set parallel --config config.toml

# Safely remove the second pair later
sigillum-signer parallel disable example.com --config config.toml

# Or keep the second pair and retire the original one instead
sigillum-signer rollover algorithm example.com MLDSA44 --config config.toml
```

`parallel enable` stages and verifies both new keys before recording them,
then signs every authoritative RRset with both algorithms. Either missing
private key fails closed and keeps the last complete zone. The command prints
the new DS and the earliest cache-safe time to publish it; it never publishes
that DS immediately. ZSK rollover remains automatic for both pairs, one
transition at a time. The `ds`, `dnskey`, status and dashboard outputs include
both permanent pairs, and registrar reconciliation retains both DS records.

The second pair's DS is optional. It is left out of the set wanted at the
parent until the time `parallel enable` printed, so `registrar push` cannot
publish it early and `registrar verify` does not report it missing. After
that, registrar automation offers it once. A registrar that refuses the record
(one that does not know algorithm 18, say) leaves the DS recorded as withheld:
the zone keeps both signatures and stays healthy, and nothing else waits on
it. Decide by hand with:

```bash
sigillum-signer parallel ds example.com            # state and DS record
sigillum-signer parallel ds example.com withhold   # keep it away from the parent
sigillum-signer parallel ds example.com publish    # want it there (again)
```

`parallel disable` first observes and remembers the live parent DS TTL, then
makes the desired parent set primary-only. With registrar automation it sends
that update; otherwise it waits for the operator to remove every DS for the
parallel algorithm. Both algorithms keep signing until every parent server
reports the DS absent and one parent DS TTL elapses. Only then are the parallel
keys removed, and the transition completes after the single-signed generation
is confirmed served. `--force` skips the parent check and is dangerous.

`parallel disable` always retires the second pair. To retire the original pair
and keep the second one, run `rollover algorithm` with the second pair's
algorithm. No keys are generated: the existing pair becomes the zone's pair, a
DS already published for it stays valid, and the original pair is retired by
the ordinary algorithm rollover below. Without `--force`, `rollover complete`
refuses until the remaining pair's DS is at every parent server, so the
original DS is not removed while it is the zone's only DS. A pair whose DS is
withheld cannot be the one that remains.

Dual signatures preserve compatibility, but ordinary DNSSEC validation accepts
either valid path. A validator policy must require the post-quantum path when
algorithm 18 is advertised if downgrade resistance is the goal. See the
post-quantum guide for the security and TCP-size consequences.

### Algorithm Rollover

To change algorithms (e.g., ECDSA to ED25519, or ED25519 to the post-quantum
MLDSA44 and back), use the algorithm rollover command:

```bash
# Start algorithm rollover (generates new keys with target algorithm)
sigillum-signer rollover algorithm example.com ED25519 --config config.toml

# After publishing new DS at registrar, complete rollover
sigillum-signer rollover complete example.com --config config.toml
```

During algorithm rollover, the zone is signed with both the old and new
algorithm keys. Do **not** publish the new DS right away: a validator that
enforces algorithm signalling treats a DS algorithm without matching keys and
signatures as bogus, so the new DS may appear only once the new keys and
signatures are confirmed served everywhere and cached data without them has
expired. `status` reports when that holds (with registrar automation the DS
is added automatically then). `rollover complete` records that the new DS is
at every parent server; after the parent's DS TTL the OLD DS is removed (by
automation or you, never before the new keys have propagated), and one more
DS TTL after it is gone from every parent server the old-algorithm keys and
signatures are retired automatically (RFC 6781 §4.1.4).

Until the old DS starts to be removed (phases `algo_ds_add_wait` and
`algo_ds_propagation_wait`) the rollover can be undone:

```bash
sigillum-signer rollover cancel example.com --config config.toml
```

The old pair is the zone's pair again at once, and nothing a resolver sees
changes at that moment. A pair the rollover generated is then retired safely:
its DS leaves the parent if it got there, and its keys leave the zone one
parent DS TTL later. A pair the rollover had adopted from permanent parallel
signing becomes the parallel pair again. Later phases cannot be cancelled;
let the rollover finish and reverse it with another `rollover algorithm`.

## NSD Integration

Configure NSD to use the signed zone files:

```
# /etc/nsd/nsd.conf
zone:
    name: "example.com"
    zonefile: "/var/lib/sigillum-signer/signed/example.com.zone.signed"
```

The `post_sign` hook reloads NSD after signing. Environment variables are available for per-zone operations:

```toml
[hooks]
# Reload all zones (simple, recommended)
post_sign = "nsd-control reload"

# For systemd-based systems
post_sign = "systemctl reload nsd"

# Reload only the signed zone. NOTE: $VARIABLE expansion requires a shell —
# by default post_sign is split on whitespace and exec'd directly, so
# "$DNSSEC_DOMAIN" would be passed literally. Opt in with shell = true:
shell = true
post_sign = "nsd-control reload $DNSSEC_DOMAIN"

# Or use exec-style argv (no shell involved; preferred for scripts):
post_sign_cmd = ["/usr/local/sbin/reload-zone.sh"]
```

### Hook Environment Variables

The following environment variables are available in hooks:

| Variable | Description | Example |
|----------|-------------|---------|
| `DNSSEC_DOMAIN` | Domain that was signed | `example.com` |
| `DNSSEC_ZONE_PATH` | Path to unsigned zone file | `/etc/nsd/zones/example.com.zone` |
| `DNSSEC_SIGNED_PATH` | Path to signed zone file | `/var/lib/sigillum-signer/signed/example.com.zone.signed` |
| `DNSSEC_OUTPUT_DIR` | Output directory | `/var/lib/sigillum-signer/signed` |

With `coalesce_post_sign = true` the hook fires once per signing cycle instead
of once per zone, receiving `DNSSEC_DOMAINS` (space-separated list) and
`DNSSEC_BATCH_SIZE` instead of the per-zone variables.

The hook also runs after CLI commands that write a signed zone (`sign`,
`resign`, `add`, `import`, `rollover start/complete/algorithm`), synchronously,
so the nameserver picks up the new output before the command exits. The CLI
follows the same contract as the daemon: with `coalesce_post_sign = true` one
invocation receives `DNSSEC_DOMAINS`/`DNSSEC_BATCH_SIZE` for every zone the
command signed (a single-zone command still gets the batch variables);
otherwise each signed zone gets its own invocation with the per-zone
variables. Zones that failed to sign are never handed to the hook, a command
that signed nothing runs no hook, and any `DNSSEC_*` variable inherited from
the parent environment is stripped so a script cannot read a stale value.
`sign` exits non-zero when the hook fails (the zones are signed, but may not
be served yet).

**Note:** Hooks have a 30-second timeout. When it expires the hook's whole
process group is sent SIGTERM, then SIGKILL two seconds later, and the wait
for its output pipes is bounded — a background child that inherited the pipes
cannot hold the signer past the timeout. A descendant that starts its own
session (`setsid`, a daemonizing service) is outside that group and must
manage its own lifetime. If your hook needs longer (e.g., zone transfers to
secondaries), have it trigger an asynchronous process instead.

## BIND Integration

```
// named.conf
zone "example.com" {
    type master;
    file "/var/lib/sigillum-signer/signed/example.com.zone.signed";
};
```

```toml
[hooks]
# Reload only the signed zone ($VARIABLE expansion requires shell = true)
shell = true
post_sign = "rndc reload $DNSSEC_DOMAIN"
```

## Status Output

```json
{
  "timestamp": "2024-01-15T10:30:00Z",
  "zones": {
    "example.com": {
      "status": "healthy",
      "serial": 2024011501,
      "last_signed": "2024-01-15T10:00:00Z",
      "signatures_expire": "2024-01-29T10:00:00Z",
      "ksk": {
        "id": 12345,
        "algorithm": "ED25519",
        "created": "2023-01-15T00:00:00Z",
        "expires": "2026-01-15T00:00:00Z"
      },
      "zsk": {
        "id": 67890,
        "algorithm": "ED25519",
        "created": "2024-01-01T00:00:00Z",
        "expires": "2024-04-01T00:00:00Z"
      }
    }
  },
  "summary": {
    "total": 1,
    "healthy": 1,
    "action_required": 0,
    "errors": 0
  }
}
```

## Signals

- `SIGINT` / `SIGTERM` — Graceful shutdown
- `SIGHUP` — Reload configuration (add/remove zones without restart)

## Web Dashboard

When enabled, the web UI shows:
- All zones with status badges
- Key IDs and expiry dates
- DS records in registrar-friendly formats
- Rollover status and required actions

Access at `http://127.0.0.1:8053` (or your configured address). For public access, put it behind a reverse proxy with authentication.

## Algorithm Support

| Algorithm | Config Value | Notes |
|-----------|--------------|-------|
| ED25519 | `ED25519` | Default, widely validated, smallest signatures |
| ECDSA P-256 | `ECDSAP256SHA256` | Wide registrar support |
| ECDSA P-384 | `ECDSAP384SHA384` | Higher security margin |
| RSA/SHA-256 | `RSASHA256` | For zones taken over from other signers, or registrars that accept nothing else; new keys are 2048-bit |
| RSA/SHA-512 | `RSASHA512` | As RSASHA256 |
| ML-DSA-44 | `MLDSA44` | Post-quantum (algorithm 18). Opt-in; use permanent parallel signing for production. Every answer carrying its signature needs TCP |

ED25519 (algorithm 15) has excellent resolver support but some registrars may not accept it. Check your registrar before choosing. RSASHA1 and RSASHA1-NSEC3-SHA1 keys can be read (`import` lists them) but are never signed with: validating resolvers no longer treat SHA-1 signatures as secure.

ML-DSA-44 signatures are 2420 bytes and keys 1312 bytes. Read [Post-quantum DNSSEC](../docs/post-quantum.md) before choosing it: it explains parallel signing, downgrade policy, what to check on your nameservers and at your registrar, and how to run a complete public test path.

## File Locations

```
/etc/sigillum-signer/
├── config.toml              # Configuration

/var/lib/sigillum-signer/
├── state.json               # Daemon state
├── keys/
│   ├── example.com.ksk.key      # Public KSK
│   ├── example.com.ksk.private  # Private KSK (mode 0600)
│   ├── example.com.zsk.key      # Public ZSK
│   └── example.com.zsk.private  # Private ZSK (mode 0600)
└── signed/
    └── example.com.zone.signed  # Signed zone file
```

## Monitoring

Health and metrics endpoints (on internal health server, default `127.0.0.1:8054`):
- `GET /health` — JSON health status
- `GET /healthz` — Simple OK/UNHEALTHY for probes
- `GET /metrics` — Prometheus metrics

```bash
curl http://127.0.0.1:8054/healthz
curl http://127.0.0.1:8054/metrics
```

### Prometheus Metrics

| Metric | Type | Description |
|--------|------|-------------|
| `sigillum_signer_zones_total` | Gauge | Total zones managed |
| `sigillum_signer_zones_healthy` | Gauge | Zones in healthy state |
| `sigillum_signer_zones_action_required` | Gauge | Zones needing action |
| `sigillum_signer_zones_errors` | Gauge | Zones with errors |
| `sigillum_signer_signing_operations_total` | Counter | Signing operations by domain/status |
| `sigillum_signer_signing_duration_seconds` | Histogram | Signing duration by domain |
| `sigillum_signer_last_signing_timestamp_seconds` | Gauge | Last successful sign time |
| `sigillum_signer_signature_expiry_timestamp_seconds` | Gauge | When signatures expire |
| `sigillum_signer_ksk_expiry_timestamp_seconds` | Gauge | KSK expiry time |
| `sigillum_signer_zsk_expiry_timestamp_seconds` | Gauge | ZSK expiry time |
| `sigillum_signer_rollover_in_progress` | Gauge | Rollover active (1/0) |
| `sigillum_signer_rollover_operations_total` | Counter | Rollover operations |
| `sigillum_signer_hook_executions_total` | Counter | Hook executions by status |
| `sigillum_signer_hook_duration_seconds` | Histogram | Hook execution duration |

Configure the health server address in `config.toml`:

```toml
[health]
listen = "127.0.0.1:8054"
```

## Troubleshooting

### Verify Signed Zone

```bash
# Using ldns-utils
ldns-verify-zone /var/lib/sigillum-signer/signed/example.com.zone.signed

# Using dig
dig +dnssec example.com @localhost
```

### Check DS Record Matches

```bash
# Get DS from signed zone
sigillum-signer ds example.com --config config.toml

# Compare with published DS
dig DS example.com +short
```

### Debug Logging

```bash
sigillum-signer serve --config config.toml --log-level debug
```

### Log Output Options

By default, logs go to stderr. For production on FreeBSD/Linux, use syslog:

```bash
# Log to syslog (daemon facility)
sigillum-signer serve --config config.toml --log-output syslog

# Log to a file
sigillum-signer serve --config config.toml --log-output /var/log/sigillum-signer.log

# Combine with JSON format for log aggregation
sigillum-signer serve --config config.toml --log-output syslog --log-format json
```

Environment variables are also supported: `LOG_OUTPUT`, `LOG_LEVEL`, `LOG_FORMAT`.

## Security Considerations

- Private keys are stored with mode 0600
- Run the daemon as a dedicated unprivileged user
- The web UI has no authentication — bind to localhost and proxy if needed
- Keys are never deleted automatically; manual cleanup required after rollover

## License

[MIT](../LICENSE).

## See Also

- [QUICKSTART.md](QUICKSTART.md) — Step-by-step setup guide
- [RFC 4033-4035](https://datatracker.ietf.org/doc/html/rfc4033) — DNSSEC specifications
- [RFC 6781](https://datatracker.ietf.org/doc/html/rfc6781) — DNSSEC operational practices
- [RFC 7583](https://datatracker.ietf.org/doc/html/rfc7583) — DNSSEC key rollover timing
- [RFC 9276](https://datatracker.ietf.org/doc/html/rfc9276) — NSEC3 guidance
