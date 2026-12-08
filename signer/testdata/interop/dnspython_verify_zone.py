"""Verify every RRSIG of a signed zone file with dnspython.

Used by TestMLDSA44DnspythonInterop: dnspython is an implementation of DNSSEC
algorithm 18 (ML-DSA-44) that shares no code with this project, so a zone it
accepts was signed the way the rest of the world reads it.

usage: dnspython_verify_zone.py <origin> <signed zone file>

Prints one summary line, "verified <n> signatures; algorithms <a>=<count>,...;
unsigned <m>", and exits non-zero when any signature fails or none was found.
"""

import sys
import time

import dns.dnssec
import dns.name
import dns.rdatatype
import dns.rrset
import dns.zone


def main() -> int:
    origin = dns.name.from_text(sys.argv[1])
    zone = dns.zone.from_file(sys.argv[2], origin=origin, relativize=False)
    dnskeys = zone.get_rrset(origin, dns.rdatatype.DNSKEY)
    if dnskeys is None:
        print("no DNSKEY RRset at the apex")
        return 1
    keys = {origin: dnskeys}

    verified = 0
    unsigned = 0
    by_algorithm: dict[int, int] = {}
    failures = []
    now = time.time()
    for name, node in zone.nodes.items():
        signatures = {rds.covers: rds for rds in node.rdatasets if rds.rdtype == dns.rdatatype.RRSIG}
        for rds in node.rdatasets:
            if rds.rdtype == dns.rdatatype.RRSIG:
                continue
            covering = signatures.get(rds.rdtype)
            if covering is None:
                unsigned += 1
                continue
            rrset = dns.rrset.from_rdata_list(name, rds.ttl, list(rds))
            # Each signature on its own: "one of them validates" is not enough.
            for sig in covering:
                one = dns.rrset.from_rdata_list(name, covering.ttl, [sig])
                try:
                    dns.dnssec.validate(rrset, one, keys, now=now)
                except Exception as exc:  # every failure is reported
                    failures.append(f"{name} {dns.rdatatype.to_text(rds.rdtype)} "
                                    f"algorithm {int(sig.algorithm)} key tag {sig.key_tag}: {exc!r}")
                    continue
                verified += 1
                by_algorithm[int(sig.algorithm)] = by_algorithm.get(int(sig.algorithm), 0) + 1

    for failure in failures:
        print("FAIL", failure)
    algorithms = ",".join(f"{alg}={count}" for alg, count in sorted(by_algorithm.items()))
    print(f"verified {verified} signatures; algorithms {algorithms}; unsigned {unsigned}")
    return 1 if failures or verified == 0 else 0


if __name__ == "__main__":
    sys.exit(main())
