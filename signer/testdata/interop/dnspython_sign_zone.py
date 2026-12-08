"""Sign a zone with ML-DSA-44 using dnspython and export its keys.

Used by TestMLDSA44DnspythonInterop for the direction opposite to
dnspython_verify_zone.py: keys and signatures made by another implementation
have to be usable here.

usage: dnspython_sign_zone.py <origin> <unsigned zone file> <signed zone out> <key directory out>

The key directory receives a BIND-style pair per key,
K<origin>+018+<tag>.{key,private}, with the private half as the 32-octet seed
in the PrivateKey field (the form of draft-westerbaan-dnssec-mldsa, Section 6).
Prints "ksk <tag> zsk <tag>".
"""

import base64
import os
import sys

import dns.dnssec
import dns.dnssecalgs
import dns.name
import dns.zone

ML_DSA_44 = 18


def main() -> int:
    origin = dns.name.from_text(sys.argv[1])
    zone = dns.zone.from_file(sys.argv[2], origin=origin, relativize=False)
    algorithm = dns.dnssecalgs.get_algorithm_cls(ML_DSA_44)
    pairs = []
    for flags in (257, 256):
        private = algorithm.generate()
        pairs.append((private, dns.dnssec.make_dnskey(private.public_key(), ML_DSA_44, flags=flags)))
    dns.dnssec.sign_zone(zone, keys=pairs, lifetime=14 * 86400, add_dnskey=True)
    with open(sys.argv[3], "w", encoding="ascii") as out:
        zone.to_file(out, relativize=False, want_origin=True)

    os.makedirs(sys.argv[4], exist_ok=True)
    for private, dnskey in pairs:
        seed = private.key.private_bytes_raw()
        if len(seed) != 32:
            print(f"dnspython exported a {len(seed)}-octet private key, not the 32-octet seed")
            return 1
        base = os.path.join(sys.argv[4], f"K{origin.to_text()}+{ML_DSA_44:03d}+{dns.dnssec.key_id(dnskey):05d}")
        with open(base + ".key", "w", encoding="ascii") as out:
            out.write(f"; exported from dnspython\n{origin.to_text()} 3600 IN DNSKEY {dnskey.to_text()}\n")
        with open(base + ".private", "w", encoding="ascii") as out:
            out.write("Private-key-format: v1.3\n"
                      f"Algorithm: {ML_DSA_44} (MLDSA44)\n"
                      f"PrivateKey: {base64.b64encode(seed).decode('ascii')}\n")
        os.chmod(base + ".private", 0o600)
    print(f"ksk {dns.dnssec.key_id(pairs[0][1])} zsk {dns.dnssec.key_id(pairs[1][1])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
