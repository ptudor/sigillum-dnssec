package signer

import (
	"bytes"
	"encoding/base64"
	"fmt"

	"github.com/miekg/dns"
	"github.com/ptudor/sigillum-dnssec/signer/internal/mldsa44"
)

// ML-DSA-44 (DNSSEC algorithm 18, draft-westerbaan-dnssec-mldsa) is the one
// post-quantum algorithm this signer offers. It is an ordinary member of the
// algorithm set — generated, loaded, signed with, self-verified, rolled to and
// from like the others — with two differences in the plumbing:
//
//   - The DNS library implements neither its signing nor its verification, so
//     both go through internal/mldsa44 (signRRSIGWithAlgorithm, VerifyRRSIG).
//   - The private key is a 32-byte seed. It travels through the same []byte
//     plumbing as every other algorithm and is stored in the PrivateKey field
//     of the BIND-format file.
//
// It is never the default. What choosing it means for a zone is spelled out
// in AlgorithmAdvisory and docs/post-quantum.md.

// VerifyRRSIG verifies sig over rrset under key: through internal/mldsa44 for
// ML-DSA-44 and through the DNS library for every other algorithm. Every
// place this signer checks a signature — self-verification of a freshly signed
// zone, the import signing probe, the checks against what is served — calls
// this, so the algorithm set is the same on all of them.
func VerifyRRSIG(sig *dns.RRSIG, key *dns.DNSKEY, rrset []dns.RR) error {
	if sig.Algorithm == mldsa44.Algorithm {
		return mldsa44.Verify(sig, key, rrset)
	}
	return sig.Verify(key, rrset)
}

// verifyMLDSA44Correspondence checks that the seed in privateKey generates
// exactly the public key the DNSKEY carries.
func verifyMLDSA44Correspondence(dnskey *dns.DNSKEY, privateKey []byte) error {
	if len(privateKey) != mldsa44.SeedSize {
		return fmt.Errorf("invalid ML-DSA-44 private key length %d (want the %d-byte seed; an expanded private key cannot be used)", len(privateKey), mldsa44.SeedSize)
	}
	public, err := base64.StdEncoding.DecodeString(dnskey.PublicKey)
	if err != nil {
		return fmt.Errorf("decoding DNSKEY public key: %w", err)
	}
	if len(public) != mldsa44.PublicKeySize {
		return fmt.Errorf("invalid ML-DSA-44 public key length %d (want %d)", len(public), mldsa44.PublicKeySize)
	}
	derived, err := mldsa44.PublicKeyFromSeed(privateKey)
	if err != nil {
		return err
	}
	if !bytes.Equal(derived, public) {
		return fmt.Errorf("ML-DSA-44 private key does not correspond to the DNSKEY public key (key tag %d)", dnskey.KeyTag())
	}
	return nil
}

// AlgorithmAdvisory returns what an operator has to know before a zone is
// signed with the named algorithm, or "" for an algorithm that needs no such
// note. The CLI prints it when a zone is added with, or rolled to, the
// algorithm.
func AlgorithmAdvisory(algorithm string) string {
	if algorithm != mldsa44.Mnemonic {
		return ""
	}
	return fmt.Sprintf(`%s is DNSSEC algorithm %d (ML-DSA-44, post-quantum). Before relying on it:
  - A validator that does not implement algorithm %d treats a zone signed only
    with it as unsigned (RFC 4035 section 5.2): names still resolve there, but
    without DNSSEC protection.
  - Signatures are %d bytes and keys %d bytes. A signed answer no longer fits
    in a 1232-byte UDP response, so every authoritative server of the zone must
    answer on TCP port 53.
  - The parent zone has to accept a DS record with algorithm %d.
See post-quantum.md in the documentation.`,
		mldsa44.Mnemonic, mldsa44.Algorithm, mldsa44.Algorithm, mldsa44.SignatureSize, mldsa44.PublicKeySize, mldsa44.Algorithm)
}
