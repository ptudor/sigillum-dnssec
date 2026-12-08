// Package mldsa44 implements DNSSEC algorithm 18, ML-DSA-44, as IANA registered
// it for draft-westerbaan-dnssec-mldsa:
//
//   - the DNSKEY Public Key field is the 1312-octet FIPS 204 public key;
//   - the RRSIG Signature field is the 2420-octet FIPS 204 signature;
//   - signatures are "pure" ML-DSA (not HashML-DSA) with an empty context
//     string, over the RFC 4034 §3.1.8.1 signed data;
//   - a private key file stores the 32-octet seed the key pair is derived from.
//
// The DNS library this project is built on (github.com/miekg/dns v1) does not
// implement the algorithm, and it keeps the code that builds the signed data
// unexported, so that construction lives here (signeddata.go). Records,
// parsing and packing all stay with the library.
//
// The signer and the validator are separate Go modules. Each carries an
// identical copy of this package; scripts/check-shared-sources.sh fails the
// build when the two copies differ.
package mldsa44

import (
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"

	"github.com/miekg/dns"
)

const (
	// Algorithm is the DNSSEC algorithm number of ML-DSA-44.
	Algorithm uint8 = 18
	// Mnemonic is the algorithm's mnemonic in the IANA registry.
	Mnemonic = "MLDSA44"

	// PublicKeySize is the length of the DNSKEY Public Key field.
	PublicKeySize = mldsa.MLDSA44PublicKeySize
	// SignatureSize is the length of the RRSIG Signature field.
	SignatureSize = mldsa.MLDSA44SignatureSize
	// SeedSize is the length of the seed a private key is derived from. The
	// seed is the only private key form this package reads or writes.
	SeedSize = mldsa.PrivateKeySize
)

var available = sync.OnceValue(func() error {
	if _, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), make([]byte, SeedSize)); err != nil {
		return fmt.Errorf("ML-DSA-44 is not available in this build: %w", err)
	}
	return nil
})

// Available reports whether ML-DSA-44 can be used by this program. Every
// crypto/mldsa operation returns an error when the program is built against
// the frozen FIPS 140-3 Go Cryptographic Module v1.0.0, which predates the
// algorithm. A validator in that position does not implement algorithm 18
// and has to say so (RFC 4035 §5.2) rather than fail every signature.
func Available() error {
	return available()
}

// GenerateKey creates a key pair. It returns the seed, which is what a private
// key file stores, and the public key for the DNSKEY Public Key field.
func GenerateKey() (seed, publicKey []byte, err error) {
	sk, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return nil, nil, fmt.Errorf("generating ML-DSA-44 key: %w", err)
	}
	return sk.Bytes(), sk.PublicKey().Bytes(), nil
}

// PublicKeyFromSeed derives the public key of the key pair seed generates.
func PublicKeyFromSeed(seed []byte) ([]byte, error) {
	sk, err := privateKey(seed)
	if err != nil {
		return nil, err
	}
	return sk.PublicKey().Bytes(), nil
}

func privateKey(seed []byte) (*mldsa.PrivateKey, error) {
	if len(seed) != SeedSize {
		return nil, fmt.Errorf("ML-DSA-44 private key is %d octets; the %d-octet seed is required", len(seed), SeedSize)
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)
	if err != nil {
		return nil, fmt.Errorf("ML-DSA-44 private key: %w", err)
	}
	return sk, nil
}

// Sign signs rrset and stores the signature in sig.Signature. sig must be
// complete apart from that field; no other field is derived or changed, so the
// owner, type covered, labels, original TTL, validity window, key tag and
// signer name the caller chose are exactly what is signed. seed is the
// private key.
//
// Signing is hedged (FIPS 204 §3.4): two signatures over the same data differ.
func Sign(sig *dns.RRSIG, rrset []dns.RR, seed []byte) error {
	return sign(sig, rrset, seed, false)
}

// sign is Sign with a choice of the deterministic variant, which exists so the
// draft's byte-for-byte example can be reproduced in tests.
func sign(sig *dns.RRSIG, rrset []dns.RR, seed []byte, deterministic bool) error {
	if sig == nil {
		return errors.New("no RRSIG to sign")
	}
	if sig.Algorithm != Algorithm {
		return fmt.Errorf("RRSIG algorithm %d is not ML-DSA-44 (%d)", sig.Algorithm, Algorithm)
	}
	if sig.SignerName == "" {
		return errors.New("RRSIG has no signer name")
	}
	if err := checkCoverage(sig, rrset); err != nil {
		return err
	}
	sk, err := privateKey(seed)
	if err != nil {
		return err
	}
	data, err := SignedData(sig, rrset)
	if err != nil {
		return err
	}
	var signature []byte
	if deterministic {
		signature, err = sk.SignDeterministic(data, nil)
	} else {
		// A nil SignerOpts selects pure ML-DSA with an empty context.
		signature, err = sk.Sign(rand.Reader, data, nil)
	}
	if err != nil {
		return fmt.Errorf("ML-DSA-44 signing: %w", err)
	}
	sig.Signature = base64.StdEncoding.EncodeToString(signature)
	return nil
}

// Verify checks sig over rrset under key. Beyond the signature itself it
// applies the conditions RFC 4035 §5.3.1 places on the three objects — the
// same ones the DNS library applies for the algorithms it implements — so a
// signature is never accepted for a key, signer or RRset it does not name.
// The validity period is not examined; that is the caller's decision.
func Verify(sig *dns.RRSIG, key *dns.DNSKEY, rrset []dns.RR) error {
	if sig == nil || key == nil {
		return errors.New("RRSIG and DNSKEY are both required")
	}
	if sig.Algorithm != Algorithm {
		return fmt.Errorf("RRSIG algorithm %d is not ML-DSA-44 (%d)", sig.Algorithm, Algorithm)
	}
	if key.Algorithm != Algorithm {
		return fmt.Errorf("DNSKEY algorithm %d is not ML-DSA-44 (%d)", key.Algorithm, Algorithm)
	}
	if tag := key.KeyTag(); sig.KeyTag != tag {
		return fmt.Errorf("RRSIG key tag %d does not match DNSKEY key tag %d", sig.KeyTag, tag)
	}
	if sig.Hdr.Class != key.Hdr.Class {
		return fmt.Errorf("RRSIG class %d does not match DNSKEY class %d", sig.Hdr.Class, key.Hdr.Class)
	}
	if dns.CanonicalName(sig.SignerName) != dns.CanonicalName(key.Hdr.Name) {
		return fmt.Errorf("RRSIG signer %s is not the DNSKEY owner %s", sig.SignerName, key.Hdr.Name)
	}
	if key.Protocol != 3 {
		return fmt.Errorf("DNSKEY protocol %d is not 3 (RFC 4034 §2.1.2)", key.Protocol)
	}
	if key.Flags&dns.ZONE == 0 {
		return errors.New("DNSKEY is not a zone key (RFC 4034 §2.1.1)")
	}
	if err := checkCoverage(sig, rrset); err != nil {
		return err
	}

	public, err := base64.StdEncoding.DecodeString(key.PublicKey)
	if err != nil {
		return fmt.Errorf("decoding DNSKEY public key: %w", err)
	}
	if len(public) != PublicKeySize {
		return fmt.Errorf("ML-DSA-44 public key is %d octets, want %d", len(public), PublicKeySize)
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA44(), public)
	if err != nil {
		return fmt.Errorf("ML-DSA-44 public key: %w", err)
	}
	signature, err := base64.StdEncoding.DecodeString(sig.Signature)
	if err != nil {
		return fmt.Errorf("decoding RRSIG signature: %w", err)
	}
	if len(signature) != SignatureSize {
		return fmt.Errorf("ML-DSA-44 signature is %d octets, want %d", len(signature), SignatureSize)
	}
	data, err := SignedData(sig, rrset)
	if err != nil {
		return err
	}
	// Nil options select pure ML-DSA with an empty context.
	if err := mldsa.Verify(pk, data, signature, nil); err != nil {
		return fmt.Errorf("ML-DSA-44 signature does not verify: %w", err)
	}
	return nil
}

// checkCoverage applies the RFC 4035 §5.3.1 conditions that tie an RRSIG to
// the RRset it covers: one RRset, of the covered type and the RRSIG's class
// and owner, inside the signer's zone. The remaining condition — the owner
// has at least as many labels as the Labels field — is enforced by SignedData,
// which cannot build the signed owner name otherwise.
func checkCoverage(sig *dns.RRSIG, rrset []dns.RR) error {
	if !dns.IsRRset(rrset) {
		return errors.New("the records do not form a single RRset")
	}
	h := rrset[0].Header()
	if h.Rrtype != sig.TypeCovered {
		return fmt.Errorf("RRSIG covers type %s but the RRset is of type %s", dns.Type(sig.TypeCovered), dns.Type(h.Rrtype))
	}
	if h.Class != sig.Hdr.Class {
		return fmt.Errorf("RRSIG class %d does not match RRset class %d", sig.Hdr.Class, h.Class)
	}
	if dns.CanonicalName(h.Name) != dns.CanonicalName(sig.Hdr.Name) {
		return fmt.Errorf("RRSIG owner %s is not the RRset owner %s", sig.Hdr.Name, h.Name)
	}
	if !dns.IsSubDomain(dns.CanonicalName(sig.SignerName), dns.CanonicalName(h.Name)) {
		return fmt.Errorf("RRset owner %s is outside the signer's zone %s", h.Name, sig.SignerName)
	}
	return nil
}
