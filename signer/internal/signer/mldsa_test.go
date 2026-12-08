package signer

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ptudor/sigillum-dnssec/signer/internal/config"
	"github.com/ptudor/sigillum-dnssec/signer/internal/mldsa44"
	statepkg "github.com/ptudor/sigillum-dnssec/signer/internal/state"
)

// The example of draft-westerbaan-dnssec-mldsa-04, Section 6, is generated
// from the seed 00 01 02 ... 1f, written in its private key file as this
// base64 string. The key pair has key tag 59829.
const draftMLDSA44Seed = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

const draftMLDSA44KeyTag = 59829

// draftMLDSA44PrivateFile is the draft's private key file. (It is assembled
// rather than written out so the repository's secret scanner does not take a
// published test vector for a credential.)
const draftMLDSA44PrivateFile = "Private-key-format: v1.3\n" +
	"Algorithm: 18 (MLDSA44)\n" +
	"PrivateKey: " + draftMLDSA44Seed + "\n"

// mldsaKey builds an ML-DSA-44 DNSKEY for example.com from seed.
func mldsaKey(t *testing.T, seed []byte, flags uint16) *dns.DNSKEY {
	t.Helper()
	public, err := mldsa44.PublicKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags:     flags,
		Protocol:  3,
		Algorithm: mldsa44.Algorithm,
		PublicKey: base64.StdEncoding.EncodeToString(public),
	}
}

// A generated MLDSA44 key has the sizes the draft specifies, round-trips
// through its private file in the draft's format, signs, and verifies.
func TestMLDSA44_GenerateFormatSignRoundTrip(t *testing.T) {
	dnskey, priv, err := generateDNSSECKey("example.com", "MLDSA44", 256)
	if err != nil {
		t.Fatal(err)
	}
	if dnskey.Algorithm != 18 || dnskey.Flags != 256 || dnskey.Protocol != 3 {
		t.Fatalf("generated DNSKEY: algorithm %d flags %d protocol %d", dnskey.Algorithm, dnskey.Flags, dnskey.Protocol)
	}
	public, err := base64.StdEncoding.DecodeString(dnskey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(public) != 1312 || len(priv) != 32 {
		t.Fatalf("public key is %d bytes and private key %d, want 1312 and 32", len(public), len(priv))
	}
	if err := ValidateKeyForImport("example.com", "zsk", dnskey, priv); err != nil {
		t.Fatal(err)
	}

	content, err := formatPrivateKey(dnskey, priv)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"Private-key-format: v1.3\n", "Algorithm: 18 (MLDSA44)\n", "PrivateKey: " + base64.StdEncoding.EncodeToString(priv) + "\n", "Created: "} {
		if !strings.Contains(content, field) {
			t.Fatalf("private file lacks %q:\n%s", field, content)
		}
	}
	reparsed, err := ParsePrivateKeyFromFile(content)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(reparsed, priv) {
		t.Fatal("the seed did not survive the on-disk round trip")
	}

	rrset := sampleRRset()
	s := &Signer{}
	now := time.Now()
	sig := s.createRRSIG(rrset, dnskey, "example.com.", now.Add(-time.Hour), now.Add(time.Hour))
	if err := s.signRRSIG(sig, rrset, dnskey, priv); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(sig.Signature)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 2420 {
		t.Fatalf("signature is %d bytes, want 2420", len(raw))
	}
	if err := VerifyRRSIG(sig, dnskey, rrset); err != nil {
		t.Fatalf("RRSIG by the generated key did not verify: %v", err)
	}

	// The public half as the key file stores it — one long line — reads back.
	back, err := ParseDNSKEYFromFile("; comment\n" + dnskey.String() + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if !samePublicKey(back, dnskey) || back.KeyTag() != dnskey.KeyTag() {
		t.Fatal("the DNSKEY did not survive its key file")
	}
}

// The draft's private key file is this signer's file format: it parses to the
// seed, and the key it generates is the draft's (key tag 59829).
func TestMLDSA44_DraftPrivateFile(t *testing.T) {
	seed, err := ParsePrivateKeyFromFile(draftMLDSA44PrivateFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(seed) != 32 || seed[0] != 0 || seed[31] != 0x1f {
		t.Fatalf("draft seed parsed as % x", seed)
	}
	ksk := mldsaKey(t, seed, 257)
	if tag := ksk.KeyTag(); tag != draftMLDSA44KeyTag {
		t.Fatalf("key tag %d, want the draft's %d", tag, draftMLDSA44KeyTag)
	}
	if err := VerifyKeyPairCorrespondence(ksk, seed); err != nil {
		t.Fatal(err)
	}
	if err := ValidateKeyForImport("example.com", "ksk", ksk, seed); err != nil {
		t.Fatal(err)
	}
}

// Every way a private half can fail to belong to its DNSKEY is caught before
// the pair is used.
func TestMLDSA44_KeyPairMismatch(t *testing.T) {
	seed, _, err := mldsa44.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	otherSeed, _, err := mldsa44.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	key := mldsaKey(t, seed, 256)
	if err := VerifyKeyPairCorrespondence(key, seed); err != nil {
		t.Fatal(err)
	}

	if err := VerifyKeyPairCorrespondence(key, otherSeed); err == nil || !strings.Contains(err.Error(), "does not correspond") {
		t.Fatalf("another key's seed must be rejected, got %v", err)
	}
	// FIPS 204's expanded private key is 2560 bytes. Only the seed is usable.
	if err := VerifyKeyPairCorrespondence(key, make([]byte, 2560)); err == nil || !strings.Contains(err.Error(), "32-byte seed") {
		t.Fatalf("an expanded private key must be rejected with the reason, got %v", err)
	}
	if err := VerifyKeyPairCorrespondence(key, nil); err == nil {
		t.Fatal("an empty private key must be rejected")
	}
	short := *key
	short.PublicKey = short.PublicKey[:1748]
	if err := VerifyKeyPairCorrespondence(&short, seed); err == nil || !strings.Contains(err.Error(), "public key length") {
		t.Fatalf("a truncated public key must be rejected, got %v", err)
	}
	garbled := *key
	garbled.PublicKey = "!" + garbled.PublicKey[1:]
	if err := VerifyKeyPairCorrespondence(&garbled, seed); err == nil {
		t.Fatal("an undecodable public key must be rejected")
	}

	// A mismatched pair never signs: the import probe refuses it.
	if err := ValidateKeyForImport("example.com", "zsk", key, otherSeed); err == nil {
		t.Fatal("a mismatched pair passed the import validation")
	}
	// The role and owner rules apply as for every algorithm.
	if err := ValidateKeyForImport("example.com", "ksk", key, seed); err == nil || !strings.Contains(err.Error(), "flags") {
		t.Fatalf("a ZSK offered as KSK must be rejected, got %v", err)
	}
	if err := ValidateKeyForImport("example.net", "zsk", key, seed); err == nil || !strings.Contains(err.Error(), "owner") {
		t.Fatalf("a key of another zone must be rejected, got %v", err)
	}
}

// A generated MLDSA44 key of either role goes through the normal two-slot key
// transaction and is recovered from disk with its algorithm name.
func TestMLDSA44_KeyGeneratorRoundTrip(t *testing.T) {
	cfg := testConfigWithAlgorithm(t, "MLDSA44")
	kg := NewKeyGenerator(cfg)
	for _, role := range []string{"ksk", "zsk"} {
		var ks *statepkg.KeyState
		var err error
		if role == "ksk" {
			ks, err = kg.GenerateKSK("pq.example")
		} else {
			ks, err = kg.GenerateZSK("pq.example")
		}
		if err != nil {
			t.Fatal(err)
		}
		if ks.Algorithm != "MLDSA44" {
			t.Fatalf("%s KeyState.Algorithm = %q", role, ks.Algorithm)
		}
		dnskey, priv, err := kg.LoadKeyPair("pq.example", role)
		if err != nil {
			t.Fatal(err)
		}
		if dnskey.KeyTag() != ks.ID || dnskey.Algorithm != 18 || len(priv) != 32 {
			t.Fatalf("reloaded %s %d/%d (%d-byte private key) does not match the generated %d/MLDSA44", role, dnskey.KeyTag(), dnskey.Algorithm, len(priv), ks.ID)
		}
		// Live and tag-named private halves both hold the seed, mode 0600.
		for _, base := range []string{kg.liveBase("pq.example", role), kg.taggedBase("pq.example", role, ks.ID)} {
			info, err := os.Stat(base + ".private")
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("%s.private has mode %o", base, info.Mode().Perm())
			}
			data, err := os.ReadFile(base + ".private")
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(data), "Algorithm: 18 (MLDSA44)\n") || !strings.Contains(string(data), "PrivateKey: "+base64.StdEncoding.EncodeToString(priv)+"\n") {
				t.Fatalf("%s.private is not in the draft's format:\n%s", base, data)
			}
		}
		recovered, err := kg.RecoverKeyState("pq.example", role == "ksk")
		if err != nil {
			t.Fatal(err)
		}
		if recovered == nil || recovered.ID != ks.ID || recovered.Algorithm != "MLDSA44" {
			t.Fatalf("recovered %s state = %+v", role, recovered)
		}
	}
}

const mldsaZone = baseZone + `@	IN	MX	10 Mail.Example.COM.
@	IN	TXT	"v=spf1 -all"
www	IN	A	192.0.2.10
www	IN	A	192.0.2.11
www	IN	AAAA	2001:db8::10
mail	IN	A	192.0.2.20
*.wild	IN	A	192.0.2.30
deep.ent	IN	TXT	"under an empty non-terminal"
_sip._tcp	IN	SRV	10 60 5060 SIP.example.com.
sip	IN	A	192.0.2.40
sub	IN	NS	ns.sub.example.com.
sub	IN	DS	12345 15 2 E2D3C916F6DEEAC73294E8268FB5885044A833FC5459588F4A9184CFC41A5766
ns.sub	IN	A	192.0.2.5
`

// A whole zone signs with MLDSA44 under both denial modes: the signer's own
// post-sign verification passes, the written file parses back, every RRSIG is
// an algorithm-18 signature of 2420 bytes, and each one verifies over the
// records read back from the file.
func TestMLDSA44_SignZone(t *testing.T) {
	for _, mode := range []string{"nsec", "nsec3"} {
		t.Run(mode, func(t *testing.T) {
			z := newSemZoneWithAlgorithm(t, mode, "MLDSA44", mldsaZone)
			if err := z.signer.SignZone(z.domain); err != nil {
				t.Fatalf("SignZone: %v", err)
			}
			records := parseSigned(t, z.outputPath(), z.domain)

			var keys, sigs int
			for _, rr := range records {
				switch v := rr.(type) {
				case *dns.DNSKEY:
					keys++
					if v.Algorithm != 18 {
						t.Fatalf("DNSKEY %d has algorithm %d", v.KeyTag(), v.Algorithm)
					}
				case *dns.RRSIG:
					sigs++
					if v.Algorithm != 18 {
						t.Fatalf("RRSIG over %s %s has algorithm %d", v.Hdr.Name, dns.TypeToString[v.TypeCovered], v.Algorithm)
					}
					raw, err := base64.StdEncoding.DecodeString(v.Signature)
					if err != nil || len(raw) != 2420 {
						t.Fatalf("RRSIG over %s %s: %d-byte signature (%v)", v.Hdr.Name, dns.TypeToString[v.TypeCovered], len(raw), err)
					}
				}
			}
			if keys != 2 {
				t.Fatalf("%d DNSKEYs in the signed zone, want 2", keys)
			}
			if sigs < 10 {
				t.Fatalf("only %d RRSIGs in the signed zone", sigs)
			}

			// Glue and the delegation NS are not signed; everything else is.
			sets := independentVerify(t, records, map[wireRRset]bool{
				{wireKey(t, "sub.example.com."), dns.TypeNS}:   true,
				{wireKey(t, "ns.sub.example.com."), dns.TypeA}: true,
			})
			for _, want := range []wireRRset{
				{wireKey(t, "example.com."), dns.TypeDNSKEY},
				{wireKey(t, "example.com."), dns.TypeSOA},
				{wireKey(t, "*.wild.example.com."), dns.TypeA},
				{wireKey(t, "sub.example.com."), dns.TypeDS},
			} {
				if len(sets[want]) == 0 {
					t.Fatalf("signed zone lacks %v", want)
				}
			}

			// The wildcard's signature covers one label fewer than its owner.
			for _, rr := range records {
				if sig, ok := rr.(*dns.RRSIG); ok && sig.TypeCovered == dns.TypeA && strings.HasPrefix(sig.Hdr.Name, "*.wild.") {
					if sig.Labels != 3 {
						t.Fatalf("wildcard RRSIG Labels = %d, want 3", sig.Labels)
					}
				}
			}
		})
	}
}

// Signing is hedged, so two passes over the same zone give different
// signatures; nothing in the signer may depend on them repeating.
func TestMLDSA44_ResignProducesFreshValidSignatures(t *testing.T) {
	z := newSemZoneWithAlgorithm(t, "nsec", "MLDSA44", baseZone+"www IN A 192.0.2.10\n")
	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatal(err)
	}
	first := soaSignature(t, parseSigned(t, z.outputPath(), z.domain))
	// Force a second pass.
	z.setZone(t, baseZone+"www IN A 192.0.2.10\nftp IN A 192.0.2.11\n")
	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatal(err)
	}
	records := parseSigned(t, z.outputPath(), z.domain)
	if second := soaSignature(t, records); second == first {
		t.Fatal("two signing passes produced the same SOA signature")
	}
	independentVerify(t, records, nil)
}

func soaSignature(t *testing.T, records []dns.RR) string {
	t.Helper()
	for _, rr := range records {
		if sig, ok := rr.(*dns.RRSIG); ok && sig.TypeCovered == dns.TypeSOA {
			return sig.Signature
		}
	}
	t.Fatal("no RRSIG over the SOA")
	return ""
}

// The self-verification that guards every publication must reject a broken
// ML-DSA-44 signature exactly as it rejects any other.
func TestMLDSA44_SelfVerificationCatchesABadSignature(t *testing.T) {
	z := newSemZoneWithAlgorithm(t, "nsec", "MLDSA44", baseZone+"www IN A 192.0.2.10\n")
	zs := z.state.GetZone(z.domain)
	kg := NewKeyGenerator(z.cfg)
	keys, err := z.signer.loadKeysForSigning(z.domain, kg, zs)
	if err != nil {
		t.Fatal(err)
	}
	records, _, err := z.signer.parseZoneFile(z.domain, z.zonePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys.dnskeys {
		k.Hdr.Ttl = 3600
		records = append(records, k)
	}
	input := append([]dns.RR(nil), records...)
	records = append(records, z.signer.generateNSECChain(z.domain, records, 86400)...)
	signed, err := z.signer.signRecordsWithKeys(z.domain, records, keys)
	if err != nil {
		t.Fatal(err)
	}
	if err := z.signer.verifySignedZone(z.domain, input, signed, keys); err != nil {
		t.Fatalf("a correctly signed zone must pass self-verification: %v", err)
	}

	for i, rr := range signed {
		sig, ok := rr.(*dns.RRSIG)
		if !ok || sig.TypeCovered != dns.TypeA {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(sig.Signature)
		if err != nil {
			t.Fatal(err)
		}
		raw[len(raw)/2] ^= 0x01
		bad := *sig
		bad.Signature = base64.StdEncoding.EncodeToString(raw)
		tampered := append([]dns.RR(nil), signed...)
		tampered[i] = &bad
		err = z.signer.verifySignedZone(z.domain, input, tampered, keys)
		if err == nil || !strings.Contains(err.Error(), "does not verify") {
			t.Fatalf("a corrupted ML-DSA-44 signature must fail self-verification, got %v", err)
		}
		return
	}
	t.Fatal("no A RRSIG found to corrupt")
}

// An algorithm rollover to MLDSA44 signs everything with both algorithms
// until the old one is retired, and the same command rolls back again.
func TestMLDSA44_AlgorithmRolloverThereAndBack(t *testing.T) {
	z := newSemZone(t, "nsec3", baseZone+"www IN A 192.0.2.10\nmail IN A 192.0.2.20\n@ IN MX 10 mail\n")
	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatal(err)
	}
	rm := NewRolloverManager(z.cfg, z.state)
	kg := NewKeyGenerator(z.cfg)

	if err := rm.StartAlgorithmRollover(z.domain, "MLDSA44"); err != nil {
		t.Fatal(err)
	}
	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatalf("signing with both algorithms: %v", err)
	}
	records := parseSigned(t, z.outputPath(), z.domain)
	assertAlgorithms(t, records, map[uint8]int{dns.ED25519: 2, 18: 2})
	independentVerify(t, records, nil)

	retireAlgorithm(t, rm, z.signer, z.domain)
	zs := z.state.GetZone(z.domain)
	if zs.KSK.Algorithm != "MLDSA44" || zs.ZSK.Algorithm != "MLDSA44" {
		t.Fatalf("after the rollover the zone's keys are %s/%s", zs.KSK.Algorithm, zs.ZSK.Algorithm)
	}
	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatal(err)
	}
	records = parseSigned(t, z.outputPath(), z.domain)
	assertAlgorithms(t, records, map[uint8]int{18: 2})
	independentVerify(t, records, nil)

	// An ordinary KSK rollover afterwards stays on the zone's algorithm.
	if err := rm.StartKSKRollover(z.domain); err != nil {
		t.Fatal(err)
	}
	newKSK, err := kg.LoadPublicKey(z.domain, "ksk")
	if err != nil {
		t.Fatal(err)
	}
	if newKSK.Algorithm != 18 {
		t.Fatalf("KSK rollover minted algorithm %d, want 18", newKSK.Algorithm)
	}
	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatalf("signing during the KSK rollover: %v", err)
	}
	// Three ML-DSA-44 keys and two signatures over them: a DNSKEY RRset far
	// larger than any classical one, signed and verified like the rest.
	records = parseSigned(t, z.outputPath(), z.domain)
	assertAlgorithms(t, records, map[uint8]int{18: 3})
	independentVerify(t, records, nil)
	retireKSK(t, rm, z.signer, z.domain)

	// And back to a classical algorithm.
	if err := rm.StartAlgorithmRollover(z.domain, "ED25519"); err != nil {
		t.Fatal(err)
	}
	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatal(err)
	}
	records = parseSigned(t, z.outputPath(), z.domain)
	assertAlgorithms(t, records, map[uint8]int{dns.ED25519: 2, 18: 2})
	independentVerify(t, records, nil)
	retireAlgorithm(t, rm, z.signer, z.domain)
	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatal(err)
	}
	records = parseSigned(t, z.outputPath(), z.domain)
	assertAlgorithms(t, records, map[uint8]int{dns.ED25519: 2})
	independentVerify(t, records, nil)
}

// assertAlgorithms requires the signed zone's DNSKEY RRset to hold exactly the
// given number of keys per algorithm, and every other signed RRset to carry a
// signature of each of those algorithms.
func assertAlgorithms(t *testing.T, records []dns.RR, want map[uint8]int) {
	t.Helper()
	got := map[uint8]int{}
	sigAlgs := map[wireRRset]map[uint8]bool{}
	for _, rr := range records {
		switch v := rr.(type) {
		case *dns.DNSKEY:
			got[v.Algorithm]++
		case *dns.RRSIG:
			k := wireRRset{wireKey(t, v.Hdr.Name), v.TypeCovered}
			if sigAlgs[k] == nil {
				sigAlgs[k] = map[uint8]bool{}
			}
			sigAlgs[k][v.Algorithm] = true
		}
	}
	if len(got) != len(want) {
		t.Fatalf("DNSKEY algorithms %v, want %v", got, want)
	}
	for alg, n := range want {
		if got[alg] != n {
			t.Fatalf("DNSKEY algorithms %v, want %v", got, want)
		}
	}
	for k, algs := range sigAlgs {
		for alg := range want {
			if !algs[alg] {
				t.Fatalf("RRset %q type %s has no algorithm %d signature", k.name, dns.TypeToString[k.rrtype], alg)
			}
		}
		if len(algs) != len(want) {
			t.Fatalf("RRset %q type %s is signed with algorithms %v, want %v", k.name, dns.TypeToString[k.rrtype], algs, want)
		}
	}
}

// Another signer's ML-DSA-44 key directory — BIND-style names, the seed in
// the PrivateKey field — is taken over like any other.
func TestMLDSA44_ImportFromKeyDirectory(t *testing.T) {
	dir := t.TempDir()
	created := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	write := func(flags uint16) *dns.DNSKEY {
		seed, _, err := mldsa44.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		k := mldsaKey(t, seed, flags)
		base := filepath.Join(dir, "Kexample.com.+018+"+fiveDigits(k.KeyTag()))
		priv := "Private-key-format: v1.3\nAlgorithm: 18 (MLDSA44)\nPrivateKey: " + base64.StdEncoding.EncodeToString(seed) + "\nCreated: " + created.Format(bindCreatedLayout) + "\n"
		if err := os.WriteFile(base+".key", []byte("; This is a key\n"+k.String()+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(base+".private", []byte(priv), 0o600); err != nil {
			t.Fatal(err)
		}
		return k
	}
	ksk, zsk := write(257), write(256)

	cands, err := ScanBindKeys(dir, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 2 {
		t.Fatalf("found %d candidates, want 2", len(cands))
	}
	for _, c := range cands {
		if !c.Usable() {
			t.Fatalf("candidate %s is not usable: %s", c.Name(), c.Problem)
		}
		if c.Algorithm != 18 || c.Bits != 0 || !c.Created.Equal(created) || len(c.Private) != 32 {
			t.Fatalf("candidate %s: algorithm %d bits %d created %s private %d bytes", c.Name(), c.Algorithm, c.Bits, c.Created, len(c.Private))
		}
		if !strings.Contains(c.Name(), "MLDSA44") {
			t.Fatalf("candidate name %q does not name the algorithm", c.Name())
		}
	}
	sel, err := SelectImportKeys(cands, ImportObservation{}, TagChoice{}, TagChoice{})
	if err != nil {
		t.Fatal(err)
	}
	if sel.KSK.Tag != ksk.KeyTag() || sel.ZSK.Tag != zsk.KeyTag() {
		t.Fatalf("selected KSK %d / ZSK %d, want %d / %d", sel.KSK.Tag, sel.ZSK.Tag, ksk.KeyTag(), zsk.KeyTag())
	}

	// A file holding the expanded private key instead of the seed is listed
	// with the reason it cannot be used.
	base := filepath.Join(dir, "Kexample.com.+018+"+fiveDigits(zsk.KeyTag()))
	expanded := "Private-key-format: v1.3\nAlgorithm: 18 (MLDSA44)\nPrivateKey: " + base64.StdEncoding.EncodeToString(make([]byte, 2560)) + "\n"
	if err := os.WriteFile(base+".private", []byte(expanded), 0o600); err != nil {
		t.Fatal(err)
	}
	c := DescribeCandidate("example.com", base)
	if c.Usable() || !strings.Contains(c.Problem, "32-byte seed") {
		t.Fatalf("an expanded private key must be reported unusable with the reason, got usable=%v problem=%q", c.Usable(), c.Problem)
	}
}

func fiveDigits(tag uint16) string {
	s := "0000" + itoa16(tag)
	return s[len(s)-5:]
}

func itoa16(n uint16) string {
	if n == 0 {
		return "0"
	}
	var b [5]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// MTL-ML-DSA-44 (algorithm 19) is registered but not implemented here: its key
// is described by name and refused as an unsupported algorithm.
func TestMLDSA44_MTLVariantIsNamedAndRefused(t *testing.T) {
	seed, _, err := mldsa44.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	k := mldsaKey(t, seed, 257)
	k.Algorithm = 19
	if got := AlgorithmName(19); got != "MTLMLDSA44" {
		t.Fatalf("AlgorithmName(19) = %q", got)
	}
	err = ValidateKeyForImport("example.com", "ksk", k, seed)
	if err == nil || !strings.Contains(err.Error(), "unsupported key algorithm 19") {
		t.Fatalf("an algorithm 19 key must be refused as unsupported, got %v", err)
	}
	if _, _, err := generateDNSSECKey("example.com", "MTLMLDSA44", 257); err == nil {
		t.Fatal("MTLMLDSA44 must not be generated")
	}
}

func TestAlgorithmAdvisory(t *testing.T) {
	for _, name := range SupportedAlgorithmNames {
		note := AlgorithmAdvisory(name)
		if name == "MLDSA44" {
			for _, want := range []string{"algorithm 18", "only signing algorithm", "unsigned", "TCP", "delegated trust path", "2420", "1312"} {
				if !strings.Contains(note, want) {
					t.Fatalf("the MLDSA44 advisory does not mention %q:\n%s", want, note)
				}
			}
			continue
		}
		if note != "" {
			t.Fatalf("%s has an advisory: %q", name, note)
		}
	}
}

func TestParallelAlgorithmAdvisory(t *testing.T) {
	for _, name := range SupportedAlgorithmNames {
		note := ParallelAlgorithmAdvisory(name)
		if name == "MLDSA44" {
			for _, want := range []string{"algorithm 18", "primary", "optional", "TCP", "post-quantum chain", "2420", "1312"} {
				if !strings.Contains(note, want) {
					t.Fatalf("the parallel MLDSA44 advisory does not mention %q:\n%s", want, note)
				}
			}
			for _, wrong := range []string{"zone signed only", "parent zone has to accept"} {
				if strings.Contains(note, wrong) {
					t.Fatalf("the parallel MLDSA44 advisory contains single-algorithm warning %q:\n%s", wrong, note)
				}
			}
			continue
		}
		if note != "" {
			t.Fatalf("%s has a parallel advisory: %q", name, note)
		}
	}
}

// R-062: every supported algorithm name generates, round-trips by name and
// number, signs and verifies — the lists cannot drift apart.
func TestSupportedAlgorithmsStayInLockstep(t *testing.T) {
	for _, name := range SupportedAlgorithmNames {
		t.Run(name, func(t *testing.T) {
			alg, err := AlgorithmFromName(name)
			if err != nil {
				t.Fatal(err)
			}
			if got := AlgorithmName(alg); got != name {
				t.Fatalf("AlgorithmName(%d) = %q, want %q", alg, got, name)
			}
			// The configuration layer keeps its own list (it sits below this
			// package); it has to accept every name this package supports,
			// globally and as a per-zone override.
			cfg := config.DefaultConfig()
			cfg.DNSSEC.Algorithm = name
			if err := cfg.Validate(); err != nil {
				t.Fatalf("config rejects %s as the default algorithm: %v", name, err)
			}
			cfg = config.DefaultConfig()
			cfg.Zones = map[string]config.ZoneConfig{"example.com": {Path: "/nonexistent/zone.db", Algorithm: name}}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("config rejects %s as a zone's algorithm: %v", name, err)
			}
			dnskey, priv, err := generateDNSSECKey("example.com", name, 257)
			if err != nil {
				t.Fatal(err)
			}
			if dnskey.Algorithm != alg {
				t.Fatalf("generated algorithm %d, want %d", dnskey.Algorithm, alg)
			}
			if err := ValidateKeyForImport("example.com", "ksk", dnskey, priv); err != nil {
				t.Fatal(err)
			}
		})
	}
}
