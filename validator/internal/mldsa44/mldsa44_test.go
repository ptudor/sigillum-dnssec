package mldsa44

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func mustRR(t *testing.T, s string) dns.RR {
	t.Helper()
	rr, err := dns.NewRR(s)
	if err != nil {
		t.Fatalf("parsing %.60q: %v", s, err)
	}
	if rr == nil {
		t.Fatalf("parsing %.60q: no record", s)
	}
	return rr
}

func draftSeed(t *testing.T) []byte {
	t.Helper()
	seed, err := base64.StdEncoding.DecodeString(draftSeedBase64)
	if err != nil {
		t.Fatal(err)
	}
	return seed
}

// testKey returns a fresh ML-DSA-44 zone key for zone and its seed.
func testKey(t *testing.T, zone string, flags uint16) (*dns.DNSKEY, []byte) {
	t.Helper()
	seed, public, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: dns.Fqdn(zone), Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags:     flags,
		Protocol:  3,
		Algorithm: Algorithm,
		PublicKey: base64.StdEncoding.EncodeToString(public),
	}, seed
}

// testSig returns an unsigned RRSIG for rrset by key, the way a signer fills it.
func testSig(key *dns.DNSKEY, rrset []dns.RR) *dns.RRSIG {
	h := rrset[0].Header()
	labels := dns.CountLabel(h.Name)
	if strings.HasPrefix(h.Name, "*.") {
		labels--
	}
	return &dns.RRSIG{
		Hdr:         dns.RR_Header{Name: h.Name, Rrtype: dns.TypeRRSIG, Class: h.Class, Ttl: h.Ttl},
		TypeCovered: h.Rrtype,
		Algorithm:   key.Algorithm,
		Labels:      uint8(labels),
		OrigTtl:     h.Ttl,
		Expiration:  1900000000,
		Inception:   1800000000,
		KeyTag:      key.KeyTag(),
		SignerName:  key.Hdr.Name,
	}
}

// The draft's example is the interoperability anchor: the key pair, key tag,
// DS digest and signature must come out octet for octet, which pins the key
// encoding, the signed-data construction and the signature encoding at once.
func TestDraftExample(t *testing.T) {
	if err := Available(); err != nil {
		t.Fatalf("ML-DSA-44 unavailable: %v", err)
	}
	seed := draftSeed(t)
	key := mustRR(t, draftDNSKEY).(*dns.DNSKEY)
	wantDS := mustRR(t, draftDS).(*dns.DS)
	wantSig := mustRR(t, draftRRSIG).(*dns.RRSIG)
	mx := []dns.RR{mustRR(t, draftMX)}

	public, err := PublicKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	if len(public) != PublicKeySize {
		t.Fatalf("public key is %d octets, want %d", len(public), PublicKeySize)
	}
	if got := base64.StdEncoding.EncodeToString(public); got != key.PublicKey {
		t.Fatal("the public key derived from the draft's seed is not the draft's DNSKEY")
	}
	if key.Algorithm != Algorithm {
		t.Fatalf("draft DNSKEY algorithm = %d, want %d", key.Algorithm, Algorithm)
	}
	if tag := key.KeyTag(); tag != draftKeyTag {
		t.Fatalf("key tag = %d, want %d", tag, draftKeyTag)
	}
	ds := key.ToDS(dns.SHA256)
	if ds == nil {
		t.Fatal("no DS for the draft's DNSKEY")
	}
	if ds.KeyTag != wantDS.KeyTag || ds.Algorithm != wantDS.Algorithm || !strings.EqualFold(ds.Digest, wantDS.Digest) {
		t.Fatalf("DS = %d %d %d %s, want %d %d %d %s",
			ds.KeyTag, ds.Algorithm, ds.DigestType, ds.Digest,
			wantDS.KeyTag, wantDS.Algorithm, wantDS.DigestType, wantDS.Digest)
	}

	if err := Verify(wantSig, key, mx); err != nil {
		t.Fatalf("the draft's signature does not verify: %v", err)
	}

	// Signing again with the deterministic variant reproduces the draft's
	// signature exactly.
	again := *wantSig
	again.Signature = ""
	if err := sign(&again, mx, seed, true); err != nil {
		t.Fatal(err)
	}
	if again.Signature != wantSig.Signature {
		t.Fatal("deterministic signature differs from the draft's")
	}
	raw, err := base64.StdEncoding.DecodeString(again.Signature)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != SignatureSize {
		t.Fatalf("signature is %d octets, want %d", len(raw), SignatureSize)
	}

	// The exported Sign is hedged: a different signature that verifies too.
	hedged := *wantSig
	hedged.Signature = ""
	if err := Sign(&hedged, mx, seed); err != nil {
		t.Fatal(err)
	}
	if hedged.Signature == wantSig.Signature {
		t.Fatal("hedged signing produced the deterministic signature")
	}
	if err := Verify(&hedged, key, mx); err != nil {
		t.Fatalf("hedged signature does not verify: %v", err)
	}
}

// A key file written in the single-line form the DNS library prints (rather
// than the draft's wrapped form) must read back to the same key.
func TestDNSKEYSurvivesPresentationRoundTrip(t *testing.T) {
	key := mustRR(t, draftDNSKEY).(*dns.DNSKEY)
	back := mustRR(t, key.String()).(*dns.DNSKEY)
	if back.PublicKey != key.PublicKey || back.KeyTag() != draftKeyTag {
		t.Fatal("DNSKEY changed across String()/NewRR")
	}
	sig := mustRR(t, draftRRSIG).(*dns.RRSIG)
	backSig := mustRR(t, sig.String()).(*dns.RRSIG)
	if backSig.Signature != sig.Signature {
		t.Fatal("RRSIG changed across String()/NewRR")
	}
	if err := Verify(backSig, back, []dns.RR{mustRR(t, draftMX)}); err != nil {
		t.Fatalf("round-tripped records do not verify: %v", err)
	}
}

// A message that carries the key and signature must pack and unpack intact:
// both exceed what any classical algorithm puts in a record.
func TestRecordsSurviveWireRoundTrip(t *testing.T) {
	key := mustRR(t, draftDNSKEY).(*dns.DNSKEY)
	sig := mustRR(t, draftRRSIG).(*dns.RRSIG)
	mx := mustRR(t, draftMX)
	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeMX)
	m.Answer = []dns.RR{mx, sig}
	m.Extra = []dns.RR{key}
	packed, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	var back dns.Msg
	if err := back.Unpack(packed); err != nil {
		t.Fatal(err)
	}
	if err := Verify(back.Answer[1].(*dns.RRSIG), back.Extra[0].(*dns.DNSKEY), back.Answer[:1]); err != nil {
		t.Fatalf("records unpacked from the wire do not verify: %v", err)
	}
}

func TestGenerateKey(t *testing.T) {
	seed, public, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(seed) != SeedSize || len(public) != PublicKeySize {
		t.Fatalf("sizes: seed %d, public key %d", len(seed), len(public))
	}
	derived, err := PublicKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(derived, public) {
		t.Fatal("the seed does not regenerate the public key")
	}
	seed2, public2, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(seed, seed2) || bytes.Equal(public, public2) {
		t.Fatal("two generated keys are identical")
	}
	for _, n := range []int{0, 31, 33, 2560} {
		if _, err := PublicKeyFromSeed(make([]byte, n)); err == nil {
			t.Errorf("a %d-octet private key was accepted", n)
		}
	}
}

func TestSignRejects(t *testing.T) {
	key, seed := testKey(t, "example.com.", 256)
	rrset := []dns.RR{mustRR(t, "www.example.com. 300 IN A 192.0.2.1")}

	cases := map[string]func(*dns.RRSIG) ([]dns.RR, []byte){
		"another algorithm": func(s *dns.RRSIG) ([]dns.RR, []byte) { s.Algorithm = dns.ED25519; return rrset, seed },
		"no signer name":    func(s *dns.RRSIG) ([]dns.RR, []byte) { s.SignerName = ""; return rrset, seed },
		"short seed":        func(s *dns.RRSIG) ([]dns.RR, []byte) { return rrset, seed[:31] },
		"empty RRset":       func(s *dns.RRSIG) ([]dns.RR, []byte) { return nil, seed },
		"type not covered":  func(s *dns.RRSIG) ([]dns.RR, []byte) { s.TypeCovered = dns.TypeAAAA; return rrset, seed },
		"owner mismatch":    func(s *dns.RRSIG) ([]dns.RR, []byte) { s.Hdr.Name = "other.example.com."; return rrset, seed },
		"too many labels":   func(s *dns.RRSIG) ([]dns.RR, []byte) { s.Labels = 4; return rrset, seed },
		"outside the zone":  func(s *dns.RRSIG) ([]dns.RR, []byte) { s.SignerName = "example.net."; return rrset, seed },
		"two owners": func(s *dns.RRSIG) ([]dns.RR, []byte) {
			return append([]dns.RR{}, rrset[0], mustRR(t, "ftp.example.com. 300 IN A 192.0.2.2")), seed
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			sig := testSig(key, rrset)
			set, s := mutate(sig)
			if err := Sign(sig, set, s); err == nil {
				t.Fatal("signed")
			}
			if sig.Signature != "" {
				t.Fatal("a failed Sign left a signature behind")
			}
		})
	}
	if err := Sign(nil, rrset, seed); err == nil {
		t.Fatal("signed a nil RRSIG")
	}
}

// Sign must leave every field the caller set alone: the signer derives the
// Labels field itself and checks that it survived.
func TestSignChangesOnlyTheSignature(t *testing.T) {
	key, seed := testKey(t, "example.com.", 256)
	rrset := []dns.RR{mustRR(t, "*.example.com. 300 IN TXT \"wild\"")}
	sig := testSig(key, rrset)
	before := *sig
	if err := Sign(sig, rrset, seed); err != nil {
		t.Fatal(err)
	}
	if sig.Labels != 2 {
		t.Fatalf("Labels = %d, want 2", sig.Labels)
	}
	after := *sig
	after.Signature = ""
	if after != before {
		t.Fatalf("Sign changed the RRSIG:\n before %v\n after  %v", before.String(), after.String())
	}
	if err := Verify(sig, key, rrset); err != nil {
		t.Fatal(err)
	}
}

// Every condition RFC 4035 §5.3.1 places on the RRSIG, the DNSKEY and the
// RRset has to hold; a valid signature must not verify once any of them is
// disturbed.
func TestVerifyRejects(t *testing.T) {
	key, seed := testKey(t, "example.com.", 256)
	other, otherSeed := testKey(t, "example.com.", 256)
	rrset := []dns.RR{
		mustRR(t, "www.example.com. 300 IN A 192.0.2.1"),
		mustRR(t, "www.example.com. 300 IN A 192.0.2.2"),
	}
	good := testSig(key, rrset)
	if err := Sign(good, rrset, seed); err != nil {
		t.Fatal(err)
	}
	if err := Verify(good, key, rrset); err != nil {
		t.Fatalf("baseline does not verify: %v", err)
	}

	type inputs struct {
		sig   *dns.RRSIG
		key   *dns.DNSKEY
		rrset []dns.RR
	}
	fresh := func() inputs {
		s, k := *good, *key
		return inputs{&s, &k, append([]dns.RR{}, dns.Copy(rrset[0]), dns.Copy(rrset[1]))}
	}
	flipBase64 := func(s string, i int) string {
		raw, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		raw[i] ^= 0x01
		return base64.StdEncoding.EncodeToString(raw)
	}

	// want is a fragment of the error the mutation must produce, so each case
	// proves the check it names rather than some other failure.
	cases := map[string]struct {
		mutate func(*inputs)
		want   string
	}{
		"record changed":       {func(in *inputs) { in.rrset[0].(*dns.A).A[3] ^= 1 }, "does not verify"},
		"record removed":       {func(in *inputs) { in.rrset = in.rrset[:1] }, "does not verify"},
		"record added":         {func(in *inputs) { in.rrset = append(in.rrset, mustRR(t, "www.example.com. 300 IN A 192.0.2.3")) }, "does not verify"},
		"signature bit":        {func(in *inputs) { in.sig.Signature = flipBase64(in.sig.Signature, 100) }, "does not verify"},
		"signature truncated":  {func(in *inputs) { in.sig.Signature = in.sig.Signature[:len(in.sig.Signature)-4] }, "signature is 2418 octets"},
		"signature not base64": {func(in *inputs) { in.sig.Signature = "!" + in.sig.Signature[1:] }, "decoding RRSIG signature"},
		"signature empty":      {func(in *inputs) { in.sig.Signature = "" }, "signature is 0 octets"},
		"public key bit":       {func(in *inputs) { in.key.PublicKey = flipBase64(in.key.PublicKey, 40) }, "key tag"},
		"public key truncated": {func(in *inputs) { in.key.PublicKey = in.key.PublicKey[:1748] }, "key tag"},
		"public key short, tag matching": {func(in *inputs) {
			in.key.PublicKey = in.key.PublicKey[:1748]
			in.sig.KeyTag = in.key.KeyTag()
		}, "public key is 1311 octets"},
		"public key not base64, tag matching": {func(in *inputs) {
			in.key.PublicKey = "!" + in.key.PublicKey[1:]
			in.sig.KeyTag = in.key.KeyTag()
		}, "decoding DNSKEY public key"},
		"another key":        {func(in *inputs) { in.key = other }, "key tag"},
		"key tag":            {func(in *inputs) { in.sig.KeyTag++ }, "key tag"},
		"expiration":         {func(in *inputs) { in.sig.Expiration++ }, "does not verify"},
		"inception":          {func(in *inputs) { in.sig.Inception-- }, "does not verify"},
		"original TTL":       {func(in *inputs) { in.sig.OrigTtl++ }, "does not verify"},
		"labels lowered":     {func(in *inputs) { in.sig.Labels = 2 }, "does not verify"},
		"labels raised":      {func(in *inputs) { in.sig.Labels = 4 }, "Labels field 4 exceeds"},
		"type covered":       {func(in *inputs) { in.sig.TypeCovered = dns.TypeAAAA }, "covers type AAAA"},
		"signer name":        {func(in *inputs) { in.sig.SignerName = "com." }, "is not the DNSKEY owner"},
		"signer not the key": {func(in *inputs) { in.key.Hdr.Name = "com." }, "is not the DNSKEY owner"},
		"RRSIG owner":        {func(in *inputs) { in.sig.Hdr.Name = "ftp.example.com." }, "is not the RRset owner"},
		"key class":          {func(in *inputs) { in.key.Hdr.Class = dns.ClassCHAOS }, "does not match DNSKEY class"},
		"RRset class": {func(in *inputs) {
			in.sig.Hdr.Class, in.key.Hdr.Class = dns.ClassCHAOS, dns.ClassCHAOS
		}, "does not match RRset class"},
		"RRSIG algorithm": {func(in *inputs) { in.sig.Algorithm = dns.ED25519 }, "RRSIG algorithm 15"},
		"key algorithm":   {func(in *inputs) { in.key.Algorithm = dns.ED25519 }, "DNSKEY algorithm 15"},
		"owner outside zone": {func(in *inputs) {
			in.sig.SignerName, in.key.Hdr.Name = "example.net.", "example.net."
		}, "outside the signer's zone"},
		"two owners":  {func(in *inputs) { in.rrset[1].Header().Name = "ftp.example.com." }, "single RRset"},
		"empty RRset": {func(in *inputs) { in.rrset = nil }, "single RRset"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			in := fresh()
			tc.mutate(&in)
			err := Verify(in.sig, in.key, in.rrset)
			if err == nil {
				t.Fatal("verified")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("rejected for another reason: %v (want %q)", err, tc.want)
			}
		})
	}

	if err := Verify(nil, key, rrset); err == nil {
		t.Fatal("verified without an RRSIG")
	}
	if err := Verify(good, nil, rrset); err == nil {
		t.Fatal("verified without a DNSKEY")
	}

	// The same data signed by another key verifies only under that key.
	byOther := testSig(other, rrset)
	if err := Sign(byOther, rrset, otherSeed); err != nil {
		t.Fatal(err)
	}
	crossed := *byOther
	crossed.KeyTag = key.KeyTag()
	if err := Verify(&crossed, key, rrset); err == nil {
		t.Fatal("a signature by one key verified under another")
	}
}

// The signed data names the key only by its tag, so the rules about the key
// itself are not enforced by the signature: a signature that is
// cryptographically sound for the key material must still be refused when the
// DNSKEY may not sign zone data (RFC 4034 §2.1.1–2.1.2) or is not the one the
// RRSIG's key tag names.
func TestVerifyEnforcesKeyRules(t *testing.T) {
	seed, public, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	rrset := []dns.RR{mustRR(t, "www.example.com. 300 IN A 192.0.2.1")}
	mk := func(flags uint16, protocol uint8) *dns.DNSKEY {
		return &dns.DNSKEY{
			Hdr:       dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
			Flags:     flags,
			Protocol:  protocol,
			Algorithm: Algorithm,
			PublicKey: base64.StdEncoding.EncodeToString(public),
		}
	}
	// signedAs returns a signature that names key's tag and is valid for its
	// key material.
	signedAs := func(key *dns.DNSKEY) *dns.RRSIG {
		sig := testSig(key, rrset)
		if err := Sign(sig, rrset, seed); err != nil {
			t.Fatal(err)
		}
		return sig
	}

	zoneKey := mk(256, 3)
	if err := Verify(signedAs(zoneKey), zoneKey, rrset); err != nil {
		t.Fatalf("baseline does not verify: %v", err)
	}

	for name, tc := range map[string]struct {
		key  *dns.DNSKEY
		want string
	}{
		"protocol is not 3": {mk(256, 2), "protocol 2 is not 3"},
		"zone flag unset":   {mk(1, 3), "not a zone key"},
		"no flags at all":   {mk(0, 3), "not a zone key"},
	} {
		t.Run(name, func(t *testing.T) {
			err := Verify(signedAs(tc.key), tc.key, rrset)
			if err == nil {
				t.Fatal("verified")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("rejected for another reason: %v (want %q)", err, tc.want)
			}
		})
	}

	// Same key material published with other flags is a different DNSKEY with
	// a different tag; the signature names the first one only.
	t.Run("key tag names another DNSKEY", func(t *testing.T) {
		sig := signedAs(zoneKey)
		sep := mk(257, 3)
		if sep.KeyTag() == zoneKey.KeyTag() {
			t.Skip("the two key tags collide")
		}
		err := Verify(sig, sep, rrset)
		if err == nil {
			t.Fatal("verified under a DNSKEY the key tag does not name")
		}
		if !strings.Contains(err.Error(), "key tag") {
			t.Fatalf("rejected for another reason: %v", err)
		}
	})
}

// What may legitimately differ between the signed and the served RRset:
// record order, repeated records, the TTL, the spelling of names, and — for a
// wildcard — the owner itself.
func TestVerifyAcceptsEquivalentForms(t *testing.T) {
	key, seed := testKey(t, "example.com.", 256)

	t.Run("order, duplicates, TTL and case", func(t *testing.T) {
		signed := []dns.RR{
			mustRR(t, "example.com. 3600 IN MX 10 b.example.com."),
			mustRR(t, "example.com. 3600 IN MX 5 a.example.com."),
		}
		sig := testSig(key, signed)
		if err := Sign(sig, signed, seed); err != nil {
			t.Fatal(err)
		}
		served := []dns.RR{
			mustRR(t, "EXAMPLE.com. 17 IN MX 5 A.Example.COM."),
			mustRR(t, "EXAMPLE.com. 17 IN MX 10 B.EXAMPLE.COM."),
			mustRR(t, "EXAMPLE.com. 17 IN MX 5 A.Example.COM."),
		}
		servedSig := *sig
		servedSig.Hdr.Name = "EXAMPLE.com."
		servedSig.SignerName = "Example.Com."
		if err := Verify(&servedSig, key, served); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("wildcard expansion", func(t *testing.T) {
		signed := []dns.RR{mustRR(t, "*.example.com. 300 IN A 192.0.2.7")}
		sig := testSig(key, signed)
		if err := Sign(sig, signed, seed); err != nil {
			t.Fatal(err)
		}
		for _, owner := range []string{"host.example.com.", "a.b.example.com.", "*.example.com."} {
			served := []dns.RR{mustRR(t, owner+" 300 IN A 192.0.2.7")}
			servedSig := *sig
			servedSig.Hdr.Name = owner
			if err := Verify(&servedSig, key, served); err != nil {
				t.Errorf("%s: %v", owner, err)
			}
		}
		// The same record signed for an exact owner is not a wildcard answer.
		exact := []dns.RR{mustRR(t, "host.example.com. 300 IN A 192.0.2.7")}
		exactSig := testSig(key, exact)
		if err := Sign(exactSig, exact, seed); err != nil {
			t.Fatal(err)
		}
		moved := *exactSig
		moved.Hdr.Name = "other.example.com."
		if err := Verify(&moved, key, []dns.RR{mustRR(t, "other.example.com. 300 IN A 192.0.2.7")}); err == nil {
			t.Fatal("a signature for one name verified at a sibling")
		}
	})

	t.Run("root zone", func(t *testing.T) {
		rootKey, rootSeed := testKey(t, ".", 257)
		rrset := []dns.RR{mustRR(t, ". 86400 IN NS a.root-servers.net.")}
		sig := testSig(rootKey, rrset)
		if sig.Labels != 0 {
			t.Fatalf("root Labels = %d", sig.Labels)
		}
		if err := Sign(sig, rrset, rootSeed); err != nil {
			t.Fatal(err)
		}
		if err := Verify(sig, rootKey, rrset); err != nil {
			t.Fatal(err)
		}
	})
}

// A DNSKEY RRset in the middle of a rollover holds four ML-DSA-44 keys — more
// than five kilobytes of RDATA — and is signed like any other RRset.
func TestLargeDNSKEYRRset(t *testing.T) {
	ksk, seed := testKey(t, "example.com.", 257)
	rrset := []dns.RR{ksk}
	for _, flags := range []uint16{257, 256, 256} {
		k, _ := testKey(t, "example.com.", flags)
		rrset = append(rrset, k)
	}
	sig := testSig(ksk, rrset)
	if err := Sign(sig, rrset, seed); err != nil {
		t.Fatal(err)
	}
	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeDNSKEY)
	m.Answer = append(append([]dns.RR{}, rrset...), sig)
	packed, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if len(packed) < 4*PublicKeySize+SignatureSize {
		t.Fatalf("packed message is only %d octets", len(packed))
	}
	var back dns.Msg
	if err := back.Unpack(packed); err != nil {
		t.Fatal(err)
	}
	n := len(back.Answer)
	if err := Verify(back.Answer[n-1].(*dns.RRSIG), back.Answer[0].(*dns.DNSKEY), back.Answer[:n-1]); err != nil {
		t.Fatal(err)
	}
}
