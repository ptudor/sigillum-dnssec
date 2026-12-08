package validate

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// signedFixture is a zone key plus a helper that produces real RRSIGs over a
// SOA RRset, so evalRRSIGCover is exercised cryptographically (RA6X-032).
type signedFixture struct {
	key  *dns.DNSKEY
	priv ed25519.PrivateKey
	soa  []dns.RR
}

func generatedKey(t *testing.T, owner string, algorithm uint8) (*dns.DNSKEY, crypto.Signer) {
	t.Helper()
	key := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: owner, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags:     256,
		Protocol:  3,
		Algorithm: algorithm,
	}
	bits := 256
	privateKey, err := key.Generate(bits)
	if err != nil {
		t.Fatal(err)
	}
	signer, ok := privateKey.(crypto.Signer)
	if !ok {
		t.Fatalf("generated private key for algorithm %d is %T, not crypto.Signer", algorithm, privateKey)
	}
	return key, signer
}

func signWithKey(t *testing.T, rrset []dns.RR, key *dns.DNSKEY, privateKey crypto.Signer, inc, exp time.Time) *dns.RRSIG {
	t.Helper()
	sig := &dns.RRSIG{
		Hdr:         dns.RR_Header{Name: rrset[0].Header().Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: rrset[0].Header().Ttl},
		TypeCovered: rrset[0].Header().Rrtype,
		Algorithm:   key.Algorithm,
		Labels:      uint8(dns.CountLabel(rrset[0].Header().Name)),
		OrigTtl:     rrset[0].Header().Ttl,
		Expiration:  uint32(exp.Unix()),
		Inception:   uint32(inc.Unix()),
		KeyTag:      key.KeyTag(),
		SignerName:  rrset[0].Header().Name,
	}
	if err := sig.Sign(privateKey, rrset); err != nil {
		t.Fatal(err)
	}
	return sig
}

func newSignedFixture(t *testing.T, owner string, flags uint16) *signedFixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: owner, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags:     flags,
		Protocol:  3,
		Algorithm: dns.ED25519,
		PublicKey: base64.StdEncoding.EncodeToString(pub),
	}
	soa := []dns.RR{&dns.SOA{
		Hdr:     dns.RR_Header{Name: owner, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 3600},
		Ns:      "ns1." + owner,
		Mbox:    "admin." + owner,
		Serial:  2024010101,
		Refresh: 3600, Retry: 900, Expire: 604800, Minttl: 300,
	}}
	return &signedFixture{key: key, priv: priv, soa: soa}
}

// sign produces an RRSIG over rrset with the fixture key and the given window.
func (f *signedFixture) sign(t *testing.T, rrset []dns.RR, inc, exp time.Time) *dns.RRSIG {
	t.Helper()
	rrsig := &dns.RRSIG{
		Hdr:         dns.RR_Header{Name: rrset[0].Header().Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: rrset[0].Header().Ttl},
		TypeCovered: rrset[0].Header().Rrtype,
		Algorithm:   dns.ED25519,
		Labels:      uint8(dns.CountLabel(rrset[0].Header().Name)),
		OrigTtl:     rrset[0].Header().Ttl,
		Expiration:  uint32(exp.Unix()),
		Inception:   uint32(inc.Unix()),
		KeyTag:      f.key.KeyTag(),
		SignerName:  rrset[0].Header().Name,
	}
	if err := rrsig.Sign(f.priv, rrset); err != nil {
		t.Fatal(err)
	}
	return rrsig
}

// --- Item 10: evalRRSIGCover must be order-independent ---

// RFC 4035 §5.3.3: a resolver accepts an RRset when ANY one covering RRSIG
// validates. An expired RRSIG preceding a valid one must not leave
// expired=true; the struct's contract is that expired/broken mean "ALL".
func TestEvalRRSIGCover_OrderIndependence(t *testing.T) {
	now := time.Now()
	f := newSignedFixture(t, "example.com.", 256)
	valid := f.sign(t, f.soa, now.Add(-time.Hour), now.Add(24*time.Hour))
	expired := f.sign(t, f.soa, now.Add(-48*time.Hour), now.Add(-time.Hour))
	validExp := time.Unix(int64(valid.Expiration), 0).UTC()
	keys := []*dns.DNSKEY{f.key}

	assertValid := func(t *testing.T, e rrsigEval) {
		t.Helper()
		if !e.valid {
			t.Error("an in-window verifying RRSIG must make the RRset valid regardless of RR order")
		}
		if e.expired || e.broken {
			t.Error("expired/broken must mean ALL signatures; a valid one clears them")
		}
		if !e.expiredExp.IsZero() {
			t.Errorf("stale earliest-expiry must not survive a valid signature: %v", e.expiredExp)
		}
		if !e.validExp.Equal(validExp) {
			t.Errorf("validExp = %v, want %v", e.validExp, validExp)
		}
	}

	t.Run("expired before valid counts as valid, not expired", func(t *testing.T) {
		assertValid(t, evalRRSIGCover(append(append([]dns.RR{}, f.soa...), expired, valid), dns.TypeSOA, keys, now))
	})

	t.Run("valid before expired gives the same result", func(t *testing.T) {
		assertValid(t, evalRRSIGCover(append(append([]dns.RR{}, f.soa...), valid, expired), dns.TypeSOA, keys, now))
	})

	t.Run("all expired still reports expired with the earliest expiry", func(t *testing.T) {
		older := f.sign(t, f.soa, now.Add(-48*time.Hour), now.Add(-2*time.Hour))
		e := evalRRSIGCover(append(append([]dns.RR{}, f.soa...), expired, older), dns.TypeSOA, keys, now)
		if e.valid || !e.present || !e.expired {
			t.Errorf("all-expired should be present+expired, not valid: present=%v valid=%v expired=%v",
				e.present, e.valid, e.expired)
		}
		want := time.Unix(int64(older.Expiration), 0).UTC()
		if !e.expiredExp.Equal(want) {
			t.Errorf("earliest expiry must be reported: got %v, want %v", e.expiredExp, want)
		}
	})
}

func TestEvalRRSIGCoverAllAlgorithms_RequiresEveryAlgorithm(t *testing.T) {
	now := time.Now()
	owner := "parallel.example."
	rrset := []dns.RR{&dns.SOA{
		Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 3600},
		Ns:  "ns1." + owner, Mbox: "admin." + owner, Serial: 1,
		Refresh: 3600, Retry: 900, Expire: 604800, Minttl: 300,
	}}
	edKey, edPrivate := generatedKey(t, owner, dns.ED25519)
	ecdsaKey, ecdsaPrivate := generatedKey(t, owner, dns.ECDSAP256SHA256)
	edSig := signWithKey(t, rrset, edKey, edPrivate, now.Add(-time.Hour), now.Add(24*time.Hour))
	ecdsaSig := signWithKey(t, rrset, ecdsaKey, ecdsaPrivate, now.Add(-time.Hour), now.Add(12*time.Hour))
	keys := []*dns.DNSKEY{edKey, ecdsaKey}

	missing := evalRRSIGCoverAllAlgorithms(append(append([]dns.RR{}, rrset...), edSig), dns.TypeSOA, keys, now)
	if missing.valid || len(missing.missingAlgorithms) != 1 || missing.missingAlgorithms[0] != dns.ECDSAP256SHA256 {
		t.Fatalf("one-algorithm answer = %+v, want ECDSAP256SHA256 missing", missing)
	}

	complete := evalRRSIGCoverAllAlgorithms(append(append([]dns.RR{}, rrset...), edSig, ecdsaSig), dns.TypeSOA, keys, now)
	if !complete.valid || complete.broken || complete.expired || len(complete.missingAlgorithms) != 0 {
		t.Fatalf("two-algorithm answer = %+v, want valid", complete)
	}
	wantExpiration := time.Unix(int64(ecdsaSig.Expiration), 0).UTC()
	if !complete.validExp.Equal(wantExpiration) {
		t.Fatalf("earliest valid expiration = %v, want %v", complete.validExp, wantExpiration)
	}

	corrupt(ecdsaSig)
	broken := evalRRSIGCoverAllAlgorithms(append(append([]dns.RR{}, rrset...), edSig, ecdsaSig), dns.TypeSOA, keys, now)
	if broken.valid || !broken.broken || len(broken.brokenAlgorithms) != 1 || broken.brokenAlgorithms[0] != dns.ECDSAP256SHA256 {
		t.Fatalf("corrupt second-algorithm answer = %+v, want ECDSAP256SHA256 broken", broken)
	}
}
