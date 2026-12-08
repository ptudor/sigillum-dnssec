package validator

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"strings"
	"testing"

	"github.com/miekg/dns"
	dnspkg "github.com/ptudor/sigillum-dnssec/validator/internal/dns"
	"github.com/ptudor/sigillum-dnssec/validator/internal/mldsa44"
)

// These tests drive zones signed with ML-DSA-44 (DNSSEC algorithm 18) through
// the full validation path: delegation from a classically signed parent, the
// DNSKEY RRset, the answer, and the per-family path analysis of pqpaths.go.

// broken returns a copy of sig whose signature has one bit flipped.
func broken(t *testing.T, sig *dns.RRSIG) *dns.RRSIG {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(sig.Signature)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)/2] ^= 0x01
	cp := dns.Copy(sig).(*dns.RRSIG)
	cp.Signature = base64.StdEncoding.EncodeToString(raw)
	return cp
}

func pqLeafA(name string) *dns.A {
	return &dns.A{Hdr: rrHdr(name, dns.TypeA), A: net.ParseIP("192.0.2.80")}
}

// lastZone returns the result of the zone the answer was validated in.
func lastZone(t *testing.T, res *ValidationResult) *ZoneResult {
	t.Helper()
	if len(res.Chain) == 0 {
		t.Fatal("empty chain")
	}
	return &res.Chain[len(res.Chain)-1]
}

func hasWarning(z *ZoneResult, fragment string) bool {
	for _, w := range z.Warnings {
		if strings.Contains(w, fragment) {
			return true
		}
	}
	return false
}

// addPQChild delegates a child of test. signed only with ML-DSA-44.
func (f *chainFixture) addPQChild(t *testing.T, name string) *testZone {
	t.Helper()
	z := newTestZoneWithAlgorithm(t, name, mldsa44.Algorithm)
	f.zones[dns.Fqdn(name)] = z
	f.m.serveInfra(name)
	f.parent.serveDS(t, f.m, z, nil, nil)
	z.serveDNSKEY(t, f.m)
	return z
}

func TestPostQuantum_MLDSA44ZoneValidates(t *testing.T) {
	f := newChainFixture(t)
	z := f.addPQChild(t, "pq.test.")
	a := pqLeafA("www.pq.test.")
	f.m.answer("www.pq.test.", dns.TypeA, a, z.signZSK(t, a))

	res := f.validate(t, "www.pq.test.")
	if res.Result != StatusSecure {
		t.Fatalf("result = %s, errors %v", res.Result, res.Errors)
	}
	zone := lastZone(t, res)
	if zone.Zone != "pq.test." || zone.Status != StatusSecure {
		t.Fatalf("zone %s is %s: %v", zone.Zone, zone.Status, zone.Errors)
	}
	if zone.ChainLink == nil || zone.ChainLink.Algorithm != "MLDSA44" || !zone.ChainLink.DSMatchesKSK || zone.ChainLink.KeyTag != z.ksk.KeyTag() {
		t.Fatalf("chain link = %+v", zone.ChainLink)
	}
	rv := zone.RecordValidation
	if rv == nil || !rv.RRSIGVerified || rv.SigningKeyTag != z.zsk.KeyTag() || rv.RecordCount != 1 {
		t.Fatalf("record validation = %+v", rv)
	}

	// The DS RRset names only the post-quantum algorithm.
	pq := zone.PostQuantum
	if pq == nil || !pq.PostQuantum.Valid || pq.Classical != nil || len(pq.PostQuantum.Algorithms) != 1 || pq.PostQuantum.Algorithms[0] != "MLDSA44" {
		t.Fatalf("zone post-quantum status = %+v", pq)
	}
	if !hasWarning(zone, "names only MLDSA44") || !hasWarning(zone, "treat this zone as unsigned") {
		t.Fatalf("no note that validators without the algorithm see the zone as unsigned: %v", zone.Warnings)
	}
	if rv.PostQuantum == nil || !rv.PostQuantum.PostQuantum.Valid || rv.PostQuantum.Classical != nil {
		t.Fatalf("answer post-quantum status = %+v", rv.PostQuantum)
	}

	// The key set of an ML-DSA-44 zone is some five kilobytes and the answer
	// about two and a half: neither fits the advertised UDP payload size, so
	// both were fetched over TCP after a truncated UDP reply.
	if sizes := f.m.advertisedUDPSizes(); len(sizes) != 1 || sizes[0] != dnspkg.EDNSUDPSize {
		t.Fatalf("advertised UDP payload sizes %v, want only %d", sizes, dnspkg.EDNSUDPSize)
	}
	if f.m.tcpQuestions("pq.test.", dns.TypeDNSKEY) == 0 {
		t.Fatal("the DNSKEY RRset was never fetched over TCP")
	}
	if f.m.tcpQuestions("www.pq.test.", dns.TypeA) == 0 {
		t.Fatal("the answer was never fetched over TCP")
	}
	truncated := false
	for _, ns := range zone.Nameservers {
		for _, addr := range ns.Addresses {
			if addr.Response != nil && addr.Response.Truncated {
				truncated = true
			}
		}
	}
	if !truncated {
		t.Fatal("no server result records the truncated UDP answer")
	}

	// The parent's zone is classical: no post-quantum status there.
	for _, zr := range res.Chain[:len(res.Chain)-1] {
		if zr.PostQuantum != nil {
			t.Fatalf("zone %s has a post-quantum status: %+v", zr.Zone, zr.PostQuantum)
		}
	}
}

func TestPostQuantum_BrokenMLDSA44SignaturesAreBogus(t *testing.T) {
	t.Run("answer", func(t *testing.T) {
		f := newChainFixture(t)
		z := f.addPQChild(t, "pq.test.")
		a := pqLeafA("www.pq.test.")
		f.m.answer("www.pq.test.", dns.TypeA, a, broken(t, z.signZSK(t, a)))
		res := f.validate(t, "www.pq.test.")
		if res.Result != StatusBogus {
			t.Fatalf("result = %s", res.Result)
		}
		rv := lastZone(t, res).RecordValidation
		if rv == nil || rv.RRSIGVerified || !strings.Contains(rv.Error, "ML-DSA-44 signature does not verify") {
			t.Fatalf("record validation = %+v", rv)
		}
		if rv.PostQuantum != nil {
			t.Fatalf("an answer that did not authenticate has a path analysis: %+v", rv.PostQuantum)
		}
	})
	t.Run("DNSKEY RRset", func(t *testing.T) {
		f := newChainFixture(t)
		z := f.addPQChild(t, "pq.test.")
		rrset := z.dnskeyRRset()
		f.m.answer("pq.test.", dns.TypeDNSKEY, append(rrset, broken(t, z.signKSK(t, rrset...)))...)
		res := f.validate(t, "www.pq.test.")
		zone := lastZone(t, res)
		if res.Result != StatusBogus || zone.Status != StatusBogus {
			t.Fatalf("result = %s, zone = %s", res.Result, zone.Status)
		}
		if zone.PostQuantum != nil {
			t.Fatalf("a zone that did not authenticate has a path analysis: %+v", zone.PostQuantum)
		}
	})
	t.Run("answer signed by a key outside the zone's key set", func(t *testing.T) {
		f := newChainFixture(t)
		f.addPQChild(t, "pq.test.")
		stranger := newTestZoneWithAlgorithm(t, "pq.test.", mldsa44.Algorithm)
		a := pqLeafA("www.pq.test.")
		f.m.answer("www.pq.test.", dns.TypeA, a, stranger.signZSK(t, a))
		if res := f.validate(t, "www.pq.test."); res.Result != StatusBogus {
			t.Fatalf("result = %s", res.Result)
		}
	})
	t.Run("DS for another key", func(t *testing.T) {
		f := newChainFixture(t)
		z := newTestZoneWithAlgorithm(t, "pq.test.", mldsa44.Algorithm)
		other := newTestZoneWithAlgorithm(t, "pq.test.", mldsa44.Algorithm)
		f.m.serveInfra("pq.test.")
		f.parent.serveDS(t, f.m, other, nil, nil)
		z.serveDNSKEY(t, f.m)
		res := f.validate(t, "www.pq.test.")
		if zone := lastZone(t, res); res.Result != StatusBogus || zone.Status != StatusBogus {
			t.Fatalf("result = %s, zone = %s", res.Result, zone.Status)
		}
	})
}

// MTL-ML-DSA-44 (algorithm 19) is registered but not implemented: a
// delegation that offers nothing else is insecure, never bogus (RFC 4035
// §5.2), and it is named for what it is.
func TestPostQuantum_UnimplementedAlgorithmIsInsecure(t *testing.T) {
	if SupportedDNSKEYAlgorithm(19) || IsPostQuantumAlgorithm(19) {
		t.Fatal("algorithm 19 must not be reported as supported")
	}
	if !SupportedDNSKEYAlgorithm(mldsa44.Algorithm) || !IsPostQuantumAlgorithm(mldsa44.Algorithm) {
		t.Fatal("algorithm 18 must be supported and post-quantum")
	}
	if IsPostQuantumAlgorithm(dns.ED25519) || !isClassicalAlgorithm(dns.ED25519) || isClassicalAlgorithm(mldsa44.Algorithm) || isClassicalAlgorithm(19) {
		t.Fatal("algorithm families are wrong")
	}
	if got := dnspkg.AlgorithmName(19); got != "MTLMLDSA44" {
		t.Fatalf("AlgorithmName(19) = %q", got)
	}

	f := newChainFixture(t)
	z := newTestZoneWithAlgorithm(t, "mtl.test.", mldsa44.Algorithm)
	f.m.serveInfra("mtl.test.")
	ds := z.ds(t)
	ds.Algorithm = 19
	f.m.respond("mtl.test.", dns.TypeDS, dns.RcodeSuccess, []dns.RR{ds, f.parent.signZSK(t, ds)}, nil, nil)
	z.serveDNSKEY(t, f.m)
	res := f.validate(t, "www.mtl.test.")
	zone := lastZone(t, res)
	if res.Result != StatusInsecure || zone.Status != StatusInsecure {
		t.Fatalf("result = %s, zone = %s (%v)", res.Result, zone.Status, zone.Errors)
	}
	if !hasWarning(zone, "algorithm 19") || !hasWarning(zone, "treated as unsigned") {
		t.Fatalf("warnings do not explain the unsupported algorithm: %v", zone.Warnings)
	}
	if zone.PostQuantum != nil {
		t.Fatalf("post-quantum status for an unimplemented algorithm: %+v", zone.PostQuantum)
	}
}

// dualZone is one zone signed with two algorithm families: an ECDSA P-256 key
// set and an ML-DSA-44 key set.
type dualZone struct {
	name      string
	classical *testZone
	pq        *testZone
}

func newDualZone(t *testing.T, name string) *dualZone {
	t.Helper()
	return &dualZone{
		name:      dns.Fqdn(name),
		classical: newTestZone(t, name),
		pq:        newTestZoneWithAlgorithm(t, name, mldsa44.Algorithm),
	}
}

func (d *dualZone) dnskeyRRset() []dns.RR {
	return append(d.classical.dnskeyRRset(), d.pq.dnskeyRRset()...)
}

// sigState is what the fixture serves for one family's signature over an RRset.
type sigState int

const (
	sigValid sigState = iota
	sigBroken
	sigMissing
)

// dualServe says how each family signs the DNSKEY RRset and the answer.
type dualServe struct {
	dnskeyClassical, dnskeyPQ sigState
	answerClassical, answerPQ sigState
}

func withState(t *testing.T, sig *dns.RRSIG, state sigState) []dns.RR {
	t.Helper()
	switch state {
	case sigBroken:
		return []dns.RR{broken(t, sig)}
	case sigMissing:
		return nil
	}
	return []dns.RR{sig}
}

// addDualChild delegates a child of test. whose DS RRset names both
// algorithms, and serves its DNSKEY RRset and an A answer at www signed as
// serve says. It returns the zone and the name of the answer.
func (f *chainFixture) addDualChild(t *testing.T, name string, serve dualServe) (*dualZone, string) {
	t.Helper()
	d := newDualZone(t, name)
	f.m.serveInfra(name)

	ds := []dns.RR{d.classical.ds(t), d.pq.ds(t)}
	f.m.respond(d.name, dns.TypeDS, dns.RcodeSuccess, append(append([]dns.RR{}, ds...), f.parent.signZSK(t, ds...)), nil, nil)

	keys := d.dnskeyRRset()
	answer := append([]dns.RR{}, keys...)
	answer = append(answer, withState(t, d.classical.signKSK(t, keys...), serve.dnskeyClassical)...)
	answer = append(answer, withState(t, d.pq.signKSK(t, keys...), serve.dnskeyPQ)...)
	f.m.answer(d.name, dns.TypeDNSKEY, answer...)

	www := "www." + d.name
	a := pqLeafA(www)
	leaf := []dns.RR{a}
	leaf = append(leaf, withState(t, d.classical.signZSK(t, a), serve.answerClassical)...)
	leaf = append(leaf, withState(t, d.pq.signZSK(t, a), serve.answerPQ)...)
	f.m.answer(www, dns.TypeA, leaf...)
	return d, www
}

// A zone moving to ML-DSA-44 is signed with both families. RFC 6840 §5.11
// accepts it through either, so the verdict is secure in every case below;
// what differs is which validators would agree, and the analysis has to say.
func TestPostQuantum_DualSignedZonePaths(t *testing.T) {
	const (
		strictZone   = "treat this zone as bogus"
		strictAnswer = "treat this answer as bogus"
		downgrade    = "downgrade protection"
		noPQ         = "do not implement MLDSA44"
	)
	type want struct {
		zonePQ, zoneClassical     bool
		answerPQ, answerClassical bool
		warnings                  []string // fragments that must appear together in one warning
		noWarnings                []string // fragments that must not appear at all
	}
	cases := map[string]struct {
		serve dualServe
		want  want
	}{
		"both families valid": {
			dualServe{},
			want{true, true, true, true, nil, []string{strictZone, strictAnswer, "names only"}},
		},
		"post-quantum DNSKEY signature broken": {
			dualServe{dnskeyPQ: sigBroken},
			want{false, true, false, true, []string{downgrade, strictZone, "validates only through ECDSAP256SHA256"}, []string{strictAnswer, noPQ}},
		},
		"post-quantum DNSKEY signature missing": {
			dualServe{dnskeyPQ: sigMissing},
			want{false, true, false, true, []string{downgrade, strictZone}, []string{strictAnswer, noPQ}},
		},
		"classical DNSKEY signature broken": {
			dualServe{dnskeyClassical: sigBroken},
			want{true, false, true, false, []string{noPQ, strictZone, "authenticates through MLDSA44 but not through ECDSAP256SHA256"}, []string{strictAnswer, downgrade}},
		},
		"classical DNSKEY signature missing": {
			dualServe{dnskeyClassical: sigMissing},
			want{true, false, true, false, []string{noPQ, strictZone}, []string{strictAnswer, downgrade}},
		},
		"post-quantum answer signature missing": {
			dualServe{answerPQ: sigMissing},
			want{true, true, false, true, []string{downgrade, strictAnswer, "has no valid MLDSA44 signature"}, []string{strictZone, noPQ}},
		},
		"post-quantum answer signature broken": {
			dualServe{answerPQ: sigBroken},
			want{true, true, false, true, []string{downgrade, strictAnswer, "ML-DSA-44 signature does not verify"}, []string{strictZone, noPQ}},
		},
		"classical answer signature broken": {
			dualServe{answerClassical: sigBroken},
			want{true, true, true, false, []string{noPQ, strictAnswer, "has no valid ECDSAP256SHA256 signature"}, []string{strictZone, downgrade}},
		},
		"classical answer signature missing": {
			dualServe{answerClassical: sigMissing},
			want{true, true, true, false, []string{noPQ, strictAnswer}, []string{strictZone, downgrade}},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newChainFixture(t)
			_, www := f.addDualChild(t, "dual.test.", tc.serve)
			res := f.validate(t, www)
			if res.Result != StatusSecure {
				t.Fatalf("result = %s (errors %v); one valid path is enough for the verdict", res.Result, res.Errors)
			}
			zone := lastZone(t, res)
			if zone.Status != StatusSecure || zone.RecordValidation == nil || !zone.RecordValidation.RRSIGVerified {
				t.Fatalf("zone %s, record %+v", zone.Status, zone.RecordValidation)
			}
			zs, as := zone.PostQuantum, zone.RecordValidation.PostQuantum
			if zs == nil || zs.Classical == nil || as == nil || as.Classical == nil {
				t.Fatalf("missing status: zone %+v answer %+v", zs, as)
			}
			if zs.PostQuantum.Valid != tc.want.zonePQ || zs.Classical.Valid != tc.want.zoneClassical {
				t.Errorf("zone paths: post-quantum %+v classical %+v", zs.PostQuantum, *zs.Classical)
			}
			if as.PostQuantum.Valid != tc.want.answerPQ || as.Classical.Valid != tc.want.answerClassical {
				t.Errorf("answer paths: post-quantum %+v classical %+v", as.PostQuantum, *as.Classical)
			}
			for _, p := range []AlgorithmPath{zs.PostQuantum, *zs.Classical, as.PostQuantum, *as.Classical} {
				if p.Valid != (p.Error == "") {
					t.Errorf("path %+v: Valid and Error disagree", p)
				}
				if len(p.Algorithms) != 1 {
					t.Errorf("path %+v: want exactly one algorithm name", p)
				}
			}
			if zs.PostQuantum.Algorithms[0] != "MLDSA44" || zs.Classical.Algorithms[0] != "ECDSAP256SHA256" {
				t.Errorf("zone path algorithms %v / %v", zs.PostQuantum.Algorithms, zs.Classical.Algorithms)
			}

			if len(tc.want.warnings) > 0 {
				found := false
				for _, w := range zone.Warnings {
					all := true
					for _, frag := range tc.want.warnings {
						all = all && strings.Contains(w, frag)
					}
					found = found || all
				}
				if !found {
					t.Errorf("no warning contains all of %q:\n  %s", tc.want.warnings, strings.Join(zone.Warnings, "\n  "))
				}
			}
			for _, frag := range tc.want.noWarnings {
				if hasWarning(zone, frag) {
					t.Errorf("unexpected warning containing %q:\n  %s", frag, strings.Join(zone.Warnings, "\n  "))
				}
			}
		})
	}
}

// With both families broken on the DNSKEY RRset there is no valid path at
// all: the zone is bogus and there is nothing to analyse.
func TestPostQuantum_DualSignedZoneWithNoValidPathIsBogus(t *testing.T) {
	f := newChainFixture(t)
	_, www := f.addDualChild(t, "dual.test.", dualServe{dnskeyClassical: sigBroken, dnskeyPQ: sigBroken})
	res := f.validate(t, www)
	zone := lastZone(t, res)
	if res.Result != StatusBogus || zone.Status != StatusBogus || zone.PostQuantum != nil {
		t.Fatalf("result %s zone %s status %+v", res.Result, zone.Status, zone.PostQuantum)
	}
}

// A denial is an answer too: when the NSEC proving a name absent carries a
// valid signature of only one family, the other family's validators cannot
// accept the denial.
func TestPostQuantum_DualSignedDenial(t *testing.T) {
	run := func(t *testing.T, pqOnProof sigState) (*ValidationResult, *ZoneResult) {
		t.Helper()
		f := newChainFixture(t)
		d, _ := f.addDualChild(t, "dual.test.", dualServe{})
		nsec := nsecRR("dual.test.", "zzz.dual.test.", dns.TypeSOA, dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC, dns.TypeDNSKEY)
		authority := []dns.RR{nsec, d.classical.signZSK(t, nsec)}
		authority = append(authority, withState(t, d.pq.signZSK(t, nsec), pqOnProof)...)
		f.m.respond("nx.dual.test.", dns.TypeA, dns.RcodeNameError, nil, authority, nil)
		res := f.validate(t, "nx.dual.test.")
		return res, lastZone(t, res)
	}

	t.Run("proof signed by both families", func(t *testing.T) {
		res, zone := run(t, sigValid)
		rv := zone.RecordValidation
		if res.Result != StatusSecure || rv == nil || rv.DenialProof == nil || !rv.DenialProof.Verified {
			t.Fatalf("result %s, record %+v", res.Result, rv)
		}
		if rv.PostQuantum == nil || !rv.PostQuantum.PostQuantum.Valid || rv.PostQuantum.Classical == nil || !rv.PostQuantum.Classical.Valid {
			t.Fatalf("answer paths = %+v", rv.PostQuantum)
		}
		if hasWarning(zone, "treat this answer as bogus") {
			t.Fatalf("unexpected warning: %v", zone.Warnings)
		}
	})
	t.Run("proof without a post-quantum signature", func(t *testing.T) {
		res, zone := run(t, sigMissing)
		rv := zone.RecordValidation
		if res.Result != StatusSecure || rv == nil || rv.DenialProof == nil || !rv.DenialProof.Verified {
			t.Fatalf("result %s, record %+v", res.Result, rv)
		}
		if rv.PostQuantum == nil || rv.PostQuantum.PostQuantum.Valid || rv.PostQuantum.Classical == nil || !rv.PostQuantum.Classical.Valid {
			t.Fatalf("answer paths = %+v", rv.PostQuantum)
		}
		if !hasWarning(zone, "has no valid MLDSA44 signature") || !hasWarning(zone, "treat this answer as bogus") {
			t.Fatalf("no warning about the denial's post-quantum path: %v", zone.Warnings)
		}
	})
}

// The analysis has its own work allowance. Running out of it leaves the
// verdict alone and reports no half-finished finding.
func TestPostQuantum_AnalysisBudgetNeverChangesTheVerdict(t *testing.T) {
	f := newChainFixture(t)
	f.v.pqAnalysisLimit = 1
	_, www := f.addDualChild(t, "dual.test.", dualServe{dnskeyPQ: sigBroken})
	res := f.validate(t, www)
	zone := lastZone(t, res)
	if res.Result != StatusSecure || zone.Status != StatusSecure {
		t.Fatalf("result %s zone %s: the analysis must not change the verdict", res.Result, zone.Status)
	}
	if zone.PostQuantum != nil || zone.RecordValidation == nil || zone.RecordValidation.PostQuantum != nil {
		t.Fatalf("an incomplete analysis reported a status: zone %+v answer %+v", zone.PostQuantum, zone.RecordValidation)
	}
	if !hasWarning(zone, "post-quantum path analysis was not completed") {
		t.Fatalf("no notice that the analysis was cut short: %v", zone.Warnings)
	}
	if hasWarning(zone, "treat this zone as bogus") {
		t.Fatalf("a finding was reported from an incomplete analysis: %v", zone.Warnings)
	}
	if f.v.budget.Spent() == 0 || f.v.budget.exhausted.Load() {
		t.Fatalf("the verdict's own budget was affected: spent %d exhausted %v", f.v.budget.Spent(), f.v.budget.exhausted.Load())
	}
}

// The verdict's budget is charged the same whether or not the analysis runs:
// the analysis draws only on its own allowance.
func TestPostQuantum_AnalysisDoesNotSpendTheVerdictBudget(t *testing.T) {
	spent := func(limit int64) int64 {
		f := newChainFixture(t)
		f.v.pqAnalysisLimit = limit
		_, www := f.addDualChild(t, "dual.test.", dualServe{})
		if res := f.validate(t, www); res.Result != StatusSecure {
			t.Fatalf("result %s", res.Result)
		}
		return f.v.budget.Spent()
	}
	without, with := spent(1), spent(0)
	if without != with {
		t.Fatalf("verdict budget spent %d without the analysis and %d with it", without, with)
	}
}

// A classically signed zone has no post-quantum status and no new warnings.
func TestPostQuantum_ClassicalZoneIsUntouched(t *testing.T) {
	f := newChainFixture(t)
	z := f.addChild(t, "child.test.")
	a := pqLeafA("www.child.test.")
	f.m.answer("www.child.test.", dns.TypeA, a, z.signZSK(t, a))
	res := f.validate(t, "www.child.test.")
	zone := lastZone(t, res)
	if res.Result != StatusSecure || zone.PostQuantum != nil || zone.RecordValidation.PostQuantum != nil {
		t.Fatalf("result %s, zone %+v, answer %+v", res.Result, zone.PostQuantum, zone.RecordValidation.PostQuantum)
	}
	if len(zone.Warnings) != 0 {
		t.Fatalf("warnings on a healthy classical zone: %v", zone.Warnings)
	}
	raw, err := json.Marshal(zone)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "post_quantum") {
		t.Fatal("a classical zone's JSON mentions post_quantum")
	}
}

// The JSON shape API clients and the web UI read.
func TestPostQuantum_JSONShape(t *testing.T) {
	f := newChainFixture(t)
	_, www := f.addDualChild(t, "dual.test.", dualServe{answerPQ: sigMissing})
	zone := lastZone(t, f.validate(t, www))
	raw, err := json.Marshal(zone)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		PostQuantum struct {
			PostQuantum struct {
				Algorithms []string `json:"algorithms"`
				Valid      bool     `json:"valid"`
			} `json:"post_quantum"`
			Classical *struct {
				Algorithms []string `json:"algorithms"`
				Valid      bool     `json:"valid"`
			} `json:"classical"`
		} `json:"post_quantum"`
		RecordValidation struct {
			PostQuantum struct {
				PostQuantum struct {
					Valid bool   `json:"valid"`
					Error string `json:"error"`
				} `json:"post_quantum"`
				Classical *struct {
					Valid bool `json:"valid"`
				} `json:"classical"`
			} `json:"post_quantum"`
		} `json:"record_validation"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if !got.PostQuantum.PostQuantum.Valid || got.PostQuantum.Classical == nil || !got.PostQuantum.Classical.Valid ||
		len(got.PostQuantum.PostQuantum.Algorithms) != 1 || got.PostQuantum.PostQuantum.Algorithms[0] != "MLDSA44" {
		t.Fatalf("zone post_quantum JSON: %s", raw)
	}
	rv := got.RecordValidation.PostQuantum
	if rv.PostQuantum.Valid || rv.PostQuantum.Error == "" || rv.Classical == nil || !rv.Classical.Valid {
		t.Fatalf("record_validation.post_quantum JSON: %s", raw)
	}
}

// familyView hands a family exactly the signatures a validator of that kind
// would consider, and leaves the original response alone.
func TestFamilyView(t *testing.T) {
	d := newDualZone(t, "dual.test.")
	a := pqLeafA("www.dual.test.")
	msg := new(dns.Msg)
	msg.SetQuestion("www.dual.test.", dns.TypeA)
	msg.Answer = []dns.RR{a, d.classical.signZSK(t, a), d.pq.signZSK(t, a)}
	raw, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	original := dnsQueryResultRaw(raw)
	original.RRSIG = []dnspkg.RRSIGRecord{{Algorithm: dns.ECDSAP256SHA256}, {Algorithm: mldsa44.Algorithm}}

	count := func(view *dnspkg.QueryResult) map[uint8]int {
		var m dns.Msg
		if err := m.Unpack(view.RawResponse); err != nil {
			t.Fatal(err)
		}
		algs := map[uint8]int{}
		for _, rr := range m.Answer {
			if sig, ok := rr.(*dns.RRSIG); ok {
				algs[sig.Algorithm]++
			}
		}
		if len(m.Answer)-len(algs) != 1 {
			t.Fatalf("the view lost or gained data records: %v", m.Answer)
		}
		return algs
	}

	pq, err := familyView(&original, IsPostQuantumAlgorithm)
	if err != nil {
		t.Fatal(err)
	}
	if algs := count(pq); len(algs) != 1 || algs[mldsa44.Algorithm] != 1 {
		t.Fatalf("post-quantum view holds signatures of algorithms %v", algs)
	}
	if len(pq.RRSIG) != 1 || pq.RRSIG[0].Algorithm != mldsa44.Algorithm {
		t.Fatalf("post-quantum view's parsed RRSIGs: %+v", pq.RRSIG)
	}
	classical, err := familyView(&original, isClassicalAlgorithm)
	if err != nil {
		t.Fatal(err)
	}
	if algs := count(classical); len(algs) != 1 || algs[dns.ECDSAP256SHA256] != 1 {
		t.Fatalf("classical view holds signatures of algorithms %v", algs)
	}
	if algs := count(&original); len(algs) != 2 || len(original.RRSIG) != 2 {
		t.Fatalf("familyView changed the original response: %v", algs)
	}
	if _, err := familyView(&dnspkg.QueryResult{}, IsPostQuantumAlgorithm); err == nil {
		t.Fatal("a response without wire data produced a view")
	}
	if _, err := familyView(nil, IsPostQuantumAlgorithm); err == nil {
		t.Fatal("a nil response produced a view")
	}
}

// A DS record left at the parent for an algorithm the zone no longer has keys
// for is the commonest way to end up with one working path: the zone is
// secure for this validator, and broken for the resolvers that follow the
// stale record.
func TestPostQuantum_StaleDSOfTheOtherFamily(t *testing.T) {
	// serve delegates stale.test. with DS records for both key sets but
	// serves only the key set and signatures of `live`.
	serve := func(t *testing.T, f *chainFixture, live, gone *testZone) {
		t.Helper()
		f.m.serveInfra("stale.test.")
		ds := []dns.RR{live.ds(t), gone.ds(t)}
		f.m.respond("stale.test.", dns.TypeDS, dns.RcodeSuccess, append(append([]dns.RR{}, ds...), f.parent.signZSK(t, ds...)), nil, nil)
		live.serveDNSKEY(t, f.m)
		a := pqLeafA("www.stale.test.")
		f.m.answer("www.stale.test.", dns.TypeA, a, live.signZSK(t, a))
	}

	t.Run("classical DS left behind after moving to ML-DSA-44", func(t *testing.T) {
		f := newChainFixture(t)
		serve(t, f, newTestZoneWithAlgorithm(t, "stale.test.", mldsa44.Algorithm), newTestZone(t, "stale.test."))
		res := f.validate(t, "www.stale.test.")
		zone := lastZone(t, res)
		if res.Result != StatusSecure || zone.PostQuantum == nil || zone.PostQuantum.Classical == nil {
			t.Fatalf("result %s, status %+v", res.Result, zone.PostQuantum)
		}
		if !zone.PostQuantum.PostQuantum.Valid || zone.PostQuantum.Classical.Valid {
			t.Fatalf("paths: %+v / %+v", zone.PostQuantum.PostQuantum, *zone.PostQuantum.Classical)
		}
		if !strings.Contains(zone.PostQuantum.Classical.Error, "no DNSKEY matches any ECDSAP256SHA256 DS record") {
			t.Fatalf("classical path error = %q", zone.PostQuantum.Classical.Error)
		}
		if !hasWarning(zone, "do not implement MLDSA44") || !hasWarning(zone, "treat this zone as bogus") {
			t.Fatalf("warnings: %v", zone.Warnings)
		}
	})

	t.Run("ML-DSA-44 DS left behind after moving back", func(t *testing.T) {
		f := newChainFixture(t)
		serve(t, f, newTestZone(t, "stale.test."), newTestZoneWithAlgorithm(t, "stale.test.", mldsa44.Algorithm))
		res := f.validate(t, "www.stale.test.")
		zone := lastZone(t, res)
		if res.Result != StatusSecure || zone.PostQuantum == nil || zone.PostQuantum.Classical == nil {
			t.Fatalf("result %s, status %+v", res.Result, zone.PostQuantum)
		}
		if zone.PostQuantum.PostQuantum.Valid || !zone.PostQuantum.Classical.Valid {
			t.Fatalf("paths: %+v / %+v", zone.PostQuantum.PostQuantum, *zone.PostQuantum.Classical)
		}
		if !strings.Contains(zone.PostQuantum.PostQuantum.Error, "no DNSKEY matches any MLDSA44 DS record") {
			t.Fatalf("post-quantum path error = %q", zone.PostQuantum.PostQuantum.Error)
		}
		if !hasWarning(zone, "downgrade protection") || !hasWarning(zone, "treat this zone as bogus") {
			t.Fatalf("warnings: %v", zone.Warnings)
		}
	})
}
