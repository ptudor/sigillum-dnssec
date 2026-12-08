package signer

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	statepkg "github.com/ptudor/sigillum-dnssec/signer/internal/state"
)

// Permanent parallel signing is a steady state, not an algorithm rollover:
// every authoritative RRset carries both algorithms, the state survives a
// restart, and losing either parallel private key fails closed.
func TestPermanentParallelSigning_MLDSA44(t *testing.T) {
	z := newSemZone(t, "nsec", baseZone+"www IN A 192.0.2.10\n")
	manager := NewRolloverManager(z.cfg, z.state)
	if err := manager.EnableParallelSigning(z.domain, "MLDSA44"); err != nil {
		t.Fatalf("EnableParallelSigning: %v", err)
	}
	zs := z.state.GetZone(z.domain)
	if !zs.HasParallelSigning() || zs.Rollover != nil {
		t.Fatalf("parallel steady state = KSK %v ZSK %v rollover %v", zs.ParallelKSK, zs.ParallelZSK, zs.Rollover)
	}
	if zs.KSK.Algorithm != "ED25519" || zs.ParallelKSK.Algorithm != "MLDSA44" {
		t.Fatalf("primary/parallel algorithms = %s/%s", zs.KSK.Algorithm, zs.ParallelKSK.Algorithm)
	}
	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatalf("dual SignZone: %v", err)
	}

	records := parseSigned(t, z.outputPath(), z.domain)
	dnskeyAlgorithms := map[uint8]int{}
	type rrsetKey struct {
		name        string
		typeCovered uint16
	}
	signatures := map[rrsetKey]map[uint8]bool{}
	for _, rr := range records {
		switch v := rr.(type) {
		case *dns.DNSKEY:
			dnskeyAlgorithms[v.Algorithm]++
		case *dns.RRSIG:
			key := rrsetKey{name: canonicalName(v.Hdr.Name), typeCovered: v.TypeCovered}
			if signatures[key] == nil {
				signatures[key] = map[uint8]bool{}
			}
			signatures[key][v.Algorithm] = true
		}
	}
	if dnskeyAlgorithms[dns.ED25519] != 2 || dnskeyAlgorithms[18] != 2 {
		t.Fatalf("DNSKEY algorithms = %v, want two ED25519 and two MLDSA44 keys", dnskeyAlgorithms)
	}
	for key, algorithms := range signatures {
		if !algorithms[dns.ED25519] || !algorithms[18] {
			t.Fatalf("RRset %s/%s signatures = %v, want ED25519 and MLDSA44", key.name, dns.TypeToString[key.typeCovered], algorithms)
		}
	}
	independentVerify(t, records, nil)

	// The state document is backward-compatible JSON with an optional complete
	// pair, and a fresh process sees the same permanent configuration.
	reloaded, err := statepkg.LoadState(z.cfg.StatePath())
	if err != nil {
		t.Fatalf("reload state: %v", err)
	}
	if got := reloaded.GetZone(z.domain); got == nil || !got.HasParallelSigning() || got.ParallelKSK.ID != zs.ParallelKSK.ID || got.ParallelZSK.ID != zs.ParallelZSK.ID {
		t.Fatalf("reloaded parallel state = %+v", got)
	}

	before, err := os.ReadFile(z.outputPath())
	if err != nil {
		t.Fatal(err)
	}
	privatePath := filepath.Join(z.cfg.KeysDir(), z.domain+".zsk."+keyTagString(zs.ParallelZSK.ID)+".private")
	if err := os.Rename(privatePath, privatePath+".missing"); err != nil {
		t.Fatal(err)
	}
	z.setZone(t, baseZone+"www IN A 192.0.2.11\n")
	if err := z.signer.SignZone(z.domain); err == nil {
		t.Fatal("signing succeeded without the permanent parallel ZSK private key")
	}
	after, err := os.ReadFile(z.outputPath())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, before) {
		t.Fatal("failed dual-signing pass replaced the last complete signed zone")
	}
}

func TestPermanentParallelSigning_ParallelZSKRollsIndependently(t *testing.T) {
	z := newSemZone(t, "nsec", baseZone+"www IN A 192.0.2.10\n")
	rm := NewRolloverManager(z.cfg, z.state)
	if err := rm.EnableParallelSigning(z.domain, "MLDSA44"); err != nil {
		t.Fatal(err)
	}
	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatal(err)
	}
	zs := z.state.GetZone(z.domain)
	oldTag := zs.ParallelZSK.ID
	if err := rm.startZSKRolloverFor(z.domain, zs, statepkg.KeySetParallel); err != nil {
		t.Fatal(err)
	}
	newTag := zs.Rollover.NewKeyID
	if zs.ParallelZSK.ID != oldTag {
		t.Fatal("parallel pre-publish switched the state-named signer early")
	}
	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatalf("pre-publish sign: %v", err)
	}
	assertParallelZSKPhase(t, parseSigned(t, z.outputPath(), z.domain), oldTag, newTag, oldTag)

	// Make the pre-publish cache gate elapsed. The state machine still checks
	// that the generation was confirmed served before switching.
	z.state.Mutate(func() {
		zs.Rollover.Started = time.Now().Add(-2 * time.Hour)
		zs.Rollover.PhaseFirstSigned = time.Now().Add(-time.Hour)
		zs.Rollover.PhaseHorizon = time.Now().Add(-time.Second)
	})
	if err := rm.CheckZSKRollover(z.domain); err != nil {
		t.Fatal(err)
	}
	if zs.Rollover.State != statepkg.ZSKRolloverStateSigning || zs.ParallelZSK.ID != newTag {
		t.Fatalf("switch state=%s parallel ZSK=%d, want signing/%d", zs.Rollover.State, zs.ParallelZSK.ID, newTag)
	}
	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatalf("new-key sign: %v", err)
	}
	assertParallelZSKPhase(t, parseSigned(t, z.outputPath(), z.domain), oldTag, newTag, newTag)

	// Retire the old public key only after the new signatures have been served
	// and the remembered DNSKEY/RRSIG horizons have elapsed.
	z.state.Mutate(func() {
		zs.Rollover.PhaseStarted = time.Now().Add(-2 * time.Hour)
		zs.Rollover.PhaseFirstSigned = time.Now().Add(-time.Hour)
		zs.Rollover.PhaseHorizon = time.Now().Add(-time.Second)
	})
	if err := rm.CheckZSKRollover(z.domain); err != nil {
		t.Fatal(err)
	}
	if zs.Rollover != nil || !zs.ForceResign {
		t.Fatalf("completed parallel rollover = %+v, force_resign=%v", zs.Rollover, zs.ForceResign)
	}
	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatalf("retired sign: %v", err)
	}
	records := parseSigned(t, z.outputPath(), z.domain)
	for _, rr := range records {
		if key, ok := rr.(*dns.DNSKEY); ok && key.KeyTag() == oldTag {
			t.Fatalf("retired parallel ZSK %d remains published", oldTag)
		}
	}
}

func TestPermanentParallelSigning_ParallelKSKRollsIndependently(t *testing.T) {
	z := newSemZone(t, "nsec", baseZone+"www IN A 192.0.2.10\n")
	rm := NewRolloverManager(z.cfg, z.state)
	if err := rm.EnableParallelSigning(z.domain, "MLDSA44"); err != nil {
		t.Fatal(err)
	}
	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatal(err)
	}
	zs := z.state.GetZone(z.domain)
	primaryTag, oldParallelTag := zs.KSK.ID, zs.ParallelKSK.ID
	if err := rm.StartKSKRolloverFor(z.domain, statepkg.KeySetParallel); err != nil {
		t.Fatal(err)
	}
	newParallelTag := zs.ParallelKSK.ID
	if newParallelTag == oldParallelTag || zs.KSK.ID != primaryTag {
		t.Fatalf("parallel KSK transition changed unexpected keys: primary=%d/%d parallel=%d/%d", primaryTag, zs.KSK.ID, oldParallelTag, newParallelTag)
	}
	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatal(err)
	}

	published := map[uint16]bool{}
	dnskeySigners := map[uint16]bool{}
	for _, rr := range parseSigned(t, z.outputPath(), z.domain) {
		switch record := rr.(type) {
		case *dns.DNSKEY:
			published[record.KeyTag()] = true
		case *dns.RRSIG:
			if record.TypeCovered == dns.TypeDNSKEY {
				dnskeySigners[record.KeyTag] = true
			}
		}
	}
	for _, tag := range []uint16{primaryTag, oldParallelTag, newParallelTag} {
		if !published[tag] {
			t.Errorf("KSK %d is not published during parallel KSK rollover", tag)
		}
		if !dnskeySigners[tag] {
			t.Errorf("KSK %d did not sign the DNSKEY RRset during parallel KSK rollover", tag)
		}
	}
}

func assertParallelZSKPhase(t *testing.T, records []dns.RR, oldTag, newTag, signingTag uint16) {
	t.Helper()
	published := map[uint16]bool{}
	var seenSigner bool
	for _, rr := range records {
		switch v := rr.(type) {
		case *dns.DNSKEY:
			published[v.KeyTag()] = true
		case *dns.RRSIG:
			if v.Algorithm == 18 && v.TypeCovered != dns.TypeDNSKEY {
				if v.KeyTag != signingTag {
					t.Fatalf("MLDSA44 data RRSIG uses tag %d, want %d", v.KeyTag, signingTag)
				}
				seenSigner = true
			}
		}
	}
	if !published[oldTag] || !published[newTag] || !seenSigner {
		t.Fatalf("published tags=%v signer=%v, want old %d and new %d with signer %d", published, seenSigner, oldTag, newTag, signingTag)
	}
}

type parallelRemovalProbe struct {
	tag uint16
}

func (p parallelRemovalProbe) ProbeParentDS(string, []*dns.DNSKEY) (ParentDSObservation, error) {
	return ParentDSObservation{
		AbsentOnAll:  map[uint16]bool{p.tag: true},
		PresentOnAll: map[uint16]bool{},
		TTL:          1,
	}, nil
}

type parallelRemovalPublisher struct {
	ops []string
}

func (p *parallelRemovalPublisher) PublishDS(_ string, op string) (bool, error) {
	p.ops = append(p.ops, op)
	return true, nil
}

type parallelRemovalProbeSequence struct {
	tag   uint16
	calls int
}

func (p *parallelRemovalProbeSequence) ProbeParentDS(string, []*dns.DNSKEY) (ParentDSObservation, error) {
	p.calls++
	if p.calls == 1 {
		return ParentDSObservation{
			AbsentOnAll:  map[uint16]bool{p.tag: false},
			PresentOnAll: map[uint16]bool{p.tag: true},
			TTL:          7200,
			DSRecords:    []*dns.DS{{KeyTag: p.tag, Algorithm: 18, DigestType: dns.SHA256, Digest: "00"}},
		}, nil
	}
	return ParentDSObservation{
		AbsentOnAll:  map[uint16]bool{p.tag: true},
		PresentOnAll: map[uint16]bool{},
	}, nil
}

type parallelRemovalFailingProbe struct{}

func (parallelRemovalFailingProbe) ProbeParentDS(string, []*dns.DNSKEY) (ParentDSObservation, error) {
	return ParentDSObservation{}, fmt.Errorf("authoritative parent unreachable")
}

func TestPermanentParallelSigning_DisableDefersRegistrarRemovalUntilTTLObserved(t *testing.T) {
	z := newSemZone(t, "nsec", baseZone+"www IN A 192.0.2.10\n")
	rm := NewRolloverManager(z.cfg, z.state)
	if err := rm.EnableParallelSigning(z.domain, "MLDSA44"); err != nil {
		t.Fatal(err)
	}
	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatal(err)
	}
	publisher := &parallelRemovalPublisher{}
	rm.SetDSPublisher(publisher)
	if err := rm.BeginParallelDisable(z.domain); err != nil {
		t.Fatal(err)
	}
	if err := rm.CheckParallelRollover(z.domain); err != nil {
		t.Fatal(err)
	}
	if len(publisher.ops) != 0 {
		t.Fatalf("registrar operations without a parent probe = %v, want none", publisher.ops)
	}
	if !strings.Contains(z.state.GetZone(z.domain).Rollover.Action, "Do not remove") {
		t.Fatalf("no-probe action = %q, want explicit hold instruction", z.state.GetZone(z.domain).Rollover.Action)
	}

	rm.SetParentDSProbe(parallelRemovalFailingProbe{})
	if err := rm.CheckParallelRollover(z.domain); err != nil {
		t.Fatal(err)
	}
	zs := z.state.GetZone(z.domain)
	if len(publisher.ops) != 0 {
		t.Fatalf("registrar operations = %v, want none before the parent DS TTL is observed", publisher.ops)
	}
	if zs.Rollover.State != statepkg.ParallelRolloverStateDSRemoval || !zs.Rollover.DSRemovalPushedAt.IsZero() {
		t.Fatalf("failed-probe state = %+v, want DS removal wait without a registrar push", zs.Rollover)
	}
	if !strings.Contains(zs.Rollover.Action, "Do not remove") {
		t.Fatalf("failed-probe action = %q, want explicit hold instruction", zs.Rollover.Action)
	}

	// A later successful observation captures the TTL, restores the normal
	// instruction and only then permits the registrar update.
	rm.SetParentDSProbe(&parallelRemovalProbeSequence{tag: zs.ParallelKSK.ID})
	if err := rm.CheckParallelRollover(z.domain); err != nil {
		t.Fatal(err)
	}
	if len(publisher.ops) != 1 || publisher.ops[0] != OpParallelDSRemoval {
		t.Fatalf("registrar operations after probe recovery = %v, want one safe removal", publisher.ops)
	}
	if strings.Contains(zs.Rollover.Action, "Do not remove") || zs.Rollover.ParentDSTTL != 7200 {
		t.Fatalf("recovered state = %+v, want captured TTL and active removal instruction", zs.Rollover)
	}
}

func TestPermanentParallelSigning_DisableRemembersPreRemovalParentTTL(t *testing.T) {
	z := newSemZone(t, "nsec", baseZone+"www IN A 192.0.2.10\n")
	rm := NewRolloverManager(z.cfg, z.state)
	if err := rm.EnableParallelSigning(z.domain, "MLDSA44"); err != nil {
		t.Fatal(err)
	}
	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatal(err)
	}
	zs := z.state.GetZone(z.domain)
	probe := &parallelRemovalProbeSequence{tag: zs.ParallelKSK.ID}
	rm.SetParentDSProbe(probe)
	rm.SetDSPublisher(&parallelRemovalPublisher{})
	if err := rm.BeginParallelDisable(z.domain); err != nil {
		t.Fatal(err)
	}
	if err := rm.CheckParallelRollover(z.domain); err != nil {
		t.Fatal(err)
	}
	if zs.Rollover.State != statepkg.ParallelRolloverStateDSRemoval || zs.Rollover.ParentDSTTL != 7200 {
		t.Fatalf("pre-removal observation: state=%s ttl=%d, want removal wait with 7200s", zs.Rollover.State, zs.Rollover.ParentDSTTL)
	}
	if err := rm.CheckParallelRollover(z.domain); err != nil {
		t.Fatal(err)
	}
	if zs.Rollover.State != statepkg.ParallelRolloverStateDSGoneWait || zs.Rollover.ParentDSTTL != 7200 {
		t.Fatalf("post-removal observation: state=%s ttl=%d, want gone wait retaining 7200s", zs.Rollover.State, zs.Rollover.ParentDSTTL)
	}
}

func TestPermanentParallelSigning_DisableWaitsForParentTTLAndPublication(t *testing.T) {
	z := newSemZone(t, "nsec", baseZone+"www IN A 192.0.2.10\n")
	rm := NewRolloverManager(z.cfg, z.state)
	if err := rm.EnableParallelSigning(z.domain, "MLDSA44"); err != nil {
		t.Fatal(err)
	}
	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatal(err)
	}
	zs := z.state.GetZone(z.domain)
	parallelTag := zs.ParallelKSK.ID
	publisher := &parallelRemovalPublisher{}
	rm.SetDSPublisher(publisher)
	rm.SetParentDSProbe(parallelRemovalProbe{tag: parallelTag})

	if err := rm.BeginParallelDisable(z.domain); err != nil {
		t.Fatal(err)
	}
	if err := rm.CheckParallelRollover(z.domain); err != nil {
		t.Fatal(err)
	}
	if len(publisher.ops) != 1 || publisher.ops[0] != OpParallelDSRemoval {
		t.Fatalf("publisher operations = %v", publisher.ops)
	}
	if zs.Rollover.State != statepkg.ParallelRolloverStateDSGoneWait || !zs.HasParallelSigning() {
		t.Fatalf("after parent observation state=%s parallel=%v", zs.Rollover.State, zs.HasParallelSigning())
	}

	// The parallel pair remains until a complete parent DS TTL after the
	// all-parent absence observation.
	if err := rm.CheckParallelRollover(z.domain); err != nil {
		t.Fatal(err)
	}
	if !zs.HasParallelSigning() {
		t.Fatal("parallel keys retired before the parent DS TTL elapsed")
	}
	z.state.Mutate(func() { zs.Rollover.DSObservedAt = time.Now().Add(-2 * time.Second) })
	if err := rm.CheckParallelRollover(z.domain); err != nil {
		t.Fatal(err)
	}
	if zs.HasParallelSigning() || zs.Rollover.State != statepkg.ParallelRolloverStateRetiring || !zs.ForceResign {
		t.Fatalf("retirement transition: state=%s parallel=%v force=%v", zs.Rollover.State, zs.HasParallelSigning(), zs.ForceResign)
	}
	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatal(err)
	}
	if err := rm.CheckParallelRollover(z.domain); err != nil {
		t.Fatal(err)
	}
	if zs.Rollover != nil {
		t.Fatalf("parallel removal did not complete after single-signed publication: %+v", zs.Rollover)
	}
	for _, rr := range parseSigned(t, z.outputPath(), z.domain) {
		if sig, ok := rr.(*dns.RRSIG); ok && sig.Algorithm == 18 {
			t.Fatalf("retired MLDSA44 signature remains over %s", dns.TypeToString[sig.TypeCovered])
		}
	}
}

func keyTagString(tag uint16) string {
	return fmt.Sprintf("%d", tag)
}

// parallelZone returns a signed zone whose primary pair is ED25519 and whose
// permanent parallel pair is ML-DSA-44, with that dual-signed generation
// confirmed served.
func parallelZone(t *testing.T) (*semZone, *RolloverManager) {
	t.Helper()
	z := newSemZone(t, "nsec", baseZone+"www IN A 192.0.2.10\n")
	rm := NewRolloverManager(z.cfg, z.state)
	if err := rm.EnableParallelSigning(z.domain, "MLDSA44"); err != nil {
		t.Fatalf("EnableParallelSigning: %v", err)
	}
	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatalf("dual SignZone: %v", err)
	}
	return z, rm
}

// Dropping the classical pair of a permanently dual-signed zone is an
// algorithm rollover to the algorithm the zone already carries. The existing
// parallel pair becomes the zone's pair: no key is generated, so a DS already
// published for it stays valid, and the classical pair is retired by the
// ordinary RFC 6781 sequence while both keep signing.
func TestPermanentParallelSigning_AlgorithmRolloverAdoptsParallelPair(t *testing.T) {
	z, rm := parallelZone(t)
	zs := z.state.GetZone(z.domain)
	kg := NewKeyGenerator(z.cfg)
	classicalKSK, classicalZSK := zs.KSK.ID, zs.ZSK.ID
	pqKSK, pqZSK := zs.ParallelKSK.ID, zs.ParallelZSK.ID
	pqKSKCreated := zs.ParallelKSK.Created
	tagsBefore := len(kg.existingKeyTags(z.domain))

	if err := rm.StartAlgorithmRollover(z.domain, "MLDSA44"); err != nil {
		t.Fatalf("rolling to the zone's parallel algorithm: %v", err)
	}
	if got := len(kg.existingKeyTags(z.domain)); got != tagsBefore {
		t.Fatalf("key generations on disk went from %d to %d: adopting the parallel pair must not mint keys", tagsBefore, got)
	}
	if zs.ParallelKSK != nil || zs.ParallelZSK != nil {
		t.Fatalf("parallel pair still recorded after adoption: KSK %+v ZSK %+v", zs.ParallelKSK, zs.ParallelZSK)
	}
	if zs.KSK.ID != pqKSK || zs.ZSK.ID != pqZSK || zs.KSK.Algorithm != "MLDSA44" || zs.ZSK.Algorithm != "MLDSA44" {
		t.Fatalf("zone pair after adoption = KSK %+v ZSK %+v, want the ML-DSA-44 pair %d/%d", zs.KSK, zs.ZSK, pqKSK, pqZSK)
	}
	if !zs.KSK.Created.Equal(pqKSKCreated) {
		t.Fatalf("adopted KSK lost its lifetime: created %s, want %s", zs.KSK.Created, pqKSKCreated)
	}
	r := zs.Rollover
	if r == nil || r.Type != "algorithm" || r.State != statepkg.AlgoRolloverStateDSAddWait ||
		r.OldKeyID != classicalKSK || r.OldZSKID != classicalZSK || r.NewKeyID != pqKSK || r.NewZSKID != pqZSK ||
		r.OldAlgorithm != "ED25519" || r.NewAlgorithm != "MLDSA44" {
		t.Fatalf("rollover record after adoption = %+v", r)
	}
	if liveTag(t, kg, z.domain, "ksk") != pqKSK || liveTag(t, kg, z.domain, "zsk") != pqZSK {
		t.Fatal("the live key slots must hold the adopted ML-DSA-44 pair")
	}
	// The classical pair is now loaded by tag: both halves must be there.
	for role, tag := range map[string]uint16{"ksk": classicalKSK, "zsk": classicalZSK} {
		if _, _, err := kg.LoadKeyPairByID(z.domain, role, tag); err != nil {
			t.Fatalf("classical %s %d is not loadable by tag after adoption: %v", role, tag, err)
		}
	}
	if _, err := statepkg.LoadState(z.cfg.StatePath()); err != nil {
		t.Fatalf("persisted state after adoption does not load: %v", err)
	}

	// Nothing changes for resolvers yet: the same four keys sign everything.
	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatalf("signing during the rollover: %v", err)
	}
	records := parseSigned(t, z.outputPath(), z.domain)
	assertAlgorithms(t, records, map[uint8]int{dns.ED25519: 2, 18: 2})
	independentVerify(t, records, nil)
	for _, rr := range records {
		if key, ok := rr.(*dns.DNSKEY); ok {
			switch key.KeyTag() {
			case classicalKSK, classicalZSK, pqKSK, pqZSK:
			default:
				t.Fatalf("unexpected DNSKEY %d published during the rollover", key.KeyTag())
			}
		}
	}

	retireAlgorithm(t, rm, z.signer, z.domain)
	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatal(err)
	}
	records = parseSigned(t, z.outputPath(), z.domain)
	assertAlgorithms(t, records, map[uint8]int{18: 2})
	independentVerify(t, records, nil)
	if zs.Rollover != nil || zs.HasParallelSigning() || zs.KSK.ID != pqKSK || zs.ZSK.ID != pqZSK {
		t.Fatalf("final state = KSK %+v ZSK %+v parallel %v rollover %+v", zs.KSK, zs.ZSK, zs.HasParallelSigning(), zs.Rollover)
	}

	// The zone is an ordinary single-algorithm zone again: a classical pair
	// can be added back beside it.
	if err := rm.EnableParallelSigning(z.domain, "ED25519"); err != nil {
		t.Fatalf("re-adding a classical parallel pair: %v", err)
	}
	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatal(err)
	}
	records = parseSigned(t, z.outputPath(), z.domain)
	assertAlgorithms(t, records, map[uint8]int{dns.ED25519: 2, 18: 2})
	independentVerify(t, records, nil)
}

// A third algorithm still replaces only the primary pair and leaves the
// permanent parallel pair where it is.
func TestPermanentParallelSigning_AlgorithmRolloverToThirdAlgorithmKeepsParallelPair(t *testing.T) {
	z, rm := parallelZone(t)
	zs := z.state.GetZone(z.domain)
	pqKSK, pqZSK := zs.ParallelKSK.ID, zs.ParallelZSK.ID
	if err := rm.StartAlgorithmRollover(z.domain, "ECDSAP256SHA256"); err != nil {
		t.Fatal(err)
	}
	if !zs.HasParallelSigning() || zs.ParallelKSK.ID != pqKSK || zs.ParallelZSK.ID != pqZSK {
		t.Fatalf("parallel pair changed: KSK %+v ZSK %+v", zs.ParallelKSK, zs.ParallelZSK)
	}
	if zs.KSK.Algorithm != "ECDSAP256SHA256" || zs.Rollover.NewKeyID == pqKSK {
		t.Fatalf("primary pair after the rollover start = %+v, rollover %+v", zs.KSK, zs.Rollover)
	}
	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatal(err)
	}
	records := parseSigned(t, z.outputPath(), z.domain)
	assertAlgorithms(t, records, map[uint8]int{dns.ED25519: 2, dns.ECDSAP256SHA256: 2, 18: 2})
	independentVerify(t, records, nil)
}

// Adoption is one transaction like every other rollover start: nothing
// changes when the record cannot be saved, and a crash between the saved
// record and the activation of the live slots is repaired by the next sign.
func TestPermanentParallelSigning_AdoptionIsOneTransaction(t *testing.T) {
	t.Run("save fails", func(t *testing.T) {
		z, rm := parallelZone(t)
		zs := z.state.GetZone(z.domain)
		kg := NewKeyGenerator(z.cfg)
		classicalKSK, classicalZSK := zs.KSK.ID, zs.ZSK.ID
		pqKSK, pqZSK := zs.ParallelKSK.ID, zs.ParallelZSK.ID
		z.state.SetPath(filepath.Join(t.TempDir(), "missing", "state.json"))
		if err := rm.StartAlgorithmRollover(z.domain, "MLDSA44"); err == nil {
			t.Fatal("must fail when the rollover record cannot be saved")
		}
		if zs.Rollover != nil || zs.KSK.ID != classicalKSK || zs.ZSK.ID != classicalZSK ||
			!zs.HasParallelSigning() || zs.ParallelKSK.ID != pqKSK || zs.ParallelZSK.ID != pqZSK {
			t.Fatalf("in-memory state must be unchanged, got KSK %+v ZSK %+v parallel %+v/%+v rollover %+v",
				zs.KSK, zs.ZSK, zs.ParallelKSK, zs.ParallelZSK, zs.Rollover)
		}
		if liveTag(t, kg, z.domain, "ksk") != classicalKSK || liveTag(t, kg, z.domain, "zsk") != classicalZSK {
			t.Fatal("live keys must still be the classical pair")
		}
	})
	for _, step := range []string{"activate:ksk", "activate-mid:ksk", "activate:zsk"} {
		t.Run(step+" fails after record saved", func(t *testing.T) {
			z, rm := parallelZone(t)
			zs := z.state.GetZone(z.domain)
			pqKSK, pqZSK := zs.ParallelKSK.ID, zs.ParallelZSK.ID
			rm.failpoint = failAt(step)
			if err := rm.StartAlgorithmRollover(z.domain, "MLDSA44"); err == nil {
				t.Fatal("must report the injected activation fault")
			}
			st, err := statepkg.LoadState(z.cfg.StatePath())
			if err != nil {
				t.Fatal(err)
			}
			got := st.GetZone(z.domain)
			if got.Rollover == nil || got.Rollover.Type != "algorithm" || got.KSK.ID != pqKSK || got.ZSK.ID != pqZSK || got.HasParallelSigning() {
				t.Fatalf("the adoption record must be on disk, got KSK %+v ZSK %+v rollover %+v", got.KSK, got.ZSK, got.Rollover)
			}
			if err := NewSigner(z.cfg, st).SignZone(z.domain); err != nil {
				t.Fatalf("signing after restart must activate the recorded pair: %v", err)
			}
			kg := NewKeyGenerator(z.cfg)
			if liveTag(t, kg, z.domain, "ksk") != pqKSK || liveTag(t, kg, z.domain, "zsk") != pqZSK {
				t.Fatal("the live key slots must hold the adopted pair after the repair")
			}
			records := parseSigned(t, z.outputPath(), z.domain)
			assertAlgorithms(t, records, map[uint8]int{dns.ED25519: 2, 18: 2})
			independentVerify(t, records, nil)
		})
	}
}

// The adopted keys have usually been served for a long time. When the
// dual-signed generation is confirmed served, the rollover starts with the
// propagation horizon the zone already remembers instead of asking the
// operator to hold back a DS that may have been at the parent for months.
// Without that proof it waits for a confirmed publication like any other
// algorithm rollover.
func TestPermanentParallelSigning_AdoptionPropagationHorizon(t *testing.T) {
	t.Run("dual-signed generation confirmed served", func(t *testing.T) {
		z, rm := parallelZone(t)
		zs := z.state.GetZone(z.domain)
		want := zs.DNSKEYCacheHorizon
		if zs.RRSIGCacheHorizon.After(want) {
			want = zs.RRSIGCacheHorizon
		}
		if want.IsZero() || zs.PendingPublication {
			t.Fatalf("fixture: horizon %s pending %v", want, zs.PendingPublication)
		}
		if err := rm.StartAlgorithmRollover(z.domain, "MLDSA44"); err != nil {
			t.Fatal(err)
		}
		if !zs.Rollover.PhaseHorizon.Equal(want) || zs.Rollover.PhaseFirstSigned.IsZero() {
			t.Fatalf("phase horizon = %s (first signed %s), want the remembered cache horizon %s",
				zs.Rollover.PhaseHorizon, zs.Rollover.PhaseFirstSigned, want)
		}
	})
	t.Run("parallel keys not yet in a served generation", func(t *testing.T) {
		z := newSemZone(t, "nsec", baseZone+"www IN A 192.0.2.10\n")
		if err := z.signer.SignZone(z.domain); err != nil {
			t.Fatal(err)
		}
		rm := NewRolloverManager(z.cfg, z.state)
		if err := rm.EnableParallelSigning(z.domain, "MLDSA44"); err != nil {
			t.Fatal(err)
		}
		// No sign since the pair was added: the served zone is single-signed.
		if err := rm.StartAlgorithmRollover(z.domain, "MLDSA44"); err != nil {
			t.Fatal(err)
		}
		zs := z.state.GetZone(z.domain)
		if !zs.Rollover.PhaseHorizon.IsZero() {
			t.Fatalf("phase horizon = %s, want it unset until a dual-signed generation is confirmed served", zs.Rollover.PhaseHorizon)
		}
		if ok, _ := rm.newKeysPropagated(zs, time.Now().Add(48*time.Hour)); ok {
			t.Fatal("the DS set must not be allowed to change before the dual-signed zone is served")
		}
	})
	t.Run("dual-signed generation written but not confirmed", func(t *testing.T) {
		z, rm := parallelZone(t)
		zs := z.state.GetZone(z.domain)
		z.state.Mutate(func() { zs.PendingPublication = true })
		if err := rm.StartAlgorithmRollover(z.domain, "MLDSA44"); err != nil {
			t.Fatal(err)
		}
		if !zs.Rollover.PhaseHorizon.IsZero() {
			t.Fatalf("phase horizon = %s, want it unset while publication is pending", zs.Rollover.PhaseHorizon)
		}
	})
}
