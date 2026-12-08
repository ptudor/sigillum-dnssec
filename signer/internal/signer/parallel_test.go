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
	// Registrar automation published the DS earlier. The parent not showing
	// it (yet, or any more) does not excuse the registrar from dropping it.
	z.state.Mutate(func() { zs.ParallelDS.PushedAt = time.Now().Add(-time.Hour) })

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
	if !zs.ParallelDS.IsZero() {
		t.Fatalf("parallel DS state must end with the pair, got %+v", zs.ParallelDS)
	}
}

// A parallel DS that was withheld or never published is not at the registrar
// to remove. Replacing the registrar's set anyway would clear and restore the
// primary DS for nothing, so the removal goes straight to its TTL wait.
func TestPermanentParallelSigning_DisableLeavesRegistrarAloneWhenDSWasNeverPublished(t *testing.T) {
	z, rm := parallelZone(t)
	zs := z.state.GetZone(z.domain)
	publisher := &parallelRemovalPublisher{}
	rm.SetDSPublisher(publisher)
	rm.SetParentDSProbe(parallelRemovalProbe{tag: zs.ParallelKSK.ID})
	if err := rm.BeginParallelDisable(z.domain); err != nil {
		t.Fatal(err)
	}
	if err := rm.CheckParallelRollover(z.domain); err != nil {
		t.Fatal(err)
	}
	if len(publisher.ops) != 0 {
		t.Fatalf("registrar operations = %v, want none for a DS that was never published", publisher.ops)
	}
	if zs.Rollover.State != statepkg.ParallelRolloverStateDSGoneWait || !zs.HasParallelSigning() {
		t.Fatalf("state=%s parallel=%v, want the TTL wait with both pairs signing", zs.Rollover.State, zs.HasParallelSigning())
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
		if err := rm.CheckParallelDS(z.domain); err != nil {
			t.Fatal(err)
		}
		want := zs.ParallelDS.SafeAfter
		if want.IsZero() {
			t.Fatal("fixture: the parallel pair's propagation was not recorded")
		}
		if err := rm.StartAlgorithmRollover(z.domain, "MLDSA44"); err != nil {
			t.Fatal(err)
		}
		if !zs.Rollover.PhaseHorizon.Equal(want) || zs.Rollover.PhaseFirstSigned.IsZero() {
			t.Fatalf("phase horizon = %s (first signed %s), want the parallel pair's recorded horizon %s",
				zs.Rollover.PhaseHorizon, zs.Rollover.PhaseFirstSigned, want)
		}
	})
	t.Run("horizon recorded at adoption when no cycle ran since", func(t *testing.T) {
		z, rm := parallelZone(t)
		zs := z.state.GetZone(z.domain)
		if !zs.ParallelDS.SafeAfter.IsZero() {
			t.Fatal("fixture: no check ran, the horizon must still be unset")
		}
		if err := rm.StartAlgorithmRollover(z.domain, "MLDSA44"); err != nil {
			t.Fatal(err)
		}
		floor := zs.PublishedAt.Add(time.Duration(zs.PublishedMaxRRSIGTTL) * time.Second)
		if zs.Rollover.PhaseHorizon.Before(floor) {
			t.Fatalf("phase horizon = %s, want no earlier than the served generation plus its largest TTL (%s)", zs.Rollover.PhaseHorizon, floor)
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
		// As under publication = "hook" with the hook still to succeed: the
		// only generation confirmed served predates the parallel keys.
		z.state.Mutate(func() {
			zs.PublishedGenerationSignedAt = zs.ParallelKSK.Created.Add(-time.Minute)
			zs.PendingPublication = true
		})
		if err := rm.StartAlgorithmRollover(z.domain, "MLDSA44"); err != nil {
			t.Fatal(err)
		}
		if !zs.Rollover.PhaseHorizon.IsZero() {
			t.Fatalf("phase horizon = %s, want it unset while publication is pending", zs.Rollover.PhaseHorizon)
		}
	})
}

// The DS of a parallel pair is wanted at the parent only from a recorded
// instant: the confirmed publication of a generation that carries the pair,
// plus the largest TTL it replaced. The instant is stamped once and later
// re-signs do not move it.
func TestParallelDS_WantedOnlyAfterTheRecordedHorizon(t *testing.T) {
	z := newSemZone(t, "nsec", baseZone+"www IN A 192.0.2.10\n")
	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatal(err)
	}
	rm := NewRolloverManager(z.cfg, z.state)
	if err := rm.EnableParallelSigning(z.domain, "MLDSA44"); err != nil {
		t.Fatal(err)
	}
	zs := z.state.GetZone(z.domain)
	now := time.Now()

	// The served zone predates the pair: nothing can be said yet.
	if err := rm.CheckParallelDS(z.domain); err != nil {
		t.Fatal(err)
	}
	if !zs.ParallelDS.SafeAfter.IsZero() || zs.ParallelDSDesired(now.Add(365*24*time.Hour)) {
		t.Fatalf("before the dual-signed zone is served: %+v, wanted=%v", zs.ParallelDS, zs.ParallelDSDesired(now.Add(365*24*time.Hour)))
	}

	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatal(err)
	}
	if err := rm.CheckParallelDS(z.domain); err != nil {
		t.Fatal(err)
	}
	stamped := zs.ParallelDS.SafeAfter
	floor := zs.PublishedAt.Add(time.Duration(zs.PublishedMaxRRSIGTTL) * time.Second)
	if stamped.IsZero() || stamped.Before(floor) || stamped.Before(zs.DNSKEYCacheHorizon) || stamped.Before(zs.RRSIGCacheHorizon) {
		t.Fatalf("horizon %s, want no earlier than publication plus the largest TTL (%s) and the cache horizons (%s, %s)",
			stamped, floor, zs.DNSKEYCacheHorizon, zs.RRSIGCacheHorizon)
	}
	if zs.ParallelDSDesired(stamped.Add(-time.Second)) || !zs.ParallelDSDesired(stamped) {
		t.Fatal("the DS must be wanted from the horizon on and not a second before")
	}

	// A later generation does not move it; a restart keeps it.
	z.setZone(t, baseZone+"www IN A 192.0.2.11\n")
	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatal(err)
	}
	if err := rm.CheckParallelDS(z.domain); err != nil {
		t.Fatal(err)
	}
	if !zs.ParallelDS.SafeAfter.Equal(stamped) {
		t.Fatalf("horizon moved from %s to %s on a re-sign", stamped, zs.ParallelDS.SafeAfter)
	}
	reloaded, err := statepkg.LoadState(z.cfg.StatePath())
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.GetZone(z.domain).ParallelDS.SafeAfter; !got.Equal(stamped) {
		t.Fatalf("reloaded horizon %s, want %s", got, stamped)
	}

	// Withheld, or while the pair is being removed, it is not wanted.
	z.state.Mutate(func() { zs.ParallelDS.Withheld = true })
	if zs.ParallelDSDesired(stamped.Add(time.Hour)) {
		t.Fatal("a withheld DS must not be wanted")
	}
	z.state.Mutate(func() { zs.ParallelDS.Withheld = false })
	if err := rm.BeginParallelDisable(z.domain); err != nil {
		t.Fatal(err)
	}
	if zs.ParallelDSDesired(stamped.Add(time.Hour)) {
		t.Fatal("the DS of a pair being removed must not be wanted")
	}
}

// parallelDSPublisher stands in for registrar automation offering the
// parallel DS: it records what it was asked and plays one outcome.
type parallelDSPublisher struct {
	state   *statepkg.State
	domain  string
	outcome string // "accept", "refuse" or "unreachable"
	ops     []string
}

func (p *parallelDSPublisher) PublishDS(_ string, op string) (bool, error) {
	p.ops = append(p.ops, op)
	zs := p.state.GetZone(p.domain)
	switch p.outcome {
	case "accept":
		p.state.Mutate(func() { zs.ParallelDS.PushedAt = time.Now().UTC() })
		return true, nil
	case "refuse":
		p.state.Mutate(func() {
			zs.ParallelDS.Withheld = true
			zs.ParallelDS.WithheldReason = "registrar refused algorithm 18"
		})
		return false, nil
	}
	return false, fmt.Errorf("registrar unreachable")
}

// Registrar automation offers the parallel DS once it is wanted. An accepted
// DS is not offered again, a refused one is not offered again either, and an
// unreachable registrar is asked on every cycle. None of the three is an
// error of the check: nothing waits on this DS.
func TestParallelDS_AutomationOffersItOnceWanted(t *testing.T) {
	for _, tc := range []struct {
		outcome string
		wantOps int // after three cycles
	}{{"accept", 1}, {"refuse", 1}, {"unreachable", 3}} {
		t.Run(tc.outcome, func(t *testing.T) {
			z, rm := parallelZone(t)
			zs := z.state.GetZone(z.domain)
			publisher := &parallelDSPublisher{state: z.state, domain: z.domain, outcome: tc.outcome}
			rm.SetDSPublisher(publisher)

			// Stamped, but the horizon has not passed: not offered.
			if err := rm.CheckParallelDS(z.domain); err != nil {
				t.Fatal(err)
			}
			if len(publisher.ops) != 0 {
				t.Fatalf("offered before the horizon %s: %v", zs.ParallelDS.SafeAfter, publisher.ops)
			}

			z.state.Mutate(func() { zs.ParallelDS.SafeAfter = time.Now().Add(-time.Second) })
			for range 3 {
				if err := rm.CheckParallelDS(z.domain); err != nil {
					t.Fatalf("a parallel DS outcome must never be an error of the check: %v", err)
				}
			}
			if len(publisher.ops) != tc.wantOps {
				t.Fatalf("registrar asked %d time(s) (%v), want %d", len(publisher.ops), publisher.ops, tc.wantOps)
			}
			for _, op := range publisher.ops {
				if op != OpParallelDSAdd {
					t.Fatalf("unexpected registrar operation %q", op)
				}
			}
			// Whatever the registrar said, the zone signs with both pairs.
			if err := z.signer.SignZone(z.domain); err != nil {
				t.Fatal(err)
			}
			assertAlgorithms(t, parseSigned(t, z.outputPath(), z.domain), map[uint8]int{dns.ED25519: 2, 18: 2})
		})
	}
}

// A zone cannot be rolled to an algorithm whose DS is not to be published:
// the rollover ends with that DS as the zone's only one.
func TestPermanentParallelSigning_AdoptionRefusedWhileDSIsWithheld(t *testing.T) {
	z, rm := parallelZone(t)
	zs := z.state.GetZone(z.domain)
	classicalKSK := zs.KSK.ID
	z.state.Mutate(func() {
		zs.ParallelDS.Withheld = true
		zs.ParallelDS.WithheldReason = "dynadot refused the MLDSA44 DS"
	})
	err := rm.StartAlgorithmRollover(z.domain, "MLDSA44")
	if err == nil || !strings.Contains(err.Error(), "withheld") || !strings.Contains(err.Error(), "parallel ds") {
		t.Fatalf("error = %v, want a refusal naming the withheld DS and the command that lifts it", err)
	}
	if zs.Rollover != nil || zs.KSK.ID != classicalKSK || !zs.HasParallelSigning() {
		t.Fatalf("a refused rollover changed state: KSK %+v parallel %v rollover %+v", zs.KSK, zs.HasParallelSigning(), zs.Rollover)
	}
}

// Cancelling an ordinary algorithm rollover restores the single algorithm
// the zone had. Nothing a resolver sees changes at the moment of cancelling:
// the old pair is the zone's pair again and the generated pair is retired
// like a permanent parallel pair, its keys leaving only after its DS is known
// to be gone for one parent DS TTL.
func TestAlgorithmRolloverCancel_RetiresTheGeneratedPair(t *testing.T) {
	for _, phase := range []string{statepkg.AlgoRolloverStateDSAddWait, statepkg.AlgoRolloverStateDSPropagation} {
		t.Run(phase, func(t *testing.T) {
			z := newSemZone(t, "nsec", baseZone+"www IN A 192.0.2.10\n")
			if err := z.signer.SignZone(z.domain); err != nil {
				t.Fatal(err)
			}
			zs := z.state.GetZone(z.domain)
			kg := NewKeyGenerator(z.cfg)
			oldKSK, oldZSK := zs.KSK.ID, zs.ZSK.ID
			oldKSKCreated := zs.KSK.Created
			rm := NewRolloverManager(z.cfg, z.state)
			if err := rm.StartAlgorithmRollover(z.domain, "MLDSA44"); err != nil {
				t.Fatal(err)
			}
			if err := z.signer.SignZone(z.domain); err != nil {
				t.Fatal(err)
			}
			newKSK, newZSK := zs.KSK.ID, zs.ZSK.ID
			pushed := time.Time{}
			if phase == statepkg.AlgoRolloverStateDSPropagation {
				// The new DS reached the parent, added by registrar automation.
				pushed = time.Now().Add(-time.Hour).UTC()
				z.state.Mutate(func() { zs.Rollover.DSAddPushedAt = pushed })
				if err := rm.CompleteAlgorithmRollover(z.domain, time.Now(), 60); err != nil {
					t.Fatal(err)
				}
			}
			horizon := zs.Rollover.PhaseHorizon
			before, err := os.ReadFile(z.outputPath())
			if err != nil {
				t.Fatal(err)
			}

			restoredParallel, err := rm.CancelAlgorithmRollover(z.domain)
			if err != nil {
				t.Fatalf("cancel: %v", err)
			}
			if restoredParallel {
				t.Fatal("an ordinary rollover has no parallel signing to restore")
			}
			if zs.KSK.ID != oldKSK || zs.ZSK.ID != oldZSK || zs.KSK.Algorithm != "ED25519" || zs.ZSK.Algorithm != "ED25519" {
				t.Fatalf("zone pair after cancel = KSK %+v ZSK %+v, want the old pair %d/%d", zs.KSK, zs.ZSK, oldKSK, oldZSK)
			}
			if d := zs.KSK.Created.Sub(oldKSKCreated); d < -time.Second || d > time.Second {
				t.Fatalf("restored KSK created %s, want its original %s", zs.KSK.Created, oldKSKCreated)
			}
			if zs.KSK.Expires.IsZero() || zs.ZSK.Expires.IsZero() {
				t.Fatalf("restored keys have no lifetime: %+v %+v", zs.KSK, zs.ZSK)
			}
			if !zs.HasParallelSigning() || zs.ParallelKSK.ID != newKSK || zs.ParallelZSK.ID != newZSK {
				t.Fatalf("generated pair after cancel = %+v/%+v, want it kept signing as the parallel pair %d/%d", zs.ParallelKSK, zs.ParallelZSK, newKSK, newZSK)
			}
			r := zs.Rollover
			if r == nil || r.Type != "parallel" || r.State != statepkg.ParallelRolloverStateDSRemoval || r.OldKeyID != newKSK || r.OldZSKID != newZSK || r.OldAlgorithm != "MLDSA44" {
				t.Fatalf("removal record after cancel = %+v", r)
			}
			wantTTLFloor := uint32(0)
			if phase == statepkg.AlgoRolloverStateDSPropagation {
				wantTTLFloor = 60
			}
			if r.ParentDSTTL != wantTTLFloor {
				t.Fatalf("parent TTL floor after cancel = %d, want %d carried from the algorithm rollover", r.ParentDSTTL, wantTTLFloor)
			}
			if !zs.ParallelDS.SafeAfter.Equal(horizon) || !zs.ParallelDS.PushedAt.Equal(pushed) || zs.ParallelDS.Withheld {
				t.Fatalf("parallel DS state after cancel = %+v, want horizon %s and registrar marker %s carried over", zs.ParallelDS, horizon, pushed)
			}
			if liveTag(t, kg, z.domain, "ksk") != oldKSK || liveTag(t, kg, z.domain, "zsk") != oldZSK {
				t.Fatal("the live key slots must hold the old pair again")
			}
			if _, err := statepkg.LoadState(z.cfg.StatePath()); err != nil {
				t.Fatalf("persisted state after cancel does not load: %v", err)
			}
			after, err := os.ReadFile(z.outputPath())
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(after, before) {
				t.Fatal("cancelling rewrote the signed zone; it must change nothing a resolver sees")
			}

			// Both pairs keep signing while the DS is checked and its TTL runs.
			if err := z.signer.SignZone(z.domain); err != nil {
				t.Fatalf("signing after cancel: %v", err)
			}
			records := parseSigned(t, z.outputPath(), z.domain)
			assertAlgorithms(t, records, map[uint8]int{dns.ED25519: 2, 18: 2})
			independentVerify(t, records, nil)

			publisher := &parallelRemovalPublisher{}
			rm.SetDSPublisher(publisher)
			rm.SetParentDSProbe(parallelRemovalProbe{tag: newKSK})
			if err := rm.CheckParallelRollover(z.domain); err != nil {
				t.Fatal(err)
			}
			wantOps := 0
			if !pushed.IsZero() {
				wantOps = 1 // automation put the DS there; automation takes it away
			}
			if len(publisher.ops) != wantOps {
				t.Fatalf("registrar operations = %v, want %d", publisher.ops, wantOps)
			}
			if zs.Rollover.State != statepkg.ParallelRolloverStateDSGoneWait || !zs.HasParallelSigning() {
				t.Fatalf("state=%s parallel=%v, want the TTL wait with both pairs signing", zs.Rollover.State, zs.HasParallelSigning())
			}
			if phase == statepkg.AlgoRolloverStateDSPropagation {
				// The new DS was previously observed with TTL 60. The removal
				// probe now reports TTL 1, but two seconds must not retire keys
				// that resolvers may still cache for the earlier 60-second TTL.
				z.state.Mutate(func() { zs.Rollover.DSObservedAt = time.Now().Add(-2 * time.Second) })
				if err := rm.CheckParallelRollover(z.domain); err != nil {
					t.Fatal(err)
				}
				if zs.Rollover.State != statepkg.ParallelRolloverStateDSGoneWait || !zs.HasParallelSigning() {
					t.Fatal("the earlier, longer parent TTL was not enforced")
				}
			}
			z.state.Mutate(func() {
				zs.Rollover.DSObservedAt = time.Now().Add(-effectiveParentDSTTL(zs.Rollover.ParentDSTTL) - time.Second)
			})
			if err := rm.CheckParallelRollover(z.domain); err != nil {
				t.Fatal(err)
			}
			if err := z.signer.SignZone(z.domain); err != nil {
				t.Fatal(err)
			}
			if err := rm.CheckParallelRollover(z.domain); err != nil {
				t.Fatal(err)
			}
			if zs.Rollover != nil || zs.HasParallelSigning() || !zs.ParallelDS.IsZero() {
				t.Fatalf("end state: rollover %+v parallel %v DS %+v, want the plain ED25519 zone", zs.Rollover, zs.HasParallelSigning(), zs.ParallelDS)
			}
			records = parseSigned(t, z.outputPath(), z.domain)
			assertAlgorithms(t, records, map[uint8]int{dns.ED25519: 2})
			independentVerify(t, records, nil)
		})
	}
}

// Cancelling a rollover that had adopted the zone's parallel pair returns the
// zone to permanent dual signing, with the pair's DS state as it was.
func TestAlgorithmRolloverCancel_RestoresAdoptedParallelPair(t *testing.T) {
	z, rm := parallelZone(t)
	zs := z.state.GetZone(z.domain)
	kg := NewKeyGenerator(z.cfg)
	if err := rm.CheckParallelDS(z.domain); err != nil {
		t.Fatal(err)
	}
	pushed := time.Now().Add(-time.Hour).UTC()
	z.state.Mutate(func() { zs.ParallelDS.PushedAt = pushed })
	classicalKSK, classicalZSK := zs.KSK.ID, zs.ZSK.ID
	pqKSK, pqZSK := zs.ParallelKSK.ID, zs.ParallelZSK.ID
	parallelDS := zs.ParallelDS
	tagsBefore := len(kg.existingKeyTags(z.domain))

	if err := rm.StartAlgorithmRollover(z.domain, "MLDSA44"); err != nil {
		t.Fatal(err)
	}
	if !zs.Rollover.AdoptedParallel || !zs.Rollover.DSAddPushedAt.Equal(pushed) {
		t.Fatalf("adoption record = %+v, want it marked and carrying the registrar marker", zs.Rollover)
	}
	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatal(err)
	}

	restoredParallel, err := rm.CancelAlgorithmRollover(z.domain)
	if err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if !restoredParallel {
		t.Fatal("cancelling an adoption must report that parallel signing is restored")
	}
	if zs.Rollover != nil {
		t.Fatalf("rollover after cancel = %+v, want none: the zone is in its steady state", zs.Rollover)
	}
	if zs.KSK.ID != classicalKSK || zs.ZSK.ID != classicalZSK || zs.KSK.Algorithm != "ED25519" ||
		!zs.HasParallelSigning() || zs.ParallelKSK.ID != pqKSK || zs.ParallelZSK.ID != pqZSK {
		t.Fatalf("pairs after cancel = %+v/%+v parallel %+v/%+v", zs.KSK, zs.ZSK, zs.ParallelKSK, zs.ParallelZSK)
	}
	if !zs.ParallelDS.SafeAfter.Equal(parallelDS.SafeAfter) || !zs.ParallelDS.PushedAt.Equal(pushed) || zs.ParallelDS.Withheld {
		t.Fatalf("parallel DS state after cancel = %+v, want %+v", zs.ParallelDS, parallelDS)
	}
	if liveTag(t, kg, z.domain, "ksk") != classicalKSK || liveTag(t, kg, z.domain, "zsk") != classicalZSK {
		t.Fatal("the live key slots must hold the classical pair again")
	}
	if got := len(kg.existingKeyTags(z.domain)); got != tagsBefore {
		t.Fatalf("key generations on disk went from %d to %d", tagsBefore, got)
	}
	if _, err := statepkg.LoadState(z.cfg.StatePath()); err != nil {
		t.Fatalf("persisted state after cancel does not load: %v", err)
	}
	if err := z.signer.SignZone(z.domain); err != nil {
		t.Fatal(err)
	}
	records := parseSigned(t, z.outputPath(), z.domain)
	assertAlgorithms(t, records, map[uint8]int{dns.ED25519: 2, 18: 2})
	independentVerify(t, records, nil)

	// And the zone can be rolled to ML-DSA-44 again later.
	if err := rm.StartAlgorithmRollover(z.domain, "MLDSA44"); err != nil {
		t.Fatalf("adopting again after a cancel: %v", err)
	}
}

// What cannot be cancelled says why and what to do instead, and changes
// nothing.
func TestAlgorithmRolloverCancel_Refusals(t *testing.T) {
	t.Run("no rollover", func(t *testing.T) {
		z := newSemZone(t, "nsec", baseZone)
		if _, err := NewRolloverManager(z.cfg, z.state).CancelAlgorithmRollover(z.domain); err == nil {
			t.Fatal("cancelled a rollover that does not exist")
		}
	})
	t.Run("ksk rollover", func(t *testing.T) {
		z := newSemZone(t, "nsec", baseZone)
		rm := NewRolloverManager(z.cfg, z.state)
		if err := rm.StartKSKRollover(z.domain); err != nil {
			t.Fatal(err)
		}
		if _, err := rm.CancelAlgorithmRollover(z.domain); err == nil || !strings.Contains(err.Error(), "algorithm rollover") {
			t.Fatalf("error = %v, want a refusal for a KSK rollover", err)
		}
		if r := z.state.GetZone(z.domain).Rollover; r == nil || r.Type != "ksk" {
			t.Fatalf("the KSK rollover was disturbed: %+v", r)
		}
	})
	for _, phase := range []string{statepkg.AlgoRolloverStateOldDSRemoval, statepkg.AlgoRolloverStateRetiring} {
		t.Run(phase, func(t *testing.T) {
			z := newSemZone(t, "nsec", baseZone)
			rm := NewRolloverManager(z.cfg, z.state)
			if err := rm.StartAlgorithmRollover(z.domain, "ECDSAP256SHA256"); err != nil {
				t.Fatal(err)
			}
			zs := z.state.GetZone(z.domain)
			newKSK := zs.KSK.ID
			z.state.Mutate(func() { zs.Rollover.State = phase })
			_, err := rm.CancelAlgorithmRollover(z.domain)
			if err == nil || !strings.Contains(err.Error(), "rollover algorithm "+z.domain+" ED25519") {
				t.Fatalf("error = %v, want a refusal naming the command that reverses the finished rollover", err)
			}
			if zs.Rollover == nil || zs.Rollover.State != phase || zs.KSK.ID != newKSK || zs.HasParallelSigning() {
				t.Fatalf("a refused cancel changed state: KSK %+v rollover %+v", zs.KSK, zs.Rollover)
			}
		})
	}
	t.Run("third algorithm beside a parallel pair", func(t *testing.T) {
		z, rm := parallelZone(t)
		if err := rm.StartAlgorithmRollover(z.domain, "ECDSAP256SHA256"); err != nil {
			t.Fatal(err)
		}
		zs := z.state.GetZone(z.domain)
		newKSK, pqKSK := zs.KSK.ID, zs.ParallelKSK.ID
		if _, err := rm.CancelAlgorithmRollover(z.domain); err == nil || !strings.Contains(err.Error(), "parallel pair") {
			t.Fatalf("error = %v, want a refusal: the parallel place is taken", err)
		}
		if zs.KSK.ID != newKSK || zs.ParallelKSK.ID != pqKSK || zs.Rollover == nil || zs.Rollover.Type != "algorithm" {
			t.Fatalf("a refused cancel changed state: KSK %+v parallel %+v rollover %+v", zs.KSK, zs.ParallelKSK, zs.Rollover)
		}
	})
}

// Cancelling is one transaction: nothing changes when it cannot be saved, and
// a crash between the saved record and the switch of the live key slots is
// repaired by the next signing run.
func TestAlgorithmRolloverCancel_IsOneTransaction(t *testing.T) {
	start := func(t *testing.T) (*semZone, *RolloverManager, uint16, uint16) {
		t.Helper()
		z := newSemZone(t, "nsec", baseZone+"www IN A 192.0.2.10\n")
		rm := NewRolloverManager(z.cfg, z.state)
		zs := z.state.GetZone(z.domain)
		oldKSK, oldZSK := zs.KSK.ID, zs.ZSK.ID
		if err := rm.StartAlgorithmRollover(z.domain, "MLDSA44"); err != nil {
			t.Fatal(err)
		}
		if err := z.signer.SignZone(z.domain); err != nil {
			t.Fatal(err)
		}
		return z, rm, oldKSK, oldZSK
	}
	t.Run("save fails", func(t *testing.T) {
		z, rm, _, _ := start(t)
		zs := z.state.GetZone(z.domain)
		kg := NewKeyGenerator(z.cfg)
		newKSK, newZSK := zs.KSK.ID, zs.ZSK.ID
		z.state.SetPath(filepath.Join(t.TempDir(), "missing", "state.json"))
		if _, err := rm.CancelAlgorithmRollover(z.domain); err == nil {
			t.Fatal("must fail when the cancellation cannot be saved")
		}
		if zs.Rollover == nil || zs.Rollover.Type != "algorithm" || zs.KSK.ID != newKSK || zs.ZSK.ID != newZSK || zs.HasParallelSigning() || !zs.ParallelDS.IsZero() {
			t.Fatalf("in-memory state must be unchanged, got KSK %+v parallel %v rollover %+v", zs.KSK, zs.HasParallelSigning(), zs.Rollover)
		}
		if liveTag(t, kg, z.domain, "ksk") != newKSK || liveTag(t, kg, z.domain, "zsk") != newZSK {
			t.Fatal("live keys must still be the rollover's new pair")
		}
	})
	for _, step := range []string{"activate:ksk", "activate-mid:ksk", "activate:zsk"} {
		t.Run(step+" fails after record saved", func(t *testing.T) {
			z, rm, oldKSK, oldZSK := start(t)
			rm.failpoint = failAt(step)
			if _, err := rm.CancelAlgorithmRollover(z.domain); err == nil {
				t.Fatal("must report the injected activation fault")
			}
			st, err := statepkg.LoadState(z.cfg.StatePath())
			if err != nil {
				t.Fatal(err)
			}
			got := st.GetZone(z.domain)
			if got.KSK.ID != oldKSK || got.ZSK.ID != oldZSK || !got.HasParallelSigning() || got.Rollover == nil || got.Rollover.Type != "parallel" {
				t.Fatalf("the cancellation must be on disk, got KSK %+v parallel %v rollover %+v", got.KSK, got.HasParallelSigning(), got.Rollover)
			}
			if err := NewSigner(z.cfg, st).SignZone(z.domain); err != nil {
				t.Fatalf("signing after restart must switch the live slots back: %v", err)
			}
			kg := NewKeyGenerator(z.cfg)
			if liveTag(t, kg, z.domain, "ksk") != oldKSK || liveTag(t, kg, z.domain, "zsk") != oldZSK {
				t.Fatal("the live key slots must hold the old pair after the repair")
			}
			records := parseSigned(t, z.outputPath(), z.domain)
			assertAlgorithms(t, records, map[uint8]int{dns.ED25519: 2, 18: 2})
			independentVerify(t, records, nil)
		})
	}
}
