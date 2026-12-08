//go:build !windows

package main

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ptudor/sigillum-dnssec/signer/internal/registrar"
	signerpkg "github.com/ptudor/sigillum-dnssec/signer/internal/signer"
	statepkg "github.com/ptudor/sigillum-dnssec/signer/internal/state"
)

// The DS of a permanent parallel pair is optional, end to end against the
// Dynadot-shaped fake registrar: it is not sent before the pair has
// propagated, a registrar that refuses it withholds it without holding up
// anything else, and the operator can withhold it or ask for it again.

// parallelLab is a registrarLab whose zone has a permanent ML-DSA-44 pair,
// signed and confirmed served, with the primary DS at the registrar.
func newParallelLab(t *testing.T) (*registrarLab, *signerpkg.RolloverManager) {
	t.Helper()
	lab := newRegistrarLab(t)
	MaybeAutoPublishDS(lab.cfg, lab.state, lab.domain, "add")
	rm := newRolloverManager(lab.cfg, lab.state)
	if err := rm.EnableParallelSigning(lab.domain, "MLDSA44"); err != nil {
		t.Fatal(err)
	}
	if err := signerpkg.NewSigner(lab.cfg, lab.state).SignZone(lab.domain); err != nil {
		t.Fatal(err)
	}
	lab.save(t)
	return lab, rm
}

func (lab *registrarLab) save(t *testing.T) {
	t.Helper()
	if err := lab.state.Save(); err != nil {
		t.Fatal(err)
	}
}

// reload replaces the lab's state with what a CLI command left on disk.
func (lab *registrarLab) reload(t *testing.T) *statepkg.ZoneState {
	t.Helper()
	st, err := statepkg.LoadState(lab.cfg.StatePath())
	if err != nil {
		t.Fatal(err)
	}
	lab.state = st
	return st.GetZone(lab.domain)
}

// makeSafe moves the parallel pair's propagation horizon into the past.
func (lab *registrarLab) makeSafe(t *testing.T) {
	t.Helper()
	zs := lab.state.GetZone(lab.domain)
	lab.state.Mutate(func() { zs.ParallelDS.SafeAfter = time.Now().Add(-time.Second) })
	lab.save(t)
}

// agedCaches makes the zone's earlier generations as old as they would be an
// hour or two after the pair was added: no resolver holds them any more.
// Without it a rollover started in the same test would rightly wait out the
// real TTLs of the generations the fixture just signed.
func (lab *registrarLab) agedCaches(t *testing.T) {
	t.Helper()
	zs := lab.state.GetZone(lab.domain)
	lab.state.Mutate(func() {
		zs.ServedDNSKEYTTL, zs.ServedMaxRRSIGTTL = 1, 1
		zs.DNSKEYCacheHorizon, zs.RRSIGCacheHorizon = time.Time{}, time.Time{}
	})
}

func (f *wellBehavedRegistrar) putsFor(algorithm string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.algorithmPuts[algorithm]
}

// inSync reports whether the registrar holds exactly the set the signer
// wants, which is what `registrar verify` checks.
func (lab *registrarLab) inSync(t *testing.T) bool {
	t.Helper()
	want, err := registrar.BuildDSSet(lab.cfg, lab.state, lab.domain)
	if err != nil {
		t.Fatal(err)
	}
	var tags []uint16
	for _, ds := range want {
		tags = append(tags, ds.KeyTag)
	}
	return strings.Join(lab.fake.tags(), ",") == strings.Join(tagStrings(tags...), ",")
}

func TestParallelDS_NotSentBeforeThePairHasPropagated(t *testing.T) {
	lab, rm := newParallelLab(t)
	zs := lab.state.GetZone(lab.domain)
	primary := zs.KSK.ID

	if err := rm.CheckParallelDS(lab.domain); err != nil {
		t.Fatal(err)
	}
	if zs.ParallelDS.SafeAfter.IsZero() || !zs.ParallelDS.SafeAfter.After(time.Now()) {
		t.Fatalf("horizon = %s, want one in the future for a pair served a moment ago", zs.ParallelDS.SafeAfter)
	}
	lab.save(t)
	// Neither the daemon's check, nor an explicit push, nor the additive
	// publish of another event sends it early.
	if err := RunRegistrarPush(nil, []string{lab.domain}); err != nil {
		t.Fatalf("push: %v", err)
	}
	MaybeAutoPublishDS(lab.cfg, lab.state, lab.domain, "rollover_start")
	if n := lab.fake.putsFor("18"); n != 0 {
		t.Fatalf("the algorithm 18 DS was sent %d time(s) before its horizon", n)
	}
	if got := lab.fake.tags(); strings.Join(got, ",") != fmt.Sprintf("%d", primary) {
		t.Fatalf("registrar holds %v, want only the primary DS %d", got, primary)
	}
	if !lab.inSync(t) {
		t.Fatal("a zone waiting for its parallel pair to propagate must verify as in sync")
	}
}

func TestParallelDS_OfferedOnceSafeAndKeptThereafter(t *testing.T) {
	lab, rm := newParallelLab(t)
	zs := lab.state.GetZone(lab.domain)
	primary, parallel := zs.KSK.ID, zs.ParallelKSK.ID
	lab.makeSafe(t)

	for range 3 {
		if err := rm.CheckParallelDS(lab.domain); err != nil {
			t.Fatal(err)
		}
	}
	if n := lab.fake.putsFor("18"); n != 1 {
		t.Fatalf("the algorithm 18 DS was sent %d time(s), want exactly once", n)
	}
	if got := lab.fake.tags(); strings.Join(got, ",") != strings.Join(tagStrings(primary, parallel), ",") {
		t.Fatalf("registrar holds %v, want primary %d and parallel %d", got, primary, parallel)
	}
	if zs.ParallelDS.PushedAt.IsZero() || zs.ParallelDS.Withheld {
		t.Fatalf("parallel DS state = %+v, want it recorded as published", zs.ParallelDS)
	}
	// A later replace keeps it: it is part of the wanted set now.
	if err := rm.StartKSKRollover(lab.domain); err != nil {
		t.Fatal(err)
	}
	MaybeAutoPublishDS(lab.cfg, lab.state, lab.domain, "rollover_start")
	newPrimary := zs.KSK.ID
	if err := rm.CompleteKSKRollover(lab.domain, time.Now(), 60); err != nil {
		t.Fatal(err)
	}
	lab.agedCaches(t)
	lab.propagateNewKeys(t, rm.CheckKSKRollover)
	if err := rm.CheckKSKRollover(lab.domain); err != nil {
		t.Fatal(err)
	}
	if got := lab.fake.tags(); strings.Join(got, ",") != strings.Join(tagStrings(newPrimary, parallel), ",") {
		t.Fatalf("after the primary KSK rollover the registrar holds %v, want new primary %d and parallel %d", got, newPrimary, parallel)
	}
}

// The case that prompted all this: a registrar that does not accept
// algorithm 18. The DS is withheld, in the registrar's own words; the zone
// keeps both signatures; and a KSK rollover of the primary pair, whose
// automation replaces the DS set, completes as if the parallel pair were not
// there.
func TestParallelDS_RefusedByRegistrarIsWithheldAndNothingWaits(t *testing.T) {
	lab, rm := newParallelLab(t)
	lab.fake.mu.Lock()
	lab.fake.refuseAlgorithm = "18"
	lab.fake.mu.Unlock()
	zs := lab.state.GetZone(lab.domain)
	oldPrimary := zs.KSK.ID
	lab.makeSafe(t)

	for range 3 {
		if err := rm.CheckParallelDS(lab.domain); err != nil {
			t.Fatalf("a refused parallel DS must not be an error: %v", err)
		}
	}
	if n := lab.fake.putsFor("18"); n != 1 {
		t.Fatalf("the refused DS was offered %d time(s), want once and no retries", n)
	}
	if !zs.ParallelDS.Withheld || !strings.Contains(zs.ParallelDS.WithheldReason, "dynadot refused the MLDSA44 DS") ||
		!strings.Contains(zs.ParallelDS.WithheldReason, "not supported") {
		t.Fatalf("parallel DS state = %+v, want it withheld with the registrar's own words", zs.ParallelDS)
	}
	if st := zs.Status(); st != "healthy" {
		t.Fatalf("zone status = %q (warnings %v, errors %v), want healthy: a withheld optional DS is not a problem", st, zs.Warnings, zs.Errors)
	}
	if !lab.inSync(t) {
		t.Fatalf("registrar holds %v; a zone whose parallel DS is withheld must verify as in sync", lab.fake.tags())
	}
	if out := buildStatusOutput(lab.state).Zones[lab.domain]; out.ParallelDS == nil || out.ParallelDS.State != "withheld" || out.ParallelDS.Wanted {
		t.Fatalf("status output parallel_ds = %+v, want state withheld", out.ParallelDS)
	}
	// The zone is still signed by both algorithms.
	if err := signerpkg.NewSigner(lab.cfg, lab.state).SignZone(lab.domain); err != nil {
		t.Fatal(err)
	}
	if !zs.HasParallelSigning() {
		t.Fatal("the parallel pair must keep signing")
	}

	// A primary KSK rollover runs to its DS replacement and finishes.
	if err := rm.StartKSKRollover(lab.domain); err != nil {
		t.Fatal(err)
	}
	MaybeAutoPublishDS(lab.cfg, lab.state, lab.domain, "rollover_start")
	newPrimary := zs.KSK.ID
	if err := rm.CompleteKSKRollover(lab.domain, time.Now(), 60); err != nil {
		t.Fatal(err)
	}
	lab.agedCaches(t)
	lab.propagateNewKeys(t, rm.CheckKSKRollover)
	if err := rm.CheckKSKRollover(lab.domain); err != nil {
		t.Fatal(err)
	}
	if got := lab.fake.tags(); strings.Join(got, ",") != fmt.Sprintf("%d", newPrimary) {
		t.Fatalf("after the rollover the registrar holds %v, want only the new primary DS %d (old %d)", got, newPrimary, oldPrimary)
	}
	if zs.Rollover.DSRemovalPushedAt.IsZero() {
		t.Fatal("the DS replacement of the KSK rollover must have succeeded")
	}
	if n := lab.fake.putsFor("18"); n != 1 {
		t.Fatalf("the refused DS was sent again during the rollover (%d submissions)", n)
	}
}

// A registrar fault on that one record is not a refusal: the DS stays wanted
// and is tried again later, and meanwhile it is left out of other updates so
// that they do not fail with it.
func TestParallelDS_RegistrarFaultOnItDoesNotFailOtherUpdates(t *testing.T) {
	lab, rm := newParallelLab(t)
	lab.fake.mu.Lock()
	lab.fake.faultAlgorithm = "18"
	lab.fake.mu.Unlock()
	zs := lab.state.GetZone(lab.domain)
	lab.makeSafe(t)

	if err := rm.CheckParallelDS(lab.domain); err != nil {
		t.Fatal(err)
	}
	if zs.ParallelDS.Withheld || !zs.ParallelDS.PushedAt.IsZero() {
		t.Fatalf("parallel DS state = %+v, want it still wanted and unpublished after a registrar fault", zs.ParallelDS)
	}
	if err := rm.StartKSKRollover(lab.domain); err != nil {
		t.Fatal(err)
	}
	MaybeAutoPublishDS(lab.cfg, lab.state, lab.domain, "rollover_start")
	newPrimary := zs.KSK.ID
	if err := rm.CompleteKSKRollover(lab.domain, time.Now(), 60); err != nil {
		t.Fatal(err)
	}
	lab.agedCaches(t)
	lab.propagateNewKeys(t, rm.CheckKSKRollover)
	if err := rm.CheckKSKRollover(lab.domain); err != nil {
		t.Fatal(err)
	}
	if got := lab.fake.tags(); strings.Join(got, ",") != fmt.Sprintf("%d", newPrimary) {
		t.Fatalf("registrar holds %v, want the KSK rollover's DS replacement to have gone through with %d", got, newPrimary)
	}

	// The registrar recovers: the next cycle publishes the DS.
	lab.fake.mu.Lock()
	lab.fake.faultAlgorithm = ""
	lab.fake.mu.Unlock()
	if err := rm.CheckParallelDS(lab.domain); err != nil {
		t.Fatal(err)
	}
	if zs.ParallelDS.PushedAt.IsZero() {
		t.Fatal("the DS must be published once the registrar accepts it")
	}
	if got := lab.fake.tags(); strings.Join(got, ",") != strings.Join(tagStrings(newPrimary, zs.ParallelKSK.ID), ",") {
		t.Fatalf("registrar holds %v, want new primary and parallel", got)
	}
}

// Losing the local acceptance marker must not turn an already-published
// parallel DS into an "extra" that an explicit exact-set push deletes when a
// retry gets a transient error. The successful read-back reconciles the state.
func TestParallelDS_TransientRetryPreservesExistingDSOnExplicitPush(t *testing.T) {
	lab, rm := newParallelLab(t)
	zs := lab.state.GetZone(lab.domain)
	primary, parallel := zs.KSK.ID, zs.ParallelKSK.ID
	lab.makeSafe(t)
	if err := rm.CheckParallelDS(lab.domain); err != nil {
		t.Fatal(err)
	}
	lab.state.Mutate(func() { zs.ParallelDS.PushedAt = time.Time{} })
	lab.save(t)
	lab.fake.mu.Lock()
	lab.fake.faultAlgorithm = "18"
	lab.fake.mu.Unlock()
	_, deletesBefore := lab.fake.counts()

	if err := RunRegistrarPush(nil, []string{lab.domain}); err != nil {
		t.Fatalf("registrar push: %v", err)
	}
	if got := strings.Join(lab.fake.tags(), ","); got != strings.Join(tagStrings(primary, parallel), ",") {
		t.Fatalf("registrar holds %s, want the existing primary and parallel DS", got)
	}
	if _, deletes := lab.fake.counts(); deletes != deletesBefore {
		t.Fatalf("an in-sync read-back must not trigger a destructive replace: DELETEs %d -> %d", deletesBefore, deletes)
	}
	if disk := lab.reload(t); disk.ParallelDS.PushedAt.IsZero() {
		t.Fatal("the successful read-back must restore the parallel DS acceptance marker")
	}
}

// If an automatic exact-set operation needs to remove some other record while
// a retry of an existing parallel DS is failing, it must fail before DELETE.
// Once the registrar recovers, the update removes only the genuinely extra DS.
func TestParallelDS_TransientRetryCannotDeleteExistingDSDuringAutoReplace(t *testing.T) {
	lab, rm := newParallelLab(t)
	zs := lab.state.GetZone(lab.domain)
	primary, parallel := zs.KSK.ID, zs.ParallelKSK.ID
	lab.makeSafe(t)
	if err := rm.CheckParallelDS(lab.domain); err != nil {
		t.Fatal(err)
	}
	lab.state.Mutate(func() { zs.ParallelDS.PushedAt = time.Time{} })
	lab.fake.mu.Lock()
	lab.fake.faultAlgorithm = "18"
	lab.fake.records["1"] = map[string]string{
		"algorithm": "15", "digest_type": "2", "digest": "aa",
	}
	lab.fake.mu.Unlock()
	_, deletesBefore := lab.fake.counts()

	published, err := autoPublishDS(lab.cfg, lab.state, lab.domain, signerpkg.OpRolloverOldDSRemoval, false)
	if err == nil || published {
		t.Fatalf("auto replace = (%v, %v), want a safe pre-DELETE failure", published, err)
	}
	if got := strings.Join(lab.fake.tags(), ","); got != strings.Join(tagStrings(1, primary, parallel), ",") {
		t.Fatalf("failed replacement changed the registrar set to %s", got)
	}
	if _, deletes := lab.fake.counts(); deletes != deletesBefore {
		t.Fatalf("the failed preflight must not DELETE: DELETEs %d -> %d", deletesBefore, deletes)
	}
	if zs.ParallelDS.PushedAt.IsZero() {
		t.Fatal("the read-back must reconcile the existing parallel DS")
	}

	lab.fake.mu.Lock()
	lab.fake.faultAlgorithm = ""
	lab.fake.mu.Unlock()
	published, err = autoPublishDS(lab.cfg, lab.state, lab.domain, signerpkg.OpRolloverOldDSRemoval, false)
	if err != nil || !published {
		t.Fatalf("auto replace after recovery = (%v, %v), want success", published, err)
	}
	if got := strings.Join(lab.fake.tags(), ","); got != strings.Join(tagStrings(primary, parallel), ",") {
		t.Fatalf("registrar holds %s after recovery, want primary and parallel DS", got)
	}
}

// `parallel ds <zone> withhold` takes the DS off the registrar and keeps it
// off; `publish` asks for it again; with no action the command reports.
func TestParallelDS_OperatorWithholdsAndPublishes(t *testing.T) {
	lab, rm := newParallelLab(t)
	zs := lab.state.GetZone(lab.domain)
	primary, parallel := zs.KSK.ID, zs.ParallelKSK.ID
	lab.makeSafe(t)
	if err := rm.CheckParallelDS(lab.domain); err != nil {
		t.Fatal(err)
	}
	lab.save(t)
	both := strings.Join(tagStrings(primary, parallel), ",")
	if got := strings.Join(lab.fake.tags(), ","); got != both {
		t.Fatalf("fixture: registrar holds %s, want %s", got, both)
	}

	var err error
	out := captureStdout(t, func() { err = runParallelDS(nil, []string{lab.domain}) })
	if err != nil {
		t.Fatalf("parallel ds: %v", err)
	}
	if !strings.Contains(out, "Belongs at the parent") || !strings.Contains(out, fmt.Sprintf("Key Tag: %d", parallel)) {
		t.Errorf("report lacks the state or the DS:\n%s", out)
	}

	out = captureStdout(t, func() { err = runParallelDS(nil, []string{lab.domain, "withhold"}) })
	if err != nil {
		t.Fatalf("parallel ds withhold: %v\n%s", err, out)
	}
	zs = lab.reload(t)
	if !zs.ParallelDS.Withheld || !strings.Contains(zs.ParallelDS.WithheldReason, "operator") || !zs.ParallelDS.PushedAt.IsZero() {
		t.Fatalf("state after withhold = %+v", zs.ParallelDS)
	}
	if got := strings.Join(lab.fake.tags(), ","); got != fmt.Sprintf("%d", primary) {
		t.Fatalf("after withhold the registrar holds %s, want only the primary DS %d", got, primary)
	}
	if !zs.HasParallelSigning() {
		t.Fatal("withholding the DS must not touch the pair")
	}
	// The daemon does not put it back.
	rm = newRolloverManager(lab.cfg, lab.state)
	if err := rm.CheckParallelDS(lab.domain); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(lab.fake.tags(), ","); got != fmt.Sprintf("%d", primary) {
		t.Fatalf("the daemon republished a withheld DS: registrar holds %s", got)
	}
	out = captureStdout(t, func() { err = runParallelDS(nil, []string{lab.domain}) })
	if err != nil || !strings.Contains(out, "Withheld, not to be published") {
		t.Errorf("report after withhold (err %v):\n%s", err, out)
	}

	out = captureStdout(t, func() { err = runParallelDS(nil, []string{lab.domain, "publish"}) })
	if err != nil {
		t.Fatalf("parallel ds publish: %v\n%s", err, out)
	}
	zs = lab.reload(t)
	if zs.ParallelDS.Withheld || zs.ParallelDS.WithheldReason != "" || zs.ParallelDS.PushedAt.IsZero() {
		t.Fatalf("state after publish = %+v", zs.ParallelDS)
	}
	if got := strings.Join(lab.fake.tags(), ","); got != both {
		t.Fatalf("after publish the registrar holds %s, want %s", got, both)
	}
	if !strings.Contains(out, "accepted it") {
		t.Errorf("publish output does not report the registrar's answer:\n%s", out)
	}

	if err := runParallelDS(nil, []string{lab.domain, "sideways"}); err == nil {
		t.Error("an unknown action was accepted")
	}
}

// Asked again while the registrar still refuses, `publish` ends where it
// started and says so.
func TestParallelDS_PublishAgainstARefusingRegistrar(t *testing.T) {
	lab, _ := newParallelLab(t)
	lab.fake.mu.Lock()
	lab.fake.refuseAlgorithm = "18"
	lab.fake.mu.Unlock()
	zs := lab.state.GetZone(lab.domain)
	lab.state.Mutate(func() {
		zs.ParallelDS.Withheld = true
		zs.ParallelDS.WithheldReason = "dynadot refused the MLDSA44 DS on 2026-12-01"
	})
	lab.makeSafe(t)

	var err error
	out := captureStdout(t, func() { err = runParallelDS(nil, []string{lab.domain, "publish"}) })
	if err != nil {
		t.Fatalf("parallel ds publish: %v\n%s", err, out)
	}
	zs = lab.reload(t)
	if !zs.ParallelDS.Withheld || !strings.Contains(zs.ParallelDS.WithheldReason, "not supported") {
		t.Fatalf("state = %+v, want it withheld again with the fresh refusal", zs.ParallelDS)
	}
	if !strings.Contains(out, "refused it again") {
		t.Errorf("output does not say the registrar refused again:\n%s", out)
	}
}

// A KSK rollover of a parallel pair whose DS is withheld touches no DS: the
// registrar is not asked to add, replace or remove anything, and the rollover
// runs to its end on the zone's own timers.
func TestParallelDS_KSKRolloverOfAWithheldPairLeavesTheRegistrarAlone(t *testing.T) {
	lab, rm := newParallelLab(t)
	zs := lab.state.GetZone(lab.domain)
	primary := zs.KSK.ID
	lab.state.Mutate(func() {
		zs.ParallelDS.Withheld = true
		zs.ParallelDS.WithheldReason = "dynadot refused the MLDSA44 DS on 2026-12-01"
	})
	lab.makeSafe(t)
	putsBefore, _ := lab.fake.counts()

	if err := rm.StartKSKRolloverFor(lab.domain, statepkg.KeySetParallel); err != nil {
		t.Fatal(err)
	}
	MaybeAutoPublishDS(lab.cfg, lab.state, lab.domain, "rollover_start")
	if err := rm.CompleteKSKRollover(lab.domain, time.Now().Add(-time.Hour), 1); err != nil {
		t.Fatal(err)
	}
	MaybeAutoPublishDS(lab.cfg, lab.state, lab.domain, "rollover_complete")
	lab.agedCaches(t)
	lab.propagateNewKeys(t, rm.CheckKSKRollover)
	signer := signerpkg.NewSigner(lab.cfg, lab.state)
	for range 3 {
		if err := rm.CheckKSKRollover(lab.domain); err != nil {
			t.Fatal(err)
		}
		if err := signer.SignZone(lab.domain); err != nil {
			t.Fatal(err)
		}
	}
	if zs.Rollover != nil {
		t.Fatalf("the parallel KSK rollover did not finish: %+v", zs.Rollover)
	}
	puts, deletes := lab.fake.counts()
	if puts != putsBefore || deletes != 0 {
		t.Fatalf("registrar saw %d submission(s) and %d clear(s) during a rollover that moves no DS", puts-putsBefore, deletes)
	}
	if got := lab.fake.tags(); strings.Join(got, ",") != fmt.Sprintf("%d", primary) {
		t.Fatalf("registrar holds %v, want the primary DS %d untouched", got, primary)
	}
}
