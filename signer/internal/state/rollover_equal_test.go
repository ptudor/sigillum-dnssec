package state

import (
	"testing"
	"time"
)

// rolloverStateEqual is the merge's rollover-class comparison (RDAYBLUEX-019):
// every persisted field counts, not only type/phase/key identities, so a
// CLI-side timestamp or action change is seen as a change.
func TestRolloverStateEqual(t *testing.T) {
	now := time.Now().UTC()
	a := &RolloverState{Type: "ksk", State: "ds_add_wait", OldKeyID: 1, NewKeyID: 2, Started: now, Action: "add DS"}
	b := &RolloverState{Type: "ksk", State: "ds_add_wait", OldKeyID: 1, NewKeyID: 2, Started: now, Action: "add DS"}
	if !rolloverStateEqual(a, b) {
		t.Fatal("identical rollovers must be equal")
	}
	if rolloverStateEqual(a, nil) {
		t.Fatal("nil vs non-nil must not be equal")
	}
	if !rolloverStateEqual(nil, nil) {
		t.Fatal("nil == nil")
	}
	if rolloverStateEqual(a, &RolloverState{Type: "zsk"}) {
		t.Fatal("different type must not be equal")
	}
	c := *a
	c.DSObservedAt = now.Add(time.Minute)
	if rolloverStateEqual(a, &c) {
		t.Fatal("a phase timestamp change must be a change")
	}
	d := *a
	d.Action = "remove old DS"
	if rolloverStateEqual(a, &d) {
		t.Fatal("an action change must be a change")
	}
	e := *a
	e.Started = now.Add(time.Nanosecond)
	if rolloverStateEqual(a, &e) {
		t.Fatal("a Started change must be a change")
	}
	// Equal instants in different locations are equal.
	f := *a
	f.Started = now.In(time.FixedZone("x", 3600))
	if !rolloverStateEqual(a, &f) {
		t.Fatal("equal instants must compare equal regardless of location")
	}
	g := *a
	g.KeySet = KeySetParallel
	if rolloverStateEqual(a, &g) {
		t.Fatal("a rollover key-set change must be a change")
	}
	h := *a
	h.AdoptedParallel = true
	if rolloverStateEqual(a, &h) {
		t.Fatal("marking a rollover as adopting the parallel pair must be a change")
	}
}

// The parallel DS state belongs to the keys-and-rollover class of the merge:
// a change to any of its fields is a change of that class, and it travels
// with the keys when the disk's record is adopted.
func TestParallelDSStateIsPartOfTheKeysMergeClass(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	base := func() *ZoneState {
		return &ZoneState{
			KSK:         &KeyState{ID: 1, Algorithm: "ED25519"},
			ZSK:         &KeyState{ID: 2, Algorithm: "ED25519"},
			ParallelKSK: &KeyState{ID: 3, Algorithm: "MLDSA44"},
			ParallelZSK: &KeyState{ID: 4, Algorithm: "MLDSA44"},
			ParallelDS:  ParallelDSState{SafeAfter: now},
		}
	}
	a := base()
	if !keysRolloverEqual(a, base()) || !zoneContentEqual(a, base()) {
		t.Fatal("identical zones must compare equal")
	}
	sameInstant := base()
	sameInstant.ParallelDS.SafeAfter = now.In(time.FixedZone("x", 3600))
	if !keysRolloverEqual(a, sameInstant) {
		t.Fatal("equal instants must compare equal regardless of location")
	}
	for name, change := range map[string]func(*ZoneState){
		"safe_after":      func(z *ZoneState) { z.ParallelDS.SafeAfter = now.Add(time.Second) },
		"withheld":        func(z *ZoneState) { z.ParallelDS.Withheld = true },
		"withheld_reason": func(z *ZoneState) { z.ParallelDS.WithheldReason = "refused" },
		"pushed_at":       func(z *ZoneState) { z.ParallelDS.PushedAt = now },
	} {
		b := base()
		change(b)
		if keysRolloverEqual(a, b) || zoneContentEqual(a, b) {
			t.Errorf("a %s change must be a change of the keys class and of the zone", name)
		}
		dst := base()
		copyKeysRollover(dst, b)
		if !keysRolloverEqual(dst, b) {
			t.Errorf("copying the keys class must carry %s", name)
		}
	}
	if clone := a.Clone(); !keysRolloverEqual(a, clone) {
		t.Fatal("a clone must carry the parallel DS state")
	}
}

// The DS is wanted from its horizon on, unless withheld or being removed.
func TestParallelDSDesired(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	z := &ZoneState{
		KSK:         &KeyState{ID: 1, Algorithm: "ED25519"},
		ZSK:         &KeyState{ID: 2, Algorithm: "ED25519"},
		ParallelKSK: &KeyState{ID: 3, Algorithm: "MLDSA44"},
		ParallelZSK: &KeyState{ID: 4, Algorithm: "MLDSA44"},
	}
	if z.ParallelDSDesired(now) {
		t.Fatal("no horizon recorded: not wanted")
	}
	z.ParallelDS.SafeAfter = now
	if z.ParallelDSDesired(now.Add(-time.Nanosecond)) || !z.ParallelDSDesired(now) {
		t.Fatal("wanted from the horizon on, not before")
	}
	z.ParallelDS.Withheld = true
	if z.ParallelDSDesired(now.Add(time.Hour)) {
		t.Fatal("withheld: not wanted")
	}
	z.ParallelDS.Withheld = false
	z.Rollover = &RolloverState{Type: "parallel", State: ParallelRolloverStateDSRemoval}
	if z.ParallelDSDesired(now.Add(time.Hour)) {
		t.Fatal("pair being removed: not wanted")
	}
	z.Rollover = &RolloverState{Type: "zsk", State: ZSKRolloverStatePrePublish}
	if !z.ParallelDSDesired(now.Add(time.Hour)) {
		t.Fatal("another rollover does not change whether the DS is wanted")
	}
	var none *ZoneState
	if none.ParallelDSDesired(now) || (&ZoneState{ParallelDS: ParallelDSState{SafeAfter: now}}).ParallelDSDesired(now) {
		t.Fatal("no parallel pair: not wanted")
	}
}
