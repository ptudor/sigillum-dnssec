package signer

import (
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/ptudor/sigillum-dnssec/signer/internal/fsutil"
	"github.com/ptudor/sigillum-dnssec/signer/internal/metrics"
	statepkg "github.com/ptudor/sigillum-dnssec/signer/internal/state"

	"github.com/ptudor/sigillum-dnssec/signer/internal/config"
)

// ParentDSObservation is what a probe of every authoritative server of the
// parent zone reports about a set of KSKs' DS records (RA6X-003).
type ParentDSObservation struct {
	// PresentOnAll and AbsentOnAll are keyed by KSK key tag: the DS for that
	// key was seen on every parent server / on none of them.
	PresentOnAll map[uint16]bool
	AbsentOnAll  map[uint16]bool
	// TTL is the largest DS RRset TTL any parent server returned (0 if none).
	TTL uint32
	// Servers lists the parent servers (addresses) that answered.
	Servers []string
	// DSRecords is the union of DS records the parent servers hold for the
	// domain, deduplicated, so a caller can name what the parent trusts.
	DSRecords []*dns.DS
	// ByNameserver maps every delegated parent nameserver name to the
	// addresses it was queried at (RDAYBLUEX-003): the observation covers
	// every NS identity of the delegation, not merely a set of addresses.
	ByNameserver map[string][]string
	// Skipped lists addresses this host has no route to (typically the
	// other address family on a single-stack host) that were left out
	// because another address of the same nameserver answered (RM51X-002).
	// Every nameserver identity is still covered by Servers.
	Skipped []string
}

// ParentDSProbe queries every authoritative server of the parent zone for the
// DS records of the given KSKs. The signer package cannot import the
// validator (import cycle), so the daemon and CLI inject one.
type ParentDSProbe interface {
	ProbeParentDS(domain string, ksks []*dns.DNSKEY) (ParentDSObservation, error)
}

// DSPublisher pushes the phase-correct DS set for a zone to its registrar
// (RDAYBLUEX-007). The signer package cannot import the registrar package
// (import cycle), so the root injects one. published reports whether an
// update was actually performed — false when the zone has no registrar
// automation (no registrar, or auto_publish off), which is not an error.
type DSPublisher interface {
	PublishDS(domain, op string) (published bool, err error)
}

// OpRolloverOldDSRemoval is the DSPublisher operation that installs the
// new-only DS set at the parent for a KSK or algorithm rollover once the
// generation carrying the new key(s) has propagated (RM51X-001).
const OpRolloverOldDSRemoval = "rollover_old_ds_removal"

// OpRolloverNewDSAdd is the DSPublisher operation that additively publishes
// an algorithm rollover's new-algorithm DS once the new keys and signatures
// have propagated (RFC 6781 §4.1.4, RM51X-001).
const OpRolloverNewDSAdd = "rollover_new_ds_add"

// OpParallelDSRemoval installs the primary-only DS set while both permanent
// key pairs still sign. The parallel keys are retired only after the parent
// confirms this removal and its DS TTL elapses.
const OpParallelDSRemoval = "parallel_ds_removal"

// OpParallelDSAdd publishes the DS of a permanent parallel KSK once its keys
// and signatures have propagated. It is best effort: a registrar that refuses
// the record leaves the zone dual-signed with the DS recorded as withheld.
const OpParallelDSAdd = "parallel_ds_add"

// RolloverManager handles key rollover operations
type RolloverManager struct {
	cfg   *config.Config
	state *statepkg.State
	// probe answers parent-DS questions for automatic KSK/algorithm phase
	// advancement; nil means those phases wait until one is provided.
	probe ParentDSProbe
	// publisher performs registrar DS automation at the safe phase
	// transitions (RDAYBLUEX-007); nil means no automation.
	publisher DSPublisher
	// failpoint is a test-only fault-injection seam propagated to the key
	// generator's transaction steps (see keytx.go); nil in production.
	failpoint func(step string) error
}

// SetParentDSProbe installs the all-parent DS probe used by algorithm rollover
// and permanent parallel-signing removal.
func (rm *RolloverManager) SetParentDSProbe(p ParentDSProbe) { rm.probe = p }

// SetDSPublisher installs the registrar DS automation used at automatic
// phase transitions.
func (rm *RolloverManager) SetDSPublisher(p DSPublisher) { rm.publisher = p }

// keyGen returns a KeyGenerator sharing this manager's fault-injection seam.
func (rm *RolloverManager) keyGen() *KeyGenerator {
	kg := NewKeyGenerator(rm.cfg)
	kg.failpoint = rm.failpoint
	return kg
}

// NewRolloverManager creates a new rollover manager
func NewRolloverManager(cfg *config.Config, state *statepkg.State) *RolloverManager {
	return &RolloverManager{
		cfg:   cfg,
		state: state,
	}
}

// EnableParallelSigning adds a permanent second algorithm pair without
// replacing the primary pair. Both generations are staged and verified before
// the single state update makes either visible to signing. The parallel keys
// remain in their tag-named slots; only the primary pair uses the legacy live
// slots. A failed subsequent sign therefore leaves the previous signed zone in
// place while the recorded transition is retried on the next signing pass.
func (rm *RolloverManager) EnableParallelSigning(domain, algorithm string) error {
	zoneState := rm.state.GetZone(domain)
	if zoneState == nil {
		return fmt.Errorf("zone %s not found", domain)
	}
	if zoneState.KSK == nil || zoneState.ZSK == nil {
		return fmt.Errorf("zone %s has no usable primary KSK/ZSK pair", domain)
	}
	if zoneState.KSK.Algorithm != zoneState.ZSK.Algorithm {
		return fmt.Errorf("zone %s has mismatched primary algorithms (%s KSK, %s ZSK); repair that state before enabling parallel signing", domain, zoneState.KSK.Algorithm, zoneState.ZSK.Algorithm)
	}
	if zoneState.HasParallelSigning() || zoneState.ParallelKSK != nil || zoneState.ParallelZSK != nil {
		return fmt.Errorf("zone %s already has permanent parallel signing configured", domain)
	}
	if zoneState.Rollover != nil {
		return fmt.Errorf("rollover already in progress")
	}
	if algorithm == zoneState.KSK.Algorithm {
		return fmt.Errorf("parallel algorithm %s is already the primary algorithm", algorithm)
	}
	if _, err := AlgorithmFromName(algorithm); err != nil {
		return err
	}

	keyGen := rm.keyGen()
	parallelKSK, err := keyGen.StageKSK(domain, algorithm)
	if err != nil {
		return fmt.Errorf("generating parallel KSK: %w", err)
	}
	parallelZSK, err := keyGen.StageZSK(domain, algorithm)
	if err != nil {
		return fmt.Errorf("generating parallel ZSK (primary keys remain active; staged KSK %d left at %s): %w",
			parallelKSK.ID, keyGen.taggedBase(domain, "ksk", parallelKSK.ID), err)
	}

	oldForceResign := zoneState.ForceResign
	rm.state.Mutate(func() {
		zoneState.ParallelKSK = parallelKSK
		zoneState.ParallelZSK = parallelZSK
		// The DS stays out of every desired set until CheckParallelDS has
		// seen this pair's first generation confirmed served.
		zoneState.ParallelDS = statepkg.ParallelDSState{}
		zoneState.ForceResign = true
	})
	if err := rm.state.Save(); err != nil {
		if !fsutil.IsCommitted(err) {
			rm.state.Mutate(func() {
				zoneState.ParallelKSK = nil
				zoneState.ParallelZSK = nil
				zoneState.ParallelDS = statepkg.ParallelDSState{}
				zoneState.ForceResign = oldForceResign
			})
			return fmt.Errorf("saving permanent parallel-signing state (primary keys and live slots are unchanged; staged keys left at %s and %s): %w",
				keyGen.taggedBase(domain, "ksk", parallelKSK.ID), keyGen.taggedBase(domain, "zsk", parallelZSK.ID), err)
		}
		slog.Warn("[ROLLOVER] parallel-signing state saved but its durability across power loss is uncertain", "domain", domain, "error", err)
	}
	metrics.RecordRolloverOperation(domain, "parallel", "enable")
	return nil
}

// BeginParallelDisable marks the parallel DS for removal while retaining both
// key pairs. Registrar automation and the parent probe advance this phase; a
// manual operator removes the parallel DS and the daemon observes it.
func (rm *RolloverManager) BeginParallelDisable(domain string) error {
	zoneState := rm.state.GetZone(domain)
	if zoneState == nil {
		return fmt.Errorf("zone %s not found", domain)
	}
	if !zoneState.HasParallelSigning() {
		return fmt.Errorf("zone %s does not have permanent parallel signing enabled", domain)
	}
	if zoneState.Rollover != nil {
		return fmt.Errorf("rollover already in progress")
	}
	record := parallelRemovalRecord(zoneState.ParallelKSK, zoneState.ParallelZSK, 0)
	rm.state.Mutate(func() { zoneState.Rollover = record })
	metrics.RecordRolloverOperation(domain, "parallel", "disable-start")
	return rm.state.Save()
}

// parallelRemovalRecord is the first phase of removing a permanent parallel
// pair: its DS leaves the parent while both pairs keep signing.
func parallelRemovalRecord(parallelKSK, parallelZSK *statepkg.KeyState, parentTTLFloor uint32) *statepkg.RolloverState {
	return &statepkg.RolloverState{
		Type:         "parallel",
		KeySet:       statepkg.KeySetParallel,
		State:        statepkg.ParallelRolloverStateDSRemoval,
		OldKeyID:     parallelKSK.ID,
		OldZSKID:     parallelZSK.ID,
		OldAlgorithm: parallelKSK.Algorithm,
		Started:      time.Now().UTC(),
		// A cancelled algorithm rollover may already have observed this DS
		// with a longer TTL than the parent serves now. Keep that historical
		// floor so a later TTL reduction cannot shorten key retirement.
		ParentDSTTL: parentTTLFloor,
		Action:      fmt.Sprintf("Do not remove the %s DS yet: the signer must first observe and remember its live parent TTL", parallelKSK.Algorithm),
	}
}

// CheckParallelDS maintains the publication state of a permanent parallel
// pair's DS (ZoneState.ParallelDS). It stamps, once, the instant from which
// that DS may appear at the parent. From then on registrar automation
// publishes it: a failure to reach the registrar is retried every cycle, and
// a registrar that refuses the record ends the attempts — the publisher
// records the DS as withheld and the zone simply stays dual-signed without
// it. Nothing else ever waits on this DS.
func (rm *RolloverManager) CheckParallelDS(domain string) error {
	zoneState := rm.state.GetZone(domain)
	if zoneState == nil || !zoneState.HasParallelSigning() {
		return nil
	}
	if err := rm.stampParallelPropagation(zoneState); err != nil {
		return err
	}
	if rm.publisher == nil || !zoneState.ParallelDSDesired(time.Now().UTC()) || !zoneState.ParallelDS.PushedAt.IsZero() {
		return nil
	}
	if _, err := rm.publisher.PublishDS(domain, OpParallelDSAdd); err != nil {
		slog.Warn("[ROLLOVER] publishing the parallel DS failed; retrying next cycle (the zone stays dual-signed either way)",
			"domain", domain, "error", err)
	}
	return nil
}

// stampParallelPropagation records, once per parallel pair, the instant from
// which the pair's DS may appear at the parent: the confirmed publication of
// a generation signed after both parallel keys existed, plus the zone's
// largest TTL, never earlier than the zone's remembered cache horizons
// (RA6X-027). It is the same rule an algorithm rollover applies to
// its new keys (stampNewKeyPropagation): a validator that insists on the
// algorithm a DS names must find that algorithm's keys and signatures in
// everything it still holds. Later re-signs do not move it.
func (rm *RolloverManager) stampParallelPropagation(zoneState *statepkg.ZoneState) error {
	if !zoneState.HasParallelSigning() || !zoneState.ParallelDS.SafeAfter.IsZero() {
		return nil
	}
	newestKey := zoneState.ParallelKSK.Created
	if zoneState.ParallelZSK.Created.After(newestKey) {
		newestKey = zoneState.ParallelZSK.Created
	}
	if !zoneState.PublishedSince(newestKey) {
		return nil
	}
	horizon := zoneState.PublishedAt.Add(rm.zskRetireFloor(zoneState))
	if zoneState.DNSKEYCacheHorizon.After(horizon) {
		horizon = zoneState.DNSKEYCacheHorizon
	}
	if zoneState.RRSIGCacheHorizon.After(horizon) {
		horizon = zoneState.RRSIGCacheHorizon
	}
	rm.state.Mutate(func() { zoneState.ParallelDS.SafeAfter = horizon })
	return rm.state.Save()
}

// StartParallelDisable begins safe removal of the permanent second pair after
// its DS has been observed absent at every parent server. The zone continues
// signing with both algorithms for a full parent DS TTL so no validator can
// retain the removed DS after the parallel keys disappear.
func (rm *RolloverManager) StartParallelDisable(domain string, dsAbsentAt time.Time, parentDSTTL uint32) error {
	zoneState := rm.state.GetZone(domain)
	if zoneState == nil {
		return fmt.Errorf("zone %s not found", domain)
	}
	if !zoneState.HasParallelSigning() {
		return fmt.Errorf("zone %s does not have permanent parallel signing enabled", domain)
	}
	if zoneState.Rollover != nil {
		return fmt.Errorf("rollover already in progress")
	}
	if parentDSTTL == 0 {
		parentDSTTL = rm.cfg.ParentDSTTLFallbackSeconds()
	}
	if dsAbsentAt.IsZero() {
		dsAbsentAt = time.Now().UTC()
	}
	parallelKSK, parallelZSK := zoneState.ParallelKSK, zoneState.ParallelZSK
	retireAfter := dsAbsentAt.Add(time.Duration(parentDSTTL) * time.Second)
	rm.state.Mutate(func() {
		zoneState.Rollover = &statepkg.RolloverState{
			Type:         "parallel",
			KeySet:       statepkg.KeySetParallel,
			State:        statepkg.ParallelRolloverStateDSGoneWait,
			OldKeyID:     parallelKSK.ID,
			OldZSKID:     parallelZSK.ID,
			OldAlgorithm: parallelKSK.Algorithm,
			Started:      time.Now().UTC(),
			DSObservedAt: dsAbsentAt.UTC(),
			ParentDSTTL:  parentDSTTL,
			Action:       fmt.Sprintf("Automatic: parallel DS is absent; both algorithms keep signing until %s (parent DS TTL), then the parallel keys are retired", retireAfter.Format(time.RFC3339)),
		}
	})
	metrics.RecordRolloverOperation(domain, "parallel", "disable-start")
	return rm.state.Save()
}

// CheckParallelRollover advances safe removal of a permanent parallel pair.
func (rm *RolloverManager) CheckParallelRollover(domain string) error {
	zoneState := rm.state.GetZone(domain)
	if zoneState == nil || zoneState.Rollover == nil || zoneState.Rollover.Type != "parallel" {
		return nil
	}
	r := zoneState.Rollover
	now := time.Now().UTC()
	switch r.State {
	case statepkg.ParallelRolloverStateDSRemoval:
		// Observe the still-published DS TTL before asking the registrar to
		// remove it. A fast update can make the RRset disappear before the next
		// probe; retaining this maximum prevents a shorter configured fallback
		// from retiring the keys while an older DS is still cached.
		var observation ParentDSObservation
		var probeErr error
		var parallelAlgorithm uint8
		if rm.probe != nil {
			parallelKSK, err := rm.keyGen().LoadPublicKeyByID(domain, "ksk", r.OldKeyID)
			if err != nil {
				probeErr = fmt.Errorf("loading parallel KSK %d to probe its DS: %w", r.OldKeyID, err)
			} else {
				parallelAlgorithm = parallelKSK.Algorithm
				observation, probeErr = rm.probe.ProbeParentDS(domain, []*dns.DNSKEY{parallelKSK})
			}
			if probeErr == nil && observation.TTL > r.ParentDSTTL {
				rm.state.Mutate(func() { r.ParentDSTTL = observation.TTL })
				if err := rm.state.Save(); err != nil {
					return err
				}
			}
			// Do not ask the registrar to remove the DS until the live parent
			// RRset has been observed successfully. Otherwise a transient probe
			// failure followed by a fast registrar update could leave us with
			// only a shorter configured fallback instead of the TTL resolvers
			// actually cached.
			if probeErr != nil {
				reason := fmt.Sprintf("the parent DS probe failed (%v); DS removal is deferred and retried every cycle", probeErr)
				action := fmt.Sprintf("Do not remove the %s DS yet: the live parent DS TTL could not be observed (%v); the probe is retried every cycle", r.OldAlgorithm, probeErr)
				actionChanged := r.Action != action
				if actionChanged {
					rm.state.Mutate(func() { r.Action = action })
				}
				if err := rm.noteBlockedPhase(zoneState, reason); err != nil {
					return err
				}
				if actionChanged {
					return rm.state.Save()
				}
				return nil
			}
			if err := rm.clearBlockedPhase(zoneState); err != nil {
				return err
			}
			if r.DSRemovalPushedAt.IsZero() {
				action := fmt.Sprintf("Remove every %s DS record for the parallel path at the parent; both algorithms keep signing until its absence is observed and one parent DS TTL elapses", r.OldAlgorithm)
				if r.Action != action {
					rm.state.Mutate(func() { r.Action = action })
					if err := rm.state.Save(); err != nil {
						return err
					}
				}
			}
		}
		// A publisher without an authoritative probe cannot establish the TTL
		// safety floor or observe completion. Leave the parent untouched.
		if rm.probe == nil {
			return nil
		}
		parallelAlgorithmPresent := false
		for _, ds := range observation.DSRecords {
			if ds.Algorithm == parallelAlgorithm {
				parallelAlgorithmPresent = true
				break
			}
		}
		atParent := !observation.AbsentOnAll[r.OldKeyID] || parallelAlgorithmPresent
		// The registrar is asked to drop the DS when a parent server still
		// has it, or when automation published it and the parent may simply
		// not show it yet. A DS that was withheld or never published is not
		// there to remove, and replacing the registrar's set regardless would
		// clear and restore the primary DS for nothing.
		if rm.publisher != nil && r.DSRemovalPushedAt.IsZero() && (atParent || !zoneState.ParallelDS.PushedAt.IsZero()) {
			published, err := rm.publisher.PublishDS(domain, OpParallelDSRemoval)
			if err != nil {
				slog.Warn("[ROLLOVER] parallel DS removal failed; retrying next cycle", "domain", domain, "error", err)
				return nil
			}
			if published {
				rm.state.Mutate(func() {
					r.DSRemovalPushedAt = now
					r.Action = "Automatic: registrar asked to hold only the primary DS; waiting until the parallel DS is absent from every parent server"
				})
				if err := rm.state.Save(); err != nil {
					return err
				}
			}
		}
		if atParent {
			return nil
		}
		ttl := maxUint32(observation.TTL, r.ParentDSTTL)
		if ttl == 0 {
			ttl = rm.cfg.ParentDSTTLFallbackSeconds()
		}
		retireAfter := now.Add(time.Duration(ttl) * time.Second)
		rm.state.Mutate(func() {
			r.State = statepkg.ParallelRolloverStateDSGoneWait
			r.DSObservedAt = now
			r.ParentDSTTL = ttl
			r.Action = fmt.Sprintf("Automatic: parallel DS is absent; both algorithms keep signing until %s (parent DS TTL), then the parallel keys are retired", retireAfter.Format(time.RFC3339))
		})
		return rm.state.Save()
	case statepkg.ParallelRolloverStateDSGoneWait:
		if now.Before(r.DSObservedAt.Add(effectiveParentDSTTL(r.ParentDSTTL))) {
			return nil
		}
		rm.state.Mutate(func() {
			zoneState.ParallelKSK = nil
			zoneState.ParallelZSK = nil
			zoneState.ParallelDS = statepkg.ParallelDSState{}
			r.State = statepkg.ParallelRolloverStateRetiring
			r.PhaseStarted = now
			r.Action = "Automatic: parallel keys removed from the zone; removal completes once that single-algorithm generation is confirmed served"
			zoneState.ForceResign = true
		})
		return rm.state.Save()
	case statepkg.ParallelRolloverStateRetiring:
		if !zoneState.PublishedSince(r.PhaseStarted) {
			return nil
		}
		rm.state.Mutate(func() {
			zoneState.Rollover = nil
			zoneState.ClearTransientWarnings()
		})
		metrics.RecordRolloverOperation(domain, "parallel", "disable-complete")
		return rm.state.Save()
	}
	return nil
}

// StartKSKRollover begins a KSK rollover for a domain.
//
// The rollover is one recoverable transaction (RA6X-002): the old KSK's
// tag-named backup is verified first (RA6X-023), the replacement is staged and
// verified at its own tag-named slot without touching the live pair, the
// rollover record naming both generations is saved durably, and only then is
// the new pair activated over the live slot. A failure before the save leaves
// the old generation live with no record; a failure or crash after it is
// repaired deterministically by the next signing run, which re-activates the
// recorded generation from its tag-named copy.
func (rm *RolloverManager) StartKSKRollover(domain string) error {
	return rm.StartKSKRolloverFor(domain, statepkg.KeySetPrimary)
}

// StartKSKRolloverFor begins a KSK rollover in one permanent key set. The
// primary set uses the legacy live-slot activation transaction; the parallel
// set is already tag-addressed and changes only its state pointer.
func (rm *RolloverManager) StartKSKRolloverFor(domain, keySet string) error {
	if keySet == "" {
		keySet = statepkg.KeySetPrimary
	}
	if keySet != statepkg.KeySetPrimary && keySet != statepkg.KeySetParallel {
		return fmt.Errorf("unknown key set %q", keySet)
	}
	zoneState := rm.state.GetZone(domain)
	if zoneState == nil {
		return fmt.Errorf("zone %s not found", domain)
	}

	if zoneState.Rollover != nil {
		return fmt.Errorf("rollover already in progress")
	}

	oldKSK := zoneState.KSKForSet(keySet)
	if oldKSK == nil {
		return fmt.Errorf("no existing %s KSK found", keySet)
	}

	slog.Info("[ROLLOVER] Starting KSK rollover", "domain", domain, "key_set", keySet, "old_key_id", oldKSK.ID)

	keyGen := rm.keyGen()

	// A verified backup of the old KSK is required before anything else (R-027,
	// RA6X-023): the rollover-signing path and DS recovery both load it by ID.
	if keySet == statepkg.KeySetPrimary {
		if err := rm.BackupKey(domain, "ksk", oldKSK.ID); err != nil {
			return fmt.Errorf("backing up old primary KSK before rollover: %w", err)
		}
	} else if _, _, err := keyGen.LoadKeyPairByID(domain, "ksk", oldKSK.ID); err != nil {
		return fmt.Errorf("verifying old parallel KSK before rollover: %w", err)
	}

	// Stage the replacement with the EXISTING KSK's algorithm (RA6X-001), not
	// the current config default: an ordinary KSK rollover must never change
	// the zone's algorithm, or the retired old KSK leaves data signed only by
	// the old-algorithm ZSK behind a new-algorithm DS (RFC 6840 §5.11). Only
	// the explicit `rollover algorithm` flow introduces another algorithm. The
	// live pair is untouched until the record below is on disk.
	newKSK, err := keyGen.StageKSK(domain, oldKSK.Algorithm)
	if err != nil {
		return fmt.Errorf("generating new KSK: %w", err)
	}

	rm.state.Mutate(func() {
		zoneState.Rollover = &statepkg.RolloverState{
			Type:     "ksk",
			KeySet:   keySet,
			State:    statepkg.KSKRolloverStateDSAddWait,
			OldKeyID: oldKSK.ID,
			NewKeyID: newKSK.ID,
			Started:  time.Now().UTC(),
			Action:   fmt.Sprintf("Publish the new %s KSK's DS record at the parent, then run: sigillum-signer rollover complete %s", keySet, domain),
		}

		// Update KSK in state (zone will now be signed with both during rollover)
		zoneState.SetKSKForSet(keySet, newKSK)
		zoneState.ForceResign = true
	})

	metricType := "ksk"
	if keySet == statepkg.KeySetParallel {
		metricType = "ksk-parallel"
	}
	metrics.RecordRolloverOperation(domain, metricType, "start")
	if err := rm.state.Save(); err != nil {
		if !fsutil.IsCommitted(err) {
			// Nothing live has changed. Drop the in-memory record; the staged
			// pair stays on disk (key material is never deleted) and is reused
			// by a retry, since it is keyed by tag.
			rm.state.Mutate(func() {
				zoneState.SetKSKForSet(keySet, oldKSK)
				zoneState.Rollover = nil
				zoneState.ForceResign = false
			})
			return fmt.Errorf("saving KSK rollover state (no live key was changed; staged key %d left at %s): %w",
				newKSK.ID, keyGen.taggedBase(domain, "ksk", newKSK.ID), err)
		}
		// The rollover record IS on disk; only its durability is uncertain
		// (RA6X-049). Continue with activation against the visible record.
		slog.Warn("[ROLLOVER] rollover state saved but its durability across power loss is uncertain", "domain", domain, "error", err)
	}

	if keySet == statepkg.KeySetParallel {
		return nil
	}
	return rm.activateRecorded(domain, keyGen, "ksk", newKSK.ID)
}

// activateRecorded activates a generation the persisted state already names as
// live. A failure here leaves the record in place: the next signing run
// re-activates the tag-named copy (EnsureLiveKey), so the operator is told to
// sign rather than to retry the rollover.
func (rm *RolloverManager) activateRecorded(domain string, keyGen *KeyGenerator, keyType string, tag uint16) error {
	if err := keyGen.ActivateKeyPair(domain, keyType, tag); err != nil {
		return fmt.Errorf("activating new %s %d (the rollover is recorded; run `sigillum-signer sign` to retry activation from %s): %w",
			strings.ToUpper(keyType), tag, keyGen.taggedBase(domain, keyType, tag), err)
	}
	return nil
}

// CompleteKSKRollover moves a KSK rollover from ds_add_wait into the DS
// propagation wait (RA6X-003): the caller has established that the new KSK's
// DS is present at every parent server (dsObservedAt) and knows the parent's
// DS TTL (parentDSTTL, seconds; the configured fallback when unobservable).
// Both KSKs keep signing until CheckKSKRollover retires the old one after
// that TTL — a resolver that fetched the old-only DS set just before the new
// DS appeared holds it that long, and would go bogus if the old KSK vanished
// from the DNSKEY RRset earlier. The old DS may leave the parent only once
// the DNSKEY RRset carrying the new KSK has propagated (RFC 6781 §4.1.2,
// RM51X-001): registrar automation waits for that in CheckKSKRollover and
// the Action text tells a manual operator the same.
func (rm *RolloverManager) CompleteKSKRollover(domain string, dsObservedAt time.Time, parentDSTTL uint32) error {
	zoneState := rm.state.GetZone(domain)
	if zoneState == nil {
		return fmt.Errorf("zone %s not found", domain)
	}

	if zoneState.Rollover == nil {
		return fmt.Errorf("no rollover in progress")
	}

	if zoneState.Rollover.Type != "ksk" {
		return fmt.Errorf("current rollover is not KSK type")
	}

	if zoneState.Rollover.State != statepkg.KSKRolloverStateDSAddWait {
		return fmt.Errorf("rollover not in ds_add_wait state (currently %s; retirement is automatic from here)", zoneState.Rollover.State)
	}
	if parentDSTTL == 0 {
		parentDSTTL = rm.cfg.ParentDSTTLFallbackSeconds()
	}

	slog.Info("[ROLLOVER] KSK rollover: new DS present at the parent; waiting out the parent DS TTL before retiring the old KSK",
		"domain", domain,
		"old_key_id", zoneState.Rollover.OldKeyID,
		"new_key_id", zoneState.Rollover.NewKeyID,
		"retire_after", dsObservedAt.Add(time.Duration(parentDSTTL)*time.Second).Format(time.RFC3339))

	if err := rm.stampNewKeyPropagation(zoneState); err != nil {
		return err
	}
	now := time.Now().UTC()
	rm.state.Mutate(func() {
		r := zoneState.Rollover
		r.State = statepkg.KSKRolloverStateDSPropagation
		r.DSObservedAt = dsObservedAt.UTC()
		r.ParentDSTTL = parentDSTTL
		r.PhaseStarted = now
		r.Action = fmt.Sprintf("Automatic: both KSKs stay published until %s (parent DS TTL), then the old KSK is retired; %s",
			r.DSObservedAt.Add(time.Duration(parentDSTTL)*time.Second).Format(time.RFC3339), rm.oldDSRemovalAdvice(zoneState, now))
		zoneState.ClearTransientWarnings()
	})
	metricType := "ksk"
	if zoneState.Rollover.RolloverKeySet() == statepkg.KeySetParallel {
		metricType = "ksk-parallel"
	}
	metrics.RecordRolloverOperation(domain, metricType, "ds_propagation")
	return rm.state.Save()
}

// OldDSRemovalAdvice tells an operator whether the OLD DS may be removed at
// the registrar for the zone's KSK or algorithm rollover, and why not yet.
func (rm *RolloverManager) OldDSRemovalAdvice(domain string) string {
	zoneState := rm.state.GetZone(domain)
	if zoneState == nil || zoneState.Rollover == nil {
		return ""
	}
	return rm.oldDSRemovalAdvice(zoneState, time.Now().UTC())
}

func (rm *RolloverManager) oldDSRemovalAdvice(zoneState *statepkg.ZoneState, now time.Time) string {
	if ok, reason := rm.newKeysPropagated(zoneState, now); !ok {
		return "do NOT remove the OLD DS at the registrar yet: " + reason + " (registrar automation waits for this as well; status reports when it is safe)"
	}
	return "the OLD DS may be removed at the registrar now (registrar automation does this itself)"
}

// newKeyFloor is the cache lifetime the generation introducing a rollover's
// new key(s) must outlive before the parent's DS set may change: the
// DNSKEY-TTL floor for a KSK rollover (R-006); for an algorithm rollover
// also the largest signed RRset TTL, since a validator that enforces
// algorithm signalling (RFC 6840 §5.11) needs the new algorithm's
// signatures too, not only its keys.
func (rm *RolloverManager) newKeyFloor(zoneState *statepkg.ZoneState, r *statepkg.RolloverState) time.Duration {
	if r.Type == "algorithm" {
		return rm.zskRetireFloor(zoneState)
	}
	return rm.dnskeyTTLFloor(zoneState)
}

// stampNewKeyPropagation records, once per KSK or algorithm rollover, when
// the generation introducing the new key(s) was confirmed served and the
// cache horizon the parent's DS set must not change before (RFC 6781
// §4.1.2 / §4.1.4, RM51X-001): that publication plus the floor, never
// earlier than the zone's remembered cache horizons (RA6X-027). Later
// re-signs of the same key set do not move it. Nothing is stamped until a
// generation signed after the rollover started is confirmed served.
func (rm *RolloverManager) stampNewKeyPropagation(zoneState *statepkg.ZoneState) error {
	r := zoneState.Rollover
	if r == nil || (r.Type != "ksk" && r.Type != "algorithm") || !r.PhaseHorizon.IsZero() {
		return nil
	}
	if !zoneState.PublishedSince(r.Started) {
		return nil
	}
	published := zoneState.PublishedAt
	horizon := published.Add(rm.newKeyFloor(zoneState, r))
	if zoneState.DNSKEYCacheHorizon.After(horizon) {
		horizon = zoneState.DNSKEYCacheHorizon
	}
	if r.Type == "algorithm" && zoneState.RRSIGCacheHorizon.After(horizon) {
		horizon = zoneState.RRSIGCacheHorizon
	}
	rm.state.Mutate(func() {
		r.PhaseFirstSigned = published
		r.PhaseHorizon = horizon
	})
	return rm.state.Save()
}

// newKeysPropagated reports whether the parent's DS set may change for the
// zone's KSK or algorithm rollover, with the reason it may not yet.
func (rm *RolloverManager) newKeysPropagated(zoneState *statepkg.ZoneState, now time.Time) (bool, string) {
	r := zoneState.Rollover
	if r == nil {
		return false, "no rollover in progress"
	}
	if !zoneState.PublishedSince(r.Started) || r.PhaseHorizon.IsZero() {
		return false, "the DNSKEY RRset carrying the new key is not yet confirmed served by every authoritative server"
	}
	if now.Before(r.PhaseHorizon) {
		return false, fmt.Sprintf("resolvers may still cache the DNSKEY RRset without the new key until %s", r.PhaseHorizon.Format(time.RFC3339))
	}
	return true, ""
}

// CheckKSKRollover advances the automatic phases of a KSK rollover
// (RA6X-003): after the parent DS TTL has elapsed since the new DS was seen,
// the old KSK is dropped from the zone; once that generation is confirmed
// served (RA6X-004) the rollover is complete. Independently, once the
// DNSKEY RRset carrying the new KSK has propagated (RM51X-001), registrar
// automation installs the new-only DS set at the parent; the rollover does
// not end before that update has succeeded, so a failed update is retried
// every cycle and never forgotten.
func (rm *RolloverManager) CheckKSKRollover(domain string) error {
	zoneState := rm.state.GetZone(domain)
	if zoneState == nil || zoneState.Rollover == nil || zoneState.Rollover.Type != "ksk" {
		return nil
	}
	r := zoneState.Rollover
	now := time.Now().UTC()
	if err := rm.stampNewKeyPropagation(zoneState); err != nil {
		return err
	}
	switch r.State {
	case statepkg.KSKRolloverStateDSPropagation:
		if _, err := rm.pushOldDSRemoval(domain, zoneState); err != nil {
			return err
		}
		retireAt := r.DSObservedAt.Add(effectiveParentDSTTL(r.ParentDSTTL))
		if now.Before(retireAt) {
			return nil
		}
		slog.Info("[ROLLOVER] KSK rollover: parent DS TTL elapsed; retiring the old KSK", "domain", domain, "old_key_id", r.OldKeyID)
		rm.state.Mutate(func() {
			r.State = statepkg.KSKRolloverStateRetiring
			r.PhaseStarted = now
			r.Action = "Automatic: old KSK removed from the zone; the rollover ends once that zone is confirmed served; " + rm.oldDSRemovalAdvice(zoneState, now)
			zoneState.ForceResign = true
		})
		return rm.state.Save()
	case statepkg.KSKRolloverStateRetiring:
		settled, err := rm.pushOldDSRemoval(domain, zoneState)
		if err != nil {
			return err
		}
		if !zoneState.PublishedSince(r.PhaseStarted) {
			return nil
		}
		if !settled {
			// The retired zone is served, but the parent still owes the
			// new-only DS set (not yet propagated, or the registrar update
			// has not succeeded): keep the record so the update is retried.
			return nil
		}
		slog.Info("[ROLLOVER] KSK rollover completed", "domain", domain,
			"note", "Old key files remain on disk for safety. You may delete them after removing the old DS from your registrar.")
		rm.state.Mutate(func() {
			zoneState.Rollover = nil
			zoneState.ClearTransientWarnings()
		})
		metricType := "ksk"
		if r.RolloverKeySet() == statepkg.KeySetParallel {
			metricType = "ksk-parallel"
		}
		metrics.RecordRolloverOperation(domain, metricType, "complete")
		return rm.state.Save()
	}
	return nil
}

// CheckZSKRollover checks if ZSK rollover is needed and handles it automatically
func (rm *RolloverManager) CheckZSKRollover(domain string) error {
	zoneState := rm.state.GetZone(domain)
	if zoneState == nil || zoneState.ZSK == nil {
		return nil
	}

	now := time.Now().UTC()
	prepublish := rm.cfg.DNSSEC.RolloverPrepublish.Duration
	type candidate struct {
		keySet string
		key    *statepkg.KeyState
	}
	candidates := []candidate{{keySet: statepkg.KeySetPrimary, key: zoneState.ZSK}}
	if zoneState.ParallelZSK != nil {
		candidates = append(candidates, candidate{keySet: statepkg.KeySetParallel, key: zoneState.ParallelZSK})
	}
	// Roll the pair with the earliest expiry first. The single transition slot
	// serializes the two independently scheduled rollovers.
	due := candidates[0]
	for _, c := range candidates[1:] {
		if c.key.Expires.Before(due.key.Expires) {
			due = c
		}
	}
	timeUntilExpiry := due.key.Expires.Sub(now)

	// ZSK rollover timeline:
	// - prepublish_days before expiry: pre-publish new ZSK
	// - switch_days after prepublish: switch to signing with new ZSK
	// - on expiry: remove old ZSK

	// Check for existing ZSK rollover
	if zoneState.Rollover != nil && zoneState.Rollover.Type == "zsk" {
		return rm.handleZSKRolloverState(domain, zoneState)
	}

	// A KSK/algorithm rollover occupies the single Rollover slot, so an automatic
	// ZSK rollover cannot start while one is pending (a KSK rollover often sits in
	// ds_add_wait for days awaiting a manual parent-DS update). Surface a warning
	// when the ZSK is due rather than letting it silently age past its lifetime
	// with no signal (R-041).
	if zoneState.Rollover != nil {
		if timeUntilExpiry <= prepublish {
			label := "ZSK"
			if due.keySet == statepkg.KeySetParallel {
				label = "parallel ZSK"
			}
			rm.state.Mutate(func() {
				zoneState.AddWarning(fmt.Sprintf(
					"%s rollover is due (expires in ~%.0f days) but is blocked by the in-progress %s rollover; complete that rollover to resume automatic ZSK rollover",
					label, timeUntilExpiry.Hours()/24, zoneState.Rollover.Type))
			})
			return rm.state.Save()
		}
		return nil
	}

	// Start a rollover once inside the prepublish window — including when
	// the ZSK is already past its expiry date (e.g. the daemon was down
	// across the window). The old `daysUntilExpiry > 0` guard meant an
	// expired ZSK never rolled at all: automation silently stopped and the
	// zone kept signing with the overdue key forever.
	if timeUntilExpiry <= prepublish {
		return rm.startZSKRolloverFor(domain, zoneState, due.keySet)
	}

	return nil
}

func (rm *RolloverManager) startZSKRollover(domain string, zoneState *statepkg.ZoneState) error {
	return rm.startZSKRolloverFor(domain, zoneState, statepkg.KeySetPrimary)
}

func (rm *RolloverManager) startZSKRolloverFor(domain string, zoneState *statepkg.ZoneState, keySet string) error {
	// Don't start if there's already a rollover in progress
	if zoneState.Rollover != nil {
		return nil
	}

	oldZSK := zoneState.ZSKForSet(keySet)
	if oldZSK == nil {
		return fmt.Errorf("no existing %s ZSK found", keySet)
	}
	slog.Info("[ROLLOVER] Starting automatic ZSK rollover", "domain", domain, "key_set", keySet, "old_key_id", oldZSK.ID)

	// Verified backup of the old key first (R-027, RA6X-023): the pre-publish and
	// signing phases load the old ZSK from it by ID.
	keyGen := rm.keyGen()
	if keySet == statepkg.KeySetPrimary {
		if err := rm.BackupKey(domain, "zsk", oldZSK.ID); err != nil {
			return fmt.Errorf("backing up old primary ZSK before rollover: %w", err)
		}
	} else if _, _, err := keyGen.LoadKeyPairByID(domain, "zsk", oldZSK.ID); err != nil {
		return fmt.Errorf("verifying old parallel ZSK before rollover: %w", err)
	}

	// Stage the new ZSK with the EXISTING ZSK's algorithm, not the current
	// config default (R-039). If the operator changed [dnssec].algorithm after
	// the zone was signed, the default would mint a new ZSK in the new algorithm
	// while the KSK stays the old one — an unintended algorithm mismatch that
	// must instead go through the dedicated `rollover algorithm` flow. The live
	// pair is untouched until the record below is on disk (RA6X-002).
	newZSK, err := keyGen.StageZSK(domain, oldZSK.Algorithm)
	if err != nil {
		return fmt.Errorf("generating new ZSK: %w", err)
	}

	rm.state.Mutate(func() {
		zoneState.Rollover = &statepkg.RolloverState{
			Type:     "zsk",
			KeySet:   keySet,
			State:    statepkg.ZSKRolloverStatePrePublish,
			OldKeyID: oldZSK.ID,
			NewKeyID: newZSK.ID,
			Started:  time.Now().UTC(),
			Action:   fmt.Sprintf("Automatic: new ZSK is pre-published, will switch to signing in %s", humanizeRolloverDelay(rm.cfg.DNSSEC.RolloverSwitch.Duration)),
		}
		zoneState.ForceResign = true

		// Don't update zoneState.ZSK yet - we keep signing with old key during pre-publish
	})

	metricType := "zsk"
	if keySet == statepkg.KeySetParallel {
		metricType = "zsk-parallel"
	}
	metrics.RecordRolloverOperation(domain, metricType, "start")
	if err := rm.state.Save(); err != nil {
		if !fsutil.IsCommitted(err) {
			rm.state.Mutate(func() {
				zoneState.Rollover = nil
				zoneState.ForceResign = false
			})
			return fmt.Errorf("saving ZSK rollover state (no live key was changed; staged key %d left at %s): %w",
				newZSK.ID, keyGen.taggedBase(domain, "zsk", newZSK.ID), err)
		}
		slog.Warn("[ROLLOVER] rollover state saved but its durability across power loss is uncertain", "domain", domain, "error", err)
	}

	// The live ZSK slot holds the NEW key during pre-publish (signing loads the
	// old one by ID from its tag-named copy).
	if keySet == statepkg.KeySetParallel {
		return nil
	}
	return rm.activateRecorded(domain, keyGen, "zsk", newZSK.ID)
}

// humanizeRolloverDelay renders a rollover delay for the operator-facing Action
// string: whole days when >= a day, otherwise the raw duration (test configs use
// seconds). Built from the configured RolloverSwitch rather than a hardcoded
// "7 days" so the message tracks the actual config (R-014).
func humanizeRolloverDelay(d time.Duration) string {
	if d >= 24*time.Hour {
		return fmt.Sprintf("%.0f day(s)", d.Hours()/24)
	}
	return d.String()
}

// dnskeyTTLFloor is the minimum time that must elapse after a phase's DNSKEY
// RRset is published before the rollover advances, so resolvers have had time to
// (a) cache the pre-published key and (b) let cached RRSIGs by the retiring key
// age out. It uses the DNSKEY TTL ACTUALLY published for this zone (recorded at
// sign time in zoneState.PublishedDNSKEYTTL), so a zone whose dnskey_ttl = 0 and
// whose SOA TTL exceeds 24h is not advanced early against a hardcoded floor
// (R-006). Falls back to the configured TTL, then a conservative 24h, for old
// state that predates the recorded field.
func (rm *RolloverManager) dnskeyTTLFloor(zoneState *statepkg.ZoneState) time.Duration {
	var ttl time.Duration
	if zoneState != nil && zoneState.PublishedDNSKEYTTL > 0 {
		ttl = time.Duration(zoneState.PublishedDNSKEYTTL) * time.Second
	}
	if cfgTTL := time.Duration(rm.cfg.DNSSEC.DNSKEYTtl) * time.Second; cfgTTL > ttl {
		ttl = cfgTTL
	}
	if ttl <= 0 {
		return 24 * time.Hour
	}
	return ttl
}

// zskRetireFloor is the minimum time after a ZSK's signatures were first published
// in the signing phase before the old ZSK may be dropped: the larger of the
// DNSKEY-TTL floor (R-006) and the largest signed RRset TTL (R-007), since a data
// RRSIG by the retiring key stays cached for its RRset's TTL.
func (rm *RolloverManager) zskRetireFloor(zoneState *statepkg.ZoneState) time.Duration {
	floor := rm.dnskeyTTLFloor(zoneState)
	if zoneState != nil {
		if rrsig := time.Duration(zoneState.PublishedMaxRRSIGTTL) * time.Second; rrsig > floor {
			floor = rrsig
		}
	}
	return floor
}

func (rm *RolloverManager) handleZSKRolloverState(domain string, zoneState *statepkg.ZoneState) error {
	rollover := zoneState.Rollover
	keySet := rollover.RolloverKeySet()
	now := time.Now().UTC()

	switchDuration := rm.cfg.DNSSEC.RolloverSwitch.Duration
	prepublishDuration := rm.cfg.DNSSEC.RolloverPrepublish.Duration

	// stampPhasePublication records, once per phase, when the phase's key set
	// was first CONFIRMED served (RA6X-004) and the cache horizon the phase
	// must wait out (RA6X-027): every earlier generation's horizon plus the
	// floor after this publication. Re-signs of the same set do not move it.
	stampPhasePublication := func(floor time.Duration, horizons ...time.Time) error {
		if !rollover.PhaseFirstSigned.IsZero() {
			return nil
		}
		published := zoneState.PublishedAt
		horizon := published.Add(floor)
		for _, h := range horizons {
			if h.After(horizon) {
				horizon = h
			}
		}
		rm.state.Mutate(func() {
			rollover.PhaseFirstSigned = published
			rollover.PhaseHorizon = horizon
		})
		return rm.state.Save()
	}

	switch rollover.State {
	case statepkg.ZSKRolloverStatePrePublish:
		// Advance to "signing" only when ALL of the following hold (R-011):
		//  (1) the pre-publish phase has lasted at least the switch duration;
		//  (2) a generation signed after the phase began has been CONFIRMED
		//      served (not merely written) — else the new ZSK was never published;
		//  (3) the cache horizon has passed: every DNSKEY RRset a resolver may
		//      still hold — including earlier, longer-TTL generations — has
		//      expired, measured from the phase's first confirmed publication.
		phaseStart := rollover.Started
		if now.Sub(phaseStart) < switchDuration {
			return nil
		}
		if !zoneState.PublishedSince(phaseStart) {
			slog.Debug("[ROLLOVER] ZSK pre_publish: waiting for the pre-published key set to be confirmed served", "domain", domain)
			return nil
		}
		if err := stampPhasePublication(rm.dnskeyTTLFloor(zoneState), zoneState.DNSKEYCacheHorizon); err != nil {
			return err
		}
		if now.Before(rollover.PhaseHorizon) {
			slog.Debug("[ROLLOVER] ZSK pre_publish: waiting for cached DNSKEY RRsets to expire", "domain", domain, "until", rollover.PhaseHorizon.Format(time.RFC3339))
			return nil
		}

		slog.Info("[ROLLOVER] ZSK rollover: switching to new key", "domain", domain, "new_key_id", rollover.NewKeyID)
		var newZSK *dns.DNSKEY
		var err error
		if keySet == statepkg.KeySetParallel {
			newZSK, _, err = rm.keyGen().LoadKeyPairByID(domain, "zsk", rollover.NewKeyID)
		} else {
			newZSK, _, err = rm.keyGen().EnsureLiveKey(domain, "zsk", rollover.NewKeyID)
		}
		if err != nil {
			return fmt.Errorf("loading new %s ZSK: %w", keySet, err)
		}
		rm.state.Mutate(func() {
			rollover.State = statepkg.ZSKRolloverStateSigning
			rollover.PhaseStarted = now             // gate the signing phase from here (R-011)
			rollover.PhaseFirstSigned = time.Time{} // the signing phase stamps its own first publication
			rollover.PhaseHorizon = time.Time{}
			rollover.Action = "Automatic: signing with new ZSK, old ZSK still published"
			zoneState.SetZSKForSet(keySet, &statepkg.KeyState{
				ID: newZSK.KeyTag(),
				// Algorithm comes from the key itself — the config may
				// have changed since this key was generated.
				Algorithm:   AlgorithmName(newZSK.Algorithm),
				Created:     rollover.Started,
				Expires:     rollover.Started.Add(rm.cfg.GetZoneZSKLifetime(domain)),
				RolloverDue: rollover.Started.Add(time.Duration(float64(rm.cfg.GetZoneZSKLifetime(domain)) * 0.75)),
			})
			zoneState.ForceResign = true
		})
		return rm.state.Save()

	case statepkg.ZSKRolloverStateSigning:
		// Complete only when ALL hold (R-011): the signing phase has dwelled long
		// enough, the new ZSK's signatures were CONFIRMED served after the switch,
		// and the cache horizon has passed — no resolver still holds a DNSKEY
		// RRset or a data/denial signature by the retiring ZSK (R-007, RA6X-027).
		phaseStart := rollover.PhaseStarted
		if phaseStart.IsZero() {
			phaseStart = rollover.Started // old state files predating phase_started
		}
		signingDuration := prepublishDuration - switchDuration
		if signingDuration <= 0 {
			signingDuration = switchDuration // defensive; R-014 enforces switch < prepublish
		}
		if now.Sub(phaseStart) < signingDuration {
			return nil
		}
		if !zoneState.PublishedSince(phaseStart) {
			slog.Debug("[ROLLOVER] ZSK signing: waiting for the new ZSK's signatures to be confirmed served", "domain", domain)
			return nil
		}
		if err := stampPhasePublication(rm.zskRetireFloor(zoneState), zoneState.DNSKEYCacheHorizon, zoneState.RRSIGCacheHorizon); err != nil {
			return err
		}
		if now.Before(rollover.PhaseHorizon) {
			slog.Debug("[ROLLOVER] ZSK signing: waiting for cached signatures by the old ZSK to expire", "domain", domain, "until", rollover.PhaseHorizon.Format(time.RFC3339))
			return nil
		}

		slog.Info("[ROLLOVER] ZSK rollover: completing", "domain", domain)
		// Clear rollover state; the next sign drops the old ZSK from the
		// published DNSKEY RRset.
		rm.state.Mutate(func() {
			zoneState.Rollover = nil
			zoneState.ForceResign = true
			zoneState.ClearTransientWarnings()
		})
		metricType := "zsk"
		if keySet == statepkg.KeySetParallel {
			metricType = "zsk-parallel"
		}
		metrics.RecordRolloverOperation(domain, metricType, "complete")
		slog.Info("[ROLLOVER] ZSK rollover completed automatically", "domain", domain)
		return rm.state.Save()
	}

	return nil
}

// BackupKey guarantees a complete, verified tag-named copy of the live key for
// the role before a rollover replaces it (RA6X-023): both halves present and
// parseable, owner/role/algorithm as expected, the private half corresponding
// to the public one, and durably written. A missing or damaged private half is
// repaired atomically from the verified live pair with the damaged file set
// aside; a slot holding a different key (tag collision) is never overwritten.
// keyID is the identity the persisted state records for the live key; a live
// pair with any other tag is refused so a rollover never backs up — and then
// replaces — a key the state does not name (RA6X-002).
func (rm *RolloverManager) BackupKey(domain, keyType string, keyID uint16) error {
	live, err := rm.keyGen().ensureVerifiedBackup(domain, keyType)
	if err != nil {
		return err
	}
	if live.KeyTag() != keyID {
		return fmt.Errorf("live %s key for %s has key tag %d but the recorded state names key %d; refusing to roll over an unrecorded key (run `sigillum-signer sign` to reconcile first)",
			keyType, domain, live.KeyTag(), keyID)
	}
	return nil
}

// GetRolloverStatus returns the current rollover status for a domain
func (rm *RolloverManager) GetRolloverStatus(domain string) *statepkg.RolloverState {
	zoneState := rm.state.GetZone(domain)
	if zoneState == nil {
		return nil
	}
	return zoneState.Rollover
}

// StartAlgorithmRollover begins an algorithm rollover for a domain: it
// generates a new KSK and ZSK with the target algorithm and signs with both
// algorithms until completion. Both new pairs form ONE transaction (RA6X-002):
// each is staged and verified before the single rollover record naming all
// four generations is saved, and neither live pair changes before that save. A
// failure staging the ZSK after the KSK leaves the old generation live and
// unrecorded; a failure or crash after the save is repaired by the next signing
// run, which re-activates whichever recorded pair is not yet live.
func (rm *RolloverManager) StartAlgorithmRollover(domain, targetAlgorithm string) error {
	zoneState := rm.state.GetZone(domain)
	if zoneState == nil {
		return fmt.Errorf("zone %s not found", domain)
	}

	if zoneState.Rollover != nil {
		return fmt.Errorf("rollover already in progress")
	}

	// A zone whose key init previously failed can be present only as a keyless
	// placeholder (see SignAll / R-033). Guard against the nil deref the way the
	// KSK-rollover path does, so an algorithm rollover on such a zone returns a
	// descriptive error instead of panicking (R-025).
	if zoneState.KSK == nil || zoneState.ZSK == nil {
		return fmt.Errorf("zone %s has no usable keys (key initialization previously failed); fix the underlying issue and re-run `sigillum-signer sign` before attempting an algorithm rollover", domain)
	}

	oldAlgorithm := zoneState.KSK.Algorithm
	if oldAlgorithm == targetAlgorithm {
		return fmt.Errorf("zone already using algorithm %s", targetAlgorithm)
	}
	if zoneState.ParallelKSK != nil && zoneState.ParallelKSK.Algorithm == targetAlgorithm {
		// The zone already carries the target algorithm as its permanent
		// parallel pair: make that pair the zone's pair and retire the
		// current primary, instead of minting a second pair of the same
		// algorithm.
		return rm.adoptParallelPair(domain, zoneState)
	}
	oldKSKState := zoneState.KSK
	oldZSKState := zoneState.ZSK

	slog.Info("[ROLLOVER] Starting algorithm rollover",
		"domain", domain,
		"old_algorithm", oldAlgorithm,
		"new_algorithm", targetAlgorithm)

	// Verified backups of both old keys first (R-027, RA6X-023): an algorithm
	// rollover must sign with both old and new algorithm keys (RFC 6840 §5.11),
	// so losing either old key would emit a zone missing signatures for a
	// signaled algorithm.
	if err := rm.BackupKey(domain, "ksk", oldKSKState.ID); err != nil {
		return fmt.Errorf("backing up old KSK before algorithm rollover: %w", err)
	}
	if err := rm.BackupKey(domain, "zsk", oldZSKState.ID); err != nil {
		return fmt.Errorf("backing up old ZSK before algorithm rollover: %w", err)
	}

	// Stage both new pairs; nothing live changes until both are verified and the
	// record is saved.
	keyGen := rm.keyGen()
	newKSK, err := keyGen.StageKSK(domain, targetAlgorithm)
	if err != nil {
		return fmt.Errorf("generating new KSK: %w", err)
	}
	newZSK, err := keyGen.StageZSK(domain, targetAlgorithm)
	if err != nil {
		return fmt.Errorf("generating new ZSK (old keys remain live; staged KSK %d left at %s): %w",
			newKSK.ID, keyGen.taggedBase(domain, "ksk", newKSK.ID), err)
	}

	rm.state.Mutate(func() {
		zoneState.Rollover = &statepkg.RolloverState{
			Type:         "algorithm",
			State:        statepkg.AlgoRolloverStateDSAddWait,
			OldKeyID:     oldKSKState.ID,
			NewKeyID:     newKSK.ID,
			OldZSKID:     oldZSKState.ID,
			NewZSKID:     newZSK.ID,
			OldAlgorithm: oldAlgorithm,
			NewAlgorithm: targetAlgorithm,
			Started:      time.Now().UTC(),
			Action: fmt.Sprintf("Automatic: do NOT publish the new DS yet — the new algorithm's keys and signatures must first be confirmed served and cached data must expire; "+
				"status reports when the new DS (algorithm %s) may be published (registrar automation adds it then); afterwards run: sigillum-signer rollover complete %s", targetAlgorithm, domain),
		}

		// Update keys to new algorithm (old keys are backed up and will be used during rollover)
		zoneState.KSK = newKSK
		zoneState.ZSK = newZSK
		zoneState.ForceResign = true
	})

	metrics.RecordRolloverOperation(domain, "algorithm", "start")
	if err := rm.state.Save(); err != nil {
		if !fsutil.IsCommitted(err) {
			rm.state.Mutate(func() {
				zoneState.KSK = oldKSKState
				zoneState.ZSK = oldZSKState
				zoneState.Rollover = nil
				zoneState.ForceResign = false
			})
			return fmt.Errorf("saving algorithm rollover state (no live key was changed; staged keys left at %s and %s): %w",
				keyGen.taggedBase(domain, "ksk", newKSK.ID), keyGen.taggedBase(domain, "zsk", newZSK.ID), err)
		}
		slog.Warn("[ROLLOVER] rollover state saved but its durability across power loss is uncertain", "domain", domain, "error", err)
	}

	if err := rm.activateRecorded(domain, keyGen, "ksk", newKSK.ID); err != nil {
		return err
	}
	return rm.activateRecorded(domain, keyGen, "zsk", newZSK.ID)
}

// adoptParallelPair starts an algorithm rollover to the algorithm of the
// zone's permanent parallel pair. That pair becomes the zone's pair and the
// current primary pair becomes the rollover's old generation, so the ordinary
// sequence (new DS at every parent server, old DS removed, parent DS TTL,
// retirement) ends with the zone signed by the former parallel algorithm
// alone. No key is generated: a DS already published for the parallel KSK
// stays valid, and resolvers see the same four keys and both signatures until
// the old pair is retired.
//
// It is the same transaction as any other rollover start (RA6X-002). The
// primary pair gets verified tag-named copies, which the rollover signing
// path loads by ID, before the single record naming all four generations is
// saved; the live slots change only after that save, and a failure or crash
// in between is repaired by the next signing run from the tag-named copies
// the parallel pair has always lived in.
func (rm *RolloverManager) adoptParallelPair(domain string, zoneState *statepkg.ZoneState) error {
	if !zoneState.HasParallelSigning() || zoneState.ParallelZSK.Algorithm != zoneState.ParallelKSK.Algorithm {
		return fmt.Errorf("zone %s has an incomplete or mismatched permanent parallel pair; repair that state before rolling to its algorithm", domain)
	}
	oldKSKState, oldZSKState := zoneState.KSK, zoneState.ZSK
	newKSKState, newZSKState := zoneState.ParallelKSK, zoneState.ParallelZSK
	oldAlgorithm, newAlgorithm := oldKSKState.Algorithm, newKSKState.Algorithm
	if zoneState.ParallelDS.Withheld {
		// The rollover ends with this pair's DS as the zone's only one.
		return fmt.Errorf("the %s DS is withheld (%s), and a zone cannot be rolled to an algorithm whose DS is not to be published; run `sigillum-signer parallel ds %s publish` first",
			newAlgorithm, withheldReason(zoneState.ParallelDS), domain)
	}

	slog.Info("[ROLLOVER] Starting algorithm rollover to the zone's permanent parallel pair",
		"domain", domain,
		"old_algorithm", oldAlgorithm,
		"new_algorithm", newAlgorithm,
		"new_ksk_id", newKSKState.ID,
		"new_zsk_id", newZSKState.ID)

	if err := rm.BackupKey(domain, "ksk", oldKSKState.ID); err != nil {
		return fmt.Errorf("backing up old KSK before algorithm rollover: %w", err)
	}
	if err := rm.BackupKey(domain, "zsk", oldZSKState.ID); err != nil {
		return fmt.Errorf("backing up old ZSK before algorithm rollover: %w", err)
	}
	keyGen := rm.keyGen()
	if _, _, err := keyGen.LoadKeyPairByID(domain, "ksk", newKSKState.ID); err != nil {
		return fmt.Errorf("verifying parallel KSK before making it the zone's KSK: %w", err)
	}
	if _, _, err := keyGen.LoadKeyPairByID(domain, "zsk", newZSKState.ID); err != nil {
		return fmt.Errorf("verifying parallel ZSK before making it the zone's ZSK: %w", err)
	}

	// The adopted keys are usually long served, and the instant from which
	// their DS may be at the parent is already on record for the parallel
	// pair: it is this rollover's propagation horizon, so the operator is not
	// asked to hold back a DS that may have been published for months. When
	// the pair has not been confirmed served yet the horizon stays unset and
	// is stamped from the next confirmed publication, as for new keys.
	if err := rm.stampParallelPropagation(zoneState); err != nil && !fsutil.IsCommitted(err) {
		return fmt.Errorf("recording the parallel pair's propagation before the rollover: %w", err)
	}
	parallelDS := zoneState.ParallelDS
	horizon := parallelDS.SafeAfter
	var firstServed time.Time
	if !horizon.IsZero() {
		firstServed = zoneState.PublishedAt
	}

	oldForceResign := zoneState.ForceResign
	rm.state.Mutate(func() {
		zoneState.Rollover = &statepkg.RolloverState{
			Type:             "algorithm",
			State:            statepkg.AlgoRolloverStateDSAddWait,
			OldKeyID:         oldKSKState.ID,
			NewKeyID:         newKSKState.ID,
			OldZSKID:         oldZSKState.ID,
			NewZSKID:         newZSKState.ID,
			OldAlgorithm:     oldAlgorithm,
			NewAlgorithm:     newAlgorithm,
			Started:          time.Now().UTC(),
			PhaseFirstSigned: firstServed,
			PhaseHorizon:     horizon,
			DSAddPushedAt:    parallelDS.PushedAt,
			AdoptedParallel:  true,
			Action: fmt.Sprintf("The zone's existing %s pair is now its primary pair and both algorithms keep signing; "+
				"once the DS for %s KSK %d is at every parent server run: sigillum-signer rollover complete %s",
				newAlgorithm, newAlgorithm, newKSKState.ID, domain),
		}
		zoneState.KSK = newKSKState
		zoneState.ZSK = newZSKState
		zoneState.ParallelKSK = nil
		zoneState.ParallelZSK = nil
		zoneState.ParallelDS = statepkg.ParallelDSState{}
		zoneState.ForceResign = true
	})

	metrics.RecordRolloverOperation(domain, "algorithm", "start")
	if err := rm.state.Save(); err != nil {
		if !fsutil.IsCommitted(err) {
			rm.state.Mutate(func() {
				zoneState.KSK = oldKSKState
				zoneState.ZSK = oldZSKState
				zoneState.ParallelKSK = newKSKState
				zoneState.ParallelZSK = newZSKState
				zoneState.ParallelDS = parallelDS
				zoneState.Rollover = nil
				zoneState.ForceResign = oldForceResign
			})
			return fmt.Errorf("saving algorithm rollover state (no key was changed; both pairs keep signing): %w", err)
		}
		slog.Warn("[ROLLOVER] rollover state saved but its durability across power loss is uncertain", "domain", domain, "error", err)
	}

	if err := rm.activateRecorded(domain, keyGen, "ksk", newKSKState.ID); err != nil {
		return err
	}
	return rm.activateRecorded(domain, keyGen, "zsk", newZSKState.ID)
}

// withheldReason renders why a parallel DS is withheld for a message.
func withheldReason(p statepkg.ParallelDSState) string {
	if p.WithheldReason == "" {
		return "no reason recorded"
	}
	return p.WithheldReason
}

// CancelAlgorithmRollover undoes an algorithm rollover that has not begun
// removing the old DS (algo_ds_add_wait, algo_ds_propagation_wait) and
// restores the configuration the zone had before it. restoredParallel reports
// which of the two that was.
//
// In those phases the zone is signed by two complete pairs and the parent may
// hold a DS for either, which is exactly the state of permanent parallel
// signing with the roles reversed. Cancelling therefore changes no record a
// resolver can see: the old pair becomes the zone's pair again (state and
// live slots) and the new pair becomes its permanent parallel pair, keeping
// the propagation horizon and the registrar's DS marker it had as the
// rollover's new pair.
//
// A rollover that had adopted the zone's parallel pair ends there: the zone
// is dual-signed as before. Any other rollover generated the new pair, so the
// same transaction starts that pair's removal, which takes its DS off the
// parent (if it ever got there) and waits out the parent DS TTL before the
// keys leave the zone (CheckParallelRollover).
//
// From algo_old_ds_removal_wait on the old DS may already be gone, and
// reversing that is a rollover of its own: such a rollover is completed and
// then reversed. A zone that kept its parallel pair through a rollover to a
// third algorithm has no free slot for the new pair and is refused as well.
func (rm *RolloverManager) CancelAlgorithmRollover(domain string) (restoredParallel bool, err error) {
	zoneState := rm.state.GetZone(domain)
	if zoneState == nil {
		return false, fmt.Errorf("zone %s not found", domain)
	}
	r := zoneState.Rollover
	if r == nil {
		return false, fmt.Errorf("no rollover in progress")
	}
	if r.Type != "algorithm" {
		return false, fmt.Errorf("only an algorithm rollover can be cancelled; the current rollover is of type %q", r.Type)
	}
	if r.State != statepkg.AlgoRolloverStateDSAddWait && r.State != statepkg.AlgoRolloverStateDSPropagation {
		return false, fmt.Errorf("the rollover is in phase %s: the old DS is being removed or is gone, so it can no longer be cancelled; let it finish, then reverse it with `sigillum-signer rollover algorithm %s %s`",
			r.State, domain, r.OldAlgorithm)
	}
	if zoneState.KSK == nil || zoneState.ZSK == nil {
		return false, fmt.Errorf("zone %s has no usable keys", domain)
	}
	if zoneState.ParallelKSK != nil || zoneState.ParallelZSK != nil {
		return false, fmt.Errorf("zone %s also has a permanent parallel pair; cancelling would need that place for the %s pair. Finish the rollover and reverse it with `sigillum-signer rollover algorithm %s %s`",
			domain, r.NewAlgorithm, domain, r.OldAlgorithm)
	}
	newKSKState, newZSKState := zoneState.KSK, zoneState.ZSK

	slog.Info("[ROLLOVER] Cancelling algorithm rollover", "domain", domain,
		"restored_algorithm", r.OldAlgorithm, "cancelled_algorithm", r.NewAlgorithm, "adopted_parallel", r.AdoptedParallel)

	// The new pair moves from the live slots to its tag-named copies, where a
	// parallel pair lives; the old pair comes back from its own.
	if err := rm.BackupKey(domain, "ksk", newKSKState.ID); err != nil {
		return false, fmt.Errorf("verifying the %s KSK before cancelling: %w", r.NewAlgorithm, err)
	}
	if err := rm.BackupKey(domain, "zsk", newZSKState.ID); err != nil {
		return false, fmt.Errorf("verifying the %s ZSK before cancelling: %w", r.NewAlgorithm, err)
	}
	keyGen := rm.keyGen()
	oldKSKState, err := keyGen.KeyStateByID(domain, "ksk", r.OldKeyID)
	if err != nil {
		return false, fmt.Errorf("loading the %s KSK to restore it: %w", r.OldAlgorithm, err)
	}
	oldZSKState, err := keyGen.KeyStateByID(domain, "zsk", r.OldZSKID)
	if err != nil {
		return false, fmt.Errorf("loading the %s ZSK to restore it: %w", r.OldAlgorithm, err)
	}

	record := *r
	oldForceResign := zoneState.ForceResign
	oldWarnings := append([]string(nil), zoneState.Warnings...)
	var removal *statepkg.RolloverState
	if !record.AdoptedParallel {
		removal = parallelRemovalRecord(newKSKState, newZSKState, record.ParentDSTTL)
	}
	rm.state.Mutate(func() {
		zoneState.KSK = oldKSKState
		zoneState.ZSK = oldZSKState
		zoneState.ParallelKSK = newKSKState
		zoneState.ParallelZSK = newZSKState
		zoneState.ParallelDS = statepkg.ParallelDSState{SafeAfter: record.PhaseHorizon, PushedAt: record.DSAddPushedAt}
		zoneState.Rollover = removal
		zoneState.ForceResign = true
		zoneState.ClearTransientWarnings()
	})
	metrics.RecordRolloverOperation(domain, "algorithm", "cancel")
	if err := rm.state.Save(); err != nil {
		if !fsutil.IsCommitted(err) {
			rm.state.Mutate(func() {
				zoneState.KSK = newKSKState
				zoneState.ZSK = newZSKState
				zoneState.ParallelKSK = nil
				zoneState.ParallelZSK = nil
				zoneState.ParallelDS = statepkg.ParallelDSState{}
				zoneState.Rollover = &record
				zoneState.ForceResign = oldForceResign
				zoneState.Warnings = oldWarnings
			})
			return false, fmt.Errorf("saving the cancelled rollover (no key was changed; the rollover is still in progress): %w", err)
		}
		slog.Warn("[ROLLOVER] cancelled rollover saved but its durability across power loss is uncertain", "domain", domain, "error", err)
	}

	// From here the cancellation is on record; a failure to switch a live
	// slot back is repaired by the next signing run, as the error says.
	if err := rm.activateRecorded(domain, keyGen, "ksk", oldKSKState.ID); err != nil {
		return record.AdoptedParallel, fmt.Errorf("the rollover is cancelled, but %w", err)
	}
	if err := rm.activateRecorded(domain, keyGen, "zsk", oldZSKState.ID); err != nil {
		return record.AdoptedParallel, fmt.Errorf("the rollover is cancelled, but %w", err)
	}
	return record.AdoptedParallel, nil
}

// CompleteAlgorithmRollover moves an algorithm rollover from
// algo_ds_add_wait into its safe retirement sequence (RFC 6781 §4.1.4,
// RA6X-003): the caller has established that the new-algorithm DS is present
// at every parent server. Both algorithms keep signing everything while
// CheckAlgorithmRollover waits out the parent DS TTL, waits for the
// old-algorithm DS to disappear from every parent server plus another DS
// TTL, and only then drops the old-algorithm keys and signatures.
func (rm *RolloverManager) CompleteAlgorithmRollover(domain string, dsObservedAt time.Time, parentDSTTL uint32) error {
	zoneState := rm.state.GetZone(domain)
	if zoneState == nil {
		return fmt.Errorf("zone %s not found", domain)
	}

	if zoneState.Rollover == nil {
		return fmt.Errorf("no rollover in progress")
	}

	if zoneState.Rollover.Type != "algorithm" {
		return fmt.Errorf("current rollover is not algorithm type")
	}
	if zoneState.Rollover.State != statepkg.AlgoRolloverStateDSAddWait {
		return fmt.Errorf("rollover not in algo_ds_add_wait state (currently %s; retirement is automatic from here)", zoneState.Rollover.State)
	}
	if parentDSTTL == 0 {
		parentDSTTL = rm.cfg.ParentDSTTLFallbackSeconds()
	}

	slog.Info("[ROLLOVER] Algorithm rollover: new DS present at the parent; waiting out the parent DS TTL",
		"domain", domain,
		"old_algorithm", zoneState.Rollover.OldAlgorithm,
		"new_algorithm", zoneState.Rollover.NewAlgorithm)

	if err := rm.stampNewKeyPropagation(zoneState); err != nil {
		return err
	}
	rm.state.Mutate(func() {
		r := zoneState.Rollover
		r.State = statepkg.AlgoRolloverStateDSPropagation
		r.DSObservedAt = dsObservedAt.UTC()
		r.ParentDSTTL = parentDSTTL
		r.PhaseStarted = time.Now().UTC()
		r.Action = fmt.Sprintf("Automatic: both algorithms stay published until %s (parent DS TTL); then the OLD DS (algorithm %s) is removed at the registrar once the new keys have propagated",
			r.DSObservedAt.Add(time.Duration(parentDSTTL)*time.Second).Format(time.RFC3339), r.OldAlgorithm)
		zoneState.ClearTransientWarnings()
	})
	metrics.RecordRolloverOperation(domain, "algorithm", "ds_propagation")
	return rm.state.Save()
}

// pushOldDSRemoval asks the injected registrar automation (if any) to
// replace the parent's DS set with the new-only set for a KSK rollover past
// ds_add_wait or an algorithm rollover in its old-DS-removal phase
// (RDAYBLUEX-007) — but only once the generation carrying the new key(s)
// has propagated (RM51X-001). It is idempotent: a success is recorded in
// DSRemovalPushedAt and never repeated; a failure is left for the publisher
// to surface as a zone warning and is retried on the next check. settled
// reports whether nothing more is owed to the parent: no automation at all,
// or the update done. The phase itself never advances on the push.
func (rm *RolloverManager) pushOldDSRemoval(domain string, zoneState *statepkg.ZoneState) (settled bool, err error) {
	r := zoneState.Rollover
	if rm.publisher == nil || r == nil {
		return true, nil
	}
	if !r.DSRemovalPushedAt.IsZero() {
		return true, nil
	}
	now := time.Now().UTC()
	if ok, reason := rm.newKeysPropagated(zoneState, now); !ok {
		slog.Debug("[ROLLOVER] registrar DS update to the new-only set deferred", "domain", domain, "reason", reason)
		return false, nil
	}
	published, err := rm.publisher.PublishDS(domain, OpRolloverOldDSRemoval)
	if err != nil {
		slog.Warn("[ROLLOVER] registrar DS update to the new-only set failed; retrying next cycle (the old DS stays at the parent until it succeeds)",
			"domain", domain, "type", r.Type, "error", err)
		return false, nil
	}
	if !published {
		// No registrar automation for this zone: the operator removes the
		// old DS by hand, guided by the Action text.
		return true, nil
	}
	rm.state.Mutate(func() {
		r.DSRemovalPushedAt = now
		switch r.Type {
		case "algorithm":
			r.Action = fmt.Sprintf("Automatic: registrar asked to hold only the new DS (algorithm %s); the old-algorithm keys are retired one parent DS TTL after the old DS is gone from every parent server", r.NewAlgorithm)
		default:
			r.Action = "Automatic: registrar asked to hold only the new DS; the rollover ends once the retired zone is confirmed served"
		}
	})
	return true, rm.state.Save()
}

// advanceAlgorithmDSAdd runs the automatic part of algo_ds_add_wait
// (RFC 6781 §4.1.4, RM51X-001): the new-algorithm DS may be published only
// once the new keys and signatures have propagated. Registrar automation
// then adds it (once, recorded in DSAddPushedAt; a failure is retried every
// cycle); otherwise the operator is asked. The Action text always states
// the current situation; state is saved only when it changes.
func (rm *RolloverManager) advanceAlgorithmDSAdd(domain string, zoneState *statepkg.ZoneState, now time.Time) error {
	r := zoneState.Rollover
	manual := fmt.Sprintf("Publish new DS record (algorithm %s) at registrar, then run: sigillum-signer rollover complete %s", r.NewAlgorithm, domain)
	var action string
	ok, reason := rm.newKeysPropagated(zoneState, now)
	switch {
	case !ok:
		action = fmt.Sprintf("Automatic: do NOT publish the new DS yet — %s; the new DS (algorithm %s) may be published after that (registrar automation adds it then), followed by: sigillum-signer rollover complete %s",
			reason, r.NewAlgorithm, domain)
	case !r.DSAddPushedAt.IsZero():
		action = fmt.Sprintf("Registrar automation added the new DS (algorithm %s); once it is at every parent server run: sigillum-signer rollover complete %s", r.NewAlgorithm, domain)
	case rm.publisher == nil:
		action = manual
	default:
		published, err := rm.publisher.PublishDS(domain, OpRolloverNewDSAdd)
		switch {
		case err != nil:
			slog.Warn("[ROLLOVER] Algorithm rollover: registrar DS add failed; retrying next cycle", "domain", domain, "error", err)
			action = fmt.Sprintf("Registrar automation could not add the new DS (algorithm %s) and retries every cycle; alternatively publish it yourself, then run: sigillum-signer rollover complete %s", r.NewAlgorithm, domain)
		case published:
			rm.state.Mutate(func() { r.DSAddPushedAt = now })
			action = fmt.Sprintf("Registrar automation added the new DS (algorithm %s); once it is at every parent server run: sigillum-signer rollover complete %s", r.NewAlgorithm, domain)
		default:
			action = manual
		}
	}
	if r.Action == action && (r.DSAddPushedAt.IsZero() || !r.DSAddPushedAt.Equal(now)) {
		return nil
	}
	rm.state.Mutate(func() { r.Action = action })
	return rm.state.Save()
}

// effectiveParentDSTTL is the wait a persisted parent DS TTL imposes
// (RDAYBLUEX-024): a legacy zero — written before the value was recorded, or
// by a version whose fallback truncated — never means "no wait"; it means the
// conservative default.
func effectiveParentDSTTL(seconds uint32) time.Duration {
	if seconds == 0 {
		return config.DefaultParentDSTTL
	}
	return time.Duration(seconds) * time.Second
}

// CheckAlgorithmRollover advances the automatic phases of an algorithm
// rollover (RA6X-003). It needs a parent-DS probe to see the old DS gone.
func (rm *RolloverManager) CheckAlgorithmRollover(domain string) error {
	zoneState := rm.state.GetZone(domain)
	if zoneState == nil || zoneState.Rollover == nil || zoneState.Rollover.Type != "algorithm" {
		return nil
	}
	r := zoneState.Rollover
	now := time.Now().UTC()
	ttl := effectiveParentDSTTL(r.ParentDSTTL)
	if err := rm.stampNewKeyPropagation(zoneState); err != nil {
		return err
	}
	switch r.State {
	case statepkg.AlgoRolloverStateDSAddWait:
		return rm.advanceAlgorithmDSAdd(domain, zoneState, now)
	case statepkg.AlgoRolloverStateDSPropagation:
		if now.Before(r.DSObservedAt.Add(ttl)) {
			return nil
		}
		rm.state.Mutate(func() {
			r.State = statepkg.AlgoRolloverStateOldDSRemoval
			r.PhaseStarted = now
			r.Action = fmt.Sprintf("Remove the OLD DS record (algorithm %s, key tag %d) at your registrar — %s; the old-algorithm keys are retired automatically one parent DS TTL after it is gone from every parent server",
				r.OldAlgorithm, r.OldKeyID, rm.oldDSRemovalAdvice(zoneState, now))
		})
		if err := rm.state.Save(); err != nil {
			return err
		}
		// The safe transition for registrar automation (RDAYBLUEX-007): the
		// parent's DS set may now become new-only, once the new keys have
		// propagated (RM51X-001).
		_, err := rm.pushOldDSRemoval(domain, zoneState)
		return err
	case statepkg.AlgoRolloverStateOldDSRemoval:
		if r.OldDSRemovedAt.IsZero() {
			// A failed or interrupted registrar update is retried until it
			// succeeds; the phase cannot advance while the old DS is served.
			if _, err := rm.pushOldDSRemoval(domain, zoneState); err != nil {
				return err
			}
			if rm.probe == nil {
				return nil
			}
			oldKSK, err := rm.keyGen().LoadPublicKeyByID(domain, "ksk", r.OldKeyID)
			if err != nil {
				return fmt.Errorf("loading old KSK %d to probe its DS: %w", r.OldKeyID, err)
			}
			obs, err := rm.probe.ProbeParentDS(domain, []*dns.DNSKEY{oldKSK})
			if err != nil {
				// The phase cannot advance until the probe succeeds; say so
				// where the operator looks (status) rather than at Debug
				// (RM51X-002).
				slog.Warn("[ROLLOVER] algorithm rollover: parent DS probe failed; retrying next cycle", "domain", domain, "state", r.State, "error", err)
				return rm.noteBlockedPhase(zoneState, fmt.Sprintf("the parent DS probe failed (%v); it is retried every cycle", err))
			}
			if err := rm.clearBlockedPhase(zoneState); err != nil {
				return err
			}
			if !obs.AbsentOnAll[r.OldKeyID] {
				return nil
			}
			ttlSeen := obs.TTL
			if ttlSeen == 0 {
				ttlSeen = r.ParentDSTTL
			}
			retireAfter := now.Add(effectiveParentDSTTL(maxUint32(ttlSeen, r.ParentDSTTL)))
			slog.Info("[ROLLOVER] Algorithm rollover: old DS gone from every parent server; waiting out the parent DS TTL before retiring the old algorithm",
				"domain", domain, "retire_after", retireAfter.Format(time.RFC3339))
			rm.state.Mutate(func() {
				r.OldDSRemovedAt = now
				if ttlSeen > r.ParentDSTTL {
					r.ParentDSTTL = ttlSeen
				}
				r.Action = fmt.Sprintf("Automatic: old DS gone; old-algorithm keys are retired after %s", retireAfter.Format(time.RFC3339))
			})
			return rm.state.Save()
		}
		if now.Before(r.OldDSRemovedAt.Add(effectiveParentDSTTL(r.ParentDSTTL))) {
			return nil
		}
		slog.Info("[ROLLOVER] Algorithm rollover: retiring the old-algorithm keys", "domain", domain, "old_algorithm", r.OldAlgorithm)
		rm.state.Mutate(func() {
			r.State = statepkg.AlgoRolloverStateRetiring
			r.PhaseStarted = now
			r.Action = "Automatic: old-algorithm keys removed from the zone; the rollover ends once that zone is confirmed served"
			zoneState.ForceResign = true
		})
		return rm.state.Save()
	case statepkg.AlgoRolloverStateRetiring:
		if !zoneState.PublishedSince(r.PhaseStarted) {
			return nil
		}
		slog.Info("[ROLLOVER] Algorithm rollover completed", "domain", domain,
			"note", "Old key files remain on disk for safety. You may delete them after removing the old DS from your registrar.")
		rm.state.Mutate(func() {
			zoneState.Rollover = nil
			zoneState.ClearTransientWarnings()
		})
		metrics.RecordRolloverOperation(domain, "algorithm", "complete")
		return rm.state.Save()
	}
	return nil
}

// blockedPhasePrefix marks the transient zone warning that explains why an
// automatic rollover phase is not advancing (RM51X-002). One such warning is
// kept per zone: a new reason replaces the previous one, and a probe that
// succeeds removes it.
const blockedPhasePrefix = "rollover is waiting: "

// noteBlockedPhase records why the current rollover phase cannot advance,
// replacing an earlier reason. State is saved only when the text changed.
func (rm *RolloverManager) noteBlockedPhase(zoneState *statepkg.ZoneState, reason string) error {
	msg := blockedPhasePrefix + reason
	changed := false
	rm.state.Mutate(func() {
		kept := zoneState.Warnings[:0:0]
		for _, w := range zoneState.Warnings {
			if strings.HasPrefix(w, blockedPhasePrefix) {
				if w == msg {
					kept = append(kept, w)
					continue
				}
				changed = true
				continue
			}
			kept = append(kept, w)
		}
		if !containsString(kept, msg) {
			kept = append(kept, msg)
			changed = true
		}
		zoneState.Warnings = kept
	})
	if !changed {
		return nil
	}
	return rm.state.Save()
}

// clearBlockedPhase removes the blocked-phase warning once the probe behind
// it succeeds. State is saved only when a warning was removed.
func (rm *RolloverManager) clearBlockedPhase(zoneState *statepkg.ZoneState) error {
	removed := false
	rm.state.Mutate(func() {
		kept := zoneState.Warnings[:0:0]
		for _, w := range zoneState.Warnings {
			if strings.HasPrefix(w, blockedPhasePrefix) {
				removed = true
				continue
			}
			kept = append(kept, w)
		}
		if removed {
			zoneState.Warnings = kept
		}
	})
	if !removed {
		return nil
	}
	return rm.state.Save()
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func maxUint32(a, b uint32) uint32 {
	if a > b {
		return a
	}
	return b
}
