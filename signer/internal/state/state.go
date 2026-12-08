package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/ptudor/sigillum-dnssec/signer/internal/fsutil"
)

// ErrStateFileMissing is returned by ReloadFromDisk when the state file that
// existed at the last successful load is gone. A missing file is not an
// empty update: the daemon fails the cycle closed and the operator recovers
// explicitly (restore the file, or restart the daemon to rebuild state from
// the key files on disk) (RA6X-026).
var ErrStateFileMissing = errors.New("state file is missing")

// State represents the daemon's persistent state
type State struct {
	mu    sync.RWMutex
	path  string
	Zones map[string]*ZoneState `json:"zones"`
	// Removed holds deletion markers: zones a CLI `remove` took out of
	// management, keyed by zone name with the removal time. A daemon whose
	// in-memory configuration predates the removal must not re-initialize
	// such a zone from that stale configuration (RA6X-025); the marker is
	// cleared when the zone is added again, or when a configuration loaded
	// after the removal still lists the zone (the operator re-added it).
	Removed map[string]time.Time `json:"removed,omitempty"`
	// fileSeen records that the state file existed at the last successful
	// load or save, so a later disappearance is detected (RA6X-026).
	fileSeen bool
	// base is the last disk image this State synchronized with, per zone: a
	// deep copy taken at load, replace, reload and after every committed
	// save. ReloadFromDisk merges three ways against it (RDAYBLUEX-019): a
	// field class that only the disk changed is adopted, one that only memory
	// changed is kept, and one both changed is resolved by a per-class rule.
	// Causality is therefore never inferred from signing time alone.
	base map[string]*ZoneState
}

// ZoneState represents the state of a single zone
type ZoneState struct {
	// Revision is a monotonic per-zone counter: every Save that persists a
	// change to the zone increments it past both the in-memory and the
	// last-synchronized disk value (RDAYBLUEX-019). Documents written before
	// the field existed load at revision 0 and are merged by content against
	// the base image, so they remain readable and mergeable.
	Revision uint64 `json:"revision,omitempty"`
	Path     string `json:"path"`
	Serial   uint32 `json:"serial"`
	// PublishedSerial is the SOA serial actually written to the signed
	// zone. Equal to Serial under serial_policy = "keep"; under "epoch" it
	// is bumped on every signing event so secondaries pick up refreshed
	// signatures. Serial keeps tracking the unsigned file for change
	// detection.
	PublishedSerial uint32    `json:"published_serial,omitempty"`
	LastSigned      time.Time `json:"last_signed"`
	// SourceModTime/SourceSize are the unsigned zone file's mtime and size
	// captured at PARSE time. They are the change-detection reference (NeedsSign
	// compares against these, not LastSigned): stamping the reference at parse
	// time means an edit that lands between parse and completion is still
	// detected next cycle, and it survives across LastSigned being set later
	// (R-022). Omitempty + absent-tolerant for state.json back-compat.
	SourceModTime time.Time `json:"source_mtime,omitempty"`
	SourceSize    int64     `json:"source_size,omitempty"`
	// SourceDigest is the SHA-256 (hex) of the exact source bytes that were
	// parsed and published at the last sign (RDAYBLUEX-016): the content
	// identity change detection uses when metadata alone cannot decide.
	// Optional: a state written before it existed loads with an empty digest
	// and establishes a baseline from the current file without re-signing.
	SourceDigest  string    `json:"source_digest,omitempty"`
	SignaturesExp time.Time `json:"signatures_expire"`
	// PublishedDNSKEYTTL is the TTL (seconds) of the DNSKEY RRset actually
	// published at the last sign. Rollover phase gating uses it so the cache-safe
	// wait matches what resolvers hold, even when dnskey_ttl = 0 and signing used
	// the (possibly larger) SOA TTL (R-006). Absent in old state (0) → callers fall
	// back to a conservative floor. Not decreased while a rollover is active.
	PublishedDNSKEYTTL uint32 `json:"published_dnskey_ttl,omitempty"`
	// PublishedMaxRRSIGTTL is the largest TTL (seconds) of any RRset signed at the
	// last sign. A data RRSIG inherits its RRset's TTL, so an old-ZSK signature can
	// remain cached this long — longer than the DNSKEY RRset. ZSK retirement waits
	// max(DNSKEY-TTL, this) so the old ZSK is not dropped while a cached
	// signature by it is still verifiable (R-007). Not decreased during a rollover.
	PublishedMaxRRSIGTTL uint32 `json:"published_max_rrsig_ttl,omitempty"`
	// Publication tracking (RA6X-004). LastSigned only means the output file
	// was written; these record whether and when that generation was confirmed
	// served (hook success, an authoritative probe, or the immediate-mode
	// assumption). Rollover phase timers start from PublishedAt.
	PendingPublication          bool      `json:"pending_publication,omitempty"`
	PublishedAt                 time.Time `json:"published_at,omitempty"`
	PublishedGenerationSignedAt time.Time `json:"published_generation_signed_at,omitempty"`
	// ServedDNSKEYTTL/ServedMaxRRSIGTTL are the TTLs of the confirmed
	// generation; DNSKEYCacheHorizon/RRSIGCacheHorizon are the latest times a
	// resolver may still hold an earlier generation's DNSKEY RRset or data
	// signatures (RA6X-027): raised on every confirmation to
	// confirmation time + the previous generation's TTL, never lowered, so a
	// TTL decrease before a rollover cannot shorten the safety wait.
	ServedDNSKEYTTL    uint32    `json:"served_dnskey_ttl,omitempty"`
	ServedMaxRRSIGTTL  uint32    `json:"served_max_rrsig_ttl,omitempty"`
	DNSKEYCacheHorizon time.Time `json:"dnskey_cache_horizon,omitempty"`
	RRSIGCacheHorizon  time.Time `json:"rrsig_cache_horizon,omitempty"`
	KSK                *KeyState `json:"ksk,omitempty"`
	ZSK                *KeyState `json:"zsk,omitempty"`
	// ParallelKSK/ParallelZSK are an optional second, permanent algorithm
	// pair. Unlike the temporary old keys named by Rollover, both keys are
	// part of the zone's steady-state DNSKEY RRset and sign every generation.
	// They live in their immutable tag-named slots; the legacy live ksk/zsk
	// slots remain the primary pair for backward compatibility.
	ParallelKSK *KeyState `json:"parallel_ksk,omitempty"`
	ParallelZSK *KeyState `json:"parallel_zsk,omitempty"`
	// ParallelDS records whether the parallel KSK's DS belongs at the parent.
	// It is zero whenever the zone has no parallel pair.
	ParallelDS ParallelDSState `json:"parallel_ds,omitzero"`
	Rollover   *RolloverState  `json:"rollover,omitempty"`
	Warnings   []string        `json:"warnings,omitempty"`
	Errors     []string        `json:"errors,omitempty"`
	// ForceResign is set whenever a rollover transition changes which keys
	// must be published or used for signing, and cleared on the next
	// successful sign. It replaces the old "re-sign every cycle while a
	// rollover is in progress" behavior, which churned signatures (and
	// fired the post-sign hook) every poll interval for the days a KSK
	// rollover sits in ds_add_wait.
	ForceResign bool `json:"force_resign,omitempty"`
}

// clone returns a deep copy of the zone state. Readers outside the signing
// goroutine must work on a clone taken under the state lock — handing out
// the live pointer lets JSON encoders race against in-place mutation.
func (z *ZoneState) Clone() *ZoneState {
	if z == nil {
		return nil
	}
	c := *z
	c.KSK = z.KSK.clone()
	c.ZSK = z.ZSK.clone()
	c.ParallelKSK = z.ParallelKSK.clone()
	c.ParallelZSK = z.ParallelZSK.clone()
	if z.Rollover != nil {
		r := *z.Rollover
		c.Rollover = &r
	}
	if z.Warnings != nil {
		c.Warnings = append([]string(nil), z.Warnings...)
	}
	if z.Errors != nil {
		c.Errors = append([]string(nil), z.Errors...)
	}
	return &c
}

// KeyState represents the state of a DNSSEC key
type KeyState struct {
	ID          uint16    `json:"id"`
	Algorithm   string    `json:"algorithm"`
	Created     time.Time `json:"created"`
	Expires     time.Time `json:"expires"`
	DSPublished bool      `json:"ds_published,omitempty"`
	RolloverDue time.Time `json:"rollover_due,omitempty"`
}

const (
	// KeySetPrimary is the live, backward-compatible KSK/ZSK pair. The empty
	// string is accepted as the same value in persisted rollover records.
	KeySetPrimary  = "primary"
	KeySetParallel = "parallel"
)

// RolloverKeySet normalizes the backward-compatible empty key-set value.
func (r *RolloverState) RolloverKeySet() string {
	if r == nil || r.KeySet == "" {
		return KeySetPrimary
	}
	return r.KeySet
}

// KSKForSet returns the current KSK in a permanent key set.
func (z *ZoneState) KSKForSet(keySet string) *KeyState {
	if keySet == KeySetParallel {
		return z.ParallelKSK
	}
	return z.KSK
}

// ZSKForSet returns the current ZSK in a permanent key set.
func (z *ZoneState) ZSKForSet(keySet string) *KeyState {
	if keySet == KeySetParallel {
		return z.ParallelZSK
	}
	return z.ZSK
}

// SetKSKForSet replaces the current KSK in a permanent key set.
func (z *ZoneState) SetKSKForSet(keySet string, key *KeyState) {
	if keySet == KeySetParallel {
		z.ParallelKSK = key
		return
	}
	z.KSK = key
}

// SetZSKForSet replaces the current ZSK in a permanent key set.
func (z *ZoneState) SetZSKForSet(keySet string, key *KeyState) {
	if keySet == KeySetParallel {
		z.ParallelZSK = key
		return
	}
	z.ZSK = key
}

// HasParallelSigning reports whether a complete permanent second pair is
// configured. Persisted half-pairs are rejected by state validation.
func (z *ZoneState) HasParallelSigning() bool {
	return z != nil && z.ParallelKSK != nil && z.ParallelZSK != nil
}

// ParallelDSState records whether the DS of the permanent parallel KSK belongs
// at the parent. The parallel pair signs every generation regardless: a zone
// may stay dual-signed with no DS for the second algorithm, validating through
// its primary DS alone, for as long as the parent does not accept one.
type ParallelDSState struct {
	// SafeAfter is the instant from which the DS may appear at the parent:
	// the generation carrying the parallel keys and their signatures is
	// confirmed served and every resolver cache that may hold an earlier
	// generation has expired. Zero until that generation is confirmed, and
	// the DS is in no desired set before it.
	SafeAfter time.Time `json:"safe_after,omitzero"`
	// Withheld keeps the DS out of every desired set: the operator decided
	// so, or the registrar refused the record. Nothing waits on a withheld
	// DS; the zone keeps both signatures.
	Withheld bool `json:"withheld,omitempty"`
	// WithheldReason says why, in the registrar's own words when it refused.
	WithheldReason string `json:"withheld_reason,omitempty"`
	// PushedAt is when registrar automation published the DS. While it is
	// zero and the DS is wanted, automation tries the DS on its own before it
	// includes the DS in any set, so a refusal cannot fail another update.
	PushedAt time.Time `json:"pushed_at,omitzero"`
}

func (p ParallelDSState) equal(q ParallelDSState) bool {
	return p.SafeAfter.Equal(q.SafeAfter) && p.Withheld == q.Withheld &&
		p.WithheldReason == q.WithheldReason && p.PushedAt.Equal(q.PushedAt)
}

// IsZero reports whether nothing is recorded (also what omitzero consults).
func (p ParallelDSState) IsZero() bool {
	return p.SafeAfter.IsZero() && !p.Withheld && p.WithheldReason == "" && p.PushedAt.IsZero()
}

// ParallelDSDesired reports whether the parallel KSK's DS belongs in the DS
// set wanted at the parent at the given instant: the zone has a parallel pair
// that is not being removed, the DS is not withheld, and the pair's keys and
// signatures have propagated.
func (z *ZoneState) ParallelDSDesired(now time.Time) bool {
	if z == nil || !z.HasParallelSigning() || z.ParallelDS.Withheld {
		return false
	}
	if z.Rollover != nil && z.Rollover.Type == "parallel" {
		return false
	}
	return !z.ParallelDS.SafeAfter.IsZero() && !now.Before(z.ParallelDS.SafeAfter)
}

// clone returns a copy of the key state (nil-safe).
func (k *KeyState) clone() *KeyState {
	if k == nil {
		return nil
	}
	c := *k
	return &c
}

// RolloverState represents an in-progress key rollover
type RolloverState struct {
	Type string `json:"type"` // "ksk", "zsk", "algorithm", or "parallel"
	// KeySet identifies which permanent pair an ordinary KSK/ZSK rollover
	// targets. Empty and "primary" both mean the legacy KSK/ZSK fields so old
	// state remains valid; "parallel" targets ParallelKSK/ParallelZSK.
	KeySet       string    `json:"key_set,omitempty"`
	State        string    `json:"state"`                   // State machine state
	OldKeyID     uint16    `json:"old_key_id"`              // Old KSK ID (or only key for KSK/ZSK rollover)
	NewKeyID     uint16    `json:"new_key_id"`              // New KSK ID
	OldZSKID     uint16    `json:"old_zsk_id,omitempty"`    // Old ZSK ID (for algorithm rollover)
	NewZSKID     uint16    `json:"new_zsk_id,omitempty"`    // New ZSK ID (for algorithm rollover)
	OldAlgorithm string    `json:"old_algorithm,omitempty"` // For algorithm rollover
	NewAlgorithm string    `json:"new_algorithm,omitempty"` // For algorithm rollover
	Started      time.Time `json:"started"`
	// PhaseStarted marks when the current phase began (set on the ZSK
	// pre_publish→signing transition). Zero on old state files / at rollover
	// start; callers fall back to Started. Used to gate ZSK phase transitions on
	// actual per-phase dwell time, not wall-time-since-start (R-011).
	PhaseStarted time.Time `json:"phase_started,omitempty"`
	// PhaseFirstSigned records the first LastSigned observed after the current
	// phase began — when the phase's DNSKEY RRset was first published. The
	// DNSKEY-TTL floor gate measures from here rather than from the most recent
	// sign: a zone re-signed more often than the floor (e.g. an hourly-edited
	// dynamic zone against the default 24h floor) would otherwise never satisfy
	// the gate and the rollover would stall in pre_publish/signing forever.
	// Zero on old state files and at each phase start; stamped on the first
	// rollover check that sees the phase signed (at most one poll interval
	// late), and reset on the pre_publish→signing transition.
	PhaseFirstSigned time.Time `json:"phase_first_signed,omitempty"`
	// PhaseHorizon is the cache horizon snapshotted when the phase's key set
	// was first confirmed published (RA6X-027): the phase may advance only
	// after it, and later re-signs of the same set do not move it. For a KSK
	// or algorithm rollover it is stamped once, from the confirmed
	// publication of the generation that introduced the new key(s), and is
	// the instant from which the parent's DS set may change (RFC 6781
	// §4.1.2 / §4.1.4, RM51X-001); see NewKeysPropagatedBy.
	PhaseHorizon time.Time `json:"phase_horizon,omitempty"`
	// KSK/algorithm retirement gates (RA6X-003): when the new DS was seen at
	// every parent server, the parent's DS TTL, and when the old DS was seen
	// gone at every parent server (algorithm rollover). Retirement of the key
	// the old DS set authenticated waits ParentDSTTL after the observation.
	DSObservedAt   time.Time `json:"ds_observed_at,omitempty"`
	ParentDSTTL    uint32    `json:"parent_ds_ttl,omitempty"`
	OldDSRemovedAt time.Time `json:"old_ds_removed_at,omitempty"`
	// DSRemovalPushedAt records when registrar automation successfully
	// replaced the parent's DS set with the new-only set for this rollover's
	// old-DS-removal phase (RDAYBLUEX-007). Zero until then, so a failed or
	// interrupted update is retried on a later cycle (or after a restart)
	// and a successful one is never repeated.
	DSRemovalPushedAt time.Time `json:"ds_removal_pushed_at,omitempty"`
	// DSAddPushedAt records when registrar automation added the new
	// algorithm's DS for an algorithm rollover, which happens only once the
	// new keys and signatures have propagated (RM51X-001). Zero until then.
	DSAddPushedAt time.Time `json:"ds_add_pushed_at,omitempty"`
	// AdoptedParallel marks an algorithm rollover whose new pair is the
	// zone's former permanent parallel pair rather than freshly generated
	// keys. Cancelling such a rollover returns the zone to dual signing;
	// cancelling any other retires the new pair.
	AdoptedParallel bool   `json:"adopted_parallel,omitempty"`
	Action          string `json:"action"` // Human-readable next step
}

// NewKeysPropagatedBy reports, for a KSK or algorithm rollover, whether the
// generation that introduced the new key(s) — and, for an algorithm
// rollover, the new algorithm's signatures — has been confirmed served by
// every authoritative server AND every resolver cache that may still hold
// the previous generation has expired, so the parent's DS set may change
// (RFC 6781 §4.1.2 / §4.1.4, RM51X-001). The rollover manager stamps
// PhaseHorizon with that instant from the confirmed publication; a zero
// horizon (not yet confirmed, or a record written before this field was
// stamped) means "not yet".
func (r *RolloverState) NewKeysPropagatedBy(now time.Time) bool {
	if r == nil || (r.Type != "ksk" && r.Type != "algorithm") {
		return false
	}
	return !r.PhaseHorizon.IsZero() && !now.Before(r.PhaseHorizon)
}

// ConfirmPublication records that the generation signed at signedAt is
// confirmed served as of now (RA6X-004) and raises the cache horizons
// (RA6X-027): resolvers may hold the previously served generation until
// now + its TTL. A confirmation for a generation older than the one already
// confirmed is ignored.
func (z *ZoneState) ConfirmPublication(signedAt, now time.Time) {
	if signedAt.Before(z.PublishedGenerationSignedAt) {
		return
	}
	prevDNSKEY, prevRRSIG := z.ServedDNSKEYTTL, z.ServedMaxRRSIGTTL
	if prevDNSKEY == 0 {
		prevDNSKEY = z.PublishedDNSKEYTTL
	}
	if prevRRSIG == 0 {
		prevRRSIG = z.PublishedMaxRRSIGTTL
	}
	if h := now.Add(time.Duration(prevDNSKEY) * time.Second); h.After(z.DNSKEYCacheHorizon) {
		z.DNSKEYCacheHorizon = h
	}
	if h := now.Add(time.Duration(prevRRSIG) * time.Second); h.After(z.RRSIGCacheHorizon) {
		z.RRSIGCacheHorizon = h
	}
	z.ServedDNSKEYTTL = z.PublishedDNSKEYTTL
	z.ServedMaxRRSIGTTL = z.PublishedMaxRRSIGTTL
	z.PublishedAt = now
	z.PublishedGenerationSignedAt = signedAt
	if !z.LastSigned.After(signedAt) {
		z.PendingPublication = false
	}
}

// PublishedSince reports whether a generation signed after t has been
// confirmed served.
func (z *ZoneState) PublishedSince(t time.Time) bool {
	return z.PublishedGenerationSignedAt.After(t)
}

// ZSK rollover states (automatic)
const (
	ZSKRolloverStateActive     = "active"      // Normal operation
	ZSKRolloverStatePrePublish = "pre_publish" // New ZSK published, old still signing
	ZSKRolloverStateSigning    = "signing"     // New ZSK signing, old still published
	ZSKRolloverStateRetired    = "retired"     // Old ZSK removed
)

// Permanent parallel-signing removal states. The first state removes the
// parallel DS and waits until every parent server reports it absent. Both key
// pairs then keep signing for one parent DS TTL; the final state drops the
// parallel keys and waits for that generation to be confirmed served.
const (
	ParallelRolloverStateDSRemoval  = "parallel_ds_removal_wait"
	ParallelRolloverStateDSGoneWait = "parallel_ds_gone_wait"
	ParallelRolloverStateRetiring   = "parallel_retiring"
)

// KSK rollover states (semi-automatic). There is no ds_remove_wait phase: once
// the operator confirms the new DS is live, `rollover complete` clears the
// rollover and the next sign drops the old KSK in one step.
const (
	KSKRolloverStateActive    = "active"      // Normal operation
	KSKRolloverStateDSAddWait = "ds_add_wait" // Waiting for new DS at registrar
	// KSKRolloverStateDSPropagation: the new DS was seen at every parent
	// server; both KSKs stay published until the parent's DS TTL has elapsed
	// so no resolver still holds an old-only DS set (RA6X-003).
	KSKRolloverStateDSPropagation = "ds_propagation_wait"
	// KSKRolloverStateRetiring: the old KSK has been dropped from the zone;
	// the rollover ends once that generation is confirmed served.
	KSKRolloverStateRetiring = "retiring"
	KSKRolloverStateComplete = "complete" // Rollover finished
)

// Algorithm rollover states (manual, requires DS update). Same single-step
// completion as KSK — no separate ds_remove_wait phase.
const (
	AlgoRolloverStateDSAddWait = "algo_ds_add_wait" // New algorithm keys published, waiting for DS
	// AlgoRolloverStateDSPropagation: the new-algorithm DS was seen at every
	// parent server; wait the parent's DS TTL (RFC 6781 §4.1.4, RA6X-003).
	AlgoRolloverStateDSPropagation = "algo_ds_propagation_wait"
	// AlgoRolloverStateOldDSRemoval: the old-algorithm DS must disappear from
	// every parent server, then the parent's DS TTL must elapse, before the
	// old-algorithm keys and signatures may be dropped.
	AlgoRolloverStateOldDSRemoval = "algo_old_ds_removal_wait"
	// AlgoRolloverStateRetiring: the old-algorithm keys are gone from the
	// zone; the rollover ends once that generation is confirmed served.
	AlgoRolloverStateRetiring = "algo_retiring"
)

// NewState creates a new empty state
func NewState(path string) *State {
	return &State{
		path:  path,
		Zones: make(map[string]*ZoneState),
		base:  make(map[string]*ZoneState),
	}
}

// cloneZones deep-copies a zone map (the merge base is never aliased to live
// zone pointers, which the signing goroutine mutates in place).
func cloneZones(zones map[string]*ZoneState) map[string]*ZoneState {
	out := make(map[string]*ZoneState, len(zones))
	for name, z := range zones {
		out[name] = z.Clone()
	}
	return out
}

// syncBaseLocked records the current in-memory zones as the disk image
// (caller holds the write lock and has just loaded from or saved to disk).
func (s *State) syncBaseLocked() {
	s.base = cloneZones(s.Zones)
}

// BaseRevision returns the revision the last synchronized disk image held for
// a zone (0 when the zone was not part of it). Exposed for tests and
// diagnostics; production code merges through ReloadFromDisk.
func (s *State) BaseRevision(domain string) uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if b := s.base[domain]; b != nil {
		return b.Revision
	}
	return 0
}

// LoadState loads state from a JSON file. The document is validated and
// normalized before it is exposed (RA6X-036): a missing/null zone map becomes
// an empty map, while null zone entries, invalid names or paths, unsupported
// rollover type/phase combinations and inconsistent key identities are
// rejected with an actionable error. The file is never rewritten on failure.
func LoadState(path string) (*State, error) {
	state := NewState(path)

	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		// No state file yet, return empty state
		return state, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading state file: %w", err)
	}

	if err := json.Unmarshal(data, state); err != nil {
		return nil, fmt.Errorf("parsing state file: %w", err)
	}
	if err := state.validateAndNormalize(); err != nil {
		return nil, fmt.Errorf("state file %s is invalid (left unchanged): %w", path, err)
	}
	state.fileSeen = true
	state.syncBaseLocked()

	return state, nil
}

// Validate checks the in-memory state against the persistence schema rules
// LoadState enforces (RA6X-036) and normalizes a nil zone map to an empty one.
func (s *State) Validate() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.validateAndNormalize()
}

// validateAndNormalize is Validate without locking (caller holds the lock or
// owns the value exclusively).
func (s *State) validateAndNormalize() error {
	if s.Zones == nil {
		// {"zones": null} — explicitly allowed as "no zones" (RA6X-036).
		s.Zones = make(map[string]*ZoneState)
	}
	if s.Removed == nil {
		s.Removed = make(map[string]time.Time)
	}
	for name := range s.Removed {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("removal marker with an empty zone name")
		}
	}
	for name, zone := range s.Zones {
		if err := validateZoneEntry(name, zone); err != nil {
			return err
		}
	}
	return nil
}

// validateZoneEntry checks one persisted zone entry.
func validateZoneEntry(name string, z *ZoneState) error {
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("zone entry with an empty name")
	}
	if _, ok := dns.IsDomainName(name); !ok {
		return fmt.Errorf("zone %q: not a valid domain name", name)
	}
	if z == nil {
		return fmt.Errorf("zone %q: null entry", name)
	}
	if strings.ContainsRune(z.Path, 0) {
		return fmt.Errorf("zone %q: path contains a NUL byte", name)
	}
	if !z.LastSigned.IsZero() && strings.TrimSpace(z.Path) == "" {
		return fmt.Errorf("zone %q: signed zone has an empty source path", name)
	}
	if err := validateKeyState("ksk", z.KSK); err != nil {
		return fmt.Errorf("zone %q: %w", name, err)
	}
	if err := validateKeyState("zsk", z.ZSK); err != nil {
		return fmt.Errorf("zone %q: %w", name, err)
	}
	if err := validateKeyState("parallel ksk", z.ParallelKSK); err != nil {
		return fmt.Errorf("zone %q: %w", name, err)
	}
	if err := validateKeyState("parallel zsk", z.ParallelZSK); err != nil {
		return fmt.Errorf("zone %q: %w", name, err)
	}
	if (z.ParallelKSK == nil) != (z.ParallelZSK == nil) {
		return fmt.Errorf("zone %q: permanent parallel signing requires both a parallel KSK and ZSK", name)
	}
	if z.ParallelKSK != nil {
		if z.KSK == nil || z.ZSK == nil {
			return fmt.Errorf("zone %q: parallel keys exist without a complete primary KSK/ZSK pair", name)
		}
		if z.ParallelKSK.Algorithm != z.ParallelZSK.Algorithm {
			return fmt.Errorf("zone %q: parallel KSK and ZSK use different algorithms (%q and %q)", name, z.ParallelKSK.Algorithm, z.ParallelZSK.Algorithm)
		}
		if z.KSK.Algorithm != z.ZSK.Algorithm {
			return fmt.Errorf("zone %q: primary KSK and ZSK use different algorithms (%q and %q)", name, z.KSK.Algorithm, z.ZSK.Algorithm)
		}
		if z.ParallelKSK.Algorithm == z.KSK.Algorithm {
			return fmt.Errorf("zone %q: parallel and primary key pairs both use %q; parallel signing requires distinct algorithms", name, z.KSK.Algorithm)
		}
	} else if !z.ParallelDS.IsZero() {
		return fmt.Errorf("zone %q: parallel DS state is recorded but the zone has no parallel key pair", name)
	}
	if z.Rollover != nil {
		if err := validateRolloverState(z); err != nil {
			return fmt.Errorf("zone %q: %w", name, err)
		}
	}
	return nil
}

// validateKeyState checks a persisted key record (nil is allowed: a zone whose
// key initialization has not yet succeeded is a keyless placeholder).
func validateKeyState(role string, k *KeyState) error {
	if k == nil {
		return nil
	}
	if strings.TrimSpace(k.Algorithm) == "" {
		return fmt.Errorf("%s key %d has no algorithm", role, k.ID)
	}
	return nil
}

// validateRolloverState rejects rollover records the signer has no defined
// interpretation for (RA6X-036). Only the persisted phases are accepted, and
// the key identities the record names must agree with the zone's live keys:
// during a KSK or algorithm rollover the live KSK is the new key; during a
// ZSK pre-publish the live ZSK is still the old key; during ZSK signing it is
// the new key. Anything else is ambiguous and must not be signed through.
func validateRolloverState(z *ZoneState) error {
	r := z.Rollover
	keySet := r.RolloverKeySet()
	if keySet != KeySetPrimary && keySet != KeySetParallel {
		return fmt.Errorf("rollover targets unknown key set %q", r.KeySet)
	}
	if r.Type == "algorithm" && keySet != KeySetPrimary {
		return fmt.Errorf("algorithm rollover cannot target key set %q", r.KeySet)
	}
	if r.Type == "parallel" && keySet != KeySetParallel {
		return fmt.Errorf("parallel-signing removal must target key set %q", KeySetParallel)
	}
	if r.AdoptedParallel && r.Type != "algorithm" {
		return fmt.Errorf("%s rollover is marked as adopting a parallel pair; only an algorithm rollover can", r.Type)
	}
	targetKSK := z.KSKForSet(keySet)
	targetZSK := z.ZSKForSet(keySet)
	// A persisted parent DS TTL above the 31-bit DNS TTL range cannot have
	// been observed or configured: it is a wrapped or corrupt value and must
	// not shorten (or absurdly lengthen) a retirement wait (RDAYBLUEX-024).
	// Zero remains "unrecorded" and means the conservative default at the
	// gates. Operator repair: set parent_ds_ttl in the record to the parent's
	// real DS TTL in seconds.
	if r.ParentDSTTL > maxDNSTTLSeconds {
		return fmt.Errorf("rollover parent_ds_ttl %d exceeds the maximum DNS TTL (%d); the value is corrupt and must be repaired", r.ParentDSTTL, maxDNSTTLSeconds)
	}
	switch {
	case r.Type == "ksk" && (r.State == KSKRolloverStateDSAddWait || r.State == KSKRolloverStateDSPropagation || r.State == KSKRolloverStateRetiring):
		if r.OldKeyID == r.NewKeyID {
			return fmt.Errorf("ksk rollover names the same key %d as old and new", r.OldKeyID)
		}
		if targetKSK == nil {
			return fmt.Errorf("ksk rollover recorded but the zone has no %s KSK", keySet)
		}
		if targetKSK.ID != r.NewKeyID {
			return fmt.Errorf("ksk rollover: current %s KSK %d is not the new key %d the rollover expects", keySet, targetKSK.ID, r.NewKeyID)
		}
	case r.Type == "zsk" && r.State == ZSKRolloverStatePrePublish:
		if r.OldKeyID == r.NewKeyID {
			return fmt.Errorf("zsk rollover names the same key %d as old and new", r.OldKeyID)
		}
		if targetZSK == nil {
			return fmt.Errorf("zsk rollover recorded but the zone has no %s ZSK", keySet)
		}
		if targetZSK.ID != r.OldKeyID {
			return fmt.Errorf("zsk pre_publish: current %s ZSK %d is not the old key %d still expected to sign", keySet, targetZSK.ID, r.OldKeyID)
		}
	case r.Type == "zsk" && r.State == ZSKRolloverStateSigning:
		if r.OldKeyID == r.NewKeyID {
			return fmt.Errorf("zsk rollover names the same key %d as old and new", r.OldKeyID)
		}
		if targetZSK == nil {
			return fmt.Errorf("zsk rollover recorded but the zone has no %s ZSK", keySet)
		}
		if targetZSK.ID != r.NewKeyID {
			return fmt.Errorf("zsk signing: current %s ZSK %d is not the new key %d expected to sign", keySet, targetZSK.ID, r.NewKeyID)
		}
	case r.Type == "algorithm" && (r.State == AlgoRolloverStateDSAddWait || r.State == AlgoRolloverStateDSPropagation || r.State == AlgoRolloverStateOldDSRemoval || r.State == AlgoRolloverStateRetiring):
		if r.OldKeyID == r.NewKeyID || r.OldZSKID == r.NewZSKID {
			return fmt.Errorf("algorithm rollover names the same key as old and new (ksk %d/%d, zsk %d/%d)", r.OldKeyID, r.NewKeyID, r.OldZSKID, r.NewZSKID)
		}
		if strings.TrimSpace(r.OldAlgorithm) == "" || strings.TrimSpace(r.NewAlgorithm) == "" || r.OldAlgorithm == r.NewAlgorithm {
			return fmt.Errorf("algorithm rollover has invalid algorithms (old %q, new %q)", r.OldAlgorithm, r.NewAlgorithm)
		}
		if z.KSK == nil || z.ZSK == nil {
			return fmt.Errorf("algorithm rollover recorded but the zone lacks a KSK or ZSK")
		}
		if z.KSK.ID != r.NewKeyID || z.ZSK.ID != r.NewZSKID {
			return fmt.Errorf("algorithm rollover: live keys (ksk %d, zsk %d) are not the new keys (ksk %d, zsk %d)", z.KSK.ID, z.ZSK.ID, r.NewKeyID, r.NewZSKID)
		}
	case r.Type == "parallel" && (r.State == ParallelRolloverStateDSRemoval || r.State == ParallelRolloverStateDSGoneWait):
		if z.ParallelKSK == nil || z.ParallelZSK == nil {
			return fmt.Errorf("parallel-signing removal wait requires the parallel KSK/ZSK pair to remain active")
		}
		if z.ParallelKSK.ID != r.OldKeyID || z.ParallelZSK.ID != r.OldZSKID {
			return fmt.Errorf("parallel-signing removal names keys (ksk %d, zsk %d), but state has (ksk %d, zsk %d)", r.OldKeyID, r.OldZSKID, z.ParallelKSK.ID, z.ParallelZSK.ID)
		}
		if r.OldAlgorithm == "" || r.OldAlgorithm != z.ParallelKSK.Algorithm {
			return fmt.Errorf("parallel-signing removal has invalid old algorithm %q", r.OldAlgorithm)
		}
	case r.Type == "parallel" && r.State == ParallelRolloverStateRetiring:
		if z.ParallelKSK != nil || z.ParallelZSK != nil {
			return fmt.Errorf("parallel-signing retiring state still has parallel keys active")
		}
	default:
		return fmt.Errorf("unsupported rollover type/state %q/%q (no defined signing behaviour; refusing to guess)", r.Type, r.State)
	}
	return nil
}

// ReplaceFromDisk adopts the on-disk state WHOLESALE: every zone and removal
// marker in memory is replaced by the validated disk document. It is the
// authoritative reload a signing cycle performs under the process lock before
// mutating anything (RA6X-025): with the lock held, the disk carries every
// mutation any CLI command committed since the daemon's last save — warnings
// added or cleared, removals, phase metadata that did not sign — and none of
// the merge heuristics of ReloadFromDisk are needed. Callers must not use it
// while unsaved in-memory results exist (see ReloadFromDisk for that case).
// A missing file that existed at the last successful load/save is
// ErrStateFileMissing; an invalid document leaves memory untouched.
func (s *State) ReplaceFromDisk() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	diskState, err := s.readDiskLocked("in-memory state not replaced")
	if err != nil || diskState == nil {
		return err
	}
	s.Zones = diskState.Zones
	s.Removed = diskState.Removed
	s.fileSeen = true
	s.syncBaseLocked()
	return nil
}

// readDiskLocked reads and validates the on-disk document (caller holds the
// lock). It returns (nil, nil) when the file has never existed, and
// ErrStateFileMissing when a file seen at the last load/save is gone.
func (s *State) readDiskLocked(untouched string) (*State, error) {
	data, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		if s.fileSeen {
			return nil, fmt.Errorf("%w: %s existed at the last successful load and is gone; restore it, or restart the daemon to rebuild state from the key files if the removal was intentional", ErrStateFileMissing, s.path)
		}
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading state file: %w", err)
	}
	diskState := &State{Zones: make(map[string]*ZoneState)}
	if err := json.Unmarshal(data, diskState); err != nil {
		return nil, fmt.Errorf("parsing state file: %w", err)
	}
	if err := diskState.validateAndNormalize(); err != nil {
		return nil, fmt.Errorf("state file %s is invalid (left unchanged, %s): %w", s.path, untouched, err)
	}
	return diskState, nil
}

// MarkRemoved takes a zone out of management and records a deletion marker so
// a daemon holding a configuration that predates the removal does not
// re-create the zone from it (RA6X-025).
func (s *State) MarkRemoved(domain string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.Zones, domain)
	if s.Removed == nil {
		s.Removed = make(map[string]time.Time)
	}
	s.Removed[domain] = time.Now().UTC()
}

// ClearRemoved drops the deletion marker for a zone that is being managed again.
// RestoreRemoved re-establishes a removal marker with its original timestamp,
// undoing a ClearRemoved from a transaction that did not commit.
func (s *State) RestoreRemoved(domain string, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Removed == nil {
		s.Removed = make(map[string]time.Time)
	}
	s.Removed[domain] = at
}

func (s *State) ClearRemoved(domain string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.Removed, domain)
}

// RemovedAt returns when a zone was removed by a CLI command, if a deletion
// marker exists for it.
func (s *State) RemovedAt(domain string) (time.Time, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.Removed[domain]
	return t, ok
}

// ReloadFromDisk merges the on-disk state into memory (RDAYBLUEX-019). It is
// the read-merge step of every read-merge-save transaction: memory may hold
// results a failed save never persisted, and the disk may hold mutations a
// CLI command committed since this State last synchronized with it. Both
// must survive.
//
// The merge is three-way against the last synchronized disk image (base):
//   - a zone the disk did not change since base keeps its in-memory value,
//     unsaved changes included;
//   - a zone memory did not change adopts the disk value;
//   - a zone both sides changed is merged per field class: signing fields
//     follow the later LastSigned (disk on a tie), key identities and the
//     rollover record follow the disk (the later, key-file-consistent actor)
//     and force a re-sign, publication fields follow the later confirmed
//     generation with cache horizons never lowered, and warnings/errors are a
//     three-way set merge in which a diagnostic either side removed stays
//     removed and one either side added is kept;
//   - a zone created independently on both sides adopts the disk copy.
//
// The disk document is validated before anything is merged (RA6X-036); an
// unreadable or invalid file leaves the in-memory state untouched and returns
// an error the caller must treat as fail-closed (RA6X-026). A file that
// existed at the last successful load/save and is now missing returns
// ErrStateFileMissing rather than being treated as an empty update.
func (s *State) ReloadFromDisk() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	diskState, err := s.readDiskLocked("in-memory state not merged")
	if err != nil {
		return err
	}
	if diskState == nil {
		// Never existed yet: a fresh start, nothing to merge.
		return nil
	}
	s.fileSeen = true

	// Deletion markers (RA6X-025): adopt the disk's markers, and drop a
	// marker for any zone that has since been re-added on disk. A zone the
	// disk no longer holds but memory does, with a disk marker newer than
	// memory's last signing, was removed by a CLI command: drop it.
	if s.Removed == nil {
		s.Removed = make(map[string]time.Time)
	}
	for domain, at := range diskState.Removed {
		if _, onDisk := diskState.Zones[domain]; onDisk {
			continue
		}
		if memZone, exists := s.Zones[domain]; exists {
			if memZone.LastSigned.After(at) {
				// Re-added and signed after the removal: the disk marker is stale.
				delete(s.Removed, domain)
				continue
			}
			delete(s.Zones, domain)
		}
		s.Removed[domain] = at
	}
	for domain := range s.Removed {
		if _, onDisk := diskState.Zones[domain]; onDisk {
			delete(s.Removed, domain)
		}
	}

	// Merge zones from disk three ways against the base image.
	for domain, diskZone := range diskState.Zones {
		memZone, exists := s.Zones[domain]
		baseZone := s.base[domain]
		switch {
		case !exists:
			// Only on disk: a CLI `add`, or a zone memory dropped through a
			// removal marker that the disk has since re-added.
			s.Zones[domain] = diskZone
		case baseZone == nil:
			// Created independently on both sides (a daemon initialization
			// that was never saved and a CLI `add`): the disk copy is the
			// later actor and the one whose key files are committed.
			s.Zones[domain] = diskZone
		default:
			s.Zones[domain] = mergeZone(baseZone, diskZone, memZone)
		}
	}
	// Zones only in memory are unsaved additions (kept and persisted by the
	// next save), or zones the disk lost since the last synchronization
	// without a removal marker (the file was replaced or hand-edited). The
	// latter follow the disk when memory holds nothing unsaved for them;
	// unsaved signing state is never discarded on an unexplained removal.
	for domain, memZone := range s.Zones {
		if _, onDisk := diskState.Zones[domain]; onDisk {
			continue
		}
		if baseZone := s.base[domain]; baseZone != nil && zoneContentEqual(memZone, baseZone) {
			delete(s.Zones, domain)
		}
	}

	// The disk image just read is the new synchronization point: whatever
	// still differs in memory after the merge is exactly the unsaved work.
	s.base = cloneZones(diskState.Zones)

	return nil
}

// mergeZone resolves one zone present in the base image, on disk and in
// memory (RDAYBLUEX-019). See ReloadFromDisk for the rules.
func mergeZone(base, disk, mem *ZoneState) *ZoneState {
	diskChanged := disk.Revision != base.Revision || !zoneContentEqual(disk, base)
	if !diskChanged {
		// Nobody wrote the disk since we synchronized: memory stands, with
		// or without unsaved changes.
		return mem
	}
	if zoneContentEqual(mem, base) {
		// Memory has nothing unsaved: the disk is simply newer.
		return disk
	}

	dSign, mSign := !signingEqual(disk, base), !signingEqual(mem, base)
	dKeys, mKeys := !keysRolloverEqual(disk, base), !keysRolloverEqual(mem, base)
	dPub, mPub := !publicationEqual(disk, base), !publicationEqual(mem, base)
	dDiag := !diagnosticsEqual(disk, base)
	dForce, mForce := disk.ForceResign != base.ForceResign, mem.ForceResign != base.ForceResign

	out := mem.Clone()
	if disk.Revision > out.Revision {
		out.Revision = disk.Revision
	}

	// Signing: the later generation wins; on a tie the disk (later actor).
	signFromDisk := false
	if dSign && (!mSign || !disk.LastSigned.Before(mem.LastSigned)) {
		copySigning(out, disk)
		signFromDisk = true
	}

	// Keys and rollover record: a disk-side transition is adopted. When both
	// sides transitioned, the disk's record is the one its key files agree
	// with, and the zone is re-signed so output matches that record.
	keyConflict := false
	if dKeys {
		copyKeysRollover(out, disk)
		keyConflict = mKeys
	}

	// Publication: adopt a disk-only confirmation; when both confirmed,
	// keep the later generation and never lower a cache horizon. When the
	// signing and publication classes come from different sides, the
	// pending flag is recomputed so a confirmation of an older generation
	// never marks a newer unconfirmed signing as served.
	switch {
	case dPub && !mPub:
		copyPublication(out, disk)
		if !signFromDisk {
			out.PendingPublication = out.LastSigned.After(out.PublishedGenerationSignedAt)
		}
	case dPub && mPub:
		mergePublication(out, disk, mem)
	case !dPub && mPub && signFromDisk:
		out.PendingPublication = out.LastSigned.After(out.PublishedGenerationSignedAt)
	}

	// Diagnostics: a three-way set merge (when only memory changed them the
	// clone already holds memory's value).
	if dDiag {
		out.Warnings = mergeDiagnostics(base.Warnings, disk.Warnings, mem.Warnings, false)
		out.Errors = mergeDiagnostics(base.Errors, disk.Errors, mem.Errors, true)
	}

	// ForceResign: a side that set it wins; a key/rollover conflict sets it.
	switch {
	case keyConflict:
		out.ForceResign = true
	case dForce && mForce:
		out.ForceResign = disk.ForceResign || mem.ForceResign
	case dForce:
		out.ForceResign = disk.ForceResign
	}
	return out
}

// Field classes of ZoneState for merging. Every persisted field belongs to
// exactly one class (or is Revision/ForceResign, handled separately);
// zoneContentEqual must stay the conjunction of the class comparisons so a
// new field cannot silently fall outside the merge.

func signingEqual(a, b *ZoneState) bool {
	return a.Path == b.Path && a.Serial == b.Serial && a.PublishedSerial == b.PublishedSerial &&
		a.LastSigned.Equal(b.LastSigned) && a.SourceModTime.Equal(b.SourceModTime) && a.SourceSize == b.SourceSize &&
		a.SourceDigest == b.SourceDigest && a.SignaturesExp.Equal(b.SignaturesExp) &&
		a.PublishedDNSKEYTTL == b.PublishedDNSKEYTTL && a.PublishedMaxRRSIGTTL == b.PublishedMaxRRSIGTTL
}

func copySigning(dst, src *ZoneState) {
	dst.Path, dst.Serial, dst.PublishedSerial = src.Path, src.Serial, src.PublishedSerial
	dst.LastSigned, dst.SourceModTime, dst.SourceSize = src.LastSigned, src.SourceModTime, src.SourceSize
	dst.SourceDigest, dst.SignaturesExp = src.SourceDigest, src.SignaturesExp
	dst.PublishedDNSKEYTTL, dst.PublishedMaxRRSIGTTL = src.PublishedDNSKEYTTL, src.PublishedMaxRRSIGTTL
}

func keyStateEqual(a, b *KeyState) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.ID == b.ID && a.Algorithm == b.Algorithm && a.Created.Equal(b.Created) && a.Expires.Equal(b.Expires) &&
		a.DSPublished == b.DSPublished && a.RolloverDue.Equal(b.RolloverDue)
}

// rolloverStateEqual compares every persisted rollover field.
func rolloverStateEqual(a, b *RolloverState) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Type == b.Type && a.State == b.State &&
		a.KeySet == b.KeySet &&
		a.OldKeyID == b.OldKeyID && a.NewKeyID == b.NewKeyID && a.OldZSKID == b.OldZSKID && a.NewZSKID == b.NewZSKID &&
		a.OldAlgorithm == b.OldAlgorithm && a.NewAlgorithm == b.NewAlgorithm &&
		a.Started.Equal(b.Started) && a.PhaseStarted.Equal(b.PhaseStarted) && a.PhaseFirstSigned.Equal(b.PhaseFirstSigned) &&
		a.PhaseHorizon.Equal(b.PhaseHorizon) && a.DSObservedAt.Equal(b.DSObservedAt) && a.ParentDSTTL == b.ParentDSTTL &&
		a.OldDSRemovedAt.Equal(b.OldDSRemovedAt) && a.DSRemovalPushedAt.Equal(b.DSRemovalPushedAt) &&
		a.DSAddPushedAt.Equal(b.DSAddPushedAt) && a.AdoptedParallel == b.AdoptedParallel && a.Action == b.Action
}

func keysRolloverEqual(a, b *ZoneState) bool {
	return keyStateEqual(a.KSK, b.KSK) && keyStateEqual(a.ZSK, b.ZSK) &&
		keyStateEqual(a.ParallelKSK, b.ParallelKSK) && keyStateEqual(a.ParallelZSK, b.ParallelZSK) &&
		a.ParallelDS.equal(b.ParallelDS) &&
		rolloverStateEqual(a.Rollover, b.Rollover)
}

func copyKeysRollover(dst, src *ZoneState) {
	dst.KSK, dst.ZSK = src.KSK.clone(), src.ZSK.clone()
	dst.ParallelKSK, dst.ParallelZSK = src.ParallelKSK.clone(), src.ParallelZSK.clone()
	dst.ParallelDS = src.ParallelDS
	dst.Rollover = nil
	if src.Rollover != nil {
		r := *src.Rollover
		dst.Rollover = &r
	}
}

func publicationEqual(a, b *ZoneState) bool {
	return a.PendingPublication == b.PendingPublication && a.PublishedAt.Equal(b.PublishedAt) &&
		a.PublishedGenerationSignedAt.Equal(b.PublishedGenerationSignedAt) &&
		a.ServedDNSKEYTTL == b.ServedDNSKEYTTL && a.ServedMaxRRSIGTTL == b.ServedMaxRRSIGTTL &&
		a.DNSKEYCacheHorizon.Equal(b.DNSKEYCacheHorizon) && a.RRSIGCacheHorizon.Equal(b.RRSIGCacheHorizon)
}

func copyPublication(dst, src *ZoneState) {
	dst.PendingPublication, dst.PublishedAt, dst.PublishedGenerationSignedAt = src.PendingPublication, src.PublishedAt, src.PublishedGenerationSignedAt
	dst.ServedDNSKEYTTL, dst.ServedMaxRRSIGTTL = src.ServedDNSKEYTTL, src.ServedMaxRRSIGTTL
	dst.DNSKEYCacheHorizon, dst.RRSIGCacheHorizon = src.DNSKEYCacheHorizon, src.RRSIGCacheHorizon
}

// mergePublication resolves two independent confirmations: the later confirmed
// generation supplies the confirmation fields, horizons are the maximum of
// both, and pending-publication is recomputed from the merged signing state.
func mergePublication(out, disk, mem *ZoneState) {
	win := disk
	if mem.PublishedGenerationSignedAt.After(disk.PublishedGenerationSignedAt) {
		win = mem
	}
	out.PublishedAt, out.PublishedGenerationSignedAt = win.PublishedAt, win.PublishedGenerationSignedAt
	out.ServedDNSKEYTTL, out.ServedMaxRRSIGTTL = win.ServedDNSKEYTTL, win.ServedMaxRRSIGTTL
	out.DNSKEYCacheHorizon = laterTime(disk.DNSKEYCacheHorizon, mem.DNSKEYCacheHorizon)
	out.RRSIGCacheHorizon = laterTime(disk.RRSIGCacheHorizon, mem.RRSIGCacheHorizon)
	out.PendingPublication = out.LastSigned.After(out.PublishedGenerationSignedAt)
}

func laterTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func diagnosticsEqual(a, b *ZoneState) bool {
	return stringsEqual(a.Warnings, b.Warnings) && stringsEqual(a.Errors, b.Errors)
}

func stringsEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// mergeDiagnostics is a three-way set merge of a warnings or errors list: an
// entry survives when both sides still hold it or either side added it, and
// is gone when either side removed it. Memory order is kept, disk additions
// follow. For operation-scoped errors (opScoped) two entries of the same
// "<operation>: " prefix collapse to the disk's (the later actor's) entry.
func mergeDiagnostics(base, disk, mem []string, opScoped bool) []string {
	in := func(list []string, s string) bool {
		for _, x := range list {
			if x == s {
				return true
			}
		}
		return false
	}
	var out []string
	for _, m := range mem {
		if in(disk, m) || !in(base, m) {
			out = append(out, m)
		}
	}
	for _, d := range disk {
		if !in(base, d) && !in(out, d) {
			if opScoped {
				if op, ok := operationOf(d); ok {
					kept := out[:0:0]
					for _, x := range out {
						if xo, xok := operationOf(x); !(xok && xo == op) {
							kept = append(kept, x)
						}
					}
					out = kept
				}
			}
			out = append(out, d)
		}
	}
	return out
}

// operationOf returns the "<operation>" of an operation-scoped error entry.
func operationOf(e string) (string, bool) {
	i := strings.Index(e, ": ")
	if i <= 0 {
		return "", false
	}
	return e[:i], true
}

// zoneContentEqual reports whether two zone records carry the same persisted
// content, revision excluded.
func zoneContentEqual(a, b *ZoneState) bool {
	return signingEqual(a, b) && keysRolloverEqual(a, b) && publicationEqual(a, b) &&
		diagnosticsEqual(a, b) && a.ForceResign == b.ForceResign
}

// Save persists the state to disk. Every zone whose content differs from the
// last synchronized disk image has its revision advanced past both the
// in-memory and the disk value before the document is written
// (RDAYBLUEX-019); after a committed write the document becomes the new
// synchronization base. A write whose file is visible but whose directory
// sync failed is committed for these purposes (RA6X-049) and still returned
// as the *DurabilityError the caller classifies.
func (s *State) Save() error {
	s.mu.Lock()
	for name, z := range s.Zones {
		b := s.base[name]
		if b == nil || !zoneContentEqual(z, b) {
			next := z.Revision
			if b != nil && b.Revision > next {
				next = b.Revision
			}
			z.Revision = next + 1
		}
	}
	data, err := json.MarshalIndent(s, "", "  ")
	written := cloneZones(s.Zones)
	s.mu.Unlock()
	if err != nil {
		return fmt.Errorf("marshaling state: %w", err)
	}

	// Write via a UNIQUE temp file, fsync, then rename for atomicity and durability. A
	// fixed "state.json.tmp" is shared by the daemon and any concurrent mutating CLI
	// command; concurrent Saves to the same temp corrupt or lose state (R-002). The atomic
	// helper preserves the target directory's uid/gid so `sigillum-signer add` run as root
	// leaves a state.json the daemon user can still read, and fsyncs so a crash/power loss
	// can't leave a truncated file (R-040).
	werr := fsutil.WriteFileAtomicOwned(s.path, data, 0600)
	if werr != nil && !fsutil.IsCommitted(werr) {
		return fmt.Errorf("writing state file: %w", werr)
	}
	s.mu.Lock()
	s.fileSeen = true
	s.base = written
	s.mu.Unlock()
	if werr != nil {
		return fmt.Errorf("writing state file: %w", werr)
	}
	return nil
}

// GetZone returns the state for a zone, or nil if not found.
//
// Concurrency contract: the returned pointer may only be mutated from the
// signing goroutine (single writer), and every mutation must be wrapped in
// Mutate (or UpdateZone) so it happens under the state write lock. Read-only
// consumers on other goroutines (web handlers, validators) must use
// GetZoneCopy or ToStatusOutput, which take the read lock and deep-copy.
func (s *State) GetZone(domain string) *ZoneState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.Zones[domain]
}

// ZoneNames returns the raw zone-name keys currently in state (RLock-protected).
// Used for canonical-identity conflict checks (R-029).
func (s *State) ZoneNames() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	names := make([]string, 0, len(s.Zones))
	for name := range s.Zones {
		names = append(names, name)
	}
	return names
}

// GetZoneCopy returns a deep copy of a zone's state, or nil if not found.
// Safe to read and serialize from any goroutine.
func (s *State) GetZoneCopy(domain string) *ZoneState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.Zones[domain].Clone()
}

// Mutate runs fn while holding the state write lock. The signing goroutine
// and the rollover manager mutate ZoneState fields through pointers obtained
// from GetZone; bracketing those writes here is what makes the deep-copying
// readers (GetZoneCopy, SnapshotZones) actually race-free. fn must not call
// other State methods — that would self-deadlock.
func (s *State) Mutate(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn()
}

// UpdateZone applies a mutation function to a zone under the state write lock.
// This is the preferred method when the caller needs atomic read-modify-write.
func (s *State) UpdateZone(domain string, fn func(*ZoneState)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if zone, ok := s.Zones[domain]; ok {
		fn(zone)
	}
}

// SetZone updates the state for a zone
func (s *State) SetZone(domain string, zone *ZoneState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Zones[domain] = zone
}

// RemoveZone removes a zone from state
func (s *State) RemoveZone(domain string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.Zones, domain)
}

// SetPath overrides the filesystem path this State persists to on Save.
// Production code sets the path once via NewState/LoadState; this lets a
// caller (notably the save-failure rollback tests) retarget a populated State
// at a different — possibly unwritable — location.
func (s *State) SetPath(path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.path = path
}

// Status returns the overall status for a zone.
//
// ZSK rollovers are fully automatic (pre-publish, no registrar interaction),
// so they do not count as action_required — flagging them paged operators
// for routine maintenance every 90 days. The rollover details stay visible
// in the status JSON either way.
func (z *ZoneState) Status() string {
	if len(z.Errors) > 0 {
		return "error"
	}
	if z.Rollover != nil && z.Rollover.State != "" && z.Rollover.Type != "zsk" {
		if z.Rollover.NeedsOperator() {
			return "action_required"
		}
		return "warning" // an automatic safety wait is in progress
	}
	if len(z.Warnings) > 0 {
		return "warning"
	}
	return "healthy"
}

// NeedsOperator reports whether the rollover phase waits on an operator (a
// DS change at the registrar) rather than on an automatic timer or probe.
func (r *RolloverState) NeedsOperator() bool {
	switch r.State {
	case KSKRolloverStateDSAddWait, AlgoRolloverStateOldDSRemoval:
		return true
	case AlgoRolloverStateDSAddWait:
		// The new DS may be published only once the new algorithm's keys and
		// signatures have propagated (RM51X-001); until then the phase waits
		// on the automatic horizon, not on the operator.
		return r.NewKeysPropagatedBy(time.Now())
	case ParallelRolloverStateDSRemoval:
		return r.DSRemovalPushedAt.IsZero()
	}
	return false
}

// SnapshotZones returns a deep-copied, point-in-time view of every zone's
// state under a single read lock, so a status reader never tears across the
// signing goroutine's concurrent mutations. Keys are zone names; values are
// clones safe to read and serialize from any goroutine. The presentation
// layer (the status/output DTOs) lives in the root package, above both state
// and the validator, and builds its output from this snapshot.
func (s *State) SnapshotZones() map[string]*ZoneState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]*ZoneState, len(s.Zones))
	for domain, zone := range s.Zones {
		out[domain] = zone.Clone()
	}
	return out
}

// AddWarning adds a warning to a zone
func (z *ZoneState) AddWarning(msg string) {
	for _, w := range z.Warnings {
		if w == msg {
			return // Already present
		}
	}
	z.Warnings = append(z.Warnings, msg)
}

// ClearWarnings removes all warnings from a zone.
func (z *ZoneState) ClearWarnings() {
	z.Warnings = nil
}

// stickyWarningPrefix marks a warning that a routine signer/rollover operation
// must NOT clear — currently the registrar-critical "URGENT:" notices (e.g. a
// registrar replacement that left the parent with ZERO DS). Such a warning
// describes an external condition a successful sign does not resolve, and must
// survive until the specific operation that fixes it clears it (R-017).
const stickyWarningPrefix = "URGENT:"

// ClearTransientWarnings removes only the signer-owned (transient) warnings —
// expiry/rollover notices a successful sign or rollover completion actually
// refreshes — while preserving sticky (registrar-critical) warnings (R-017).
func (z *ZoneState) ClearTransientWarnings() {
	if len(z.Warnings) == 0 {
		return
	}
	kept := z.Warnings[:0:0]
	for _, w := range z.Warnings {
		if strings.HasPrefix(w, stickyWarningPrefix) {
			kept = append(kept, w)
		}
	}
	z.Warnings = kept
}

// ClearStickyWarnings removes the sticky (registrar-critical) warnings. Callers
// invoke this only after the resolving operation succeeds — e.g. a registrar
// read-back confirms the expected nonempty DS set (R-017).
func (z *ZoneState) ClearStickyWarnings() {
	if len(z.Warnings) == 0 {
		return
	}
	kept := z.Warnings[:0:0]
	for _, w := range z.Warnings {
		if !strings.HasPrefix(w, stickyWarningPrefix) {
			kept = append(kept, w)
		}
	}
	z.Warnings = kept
}

// Operation-scoped errors (RA6X-048). Every error a zone carries names the
// operation that produced it ("signing", "rollover", "init", "deployment"),
// so a successful repair of one operation clears exactly that operation's
// error and leaves the others — a registrar or deployment problem must not
// vanish because a later sign succeeded. The JSON shape is unchanged: errors
// stay strings, prefixed "<operation>: ".
const (
	OpSigning    = "signing"
	OpRollover   = "rollover"
	OpInit       = "init"
	OpDeployment = "deployment"
	OpRegistrar  = "registrar"
)

// SetOperationError records the current failure of one operation, replacing
// any earlier error of the same operation.
func (z *ZoneState) SetOperationError(op, msg string) {
	z.ClearOperationError(op)
	z.Errors = append(z.Errors, op+": "+msg)
}

// ClearOperationError removes the error recorded for one operation, if any.
func (z *ZoneState) ClearOperationError(op string) {
	if len(z.Errors) == 0 {
		return
	}
	kept := z.Errors[:0:0]
	for _, e := range z.Errors {
		if !strings.HasPrefix(e, op+": ") {
			kept = append(kept, e)
		}
	}
	z.Errors = kept
}

// HasOperationError reports whether an error is recorded for the operation.
func (z *ZoneState) HasOperationError(op string) bool {
	for _, e := range z.Errors {
		if strings.HasPrefix(e, op+": ") {
			return true
		}
	}
	return false
}

// AddError adds an error to a zone
func (z *ZoneState) AddError(msg string) {
	for _, e := range z.Errors {
		if e == msg {
			return // Already present
		}
	}
	z.Errors = append(z.Errors, msg)
}

// ClearErrors removes all errors from a zone
func (z *ZoneState) ClearErrors() {
	z.Errors = nil
}

// maxDNSTTLSeconds is the largest TTL DNS can express (RFC 2181 §8).
const maxDNSTTLSeconds = uint32(1<<31 - 1)
