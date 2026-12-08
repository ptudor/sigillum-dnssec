package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/ptudor/sigillum-dnssec/signer/internal/registrar"
	signerpkg "github.com/ptudor/sigillum-dnssec/signer/internal/signer"
	statepkg "github.com/ptudor/sigillum-dnssec/signer/internal/state"

	"github.com/miekg/dns"
	"github.com/ptudor/sigillum-dnssec/signer/internal/config"
	"github.com/spf13/cobra"
)

// recordRegistrarWarning attaches a warning to the zone's status (deduped) and
// persists state, so `sigillum-signer status` and the dashboard reflect a
// registrar auto-publish failure that the operator would otherwise only see on
// stderr — honoring the documented "added to the zone's warnings array"
// contract (R-032). Mutation and Save each take the state write lock
// separately (Mutate's fn must not re-enter State methods).
func recordRegistrarWarning(state *statepkg.State, domain, msg string) {
	state.UpdateZone(domain, func(z *statepkg.ZoneState) { z.AddWarning(msg) })
	if err := persistState(state); err != nil {
		slog.Error("[REGISTRAR] failed to persist zone warning", "domain", domain, "warning", msg, "error", err)
	}
}

// registrarContext returns a short-lived context for a single API call.
// The underlying http.Client already enforces a timeout; this ctx is
// primarily a cancellation channel for graceful shutdown.
func registrarContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 60*time.Second)
}

// resolveRegistrar is a small helper used by the read-only `registrar *`
// commands (get, verify). It loads config + state WITHOUT the cross-process
// state lock — these commands never Save — ensures the zone is managed, and
// returns the adapter. A missing adapter (no registrar configured for the
// zone) is an error in this context — the user explicitly asked for a
// registrar op.
func resolveRegistrar(domain string) (*config.Config, *statepkg.State, registrar.Registrar, error) {
	cfg, state, err := loadConfigAndState()
	if err != nil {
		return nil, nil, nil, err
	}
	reg, err := registrarForManagedZone(cfg, state, domain)
	if err != nil {
		return nil, nil, nil, err
	}
	return cfg, state, reg, nil
}

// resolveRegistrarLocked is the mutating-command variant of resolveRegistrar,
// used by `registrar push` and `registrar clear`: it loads state under the
// cross-process state lock (R-007) and returns the unlock func for the caller
// to defer. push persists registrar state (zone warnings) via persistState(state) —
// saving a snapshot loaded outside the lock can clobber a concurrent
// daemon/CLI write, and the daemon's fresher-LastSigned merge then drops the
// URGENT zero-DS warning (R-032); clear's destructive DS wipe must likewise
// not interleave with a concurrent locked auto-publish. The lock is
// deliberately held across the registrar network calls — the same accepted
// pattern as MaybeAutoPublishDS running under its caller's lock — with the
// usual 30s acquisition timeout.
func resolveRegistrarLocked(domain string) (*config.Config, *statepkg.State, registrar.Registrar, func(), error) {
	cfg, state, unlock, err := loadConfigStateLocked()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	reg, err := registrarForManagedZone(cfg, state, domain)
	if err != nil {
		unlock()
		return nil, nil, nil, nil, err
	}
	return cfg, state, reg, unlock, nil
}

// registrarForManagedZone is the shared back half of resolveRegistrar and
// resolveRegistrarLocked: it ensures the zone is managed and resolves its
// configured registrar adapter.
func registrarForManagedZone(cfg *config.Config, state *statepkg.State, domain string) (registrar.Registrar, error) {
	if state.GetZone(domain) == nil {
		return nil, fmt.Errorf("domain %q is not managed", domain)
	}
	reg, err := registrar.RegistrarFor(cfg, domain)
	if err != nil {
		return nil, err
	}
	if reg == nil {
		return nil, fmt.Errorf("zone %q has no registrar configured (set zones.%q.registrar in config)", domain, domain)
	}
	return reg, nil
}

// dsSummary is the JSON-friendly form of a DS record used by registrar CLI
// output. Using our own type keeps field names explicit and avoids dumping
// dns.DS internals that change by miekg/dns version.
type dsSummary struct {
	KeyTag     uint16 `json:"key_tag"`
	Algorithm  uint8  `json:"algorithm"`
	DigestType uint8  `json:"digest_type"`
	Digest     string `json:"digest"`
	Record     string `json:"record"`
}

func toDSSummary(ds *dns.DS) dsSummary {
	return dsSummary{
		KeyTag:     ds.KeyTag,
		Algorithm:  ds.Algorithm,
		DigestType: ds.DigestType,
		Digest:     strings.ToUpper(ds.Digest),
		Record:     ds.String(),
	}
}

func summarizeDSList(list []*dns.DS) []dsSummary {
	out := make([]dsSummary, 0, len(list))
	for _, d := range list {
		out = append(out, toDSSummary(d))
	}
	return out
}

// RunRegistrarGet prints the DS records currently at the registrar.
func RunRegistrarGet(cmd *cobra.Command, args []string) error {
	domain := args[0]
	_, _, reg, err := resolveRegistrar(domain)
	if err != nil {
		return err
	}

	ctx, cancel := registrarContext()
	defer cancel()

	records, err := reg.GetDS(ctx, domain)
	if err != nil {
		return fmt.Errorf("registrar get_dnssec: %w", err)
	}

	out := map[string]any{
		"domain":    domain,
		"registrar": reg.Name(),
		"ds":        summarizeDSList(records),
	}
	return printJSON(out)
}

// RunRegistrarPush ensures the registrar holds exactly the DS set that the
// signer expects. It computes the current vs desired diff and picks the
// least-disruptive operation: no-op if in sync, AddDS if only additions are
// needed, ReplaceDS if anything must be removed.
func RunRegistrarPush(cmd *cobra.Command, args []string) error {
	domain := args[0]
	// Locked: the ErrRegistrarDSEmpty branch persists a zone warning, and that
	// Save must not run from a snapshot loaded outside the lock (R-032).
	cfg, state, reg, unlock, err := resolveRegistrarLocked(domain)
	if err != nil {
		return err
	}
	defer unlock()

	ctx, cancel := registrarContext()
	defer cancel()

	// A parallel DS the registrar has not accepted yet goes first and alone:
	// refused, it is recorded as withheld and the push carries on without it.
	leaveOut := settleParallelDS(ctx, cfg, state, domain, reg, func(msg string) {
		fmt.Fprintf(os.Stderr, "warning: %s\n", msg)
	})
	if zs := state.GetZone(domain); zs != nil && zs.ParallelDS.Withheld && zs.HasParallelSigning() {
		fmt.Printf("The %s DS is withheld (%s); the zone stays signed by both algorithms without it.\n",
			zs.ParallelKSK.Algorithm, zs.ParallelDS.WithheldReason)
	}

	want, err := registrar.BuildDSSet(cfg, state, domain)
	if err != nil {
		return fmt.Errorf("building expected DS set: %w", err)
	}
	want = withoutDS(want, leaveOut)

	have, err := reg.GetDS(ctx, domain)
	if err != nil {
		return fmt.Errorf("registrar get_dnssec: %w", err)
	}
	// The first read-back in settleParallelDS may itself have failed. If this
	// read succeeds and proves that the uncertain submission is already at the
	// registrar, retain it in the exact set. Otherwise it would look like an
	// unwanted extra below and ReplaceDS would delete a valid trust path.
	if leaveOut != nil && confirmParallelDSReadback(state, domain, leaveOut, have) {
		want = appendDSIfMissing(want, leaveOut)
		leaveOut = nil
		slog.Info("[REGISTRAR] retaining parallel DS confirmed by read-back",
			"domain", domain, "registrar", reg.Name())
	}

	missing, extra := registrar.CompareDSSets(want, have)

	switch {
	case len(missing) == 0 && len(extra) == 0:
		slog.Info("[REGISTRAR] DS records already in sync", "domain", domain, "registrar", reg.Name())
		fmt.Printf("DS records at %s are already in sync with %s — nothing to do.\n", reg.Name(), domain)
		clearRegistrarStickyWarnings(state, domain, want)
		return nil
	case len(extra) == 0:
		// Only additions needed — use additive call so any concurrent DS
		// record we don't track (unlikely but possible) isn't lost.
		if err := reg.AddDS(ctx, domain, missing); err != nil {
			return fmt.Errorf("registrar add_ds: %w", err)
		}
		fmt.Printf("Added %d DS record(s) at %s for %s.\n", len(missing), reg.Name(), domain)
	default:
		// Removals required — full replace is the only option supported by
		// Dynadot's clear+set API shape.
		slog.Warn("[REGISTRAR] replacing DS set — brief window with no DS at parent",
			"domain", domain, "removing", len(extra), "adding", len(missing))
		if err := reg.ReplaceDS(ctx, domain, want); err != nil {
			if errors.Is(err, registrar.ErrRegistrarDSEmpty) {
				// Restore failed after the DELETE: the parent now holds zero DS.
				// Persist a zone warning and log remediation in addition to the
				// non-zero exit, so status/dashboard surface the outage (R-004).
				slog.Error("[REGISTRAR] DS restore failed — parent left with ZERO DS; zone will go bogus until republished",
					"domain", domain, "registrar", reg.Name(),
					"remediation", fmt.Sprintf("re-run `sigillum-signer registrar push %s`", domain),
					"error", err)
				recordRegistrarWarning(state, domain,
					fmt.Sprintf("URGENT: registrar left zone with ZERO DS at parent; re-run `sigillum-signer registrar push %s`: %v", domain, err))
			}
			return fmt.Errorf("registrar replace_ds: %w", err)
		}
		fmt.Printf("Replaced DS record set at %s for %s (%d removed, %d installed).\n",
			reg.Name(), domain, len(extra), len(want))
	}
	clearRegistrarStickyWarnings(state, domain, want)
	return nil
}

// clearRegistrarStickyWarnings clears the registrar-critical (sticky) warnings for
// a zone once a push has left the expected NONEMPTY DS set at the parent — the
// read-back that confirms the zero-DS condition is resolved (R-017). It is a no-op
// when the expected DS set is empty or no sticky warning is present, and persists
// state only when it actually removed a warning.
func clearRegistrarStickyWarnings(state *statepkg.State, domain string, want []*dns.DS) {
	if len(want) == 0 {
		return
	}
	cleared := false
	state.UpdateZone(domain, func(z *statepkg.ZoneState) {
		before := len(z.Warnings)
		z.ClearStickyWarnings()
		cleared = len(z.Warnings) != before
	})
	if cleared {
		if err := persistState(state); err != nil {
			slog.Error("[REGISTRAR] failed to persist cleared warning after successful DS push",
				"domain", domain, "error", err)
		}
	}
}

// RunRegistrarVerify prints the diff between expected and actual DS records.
// Exits non-zero on drift so cron jobs can detect misconfiguration.
func RunRegistrarVerify(cmd *cobra.Command, args []string) error {
	domain := args[0]
	cfg, state, reg, err := resolveRegistrar(domain)
	if err != nil {
		return err
	}

	want, err := registrar.BuildDSSet(cfg, state, domain)
	if err != nil {
		return fmt.Errorf("building expected DS set: %w", err)
	}

	ctx, cancel := registrarContext()
	defer cancel()

	have, err := reg.GetDS(ctx, domain)
	if err != nil {
		return fmt.Errorf("registrar get_dnssec: %w", err)
	}

	missing, extra := registrar.CompareDSSets(want, have)

	out := map[string]any{
		"domain":    domain,
		"registrar": reg.Name(),
		"expected":  summarizeDSList(want),
		"actual":    summarizeDSList(have),
		"missing":   summarizeDSList(missing),
		"extra":     summarizeDSList(extra),
		"in_sync":   len(missing) == 0 && len(extra) == 0,
	}
	if err := printJSON(out); err != nil {
		return err
	}
	if len(missing) != 0 || len(extra) != 0 {
		os.Exit(1)
	}
	return nil
}

// RunRegistrarClear wipes all DS records at the registrar. Useful when
// retiring DNSSEC on a zone or recovering from a bad push. We require the
// user to type the command on purpose (no confirmation prompt here), but we
// log loudly so the operator can find it in logs later.
func RunRegistrarClear(cmd *cobra.Command, args []string) error {
	domain := args[0]
	// Locked: the DS wipe must not interleave with a concurrent locked
	// auto-publish or push for the same zone (R-007).
	_, _, reg, unlock, err := resolveRegistrarLocked(domain)
	if err != nil {
		return err
	}
	defer unlock()
	slog.Warn("[REGISTRAR] clearing all DS records", "domain", domain, "registrar", reg.Name())

	ctx, cancel := registrarContext()
	defer cancel()

	if err := reg.ReplaceDS(ctx, domain, nil); err != nil {
		return fmt.Errorf("registrar clear: %w", err)
	}
	fmt.Printf("All DS records cleared at %s for %s.\n", reg.Name(), domain)
	return nil
}

func printJSON(v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling json: %w", err)
	}
	fmt.Println(string(data))
	return nil
}

// settleParallelDS submits the DS of a permanent parallel KSK on its own,
// before any DS set that would contain it is sent, whenever that DS is wanted
// at the parent and the registrar has not accepted it yet. The parallel DS is
// the one record a registrar may well refuse (an algorithm it does not know),
// and it is never required: the zone validates through its primary DS either
// way. Submitted inside a larger set, a refusal would fail the whole update —
// and with it the KSK rollover or DS removal that update belonged to.
//
//   - Accepted: recorded (ParallelDS.PushedAt); later sets include it.
//   - Refused (registrar.ErrDSRejected): recorded as withheld with the
//     registrar's words. The zone stays dual-signed, nothing retries, and
//     `parallel ds <zone> publish` asks again once the registrar has caught up.
//   - Any other failure: the returned record must be left out of this
//     operation's set, and automation tries again on a later cycle.
func settleParallelDS(ctx context.Context, cfg *config.Config, state *statepkg.State, domain string, reg registrar.Registrar, warn func(string)) (leaveOut *dns.DS) {
	zs := state.GetZone(domain)
	now := time.Now().UTC()
	if zs == nil || !zs.ParallelDSDesired(now) || !zs.ParallelDS.PushedAt.IsZero() {
		return nil
	}
	ds, err := registrar.BuildParallelDS(cfg, state, domain)
	if err != nil {
		warn(fmt.Sprintf("registrar could not be given the parallel DS: %v", err))
		return nil
	}
	algorithm := signerpkg.AlgorithmName(ds.Algorithm)
	err = reg.AddDS(ctx, domain, []*dns.DS{ds})
	switch {
	case err == nil:
		state.UpdateZone(domain, func(z *statepkg.ZoneState) { z.ParallelDS.PushedAt = now })
		slog.Info("[REGISTRAR] parallel DS published", "domain", domain, "registrar", reg.Name(), "key_tag", ds.KeyTag, "algorithm", algorithm)
	case errors.Is(err, registrar.ErrDSRejected):
		reason := fmt.Sprintf("%s refused the %s DS on %s: %v", reg.Name(), algorithm, now.Format("2006-01-02"), err)
		state.UpdateZone(domain, func(z *statepkg.ZoneState) {
			z.ParallelDS.Withheld = true
			z.ParallelDS.WithheldReason = reason
		})
		slog.Warn("[REGISTRAR] the registrar refused the parallel DS; the zone stays signed by both algorithms without it",
			"domain", domain, "registrar", reg.Name(), "key_tag", ds.KeyTag, "algorithm", algorithm,
			"retry", fmt.Sprintf("sigillum-signer parallel ds %s publish", domain), "error", err)
	default:
		// A timeout or broken response can hide a successful PUT. Reconcile it
		// before deciding to omit the optional record: omitting a DS that is
		// already present is safe for additive updates but a later exact-set
		// replacement would otherwise delete it.
		have, readErr := reg.GetDS(ctx, domain)
		if readErr == nil && confirmParallelDSReadback(state, domain, ds, have) {
			slog.Warn("[REGISTRAR] parallel DS submission failed but read-back confirms it is present",
				"domain", domain, "registrar", reg.Name(), "key_tag", ds.KeyTag,
				"algorithm", algorithm, "submission_error", err)
			return nil
		}
		// Not recognisably a refusal, so it is tried again. A registrar that
		// answers an algorithm it does not know with something else than a
		// refusal ends up here on every cycle: the warning names the way out.
		readback := ""
		if readErr != nil {
			readback = fmt.Sprintf("; its presence could not be checked: %v", readErr)
		}
		warn(fmt.Sprintf("registrar could not publish the parallel %s DS (it is left out of this update and retried later; if the registrar does not accept the algorithm, run `sigillum-signer parallel ds %s withhold`): %v%s",
			algorithm, domain, err, readback))
		return ds
	}
	if err := persistState(state); err != nil {
		slog.Error("[REGISTRAR] failed to persist the parallel DS state", "domain", domain, "error", err)
	}
	return nil
}

// withoutDS returns set without the given record.
func withoutDS(set []*dns.DS, drop *dns.DS) []*dns.DS {
	if drop == nil {
		return set
	}
	out := set[:0:0]
	for _, ds := range set {
		if sameDS(ds, drop) {
			continue
		}
		out = append(out, ds)
	}
	return out
}

func sameDS(a, b *dns.DS) bool {
	return a != nil && b != nil && a.KeyTag == b.KeyTag && a.Algorithm == b.Algorithm &&
		a.DigestType == b.DigestType && strings.EqualFold(a.Digest, b.Digest)
}

func containsDS(set []*dns.DS, want *dns.DS) bool {
	for _, ds := range set {
		if sameDS(ds, want) {
			return true
		}
	}
	return false
}

func appendDSIfMissing(set []*dns.DS, ds *dns.DS) []*dns.DS {
	if ds == nil || containsDS(set, ds) {
		return set
	}
	return append(set, ds)
}

// confirmParallelDSReadback records that the optional DS exists even when its
// immediately preceding PUT returned an uncertain error. A successful GET is
// stronger evidence than the failed response and prevents endless retries.
func confirmParallelDSReadback(state *statepkg.State, domain string, ds *dns.DS, have []*dns.DS) bool {
	if !containsDS(have, ds) {
		return false
	}
	changed := false
	state.UpdateZone(domain, func(z *statepkg.ZoneState) {
		if z.ParallelDS.PushedAt.IsZero() {
			z.ParallelDS.PushedAt = time.Now().UTC()
			changed = true
		}
	})
	if changed {
		if err := persistState(state); err != nil {
			slog.Error("[REGISTRAR] failed to persist parallel DS confirmed by read-back",
				"domain", domain, "error", err)
		}
	}
	return true
}

// MaybeAutoPublishDS is called from runAdd / runRollover* commands when the
// operator has enabled auto_publish on the configured registrar. Failures
// are surfaced to the user as warnings but never turned into command errors
// — the signer's source-of-truth work (signing) already succeeded, and the
// operator can retry via `registrar push`.
func MaybeAutoPublishDS(cfg *config.Config, state *statepkg.State, domain string, op string) {
	_, _ = autoPublishDS(cfg, state, domain, op, true)
}

// dsAutoPublisher adapts the auto-publish logic to the rollover manager's
// DSPublisher seam (RDAYBLUEX-007), so the daemon's and `sign`'s automatic
// phase transitions can push the phase-correct DS set.
type dsAutoPublisher struct {
	cfg   *config.Config
	state *statepkg.State
}

func (p dsAutoPublisher) PublishDS(domain, op string) (bool, error) {
	return autoPublishDS(p.cfg, p.state, domain, op, false)
}

// autoPublishDS performs registrar DS automation for one event on a zone.
// The desired set is always the phase-correct one (registrar.BuildDSSet):
//
//   - "add", "rollover_start": additive publish of the desired set.
//   - "rollover_complete": the rollover entered its DS-propagation wait. A
//     KSK rollover's desired set is now new-only and is installed with
//     ReplaceDS (the old DS is removed); an algorithm rollover still retains
//     both DS through this wait, so the set is (re)published additively and
//     nothing is removed yet.
//   - signerpkg.OpRolloverNewDSAdd: an algorithm rollover's new keys and
//     signatures have propagated; the new-algorithm DS is added (RM51X-001).
//   - signerpkg.OpRolloverOldDSRemoval: a KSK or algorithm rollover may now
//     drop the old DS; the new-only set is installed with ReplaceDS.
//   - signerpkg.OpParallelDSRemoval: a permanent parallel pair is being
//     removed; the set without its DS is installed with ReplaceDS.
//   - signerpkg.OpParallelDSAdd: a permanent parallel pair has propagated;
//     its DS is offered to the registrar and nothing else is sent.
//
// Before any of them, a wanted parallel DS the registrar has not accepted yet
// is submitted on its own (settleParallelDS), so that a refusal of that one
// optional record cannot fail the update.
//
// published reports whether an update was performed (false: no registrar,
// or auto_publish off). Failures are recorded as zone warnings (a zero-DS
// emergency as an URGENT sticky warning) and returned; interactive callers
// also get stdout/stderr messages.
func autoPublishDS(cfg *config.Config, state *statepkg.State, domain, op string, interactive bool) (bool, error) {
	warn := func(msg string) {
		if interactive {
			fmt.Fprintf(os.Stderr, "warning: %s\n", msg)
		}
		recordRegistrarWarning(state, domain, msg)
	}
	reg, err := registrar.RegistrarFor(cfg, domain)
	if err != nil {
		msg := fmt.Sprintf("registrar auto-publish failed: registrar lookup failed: %v", err)
		warn(msg)
		return false, err
	}
	if reg == nil {
		return false, nil
	}
	if !registrarAutoPublish(cfg, reg.Name()) {
		if interactive {
			fmt.Printf("Registrar %s is configured but auto_publish is off; run `sigillum-signer registrar push %s` to publish DS.\n", reg.Name(), domain)
		}
		return false, nil
	}

	ctx, cancel := registrarContext()
	defer cancel()

	leaveOut := settleParallelDS(ctx, cfg, state, domain, reg, warn)
	if op == signerpkg.OpParallelDSAdd {
		if leaveOut != nil {
			return false, fmt.Errorf("the registrar could not be given the parallel DS")
		}
		zs := state.GetZone(domain)
		return zs != nil && !zs.ParallelDS.PushedAt.IsZero(), nil
	}

	zs := state.GetZone(domain)
	var rollover *statepkg.RolloverState
	if zs != nil {
		rollover = zs.Rollover
	}
	// A KSK rollover of the parallel pair moves a DS only when that pair's DS
	// belongs at the parent. When it does not, the wanted set is the same
	// before, during and after the rollover, and replacing the registrar's
	// set would clear and restore the primary DS for nothing.
	if rollover != nil && rollover.Type == "ksk" && rollover.RolloverKeySet() == statepkg.KeySetParallel &&
		!zs.ParallelDSDesired(time.Now().UTC()) {
		switch op {
		case "rollover_start", "rollover_complete", signerpkg.OpRolloverOldDSRemoval:
			slog.Info("[REGISTRAR] nothing to publish: the parallel pair's DS is not wanted at the parent", "domain", domain, "registrar", reg.Name(), "op", op)
			return false, nil
		}
	}

	want, err := registrar.BuildDSSet(cfg, state, domain)
	if err != nil {
		msg := fmt.Sprintf("registrar auto-publish failed: cannot build DS set: %v", err)
		warn(msg)
		return false, err
	}
	want = withoutDS(want, leaveOut)
	replace := false
	switch op {
	case "add", "rollover_start", signerpkg.OpRolloverNewDSAdd:
		// Additive publish. For `add`, this avoids the failure mode where a
		// destructive ReplaceDS clears valid DS at the registrar before the
		// PUT lands — leaving a zone with no DS at all, which validators
		// read as an unsigned delegation (silent DNSSEC outage). Operators
		// can clear residual DS explicitly via `sigillum-signer registrar push`
		// or `... registrar clear` after verifying with `... registrar verify`.
		// For `rollover_start`, additive is required so the old KSK's DS
		// stays published throughout the rollover window.
	case "rollover_complete":
		// The phase-correct set decides (RDAYBLUEX-007): new-only for a KSK
		// rollover (replace), still both for an algorithm rollover (additive).
		replace = !registrar.IncludesOldDS(rollover)
	case signerpkg.OpRolloverOldDSRemoval:
		replace = true
	case signerpkg.OpParallelDSRemoval:
		// The desired set excludes the permanent parallel KSK while its keys
		// continue signing through the parent-DS TTL retirement wait.
		replace = true
	default:
		err := fmt.Errorf("unknown auto-publish op %q", op)
		if interactive {
			fmt.Fprintf(os.Stderr, "warning: %s; skipping\n", err)
		}
		return false, err
	}

	// A transient optional-DS failure is harmless to an additive update. An
	// exact-set replacement is different: if that DS is already present,
	// omitting it would delete a working trust path. Read the registrar before
	// any destructive operation, retain a confirmed record, and defer the
	// replacement if its presence cannot be determined safely.
	if replace && leaveOut != nil {
		have, err := reg.GetDS(ctx, domain)
		if err != nil {
			err = fmt.Errorf("cannot verify the parallel DS before an exact-set replacement: %w", err)
			warn(fmt.Sprintf("registrar auto-publish deferred rather than risk removing the parallel DS: %v", err))
			return false, err
		}
		if confirmParallelDSReadback(state, domain, leaveOut, have) {
			want = appendDSIfMissing(want, leaveOut)
			leaveOut = nil
			slog.Info("[REGISTRAR] retaining parallel DS confirmed by read-back before replacement",
				"domain", domain, "registrar", reg.Name(), "op", op)
		}
	}

	if !replace {
		slog.Info("[REGISTRAR] auto-publishing DS (additive)", "domain", domain, "registrar", reg.Name(), "op", op, "records", len(want))
		if err := reg.AddDS(ctx, domain, want); err != nil {
			warn(fmt.Sprintf("registrar auto-publish failed: %v", err))
			return false, err
		}
	} else {
		// Replace: install exactly the new-only set. ReplaceDS is PUT-first
		// internally, so a publish failure aborts before any destructive
		// DELETE — except a transient failure of the post-DELETE restore,
		// which strands the zone with zero DS at the parent
		// (ErrRegistrarDSEmpty). Escalate that case to Error with remediation,
		// since the zone is actively going bogus (R-004 + R-032).
		slog.Info("[REGISTRAR] auto-publishing DS (replace with the phase-correct set)", "domain", domain, "registrar", reg.Name(), "op", op, "records", len(want))
		if err := reg.ReplaceDS(ctx, domain, want); err != nil {
			if errors.Is(err, registrar.ErrRegistrarDSEmpty) {
				slog.Error("[REGISTRAR] DS restore failed — parent left with ZERO DS; zone will go bogus until republished",
					"domain", domain, "registrar", reg.Name(),
					"remediation", fmt.Sprintf("run `sigillum-signer registrar push %s` to republish the DS set immediately", domain),
					"error", err)
				recordRegistrarWarning(state, domain,
					fmt.Sprintf("URGENT: registrar left zone with ZERO DS at parent; run `sigillum-signer registrar push %s` immediately: %v", domain, err))
			} else {
				warn(fmt.Sprintf("registrar auto-publish failed: %v", err))
			}
			return false, err
		}
	}
	if interactive {
		fmt.Printf("DS records published at %s for %s.\n", reg.Name(), domain)
	}
	slog.Info("[REGISTRAR] DS records published", "domain", domain, "registrar", reg.Name(), "op", op)
	return true, nil
}

// registrarAutoPublish returns the auto_publish flag for the named adapter.
func registrarAutoPublish(cfg *config.Config, name string) bool {
	switch strings.ToLower(name) {
	case "dynadot":
		return cfg.Registrar.Dynadot.AutoPublish
	}
	return false
}
