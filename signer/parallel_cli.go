package main

import (
	"fmt"
	"log/slog"
	"time"

	"github.com/ptudor/sigillum-dnssec/signer/internal/fsutil"
	"github.com/ptudor/sigillum-dnssec/signer/internal/registrar"
	signerpkg "github.com/ptudor/sigillum-dnssec/signer/internal/signer"
	statepkg "github.com/ptudor/sigillum-dnssec/signer/internal/state"
	"github.com/spf13/cobra"
)

// ParallelDSStatus is what status output says about the DS of a permanent
// parallel KSK: whether it belongs at the parent now, and why not when it
// does not. A zone with a parallel pair is healthy in every one of these
// states; the DS is optional.
type ParallelDSStatus struct {
	// Wanted reports whether the DS is in the set wanted at the parent now.
	Wanted bool `json:"wanted"`
	// State is "wanted", "waiting" (the pair's keys and signatures have not
	// propagated yet), "withheld" or "being_removed".
	State          string    `json:"state"`
	SafeAfter      time.Time `json:"safe_after,omitzero"`
	WithheldReason string    `json:"withheld_reason,omitempty"`
	// PushedAt is when registrar automation published it.
	PushedAt time.Time `json:"pushed_at,omitzero"`
}

// parallelDSStatus summarizes a zone's parallel DS state for output, or nil
// when the zone has no parallel pair.
func parallelDSStatus(zs *statepkg.ZoneState) *ParallelDSStatus {
	if zs == nil || !zs.HasParallelSigning() {
		return nil
	}
	p := zs.ParallelDS
	out := &ParallelDSStatus{
		Wanted:         zs.ParallelDSDesired(time.Now().UTC()),
		SafeAfter:      p.SafeAfter,
		WithheldReason: p.WithheldReason,
		PushedAt:       p.PushedAt,
	}
	switch {
	case zs.Rollover != nil && zs.Rollover.Type == "parallel":
		out.State = "being_removed"
	case p.Withheld:
		out.State = "withheld"
	case out.Wanted:
		out.State = "wanted"
	default:
		out.State = "waiting"
	}
	return out
}

// parallelDSNote is the one-line account of the same thing for people: it
// heads the parallel DS wherever that record is printed, so nobody copies a
// DS to a registrar that should not have it yet, or at all.
func parallelDSNote(zs *statepkg.ZoneState) string {
	st := parallelDSStatus(zs)
	if st == nil {
		return ""
	}
	return st.note(zs.ParallelKSK.Algorithm)
}

// note renders the status for the parallel pair of the named algorithm.
func (st *ParallelDSStatus) note(algorithm string) string {
	if st == nil {
		return ""
	}
	switch st.State {
	case "being_removed":
		return fmt.Sprintf("The %s pair is being removed: this DS must leave the parent.", algorithm)
	case "withheld":
		reason := st.WithheldReason
		if reason == "" {
			reason = "no reason recorded"
		}
		return fmt.Sprintf("Withheld, not to be published: %s. The zone stays signed by both algorithms.", reason)
	case "wanted":
		if !st.PushedAt.IsZero() {
			return fmt.Sprintf("Belongs at the parent; registrar automation published it on %s.", st.PushedAt.Format("2006-01-02"))
		}
		return "Belongs at the parent (it may be published)."
	default:
		if st.SafeAfter.IsZero() {
			return fmt.Sprintf("Do not publish yet: the zone carrying the %s keys and signatures is not confirmed served.", algorithm)
		}
		return fmt.Sprintf("Do not publish before %s: resolvers may still hold data without the %s keys and signatures.", st.SafeAfter.Format(time.RFC3339), algorithm)
	}
}

// runParallelDS shows, or changes, whether the DS of the permanent parallel
// KSK belongs at the parent.
func runParallelDS(cmd *cobra.Command, args []string) error {
	domain := args[0]
	action := ""
	if len(args) == 2 {
		action = args[1]
	}
	if action != "" && action != "publish" && action != "withhold" {
		return fmt.Errorf("unknown action %q: use publish or withhold, or no action to show the current state", action)
	}

	if action == "" {
		cfg, state, err := loadConfigAndState()
		if err != nil {
			return err
		}
		zs := state.GetZone(domain)
		if zs == nil {
			return fmt.Errorf("domain %q is not managed", domain)
		}
		if !zs.HasParallelSigning() {
			return fmt.Errorf("domain %q does not have permanent parallel signing enabled", domain)
		}
		ksk, err := signerpkg.NewKeyGenerator(cfg).LoadPublicKeyByID(domain, "ksk", zs.ParallelKSK.ID)
		if err != nil {
			return fmt.Errorf("loading parallel KSK: %w", err)
		}
		fmt.Printf("Parallel DS for %s (%s, KSK %d)\n", domain, zs.ParallelKSK.Algorithm, zs.ParallelKSK.ID)
		fmt.Println(parallelDSNote(zs))
		fmt.Println()
		fmt.Println(signerpkg.FormatDSRecordsFromKey(domain, ksk))
		return nil
	}

	cfg, state, unlock, err := loadConfigStateLocked()
	if err != nil {
		return err
	}
	locked := true
	release := func() {
		if locked {
			unlock()
			locked = false
		}
	}
	defer release()

	zs := state.GetZone(domain)
	if zs == nil {
		return fmt.Errorf("domain %q is not managed", domain)
	}
	if !zs.HasParallelSigning() {
		return fmt.Errorf("domain %q does not have permanent parallel signing enabled", domain)
	}
	if zs.Rollover != nil && zs.Rollover.Type == "parallel" {
		return fmt.Errorf("the %s pair of %s is being removed (phase %s); its DS is leaving the parent already", zs.ParallelKSK.Algorithm, domain, zs.Rollover.State)
	}
	algorithm := zs.ParallelKSK.Algorithm
	reg, regErr := registrar.RegistrarFor(cfg, domain)
	automated := regErr == nil && reg != nil && registrarAutoPublish(cfg, reg.Name())

	if action == "withhold" {
		wasPushed := !zs.ParallelDS.PushedAt.IsZero()
		state.Mutate(func() {
			zs.ParallelDS.Withheld = true
			zs.ParallelDS.WithheldReason = "withheld by the operator on " + time.Now().UTC().Format("2006-01-02")
			zs.ParallelDS.PushedAt = time.Time{}
		})
		if err := persistState(state); err != nil {
			return fmt.Errorf("saving state: %w", err)
		}
		fmt.Printf("The %s DS of %s is withheld. Both algorithms keep signing; the zone validates through its primary DS.\n", algorithm, domain)
		if !automated {
			fmt.Printf("If that DS (key tag %d) is at the parent, remove it there. Nothing in the zone depends on it.\n", zs.ParallelKSK.ID)
			return nil
		}
		// The registrar must end up without it. `registrar push` compares
		// first and replaces the set only when something has to go, so a DS
		// that was never there costs one read.
		release()
		if err := RunRegistrarPush(nil, []string{domain}); err != nil {
			if wasPushed {
				return fmt.Errorf("the DS is recorded as withheld, but removing it at %s failed; run `sigillum-signer registrar push %s` to retry: %w", reg.Name(), domain, err)
			}
			return fmt.Errorf("the DS is recorded as withheld, but %s could not be checked for it; run `sigillum-signer registrar push %s` to retry: %w", reg.Name(), domain, err)
		}
		return nil
	}

	// publish
	state.Mutate(func() {
		zs.ParallelDS.Withheld = false
		zs.ParallelDS.WithheldReason = ""
		zs.ParallelDS.PushedAt = time.Time{}
	})
	manager := signerpkg.NewRolloverManager(cfg, state)
	if err := manager.CheckParallelDS(domain); err != nil && !fsutil.IsCommitted(err) {
		slog.Warn("[CLI] recording the parallel pair's propagation failed; the next signing pass retries", "domain", domain, "error", err)
	}
	if err := persistState(state); err != nil {
		return fmt.Errorf("saving state: %w", err)
	}
	fmt.Printf("The %s DS of %s is wanted at the parent again.\n", algorithm, domain)
	if !zs.ParallelDSDesired(time.Now().UTC()) {
		fmt.Println(parallelDSNote(zs))
		if automated {
			fmt.Printf("Registrar automation offers it to %s once that time has passed.\n", reg.Name())
		}
		return nil
	}
	if automated {
		published, err := autoPublishDS(cfg, state, domain, signerpkg.OpParallelDSAdd, true)
		switch {
		case published:
			fmt.Printf("%s accepted it.\n", reg.Name())
		case zs.ParallelDS.Withheld:
			fmt.Printf("%s refused it again, so it is withheld as before: %s\n", reg.Name(), zs.ParallelDS.WithheldReason)
		case err != nil:
			fmt.Printf("%s could not be reached for it; the daemon retries every cycle.\n", reg.Name())
		}
		return nil
	}
	ksk, err := signerpkg.NewKeyGenerator(cfg).LoadPublicKeyByID(domain, "ksk", zs.ParallelKSK.ID)
	if err != nil {
		return fmt.Errorf("loading parallel KSK to print its DS: %w", err)
	}
	fmt.Println("Publish it at the parent:")
	fmt.Println()
	fmt.Println(signerpkg.FormatDSRecordsFromKey(domain, ksk))
	return nil
}

// runRolloverCancel undoes an algorithm rollover that has not begun removing
// the old DS and restores the zone's previous configuration.
func runRolloverCancel(cmd *cobra.Command, args []string) error {
	domain := args[0]
	cfg, state, unlock, err := loadConfigStateLocked()
	if err != nil {
		return err
	}
	defer unlock()

	zoneState := state.GetZone(domain)
	if zoneState == nil {
		return fmt.Errorf("domain %q is not managed", domain)
	}
	if zoneState.Rollover == nil {
		return fmt.Errorf("no rollover in progress for %s", domain)
	}
	oldAlgorithm, newAlgorithm := zoneState.Rollover.OldAlgorithm, zoneState.Rollover.NewAlgorithm

	manager := newRolloverManager(cfg, state)
	restoredParallel, err := manager.CancelAlgorithmRollover(domain)
	if err != nil {
		// Either nothing was recorded, or the error says the cancellation is
		// on record and how to finish switching the key slots.
		return fmt.Errorf("cancelling rollover: %w", err)
	}
	// Signing with the restored keys keeps state and output coherent; the
	// zone content does not change, since both pairs signed before as well.
	if err := signerpkg.NewSigner(cfg, state).SignZone(domain); err != nil {
		recordSigningFailure(state, domain, err)
		return fmt.Errorf("the rollover is cancelled, but signing with the restored keys failed; the previous signed zone was kept and `sigillum-signer sign` will retry: %w", err)
	}
	if err := persistState(state); err != nil {
		return fmt.Errorf("saving state: %w", err)
	}
	served, deployErr := runPostSignHook(cfg, state, domain, zoneState.Path)

	fmt.Printf("Algorithm rollover cancelled for %s: %s is the zone's algorithm again.\n", domain, oldAlgorithm)
	if restoredParallel {
		fmt.Printf("%s is its permanent parallel pair again, as before the rollover. Both algorithms sign every RRset; no key was removed.\n", newAlgorithm)
		fmt.Println(parallelDSNote(zoneState))
	} else {
		// Start observing the parent (and, with automation, taking the DS
		// off it) at once; the daemon or the next `sign` continues.
		if err := manager.CheckParallelRollover(domain); err != nil && !fsutil.IsCommitted(err) {
			slog.Warn("[CLI] checking the parent for the cancelled rollover's DS failed; the next signing pass retries", "domain", domain, "error", err)
		}
		fmt.Printf("The %s pair generated for the rollover is being retired. Both algorithms keep signing until its DS is known to be absent from every parent server and one parent DS TTL has passed.\n", newAlgorithm)
		if r := zoneState.Rollover; r != nil {
			fmt.Printf("Phase: %s\n", r.State)
			fmt.Printf("Next action: %s\n", r.Action)
		}
	}
	if deployErr != nil {
		return reportDeployment(domain, served, deployErr)
	}
	return nil
}
