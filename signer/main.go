package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ptudor/sigillum-dnssec/signer/internal/validate"

	"github.com/ptudor/sigillum-dnssec/signer/internal/registrar"

	signerpkg "github.com/ptudor/sigillum-dnssec/signer/internal/signer"

	statepkg "github.com/ptudor/sigillum-dnssec/signer/internal/state"

	"github.com/miekg/dns"
	"github.com/ptudor/sigillum-dnssec/signer/internal/config"
	"github.com/ptudor/sigillum-dnssec/signer/internal/fsutil"
	"github.com/spf13/cobra"
)

// Version and build info, set by ldflags
var (
	Version   = "dev"
	BuildTime = "unknown"
)

var (
	configPath string
	logLevel   string
	logFormat  string
	logOutput  string

	// logFile tracks the current log file handle so it can be closed on reload
	logFile *os.File

	// syslogCloser tracks the current syslog connection so it can be closed on
	// reload — setupLogging is re-run on SIGHUP (R-056), and re-dialing syslog
	// without closing the previous writer leaks one fd per reload.
	syslogCloser io.Closer
)

func main() {
	// Propagate the ldflags-injected build version into the registrar package
	// so its Dynadot adapter's default User-Agent reports the real build.
	registrar.Version = Version

	// Root command
	rootCmd := &cobra.Command{
		Use:   "sigillum-signer",
		Short: "A minimal DNSSEC signing daemon",
		Long: `sigillum-signer is a minimal, opinionated DNSSEC signing daemon for sysadmins
who just want zones signed without the complexity of full-featured solutions.

It watches unsigned zone files, generates keys, signs zones automatically,
and outputs signed zones for authoritative nameservers like NSD.`,
		// Don't dump the full usage text on an operational error (e.g. "zone not
		// managed") — that buries the real error. Cobra still prints the error
		// itself (SilenceErrors stays false, and main relies on that), just not
		// the usage (R-059).
		SilenceUsage: true,
		PersistentPreRun: func(cmd *cobra.Command, args []string) {
			setupLogging()
		},
	}

	// Persistent flags
	rootCmd.PersistentFlags().StringVarP(&configPath, "config", "c", "/etc/sigillum-signer/config.toml", "Path to config file")
	rootCmd.PersistentFlags().StringVar(&logLevel, "log-level", getEnvOrDefault("LOG_LEVEL", "info"), "Log level (debug, info, warn, error)")
	rootCmd.PersistentFlags().StringVar(&logFormat, "log-format", getEnvOrDefault("LOG_FORMAT", "text"), "Log format (text, json)")
	rootCmd.PersistentFlags().StringVar(&logOutput, "log-output", getEnvOrDefault("LOG_OUTPUT", "stderr"), "Log output (stderr, syslog, or file path)")

	// version command
	versionCmd := &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("sigillum-signer %s (built %s)\n", Version, BuildTime)
		},
	}

	// serve command
	var webAddr string
	serveCmd := &cobra.Command{
		Use:   "serve",
		Short: "Run as a daemon, watching for zone changes",
		RunE:  runServe,
	}
	serveCmd.Flags().StringVar(&webAddr, "web", "", "Enable web UI on address (e.g., :8053)")

	// sign command
	signCmd := &cobra.Command{
		Use:   "sign",
		Short: "One-shot: sign all zones and exit",
		RunE:  runSign,
	}

	// resign command (force re-sign a specific domain)
	resignCmd := &cobra.Command{
		Use:   "resign <domain>",
		Short: "Force re-sign a specific domain (bypasses change detection)",
		Args:  cobra.ExactArgs(1),
		RunE:  runResign,
	}

	// status command
	var statusDomain string
	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "Print status JSON to stdout",
		RunE:  runStatus,
	}
	statusCmd.Flags().StringVarP(&statusDomain, "domain", "d", "", "Show status for specific domain only")
	statusCmd.Flags().Bool("validate", false, "Include internet DNSSEC validation in status output")

	// validate command
	validateCmd := &cobra.Command{
		Use:   "validate [domain]",
		Short: "Check DNSSEC visibility on the internet",
		Long: `Queries the internet to verify DS records at parent, DNSKEY/RRSIG
visibility at authoritative nameservers, and SOA serial consistency.`,
		Args: cobra.MaximumNArgs(1),
		RunE: runValidate,
	}
	validateCmd.Flags().String("resolver", "", "Recursive resolver (default: system resolver)")

	// add command
	addCmd := &cobra.Command{
		Use:   "add <domain> <zone-path>",
		Short: "Add a new domain to manage",
		Args:  cobra.ExactArgs(2),
		RunE:  runAdd,
	}
	addCmd.Flags().String("algorithm", "", "DNSSEC algorithm for this zone (default: configured algorithm)")

	// remove command
	removeCmd := &cobra.Command{
		Use:   "remove <domain>",
		Short: "Remove a domain from management (does not delete keys)",
		Args:  cobra.ExactArgs(1),
		RunE:  runRemove,
	}

	// rollover command
	rolloverCmd := &cobra.Command{
		Use:   "rollover",
		Short: "Key rollover commands",
	}

	rolloverStartCmd := &cobra.Command{
		Use:   "start <domain>",
		Short: "Begin KSK rollover for a domain",
		Args:  cobra.ExactArgs(1),
		RunE:  runRolloverStart,
	}
	rolloverStartCmd.Flags().String("key-set", statepkg.KeySetPrimary, "KSK pair to roll (primary or parallel)")

	rolloverStatusCmd := &cobra.Command{
		Use:   "status <domain>",
		Short: "Show rollover status for a domain",
		Args:  cobra.ExactArgs(1),
		RunE:  runRolloverStatus,
	}

	rolloverCompleteCmd := &cobra.Command{
		Use:   "complete <domain>",
		Short: "Finalize KSK or algorithm rollover after DS update",
		Args:  cobra.ExactArgs(1),
		RunE:  runRolloverComplete,
	}
	// --force skips the parent-DS visibility check (R-037). Retiring the old KSK
	// before the new DS is live at the parent SERVFAILs the zone, so verification
	// is on by default.
	rolloverCompleteCmd.Flags().Bool("force", false, "complete even if the new KSK's DS is not yet visible at the parent (dangerous)")

	rolloverAlgorithmCmd := &cobra.Command{
		Use:   "algorithm <domain> <new-algorithm>",
		Short: "Start algorithm rollover (" + strings.Join(signerpkg.SupportedAlgorithmNames, ", ") + ")",
		Args:  cobra.ExactArgs(2),
		RunE:  runRolloverAlgorithm,
	}

	rolloverCancelCmd := &cobra.Command{
		Use:   "cancel <domain>",
		Short: "Cancel an algorithm rollover and restore the previous keys",
		Long: `Cancel an algorithm rollover that has not begun removing the old DS
(phases algo_ds_add_wait and algo_ds_propagation_wait) and restore the
configuration the zone had before it.

Both pairs sign the zone in those phases, so nothing a resolver sees changes
at once. A rollover that had adopted the zone's permanent parallel pair leaves
the zone dual-signed as before. Any other rollover generated its new pair;
that pair is then retired like a permanent parallel pair: its DS is taken off
the parent if it got there, and its keys leave the zone one parent DS TTL
after the DS is gone.`,
		Args: cobra.ExactArgs(1),
		RunE: runRolloverCancel,
	}

	rolloverCmd.AddCommand(rolloverStartCmd, rolloverStatusCmd, rolloverCompleteCmd, rolloverAlgorithmCmd, rolloverCancelCmd)

	parallelCmd := &cobra.Command{
		Use:   "parallel",
		Short: "Permanent multi-algorithm signing",
	}
	parallelEnableCmd := &cobra.Command{
		Use:   "enable <domain> <algorithm>",
		Short: "Add a permanent second KSK/ZSK algorithm pair",
		Args:  cobra.ExactArgs(2),
		RunE:  runParallelEnable,
	}
	parallelDisableCmd := &cobra.Command{
		Use:   "disable <domain>",
		Short: "Safely retire the permanent second algorithm pair",
		Args:  cobra.ExactArgs(1),
		RunE:  runParallelDisable,
	}
	parallelDisableCmd.Flags().Bool("force", false, "start the parent-DS TTL wait without verifying the parallel DS is absent (dangerous)")
	parallelDSCmd := &cobra.Command{
		Use:   "ds <domain> [publish|withhold]",
		Short: "Show or decide whether the second pair's DS belongs at the parent",
		Long: `Show whether the DS of the permanent second KSK belongs at the parent, or
change that.

The zone is signed by both algorithms either way. The DS is optional: it is
left out of the set wanted at the parent until the second pair's keys and
signatures have propagated, and for as long as it is withheld. A registrar
that refuses the record (an algorithm it does not know, for example)
withholds it automatically; nothing else waits on it.

  withhold   keep the DS away from the parent; registrar automation removes
             it if it is there
  publish    want the DS at the parent again; registrar automation offers it
             once it is safe`,
		Args: cobra.RangeArgs(1, 2),
		RunE: runParallelDS,
	}
	parallelCmd.AddCommand(parallelEnableCmd, parallelDisableCmd, parallelDSCmd)

	// ds command
	dsCmd := &cobra.Command{
		Use:   "ds <domain>",
		Short: "Print DS records for a domain",
		Args:  cobra.ExactArgs(1),
		RunE:  runDS,
	}
	dsCmd.Flags().Bool("json", false, "Output in JSON format")

	// dnskey command
	dnskeyCmd := &cobra.Command{
		Use:   "dnskey <domain>",
		Short: "Print DNSKEY records for a domain",
		Args:  cobra.ExactArgs(1),
		RunE:  runDNSKEY,
	}
	dnskeyCmd.Flags().Bool("json", false, "Output in JSON format")

	// registrar command group
	registrarCmd := &cobra.Command{
		Use:   "registrar",
		Short: "Interact with a configured registrar API (opt-in per zone)",
	}
	registrarGetCmd := &cobra.Command{
		Use:   "get <domain>",
		Short: "Show DS records currently published at the registrar",
		Args:  cobra.ExactArgs(1),
		RunE:  RunRegistrarGet,
	}
	registrarPushCmd := &cobra.Command{
		Use:   "push <domain>",
		Short: "Push expected DS records to the registrar (idempotent)",
		Args:  cobra.ExactArgs(1),
		RunE:  RunRegistrarPush,
	}
	registrarVerifyCmd := &cobra.Command{
		Use:   "verify <domain>",
		Short: "Compare expected vs published DS records (exit 1 on drift)",
		Args:  cobra.ExactArgs(1),
		RunE:  RunRegistrarVerify,
	}
	registrarClearCmd := &cobra.Command{
		Use:   "clear <domain>",
		Short: "Remove all DS records at the registrar",
		Args:  cobra.ExactArgs(1),
		RunE:  RunRegistrarClear,
	}
	registrarCmd.AddCommand(registrarGetCmd, registrarPushCmd, registrarVerifyCmd, registrarClearCmd)

	importCmd := newImportCmd()

	// Add all commands
	rootCmd.AddCommand(versionCmd, serveCmd, signCmd, resignCmd, statusCmd, validateCmd, addCmd, removeCmd, rolloverCmd, parallelCmd, dsCmd, dnskeyCmd, importCmd, registrarCmd)

	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

func setupLogging() {
	var level slog.Level
	switch logLevel {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}

	opts := &slog.HandlerOptions{Level: level}
	var handler slog.Handler

	switch logOutput {
	case "syslog":
		// Close the previous syslog connection before dialing a new one,
		// mirroring the logFile handling below — without this each SIGHUP
		// reload leaks one syslog fd.
		closeSyslogWriter()
		h, closer, err := newSyslogHandler(level)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to connect to syslog: %v, falling back to stderr\n", err)
			handler = slog.NewTextHandler(os.Stderr, opts)
		} else {
			handler = h
			syslogCloser = closer
		}
	case "stderr", "":
		if logFormat == "json" {
			handler = slog.NewJSONHandler(os.Stderr, opts)
		} else {
			handler = slog.NewTextHandler(os.Stderr, opts)
		}
	default:
		// Treat as file path — close previous log file if open
		if logFile != nil {
			logFile.Close()
			logFile = nil
		}
		f, err := os.OpenFile(logOutput, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to open log file %s: %v, falling back to stderr\n", logOutput, err)
			handler = slog.NewTextHandler(os.Stderr, opts)
		} else {
			logFile = f
			if logFormat == "json" {
				handler = slog.NewJSONHandler(f, opts)
			} else {
				handler = slog.NewTextHandler(f, opts)
			}
		}
	}

	slog.SetDefault(slog.New(handler))
}

// closeSyslogWriter closes the syslog connection left over from a previous
// setupLogging run and clears the tracker. Nil-safe: fresh startup, non-syslog
// outputs, and platforms without syslog have nothing to close.
func closeSyslogWriter() {
	if syslogCloser == nil {
		return
	}
	syslogCloser.Close()
	syslogCloser = nil
}

func getEnvOrDefault(key, defaultVal string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return defaultVal
}

func loadConfigAndState() (*config.Config, *statepkg.State, error) {
	cfg, err := config.LoadConfig(configPath)
	if err != nil {
		return nil, nil, fmt.Errorf("loading config: %w", err)
	}

	// Capture the data_dir owner before any writes so CLI commands run as
	// root will chown what they create. No-op for non-root invocations. A
	// failed inspection is an error, not a silent no-op (RA6X-044).
	if _, err := fsutil.InitOwnershipTarget(cfg.DataDir); err != nil {
		return nil, nil, err
	}

	state, err := statepkg.LoadState(cfg.StatePath())
	if err != nil {
		return nil, nil, fmt.Errorf("loading state: %w", err)
	}

	return cfg, state, nil
}

// loadConfigStateLocked loads config, acquires the cross-process state lock, then loads
// state UNDER the lock. Mutating CLI commands use this and `defer unlock()` so their whole
// load→mutate→Save span is serialized against the daemon's signing cycle and other CLI
// commands (R-007) — otherwise a rollover/add/remove landing mid-cycle is clobbered by the
// daemon's end-of-cycle Save. Read-only commands (status/ds/dnskey/validate/rollover
// status) keep loadConfigAndState and take no lock.
func loadConfigStateLocked() (cfg *config.Config, state *statepkg.State, unlock func(), err error) {
	cfg, err = config.LoadConfig(configPath)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("loading config: %w", err)
	}
	// A mutating command run as root must not create a root-owned tree the
	// daemon account cannot use; the operator bootstraps it explicitly
	// (RA6X-044). Root-only deployments create the directory as root first.
	if err := checkOwnershipBootstrap(cfg.DataDir); err != nil {
		return nil, nil, nil, err
	}
	if err := signerpkg.EnsureDir(cfg.DataDir); err != nil {
		return nil, nil, nil, fmt.Errorf("ensuring data_dir for state lock: %w", err)
	}
	lock, err := acquireStateLock(cfg.DataDir, 30*time.Second)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("acquiring state lock: %w", err)
	}
	state, err = statepkg.LoadState(cfg.StatePath())
	if err != nil {
		lock.release()
		return nil, nil, nil, fmt.Errorf("loading state: %w", err)
	}
	return cfg, state, lock.release, nil
}

// preflightConfigAppend verifies both that the config file can be opened and
// that its directory permits the create/remove transaction required by
// WriteConfigFileAtomic. Checking the file alone is insufficient: a service
// account may own config.toml inside a root-owned 0755 directory and therefore
// be able to append in place but unable to create the atomic replacement.
// Used by `add` and `import` to fail before generating or staging keys.
func preflightConfigAppend(path string) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".preflight.*")
	if err != nil {
		return fmt.Errorf("creating an atomic replacement beside the config: %w", err)
	}
	name := tmp.Name()
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("closing config preflight file: %w", err)
	}
	if err := os.Remove(name); err != nil {
		return fmt.Errorf("removing config preflight file: %w", err)
	}
	return nil
}

// runPostSignHook fires the configured post-sign hook synchronously for one
// zone a CLI command just signed, under the same contract the daemon uses
// (RA6X-043): a batch invocation naming the single domain when coalescing is
// on, the per-zone invocation otherwise. It reports whether the generation
// is confirmed served under the EFFECTIVE publication mode (RDAYBLUEX-013),
// so callers can hold back steps (DS automation) that assume the zone is
// served:
//   - hook mode: a successful hook confirms the generation (RA6X-004); a
//     failure leaves it pending and the daemon retries the deployment.
//   - immediate mode: the atomic write already confirmed the generation. The
//     hook is only a deployment step: its failure is recorded as the zone's
//     deployment error but neither un-publishes the generation nor blocks
//     DS automation.
//   - probe mode: the hook (when configured) is run as the deployment
//     mechanism and never confirms; the every-authoritative-server serial
//     probe is run synchronously and is the sole confirmation authority. When
//     it does not confirm, the zone stays pending for the daemon (or the next
//     `sign`) to probe again.
//
// The second result is the deployment hook's failure, if a configured hook
// failed (RDAYBLUEX-031): commands whose committed result is otherwise
// complete (`resign`, `import`) report it through their exit status.
func runPostSignHook(cfg *config.Config, state *statepkg.State, domain, zonePath string) (served bool, deployErr error) {
	zs := state.GetZone(domain)
	if zs == nil {
		return false, nil
	}
	mode := cfg.PublicationMode()
	if hookConfigured(&cfg.Hooks) {
		slog.Info("[CLI] Executing post-sign hook", "domain", domain)
		ref := signedRef(cfg, domain, zonePath, zs.LastSigned)
		if err := firePostSignHooks(&cfg.Hooks, cfg.OutputDir, []SignedZoneRef{ref}, nil, nil); err != nil {
			deployErr = err
			state.Mutate(func() { zs.SetOperationError(statepkg.OpDeployment, "post-sign hook failed: "+err.Error()) })
			if perr := persistState(state); perr != nil {
				slog.Error("[CLI] Failed to persist deployment error", "error", perr)
			}
			switch mode {
			case config.PublicationImmediate:
				slog.Error("[CLI] Post-sign hook failed; the generation is published (immediate mode) but the deployment step did not complete", "domain", domain, "error", err)
				fmt.Fprintf(os.Stderr, "warning: post-sign hook failed for %s; the signed zone is published (publication = \"immediate\") but the hook did not complete\n", domain)
				return true, deployErr
			case config.PublicationProbe:
				slog.Error("[CLI] Post-sign hook failed; publication is decided by the authoritative-server probe", "domain", domain, "error", err)
				fmt.Fprintf(os.Stderr, "warning: post-sign hook failed for %s; checking whether every authoritative server serves the published serial anyway\n", domain)
			default:
				slog.Error("[CLI] Post-sign hook failed; the zone is not confirmed served and stays pending deployment", "domain", domain, "error", err)
				fmt.Fprintf(os.Stderr, "warning: post-sign hook failed for %s; the signed zone is written but not confirmed served (the daemon retries the hook)\n", domain)
				return false, deployErr
			}
		} else {
			switch mode {
			case config.PublicationHook:
				confirmPublicationCLI(state, []SignedZoneRef{ref})
				return true, nil
			default:
				// The hook is not the publication authority in this mode; it
				// only clears its own deployment error.
				state.Mutate(func() { zs.ClearOperationError(statepkg.OpDeployment) })
				if perr := persistState(state); perr != nil {
					slog.Error("[CLI] Failed to persist deployment status", "error", perr)
				}
			}
		}
	}
	switch mode {
	case config.PublicationImmediate:
		return true, deployErr
	case config.PublicationProbe:
		confirmed := probePendingPublications(cfg, state, []string{domain})
		if err := persistState(state); err != nil {
			slog.Error("[CLI] Failed to persist publication status", "error", err)
		}
		if len(confirmed) == 0 {
			fmt.Fprintf(os.Stderr, "notice: %s is signed but not yet confirmed served by every authoritative server (publication = \"probe\"); the daemon or the next `sigillum-signer sign` re-checks\n", domain)
			return false, deployErr
		}
		return true, deployErr
	}
	// Hook mode without a configured hook cannot happen (config validation
	// requires one); nothing confirmed.
	return false, deployErr
}

// ErrDeploymentNotConfirmed is the distinct error a CLI command returns when
// its signing or import committed completely but the deployment hook failed
// (RDAYBLUEX-031): every key, config, state and output file and the
// pending-publication marker are in place, nothing is rolled back, and the
// daemon (or re-running the command) retries the deployment. Automation
// keying on the exit status must not take the zone as served.
var ErrDeploymentNotConfirmed = errors.New("committed, but the post-sign hook failed; the zone is not confirmed served")

// reportDeployment prints the deployment outcome line for a committed single
// zone command and returns the error its exit status must carry.
func reportDeployment(domain string, served bool, deployErr error) error {
	switch {
	case deployErr != nil:
		fmt.Printf("Deployment: NOT confirmed served — the post-sign hook failed (%v).\n", deployErr)
		fmt.Printf("The signed generation is committed and stays pending; the daemon retries the hook, or run `sigillum-signer resign %s` once the hook is fixed.\n", domain)
		return fmt.Errorf("%w: %s: %v", ErrDeploymentNotConfirmed, domain, deployErr)
	case !served:
		fmt.Println("Deployment: signed, not yet confirmed served (publication pending).")
	default:
		fmt.Println("Deployment: confirmed served.")
	}
	return nil
}

// recordSigningFailure persists a zone's signing error the way the daemon
// and `sign` do (RA6X-048), leaving unrelated errors and the last good
// output in place.
func recordSigningFailure(state *statepkg.State, domain string, err error) {
	zs := state.GetZone(domain)
	if zs == nil {
		return
	}
	state.Mutate(func() { zs.SetOperationError(statepkg.OpSigning, err.Error()) })
	if perr := persistState(state); perr != nil {
		slog.Error("[CLI] Failed to persist signing error", "domain", domain, "error", perr)
	}
}

// recordHookResultCLI applies a CLI hook pass's outcome by publication mode
// (RDAYBLUEX-013): failed zones get a deployment error; succeeded zones clear
// it and, in hook mode only, are confirmed published. The state is persisted.
func recordHookResultCLI(cfg *config.Config, state *statepkg.State, succeeded, failed []SignedZoneRef, hookErr error) {
	for _, z := range failed {
		zs := state.GetZone(z.Domain)
		if zs == nil {
			continue
		}
		msg := "post-sign hook failed"
		if hookErr != nil {
			msg += ": " + hookErr.Error()
		}
		state.Mutate(func() { zs.SetOperationError(statepkg.OpDeployment, msg) })
	}
	if cfg.PublicationMode() == config.PublicationHook {
		if len(succeeded) > 0 {
			confirmPublicationCLI(state, succeeded)
		} else if len(failed) > 0 {
			if err := persistState(state); err != nil {
				slog.Error("[CLI] Failed to persist deployment error", "error", err)
			}
		}
		return
	}
	for _, z := range succeeded {
		zs := state.GetZone(z.Domain)
		if zs == nil {
			continue
		}
		state.Mutate(func() { zs.ClearOperationError(statepkg.OpDeployment) })
	}
	if len(succeeded)+len(failed) > 0 {
		if err := persistState(state); err != nil {
			slog.Error("[CLI] Failed to persist deployment status", "error", err)
		}
	}
}

// confirmPublicationCLI records hook-confirmed publication for the given
// generations and persists the state (RA6X-004).
func confirmPublicationCLI(state *statepkg.State, zones []SignedZoneRef) {
	now := time.Now().UTC()
	for _, z := range zones {
		zs := state.GetZone(z.Domain)
		if zs == nil {
			continue
		}
		state.Mutate(func() {
			zs.ConfirmPublication(z.SignedAt, now)
			zs.ClearOperationError(statepkg.OpDeployment)
		})
	}
	if err := persistState(state); err != nil {
		slog.Error("[CLI] Failed to persist publication confirmation; the daemon will re-run the hook", "error", err)
	}
}

// keyPairAbsent reports whether NEITHER half of a domain's key pair (role
// "ksk" or "zsk") exists in keysDir. runAdd uses it to decide whether a failed
// add may delete key files on rollback: generation can only have occurred when
// both halves were absent beforehand — RecoverOrGenerateKeys refuses to touch
// a half-present pair (R-028). Checking only the .key half would mark a
// .private-only orphan as "generated by this add" and let unwindAdd delete the
// sole surviving copy of a key whose DS may still be live at the parent.
// keyPairAbsent reports whether neither half of the live pair exists. Only a
// confirmed absence (ENOENT) is "absent"; any other stat failure is returned
// so the caller aborts before creating anything (RDAYBLUEX-033).
func keyPairAbsent(keysDir, domain, role string) (bool, error) {
	for _, ext := range []string{".key", ".private"} {
		p := filepath.Join(keysDir, domain+"."+role+ext)
		_, err := os.Stat(p)
		if err == nil {
			return false, nil
		}
		if !os.IsNotExist(err) {
			return false, fmt.Errorf("checking %s: %w", p, err)
		}
	}
	return true, nil
}

// unwindAdd undoes the on-disk side effects of a partial `add`: removes the
// zone from in-memory state, persists state.json, and deletes the signed
// zone file. Key files are deleted only when this `add` generated them —
// keys recovered from a previous management period must survive the
// rollback, since a DS at the registrar may still reference them.
// Best-effort — failures are logged but not returned, so the original error
// from `add` surfaces unchanged.
func unwindAdd(cfg *config.Config, state *statepkg.State, domain string, generated signerpkg.KeyGeneration, origOutput []byte, outputExisted bool) {
	state.RemoveZone(domain)
	if err := persistState(state); err != nil {
		slog.Warn("[CLI] Rollback: failed to save state", "domain", domain, "error", err)
	}

	signedPath := filepath.Join(cfg.OutputDir, domain+".zone.signed")
	if outputExisted {
		// R-011: a signed output existed before this add (a re-add over a previous
		// management period). Restore the exact previous bytes — a nameserver may
		// still be serving them — rather than deleting the last known-good zone.
		if err := fsutil.WriteFileOwned(signedPath, origOutput, 0644); err != nil {
			slog.Warn("[CLI] Rollback: failed to restore previous signed zone", "path", signedPath, "error", err)
		}
	} else if err := os.Remove(signedPath); err != nil && !os.IsNotExist(err) {
		slog.Warn("[CLI] Rollback: failed to remove signed zone", "path", signedPath, "error", err)
	}

	// Key files are removed only for a generation this transaction minted,
	// and only while the live slot still holds exactly that generation
	// (RDAYBLUEX-033): a preflight guess about absence never decides a
	// deletion, and a slot that has since come to hold something else is
	// left alone.
	keysDir := cfg.KeysDir()
	keyGen := signerpkg.NewKeyGenerator(cfg)
	for role, ks := range map[string]*statepkg.KeyState{"ksk": generated.KSK, "zsk": generated.ZSK} {
		if ks == nil {
			continue
		}
		if !keyGen.LivePairHoldsKeyTag(domain, role, ks.ID) {
			slog.Warn("[CLI] Rollback: live key slot does not hold the generation this add created; leaving it in place",
				"domain", domain, "role", role, "generated_key_tag", ks.ID)
			continue
		}
		// SaveKeyFiles keeps both the live pair and the immutable tag-named
		// generation used by rollover recovery. This transaction minted both;
		// leaving the tagged private key behind after a failed fresh add is an
		// unnecessary orphan and makes a retry look like a key-tag collision.
		for _, base := range []string{
			filepath.Join(keysDir, fmt.Sprintf("%s.%s.%d", domain, role, ks.ID)),
			filepath.Join(keysDir, domain+"."+role),
		} {
			for _, ext := range []string{".key", ".private"} {
				p := base + ext
				if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
					slog.Warn("[CLI] Rollback: failed to remove key file", "path", p, "error", err)
				}
			}
		}
	}
}

// runServe runs the daemon
// loadStateLocked loads the state file under the cross-process state lock so
// the daemon's startup (and SIGHUP) snapshot is never taken mid-write and is
// as fresh as any concurrent CLI commit (RA6X-006). The lock is released
// immediately; each signing cycle takes it again around its own load-save span.
func loadStateLocked(cfg *config.Config) (*statepkg.State, error) {
	lock, err := acquireStateLock(cfg.DataDir, 30*time.Second)
	if err != nil {
		return nil, fmt.Errorf("acquiring state lock: %w", err)
	}
	defer lock.release()
	state, err := statepkg.LoadState(cfg.StatePath())
	if err != nil {
		return nil, fmt.Errorf("loading state: %w", err)
	}
	return state, nil
}

// checkOwnershipBootstrap initializes ownership transfer for a mutating CLI
// command and refuses to proceed when the tree does not exist and the command
// runs as root (RA6X-044).
func checkOwnershipBootstrap(dataDir string) error {
	status, err := fsutil.InitOwnershipTarget(dataDir)
	if err != nil {
		return err
	}
	if status == fsutil.OwnershipTargetMissing {
		return errors.New(fsutil.BootstrapInstructions(dataDir))
	}
	return nil
}

// persistState saves state and classifies the outcome (RA6X-049): a save whose
// file is visible but whose directory sync failed is reported as a warning and
// treated as success — the visible file IS the current generation and must not
// be rolled back — while a pre-rename failure is returned for the caller's
// rollback handling.
func persistState(state *statepkg.State) error {
	err := state.Save()
	if err == nil {
		return nil
	}
	if fsutil.IsCommitted(err) {
		slog.Warn("[CLI] state saved but its durability across power loss is uncertain", "error", err)
		return nil
	}
	return err
}

// commitConfigEdit classifies a config-file edit outcome the same way as
// persistState (RA6X-049).
func commitConfigEdit(err error) error {
	if err == nil {
		return nil
	}
	if fsutil.IsCommitted(err) {
		slog.Warn("[CLI] config file updated but its durability across power loss is uncertain", "error", err)
		return nil
	}
	return err
}

func runServe(cmd *cobra.Command, args []string) error {
	cfg, err := config.LoadConfig(configPath)
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}
	// The daemon creates its own tree as whatever account it runs as; an
	// inspection failure is still an error (RA6X-044).
	if _, err := fsutil.InitOwnershipTarget(cfg.DataDir); err != nil {
		return err
	}
	if err := signerpkg.EnsureDir(cfg.DataDir); err != nil {
		return fmt.Errorf("ensuring data_dir: %w", err)
	}

	// Refuse a duplicate daemon before touching any shared state (RA6X-006):
	// the instance lock is held for the life of the process.
	instance, err := acquireInstanceLock(cfg.DataDir)
	if err != nil {
		return err
	}
	defer instance.release()

	// Load the startup snapshot under the state lock, never before it.
	state, err := loadStateLocked(cfg)
	if err != nil {
		return err
	}

	// Override web config if --web flag provided
	webAddr, _ := cmd.Flags().GetString("web")
	if webAddr != "" {
		cfg.Web.Enabled = true
		cfg.Web.Listen = webAddr
	}

	// Re-apply the loopback guard the flag path bypassed: loadConfigAndState ran
	// Validate() before this override, so `--web :8053` (a form every shipped doc
	// used to recommend) would otherwise bind all interfaces with no auth. The
	// dashboard is unauthenticated; keep it loopback-only unless allow_remote is
	// explicitly set in config (R-005).
	if err := cfg.CheckWebFlagListen(); err != nil {
		return err
	}

	slog.Info("[DAEMON] Starting sigillum-signer",
		"version", Version,
		"config", configPath,
		"poll_interval", cfg.PollInterval.String(),
		"zones", len(cfg.Zones))

	// Create daemon
	daemon := NewDaemon(cfg, state)

	// Handle signals
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)

	// Start daemon
	errCh := make(chan error, 1)
	go func() {
		errCh <- daemon.Run()
	}()

	// Wait for signal or error
	for {
		select {
		case sig := <-sigCh:
			switch sig {
			case syscall.SIGHUP:
				// Reopen the log file first so logrotate (rename + SIGHUP) doesn't
				// leave us writing to the unlinked fd. Uses the same CLI-provided
				// level/format/output; only the underlying handle is refreshed (R-056).
				setupLogging()
				slog.Info("[DAEMON] Received SIGHUP, reloading configuration and state")
				newCfg, err := config.LoadConfig(configPath)
				if err != nil {
					slog.Error("[DAEMON] Failed to reload config", "error", err)
					continue
				}
				// Re-apply the --web flag override: LoadConfig rebuilt cfg from the
				// file only, so without this a SIGHUP would flip a flag-enabled
				// dashboard back to the file's (default-disabled) web config while
				// the web server keeps running — an inconsistent state (R-058).
				if webAddr != "" {
					newCfg.Web.Enabled = true
					newCfg.Web.Listen = webAddr
				}
				if err := newCfg.CheckWebFlagListen(); err != nil {
					slog.Error("[DAEMON] Reload rejected: --web override fails the loopback guard", "error", err)
					continue
				}
				// data_dir is restart-required (RDAYBLUEX-004): decide before
				// touching (locking, loading) the other directory at all.
				if same, err := sameDirectory(cfg.DataDir, newCfg.DataDir); err != nil || !same {
					slog.Error("[DAEMON] Reload rejected: data_dir changed; the daemon holds the instance lock for the directory it started in and cannot move at runtime. Restart it to apply the new data_dir. The previous configuration and state remain active.",
						"active_data_dir", cfg.DataDir, "rejected_data_dir", newCfg.DataDir, "resolve_error", err)
					continue
				}
				newState, err := loadStateLocked(newCfg)
				if err != nil {
					slog.Error("[DAEMON] Failed to reload state", "error", err)
					continue
				}
				if err := daemon.Reload(newCfg, newState); err != nil {
					slog.Error("[DAEMON] Reload rejected", "error", err)
					continue
				}
			case syscall.SIGINT, syscall.SIGTERM:
				slog.Info("[DAEMON] Received shutdown signal", "signal", sig)
				// Run Shutdown in the background so we keep reading sigCh: a
				// second SIGINT/SIGTERM forces exit even if the graceful drain
				// is wedged on a hung hook or blackholed heartbeat (R-019).
				go daemon.Shutdown()
				for {
					select {
					case err := <-errCh:
						// Run() drained — an in-flight signing cycle finished
						// (and saved state) before the process exits.
						if err != nil {
							return fmt.Errorf("daemon error: %w", err)
						}
						return nil
					case sig2 := <-sigCh:
						if sig2 == syscall.SIGHUP {
							continue // ignore reloads once shutting down
						}
						slog.Warn("[DAEMON] Second shutdown signal; forcing exit", "signal", sig2)
						return fmt.Errorf("forced exit on repeated signal %v", sig2)
					}
				}
			}
		case err := <-errCh:
			if err != nil {
				return fmt.Errorf("daemon error: %w", err)
			}
			return nil
		}
	}
}

// runSign performs a one-shot sign of all zones
func runSign(cmd *cobra.Command, args []string) error {
	cfg, state, unlock, err := loadConfigStateLocked()
	if err != nil {
		return err
	}
	defer unlock()

	slog.Info("[CLI] Signing all zones", "count", len(cfg.Zones))

	signer := signerpkg.NewSigner(cfg, state)
	// Capture but don't early-return on a partial failure: healthy zones were
	// still signed (their signed files written), so the post-sign hook must
	// still fire and the status JSON must still print. We surface the failure
	// via the exit code at the end so cron/CI detect it (R-024).
	signedDomains, signErr := signer.SignAllReport()

	// Advance automatic ZSK rollovers on the one-shot path too, so a cron-only
	// deployment (no long-running `serve`) actually performs the rollover that
	// checkRolloverWarnings promises — otherwise the ZSK never rolls and the
	// warning eventually becomes "expired" (R-036). Mirrors the daemon's
	// per-zone post-sign rollover check; the advanced state is persisted below.
	rollover := newRolloverManager(cfg, state)
	var rolloverErr error
	for domain := range cfg.Zones {
		zoneState := state.GetZone(domain)
		if zoneState == nil || zoneState.ZSK == nil {
			continue
		}
		failed := false
		for name, check := range map[string]func(string) error{
			"ZSK":         rollover.CheckZSKRollover,
			"KSK":         rollover.CheckKSKRollover,
			"algorithm":   rollover.CheckAlgorithmRollover,
			"parallel":    rollover.CheckParallelRollover,
			"parallel DS": rollover.CheckParallelDS,
		} {
			if err := check(domain); err != nil && !fsutil.IsCommitted(err) {
				slog.Error("[ROLLOVER] rollover check failed", "domain", domain, "rollover", name, "error", err)
				// RA6X-048: a rollover failure is persisted on the zone and
				// reported through the exit status so cron sees it.
				state.Mutate(func() { zoneState.SetOperationError(statepkg.OpRollover, name+" rollover: "+err.Error()) })
				failed = true
				if rolloverErr == nil {
					rolloverErr = fmt.Errorf("%s: %s rollover: %w", domain, name, err)
				}
			}
		}
		if !failed {
			state.Mutate(func() { zoneState.ClearOperationError(statepkg.OpRollover) })
		}
	}
	if err := persistState(state); err != nil {
		return fmt.Errorf("saving state after rollover checks: %w", err)
	}

	// Post-sign hooks for the zones that actually signed, under the daemon's
	// contract (RA6X-043): one batch invocation with every signed domain when
	// coalescing, else one per-zone invocation each; none when nothing signed.
	// A hook failure means the signed files may not be served yet, so it is
	// surfaced through the exit code like a signing failure.
	var hookErr error
	if len(signedDomains) > 0 && hookConfigured(&cfg.Hooks) {
		slog.Info("[CLI] Executing post-sign hook", "signed", len(signedDomains))
		refs := make([]SignedZoneRef, 0, len(signedDomains))
		for _, domain := range signedDomains {
			signedAt := time.Time{}
			if zs := state.GetZone(domain); zs != nil {
				signedAt = zs.LastSigned
			}
			refs = append(refs, signedRef(cfg, domain, cfg.Zones[domain].Path, signedAt))
		}
		var succeeded, failed []SignedZoneRef
		hookErr = firePostSignHooks(&cfg.Hooks, cfg.OutputDir, refs, nil, func(zones []SignedZoneRef, err error) {
			if err == nil {
				succeeded = append(succeeded, zones...)
			} else {
				failed = append(failed, zones...)
			}
		})
		if hookErr != nil {
			slog.Error("[CLI] Post-sign hook failed", "error", hookErr)
		}
		// The hook confirms publication only in effective hook mode
		// (RDAYBLUEX-013); in the other modes it only owns its deployment error.
		recordHookResultCLI(cfg, state, succeeded, failed, hookErr)
	}
	// Probe mode: the every-authoritative-server serial probe is the only
	// confirmation authority, for the zones signed now and for any still
	// pending from earlier runs.
	if cfg.PublicationMode() == config.PublicationProbe {
		probePendingPublications(cfg, state, configuredZones(cfg))
		if err := persistState(state); err != nil {
			slog.Error("[CLI] Failed to persist publication status", "error", err)
		}
	}

	// Output status
	jsonData, err := statusJSON(state, configuredZones(cfg)...)
	if err != nil {
		return fmt.Errorf("generating status: %w", err)
	}
	fmt.Println(string(jsonData))

	if signErr != nil {
		return fmt.Errorf("signing failed: %w", signErr)
	}
	if rolloverErr != nil {
		return fmt.Errorf("rollover failed: %w", rolloverErr)
	}
	if hookErr != nil {
		return fmt.Errorf("zones signed, but the post-sign hook failed (signed output may not be served yet): %w", hookErr)
	}
	return nil
}

// runResign forces a re-sign of a specific domain
func runResign(cmd *cobra.Command, args []string) error {
	domain := args[0]

	cfg, state, unlock, err := loadConfigStateLocked()
	if err != nil {
		return err
	}
	defer unlock()

	// Check domain is managed
	zoneState := state.GetZone(domain)
	if zoneState == nil {
		return fmt.Errorf("domain %q is not managed (not in state.json)", domain)
	}

	// Check domain is in config
	zoneCfg, ok := cfg.Zones[domain]
	if !ok {
		return fmt.Errorf("domain %q is not in config file", domain)
	}

	slog.Info("[CLI] Force re-signing zone", "domain", domain)

	// Signing outcome bookkeeping matches the daemon and `sign` (RA6X-048): a
	// failure is persisted on the zone (the last good output stays), a
	// success clears exactly the signing error.
	signer := signerpkg.NewSigner(cfg, state)
	if err := signer.SignZone(domain); err != nil {
		recordSigningFailure(state, domain, err)
		return fmt.Errorf("signing failed: %w", err)
	}

	// Save state
	if err := persistState(state); err != nil {
		return fmt.Errorf("saving state: %w", err)
	}

	served, deployErr := runPostSignHook(cfg, state, domain, zoneCfg.Path)

	fmt.Printf("Zone %s re-signed.\n", domain)
	fmt.Printf("Signed zone written to: %s\n", filepath.Join(cfg.OutputDir, domain+".zone.signed"))

	// A failed deployment is reported through the exit status (RDAYBLUEX-031);
	// the committed signing is never rolled back.
	return reportDeployment(domain, served, deployErr)
}

// runStatus prints the current status
func runStatus(cmd *cobra.Command, args []string) error {
	cfg, state, err := loadConfigAndState()
	if err != nil {
		return err
	}

	doValidate, _ := cmd.Flags().GetBool("validate")

	domain, _ := cmd.Flags().GetString("domain")
	if domain != "" {
		// Show status for specific domain
		zoneState := state.GetZone(domain)
		if zoneState == nil {
			return fmt.Errorf("domain %q not found in state", domain)
		}
		output := &ZoneStatusOutput{
			Status:          zoneState.Status(),
			Serial:          zoneState.Serial,
			PublishedSerial: zoneState.PublishedSerial,
			LastSigned:      zoneState.LastSigned,
			SignaturesExp:   zoneState.SignaturesExp,
			KSK:             zoneState.KSK,
			ZSK:             zoneState.ZSK,
			ParallelKSK:     zoneState.ParallelKSK,
			ParallelZSK:     zoneState.ParallelZSK,
			ParallelDS:      parallelDSStatus(zoneState),
			Rollover:        zoneState.Rollover,
			Warnings:        zoneState.Warnings,
			Errors:          zoneState.Errors,
		}
		if doValidate {
			v := validate.NewValidator(cfg, state, cfg.Validation.Resolver, cfg.Validation.Timeout.Duration)
			output.Validation = v.ValidateZone(domain)
		}
		jsonData, err := json.MarshalIndent(output, "", "  ")
		if err != nil {
			return fmt.Errorf("marshaling status: %w", err)
		}
		fmt.Println(string(jsonData))
		return nil
	}

	// Show status for all zones
	output := buildStatusOutput(state)
	if doValidate {
		v := validate.NewValidator(cfg, state, cfg.Validation.Resolver, cfg.Validation.Timeout.Duration)
		valOutput := v.ValidateAll()
		for domain, valResult := range valOutput.Zones {
			if zone, ok := output.Zones[domain]; ok {
				zone.Validation = valResult
			}
		}
	}
	jsonData, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		return fmt.Errorf("generating status: %w", err)
	}
	fmt.Println(string(jsonData))
	return nil
}

// runValidate checks DNSSEC visibility on the internet
func runValidate(cmd *cobra.Command, args []string) error {
	cfg, state, err := loadConfigAndState()
	if err != nil {
		return err
	}

	resolver, _ := cmd.Flags().GetString("resolver")
	if resolver == "" {
		resolver = cfg.Validation.Resolver
	}
	timeout := cfg.Validation.Timeout.Duration
	if timeout == 0 {
		timeout = 5 * time.Second
	}

	v := validate.NewValidator(cfg, state, resolver, timeout)

	if len(args) == 1 {
		domain := args[0]
		result := v.ValidateZone(domain)
		jsonData, err := json.MarshalIndent(result, "", "  ")
		if err != nil {
			return fmt.Errorf("marshaling validation result: %w", err)
		}
		fmt.Println(string(jsonData))
		return nil
	}

	output := v.ValidateAll()
	jsonData, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling validation output: %w", err)
	}
	fmt.Println(string(jsonData))
	return nil
}

// runAdd adds a new domain
func runAdd(cmd *cobra.Command, args []string) error {
	domain := args[0]
	algorithm := ""
	if cmd != nil && cmd.Flags().Lookup("algorithm") != nil {
		var err error
		algorithm, err = cmd.Flags().GetString("algorithm")
		if err != nil {
			return fmt.Errorf("reading algorithm option: %w", err)
		}
		if algorithm != "" {
			if _, err := signerpkg.AlgorithmFromName(algorithm); err != nil {
				return err
			}
		}
	}
	// Record an absolute path: a cwd-relative arg works at add time but breaks
	// when the daemon later starts from a different working directory (systemd
	// with no WorkingDirectory → /). Resolve it now so the config always holds
	// an absolute path (R-017).
	zonePath, err := filepath.Abs(args[1])
	if err != nil {
		return fmt.Errorf("resolving zone path %q: %w", args[1], err)
	}

	if err := config.ValidateDomainName(domain); err != nil {
		return fmt.Errorf("invalid domain name: %w", err)
	}

	cfg, state, unlock, err := loadConfigStateLocked()
	if err != nil {
		return err
	}
	defer unlock()

	// Check zone file exists
	if _, err := os.Stat(zonePath); os.IsNotExist(err) {
		return fmt.Errorf("zone file does not exist: %s", zonePath)
	}

	// Validate zone file is parseable and has required records
	if err := signerpkg.ValidateZoneFile(domain, zonePath); err != nil {
		return fmt.Errorf("invalid zone file: %w", err)
	}

	// Check domain not already in config
	if _, ok := cfg.Zones[domain]; ok {
		return fmt.Errorf("domain %q is already in config file", domain)
	}

	// Check domain not already in state
	if state.GetZone(domain) != nil {
		return fmt.Errorf("domain %q is already managed (in state.json)", domain)
	}

	// R-029: reject a canonically-equivalent existing zone (differing only in case
	// or a trailing dot) so we never create a second competing key/DS set for one
	// DNS zone.
	if existing, dup := canonicalConflict(cfg, state, domain); dup {
		return fmt.Errorf("domain %q is the same DNS zone as already-managed %q (case/trailing-dot only); use the existing entry", domain, existing)
	}

	slog.Info("[CLI] Adding domain", "domain", domain, "path", zonePath)

	// Pre-flight: confirm the config file is appendable BEFORE doing anything
	// destructive. The `add` command must update three things on disk — keys,
	// signed zone, state.json — plus a final append to the config file. If
	// the config append is going to fail (the common case is a non-writable
	// config: root-owned, daemon user runs `add`), surface that here so we
	// don't leave half-added zones on disk.
	if err := preflightConfigAppend(configPath); err != nil {
		return fmt.Errorf("config file not writable for zone append: %w", err)
	}

	// Add to in-memory config so signing works. Preserve an explicit algorithm
	// in the zone table: a mixed deployment can add an ML-DSA-only test child
	// without changing the default used by every other new zone.
	zoneConfig := config.ZoneConfig{Path: zonePath, Algorithm: algorithm}
	cfg.Zones[domain] = zoneConfig

	// Key files may already exist on disk from a previous management period
	// (zone removed and re-added). Reusing them preserves the DS chain of
	// trust — generating fresh keys while the registrar's DS still points
	// at the old KSK would SERVFAIL the zone the moment the new signed
	// output goes live. RecoverOrGenerateKeys only generates when no key
	// files are present. Capture which slots were empty — BOTH halves absent,
	// since a half-present pair is refused, not regenerated — so a rollback
	// only deletes keys this command created.
	keysDir := cfg.KeysDir()
	for _, role := range []string{"ksk", "zsk"} {
		if _, err := keyPairAbsent(keysDir, domain, role); err != nil {
			return fmt.Errorf("checking existing %s key files: %w", strings.ToUpper(role), err)
		}
	}
	// The record of what this add creates; empty until keys are prepared.
	var generated signerpkg.KeyGeneration

	// R-011: snapshot any pre-existing signed output BEFORE the sign step may
	// overwrite it, so a failed add — especially a re-add that reuses keys from a
	// previous management period — restores the last known-good signed zone a
	// nameserver may still be serving, instead of deleting it.
	signedPath := filepath.Join(cfg.OutputDir, domain+".zone.signed")
	var origOutput []byte
	outputExisted := false
	if b, rerr := os.ReadFile(signedPath); rerr == nil {
		origOutput = b
		outputExisted = true
	} else if !os.IsNotExist(rerr) {
		return fmt.Errorf("reading existing signed output %s: %w", signedPath, rerr)
	}

	// From here on, any failure must roll back side effects — partial keys,
	// signed zone, state entry — so a retry of `add` starts from a clean slate.
	keyGen := signerpkg.NewKeyGenerator(cfg)
	ksk, zsk, generated, err := signerpkg.RecoverOrGenerateKeysReport(keyGen, domain)
	if err != nil {
		unwindAdd(cfg, state, domain, generated, origOutput, outputExisted)
		return fmt.Errorf("preparing keys: %w", err)
	}

	// Create zone state
	zoneState := &statepkg.ZoneState{
		Path: zonePath,
		KSK:  ksk,
		ZSK:  zsk,
	}
	state.ClearRemoved(domain)
	state.SetZone(domain, zoneState)

	// Sign the zone
	signer := signerpkg.NewSigner(cfg, state)
	if err := signer.SignZone(domain); err != nil {
		unwindAdd(cfg, state, domain, generated, origOutput, outputExisted)
		return fmt.Errorf("signing zone: %w", err)
	}

	if err := persistState(state); err != nil {
		unwindAdd(cfg, state, domain, generated, origOutput, outputExisted)
		return fmt.Errorf("saving state: %w", err)
	}

	// Config append happens last. The pre-flight makes failure here unlikely,
	// but if it still fails (race, disk full), unwind everything so state.json
	// stays consistent with the config file.
	if err := commitConfigEdit(config.AddZoneToConfigFileWithAlgorithm(configPath, domain, zonePath, algorithm)); err != nil {
		unwindAdd(cfg, state, domain, generated, origOutput, outputExisted)
		return fmt.Errorf("adding zone to config file: %w", err)
	}
	slog.Info("[CLI] Added zone to config file", "config", configPath)

	// Print DS records — load actual key for proper DS computation. The add has
	// already fully committed (keys written, zone signed, state + config
	// persisted), so a failure to load the KSK for the convenience DS printout
	// must NOT fail the command: warn and point the operator at `ds` (R-060).
	kskKey, err := keyGen.LoadPublicKey(domain, "ksk")

	fmt.Printf("\nDomain %s added successfully.\n", domain)
	fmt.Printf("  Config updated: %s\n", configPath)
	fmt.Printf("  Signed zone:    %s\n\n", filepath.Join(cfg.OutputDir, domain+".zone.signed"))
	if err != nil {
		slog.Warn("[CLI] zone added, but the KSK could not be loaded to print its DS record",
			"domain", domain, "error", err)
		fmt.Printf("Could not print the DS record automatically; run `sigillum-signer ds %s` to retrieve it.\n", domain)
	} else {
		if generated.KSK != nil {
			fmt.Println("Add the following DS record to your registrar:")
		} else {
			fmt.Println("Existing keys were reused. Verify this DS record matches your registrar:")
		}
		fmt.Println(signerpkg.FormatDSRecordsFromKey(domain, kskKey))
	}
	if note := signerpkg.AlgorithmAdvisory(ksk.Algorithm); note != "" {
		fmt.Println(note)
		fmt.Println()
	}
	fmt.Println("Note: a running daemon picks up the new zone after SIGHUP (config reload).")

	hookOK, _ := runPostSignHook(cfg, state, domain, zonePath)

	// If a registrar is configured for this zone and auto-publish is on,
	// push the DS record automatically. Failures are non-fatal. A DS is only
	// published for a zone that is confirmed served (RA6X-004): publishing it
	// while the hook failed would point the parent at a zone nobody answers for.
	if hookOK {
		MaybeAutoPublishDS(cfg, state, domain, "add")
	} else {
		fmt.Printf("DS auto-publish skipped: the post-sign hook failed. Once the zone is served, run `sigillum-signer registrar push %s`.\n", domain)
	}

	return nil
}

// runRemove removes a domain from management
func runRemove(cmd *cobra.Command, args []string) error {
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
	slog.Info("[CLI] Removing domain from management", "domain", domain)

	// Transactional removal (R-008): preflight the config file is writable, remove the
	// zone from the config FIRST (so a running daemon can't re-adopt it next cycle), then
	// clear state. On a state-save failure, restore the config entry so the two stay
	// consistent. Keys are never deleted — a DS at the registrar may still reference them.
	inConfig := false
	// R-010: snapshot the EXACT original config bytes so a later state-save failure
	// can restore the file verbatim. The prior rollback re-added the zone via
	// AddZoneToConfigFile, which reconstructs only domain+path and silently loses the
	// zone's algorithm/lifetimes/serial policy/registrar settings/comments/ordering.
	var origConfig []byte
	if _, ok := cfg.Zones[domain]; ok {
		inConfig = true
		var readErr error
		origConfig, readErr = os.ReadFile(configPath)
		if readErr != nil {
			return fmt.Errorf("reading config before removal: %w", readErr)
		}
		if err := preflightConfigAppend(configPath); err != nil {
			return fmt.Errorf("config file %s not writable (needed to remove the zone entry): %w", configPath, err)
		}
		if err := commitConfigEdit(config.RemoveZoneFromConfigFile(configPath, domain)); err != nil {
			if err == config.ErrZoneNotInConfig {
				// The parsed config confirmed the zone IS present, yet the
				// rewriter could not locate its table header (a hand-edited
				// form the line matcher doesn't recognize). Printing success
				// would leave the entry in the file and a SIGHUPed daemon
				// would re-adopt the zone — surface it instead.
				return fmt.Errorf("zone %q is in the config but its [zones.%q] table header could not be located in %s; remove the entry by hand, then re-run `sigillum-signer remove %s`",
					domain, domain, configPath, domain)
			}
			return fmt.Errorf("removing zone from config file: %w", err)
		}
	}

	// Record a deletion marker rather than merely dropping the entry, so a
	// running daemon whose configuration still lists the zone cannot re-create
	// it from that stale configuration before the documented SIGHUP (RA6X-025).
	state.MarkRemoved(domain)
	if err := persistState(state); err != nil {
		if inConfig {
			// Restore the exact original config bytes (all keys/comments/order),
			// preserving ownership/mode, so the failed removal leaves config and
			// state consistent and complete (R-010).
			if aerr := fsutil.WriteConfigFileAtomic(configPath, origConfig); aerr != nil {
				slog.Error("[CLI] Rollback: failed to restore original config after state-save failure",
					"domain", domain, "error", aerr)
			}
		}
		return fmt.Errorf("saving state: %w", err)
	}

	fmt.Printf("Domain %s removed from management.\n", domain)
	fmt.Printf("Note: Key files were NOT deleted (a DS at your registrar may still reference them).\n")
	fmt.Printf("Note: A running daemon still holds the old config in memory; send it SIGHUP to reload.\n")
	return nil
}

// runParallelEnable adds a permanent second algorithm pair and immediately
// publishes a fully signed zone generation. The parent DS is deliberately not
// changed here: operators must first confirm the new DNSKEYs and signatures
// are served and wait out the prior generation's cache lifetime.
func runParallelEnable(cmd *cobra.Command, args []string) error {
	domain, algorithm := args[0], args[1]
	if _, err := signerpkg.AlgorithmFromName(algorithm); err != nil {
		return fmt.Errorf("invalid algorithm: %w", err)
	}

	cfg, state, unlock, err := loadConfigStateLocked()
	if err != nil {
		return err
	}
	defer unlock()
	zoneState := state.GetZone(domain)
	if zoneState == nil {
		return fmt.Errorf("domain %q is not managed", domain)
	}

	manager := signerpkg.NewRolloverManager(cfg, state)
	if err := manager.EnableParallelSigning(domain, algorithm); err != nil {
		return fmt.Errorf("enabling permanent parallel signing: %w", err)
	}
	if err := signerpkg.NewSigner(cfg, state).SignZone(domain); err != nil {
		recordSigningFailure(state, domain, err)
		return fmt.Errorf("parallel signing is recorded but the first dual-signing pass failed; the previous signed zone was kept and `sigillum-signer sign` will retry: %w", err)
	}
	if err := persistState(state); err != nil {
		return fmt.Errorf("saving state: %w", err)
	}

	served, deployErr := runPostSignHook(cfg, state, domain, zoneState.Path)
	// Record from when the DS may be at the parent, if this generation is
	// already confirmed served; the daemon does it otherwise.
	if err := manager.CheckParallelDS(domain); err != nil && !fsutil.IsCommitted(err) {
		slog.Warn("[CLI] recording the parallel pair's propagation failed; the next signing pass retries", "domain", domain, "error", err)
	}
	parallelKSK, err := signerpkg.NewKeyGenerator(cfg).LoadPublicKeyByID(domain, "ksk", zoneState.ParallelKSK.ID)
	if err != nil {
		return fmt.Errorf("parallel signing is enabled, but loading its KSK to print the DS failed: %w", err)
	}

	fmt.Printf("Permanent parallel signing enabled for %s.\n", domain)
	fmt.Printf("Primary algorithm:  %s\n", zoneState.KSK.Algorithm)
	fmt.Printf("Parallel algorithm: %s\n\n", zoneState.ParallelKSK.Algorithm)
	fmt.Println("The zone now publishes both KSK/ZSK pairs and every authoritative RRset is signed by both algorithms.")
	fmt.Println("Parallel DS record:")
	fmt.Println(signerpkg.FormatDSRecordsFromKey(domain, parallelKSK))
	fmt.Println()

	// The recorded instant is the one `registrar push`, `registrar verify` and
	// registrar automation go by: the DS is in no desired set before it.
	if safeAfter := zoneState.ParallelDS.SafeAfter; served && !safeAfter.IsZero() {
		fmt.Printf("Do not publish the parallel DS before %s: older caches may not contain the new keys and signatures until then.\n", safeAfter.Format(time.RFC3339))
	} else {
		fmt.Println("Do not publish the parallel DS yet: first confirm this generation is served by every authoritative server, then wait one maximum DNSKEY/RRSIG TTL.")
		fmt.Printf("`sigillum-signer parallel ds %s` reports the time once it is known.\n", domain)
	}
	if reg, regErr := registrar.RegistrarFor(cfg, domain); regErr == nil && reg != nil && registrarAutoPublish(cfg, reg.Name()) {
		fmt.Printf("Registrar automation offers it to %s then. If the registrar refuses algorithm %d, the DS is recorded as withheld and nothing else is affected.\n", reg.Name(), parallelKSK.Algorithm)
	}
	fmt.Println("The zone can remain dual-signed without that DS; its existing primary parent trust path is unchanged, while direct authoritative checks can exercise the parallel signatures.")
	fmt.Printf("To keep the DS away from the parent on purpose, run: sigillum-signer parallel ds %s withhold\n", domain)
	if note := signerpkg.ParallelAlgorithmAdvisory(algorithm); note != "" {
		fmt.Println()
		fmt.Println(note)
	}
	if deployErr != nil {
		return reportDeployment(domain, served, deployErr)
	}
	return nil
}

func runParallelDisable(cmd *cobra.Command, args []string) error {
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
	if !zoneState.HasParallelSigning() {
		return fmt.Errorf("domain %q does not have permanent parallel signing enabled", domain)
	}

	force := false
	if cmd != nil {
		force, _ = cmd.Flags().GetBool("force")
	}
	manager := newRolloverManager(cfg, state)
	if force {
		fmt.Println("Warning: --force set; skipping verification that every parallel-algorithm DS is absent at the parent.")
		if err := manager.StartParallelDisable(domain, time.Now().UTC(), cfg.ParentDSTTLFallbackSeconds()); err != nil {
			return fmt.Errorf("starting forced parallel-signing removal: %w", err)
		}
	} else {
		if err := manager.BeginParallelDisable(domain); err != nil {
			return fmt.Errorf("starting parallel-signing removal: %w", err)
		}
		// Try registrar automation and the parent observation immediately. If
		// either is not configured or propagation is incomplete, the daemon (or
		// the next one-shot sign) resumes this exact phase.
		if err := manager.CheckParallelRollover(domain); err != nil && !fsutil.IsCommitted(err) {
			return fmt.Errorf("checking parallel DS removal: %w", err)
		}
	}

	zs := state.GetZone(domain)
	if force {
		fmt.Printf("Forced parallel-signing removal started for %s.\n", domain)
	} else {
		fmt.Printf("Safe parallel-signing removal started for %s.\n", domain)
	}
	fmt.Printf("Both algorithms continue signing during phase %s.\n", zs.Rollover.State)
	fmt.Printf("Next action: %s\n", zs.Rollover.Action)
	return nil
}

// runRolloverStart begins a KSK rollover
func runRolloverStart(cmd *cobra.Command, args []string) error {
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

	if zoneState.Rollover != nil {
		return fmt.Errorf("rollover already in progress for %s (state: %s)", domain, zoneState.Rollover.State)
	}

	slog.Info("[CLI] Starting KSK rollover", "domain", domain)

	// Keep the direct-call contract used by integrations and tests: callers
	// that do not come through Cobra get the historical primary-key rollover.
	keySet := statepkg.KeySetPrimary
	if cmd != nil {
		if selected, flagErr := cmd.Flags().GetString("key-set"); flagErr == nil && selected != "" {
			keySet = selected
		}
	}
	if keySet != statepkg.KeySetPrimary && keySet != statepkg.KeySetParallel {
		return fmt.Errorf("--key-set must be %q or %q", statepkg.KeySetPrimary, statepkg.KeySetParallel)
	}
	rollover := signerpkg.NewRolloverManager(cfg, state)
	if err := rollover.StartKSKRolloverFor(domain, keySet); err != nil {
		return fmt.Errorf("starting rollover: %w", err)
	}

	// Sign with both keys
	signer := signerpkg.NewSigner(cfg, state)
	if err := signer.SignZone(domain); err != nil {
		recordSigningFailure(state, domain, err)
		return fmt.Errorf("signing zone: %w", err)
	}

	if err := persistState(state); err != nil {
		return fmt.Errorf("saving state: %w", err)
	}

	hookOK, _ := runPostSignHook(cfg, state, domain, zoneState.Path)

	// Print new DS
	fmt.Printf("KSK rollover started for %s.\n\n", domain)
	if keySet == statepkg.KeySetParallel && !zoneState.ParallelDSDesired(time.Now().UTC()) {
		// This pair's DS is not at the parent, so the rollover changes no DS.
		fmt.Println("Both keys are now in the zone. The parallel pair's DS is not wanted at the parent, so there is no DS to change:")
		fmt.Println(parallelDSNote(zoneState))
		fmt.Printf("\nRun: sigillum-signer rollover complete %s\n", domain)
		return nil
	}
	fmt.Println("Both keys are now in the zone. Add the NEW DS record at your registrar:")
	keyGen := signerpkg.NewKeyGenerator(cfg)
	var kskKey *dns.DNSKEY
	if keySet == statepkg.KeySetParallel {
		kskKey, err = keyGen.LoadPublicKeyByID(domain, "ksk", zoneState.ParallelKSK.ID)
	} else {
		kskKey, err = keyGen.LoadPublicKey(domain, "ksk")
	}
	if err != nil {
		return fmt.Errorf("loading new KSK for DS: %w", err)
	}
	fmt.Println(signerpkg.FormatDSRecordsFromKey(domain, kskKey))
	fmt.Printf("\nOnce the new DS is published, run: sigillum-signer rollover complete %s\n", domain)

	if hookOK {
		MaybeAutoPublishDS(cfg, state, domain, "rollover_start")
	} else {
		fmt.Printf("DS auto-publish skipped: the post-sign hook failed, so the new KSK is not confirmed served yet. Once it is, run `sigillum-signer registrar push %s`.\n", domain)
	}

	return nil
}

// runRolloverStatus shows rollover status
func runRolloverStatus(cmd *cobra.Command, args []string) error {
	domain := args[0]

	_, state, err := loadConfigAndState()
	if err != nil {
		return err
	}

	zoneState := state.GetZone(domain)
	if zoneState == nil {
		return fmt.Errorf("domain %q is not managed", domain)
	}

	if zoneState.Rollover == nil {
		fmt.Printf("No rollover in progress for %s\n", domain)
		return nil
	}

	output, err := json.MarshalIndent(zoneState.Rollover, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling rollover status: %w", err)
	}
	fmt.Println(string(output))
	return nil
}

func runRolloverComplete(cmd *cobra.Command, args []string) error {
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
	rollover := zoneState.Rollover
	if rollover.Type != "ksk" && rollover.Type != "algorithm" {
		return fmt.Errorf("cannot complete rollover type %q manually", rollover.Type)
	}
	if rollover.State != statepkg.KSKRolloverStateDSAddWait && rollover.State != statepkg.AlgoRolloverStateDSAddWait {
		return fmt.Errorf("rollover for %s is in phase %s: retirement continues automatically (the daemon or `sigillum-signer sign` advances it); current action: %s", domain, rollover.State, rollover.Action)
	}

	// Before the old KSK can ever be retired, the new KSK's DS must be live at
	// EVERY parent server and the parent's DS TTL must elapse (RA6X-003): a
	// resolver that fetched the old-only DS set just before the new DS appeared
	// holds it that long, and would go bogus if the old KSK vanished from the
	// DNSKEY RRset earlier. Completion therefore records the observation and
	// starts the propagation wait; the daemon retires the old key afterwards.
	// --force is the explicit escape hatch for operators who verified
	// propagation another way (R-037): the wait then starts now with the
	// configured parent_ds_ttl.
	force, _ := cmd.Flags().GetBool("force")
	now := time.Now().UTC()
	var parentDSTTL uint32
	parallelWithoutDS := rollover.Type == "ksk" && rollover.RolloverKeySet() == statepkg.KeySetParallel && !zoneState.ParallelDSDesired(now)
	if force {
		fmt.Println("Warning: --force set; skipping the parent-DS check. The old key is retired after the configured parent_ds_ttl from now.")
	} else if parallelWithoutDS {
		// The pair signs without a DS at the parent: there is none to wait
		// for. The old key still stays for the configured parent DS TTL.
		fmt.Println("The parallel pair's DS is not wanted at the parent, so there is no DS to verify there:")
		fmt.Println(parallelDSNote(zoneState))
	} else {
		keyGen := signerpkg.NewKeyGenerator(cfg)
		var newKSK *dns.DNSKEY
		if rollover.Type == "ksk" && rollover.RolloverKeySet() == statepkg.KeySetParallel {
			newKSK, err = keyGen.LoadPublicKeyByID(domain, "ksk", rollover.NewKeyID)
		} else {
			newKSK, err = keyGen.LoadPublicKey(domain, "ksk")
		}
		if err != nil {
			return fmt.Errorf("loading the new KSK to verify its DS: %w", err)
		}
		v := validate.NewValidator(cfg, state, cfg.Validation.Resolver, cfg.Validation.Timeout.Duration)
		obs, err := v.ProbeParentDS(domain, []*dns.DNSKEY{newKSK})
		if err != nil {
			return fmt.Errorf("refusing to complete: could not query every parent server for the new DS (%v); retry, or pass --force if you have verified it another way", err)
		}
		if !obs.PresentOnAll[newKSK.KeyTag()] {
			return fmt.Errorf("refusing to complete: the new KSK's DS (tag %d) is not visible at every parent server yet (%d server(s) checked).\n"+
				"Publish the new DS at your registrar and wait for it to propagate, then retry — or pass --force if you have verified it another way", newKSK.KeyTag(), len(obs.Servers))
		}
		parentDSTTL = obs.TTL
		fmt.Printf("Verified the new KSK's DS is present at all %d parent server(s) (DS TTL %ds).\n", len(obs.Servers), obs.TTL)
	}
	if parentDSTTL == 0 {
		// The single checked conversion (RDAYBLUEX-024): never a truncating
		// or wrapping cast of the raw duration.
		parentDSTTL = cfg.ParentDSTTLFallbackSeconds()
	}

	rolloverMgr := newRolloverManager(cfg, state)
	switch rollover.Type {
	case "ksk":
		slog.Info("[CLI] Completing KSK rollover", "domain", domain)
		if err := rolloverMgr.CompleteKSKRollover(domain, now, parentDSTTL); err != nil {
			return fmt.Errorf("completing KSK rollover: %w", err)
		}
		fmt.Printf("KSK rollover for %s is entering its retirement wait.\n", domain)
		fmt.Printf("Both KSKs stay published until %s (parent DS TTL); the old KSK is then retired automatically by the daemon or the next `sigillum-signer sign`.\n",
			now.Add(time.Duration(parentDSTTL)*time.Second).Format(time.RFC3339))
		fmt.Printf("OLD DS: %s.\n", rolloverMgr.OldDSRemovalAdvice(domain))
	case "algorithm":
		slog.Info("[CLI] Completing algorithm rollover", "domain", domain)
		if err := rolloverMgr.CompleteAlgorithmRollover(domain, now, parentDSTTL); err != nil {
			return fmt.Errorf("completing algorithm rollover: %w", err)
		}
		fmt.Printf("Algorithm rollover for %s is entering its retirement sequence.\n", domain)
		fmt.Printf("Both algorithms stay published until %s (parent DS TTL). Then the OLD DS record (old algorithm) is removed at your registrar; the old-algorithm keys are retired one DS TTL after it is gone from every parent server.\n",
			now.Add(time.Duration(parentDSTTL)*time.Second).Format(time.RFC3339))
		if !zoneState.Rollover.NewKeysPropagatedBy(now) {
			fmt.Printf("Note: %s.\n", rolloverMgr.OldDSRemovalAdvice(domain))
		}
	}

	// The key set does not change yet; re-sign so state and output stay coherent.
	signer := signerpkg.NewSigner(cfg, state)
	if err := signer.SignZone(domain); err != nil {
		recordSigningFailure(state, domain, err)
		return fmt.Errorf("signing zone: %w", err)
	}

	if err := persistState(state); err != nil {
		return fmt.Errorf("saving state: %w", err)
	}

	hookOK, _ := runPostSignHook(cfg, state, domain, zoneState.Path)

	// The registrar receives the phase-correct set: new-only once the DNSKEY
	// RRset carrying the new key has propagated (RM51X-001), old+new before
	// that; the daemon installs the new-only set later in the latter case.
	if hookOK {
		MaybeAutoPublishDS(cfg, state, domain, "rollover_complete")
	} else {
		fmt.Printf("DS auto-publish skipped: the post-sign hook failed. Run `sigillum-signer registrar push %s` once the zone is served.\n", domain)
	}

	return nil
}

// runRolloverAlgorithm starts an algorithm rollover
func runRolloverAlgorithm(cmd *cobra.Command, args []string) error {
	domain := args[0]
	targetAlgorithm := args[1]

	if _, err := signerpkg.AlgorithmFromName(targetAlgorithm); err != nil {
		return fmt.Errorf("invalid algorithm: %w", err)
	}

	cfg, state, unlock, err := loadConfigStateLocked()
	if err != nil {
		return err
	}
	defer unlock()

	zoneState := state.GetZone(domain)
	if zoneState == nil {
		return fmt.Errorf("domain %q is not managed", domain)
	}

	// Rolling to the algorithm of the zone's permanent parallel pair adopts
	// that pair instead of generating keys; the instructions differ, because
	// its DS may have been at the parent for a long time already.
	adoptsParallelPair := zoneState.ParallelKSK != nil && zoneState.ParallelKSK.Algorithm == targetAlgorithm

	rolloverMgr := signerpkg.NewRolloverManager(cfg, state)
	if err := rolloverMgr.StartAlgorithmRollover(domain, targetAlgorithm); err != nil {
		return fmt.Errorf("starting algorithm rollover: %w", err)
	}

	// Re-sign with both algorithms
	signer := signerpkg.NewSigner(cfg, state)
	if err := signer.SignZone(domain); err != nil {
		recordSigningFailure(state, domain, err)
		return fmt.Errorf("signing zone: %w", err)
	}

	if err := persistState(state); err != nil {
		return fmt.Errorf("saving state: %w", err)
	}

	hookOK, _ := runPostSignHook(cfg, state, domain, zoneState.Path)

	// Get new DS record
	keyGen := signerpkg.NewKeyGenerator(cfg)
	ksk, err := keyGen.LoadPublicKey(domain, "ksk")
	if err != nil {
		return fmt.Errorf("loading new KSK: %w", err)
	}

	ds := signerpkg.ComputeDS(domain, ksk, 2) // SHA-256 digest

	// What the target algorithm asks of the zone's servers, parent and
	// resolvers comes first, ahead of the rollover's own instructions.
	if note := signerpkg.AlgorithmAdvisory(targetAlgorithm); note != "" {
		fmt.Println(note)
		fmt.Println()
	}
	fmt.Printf("Algorithm rollover started for %s.\n", domain)
	fmt.Printf("Old algorithm: %s\n", state.GetZone(domain).Rollover.OldAlgorithm)
	fmt.Printf("New algorithm: %s\n\n", targetAlgorithm)
	if adoptsParallelPair {
		oldAlgorithm := state.GetZone(domain).Rollover.OldAlgorithm
		fmt.Printf("%s was the zone's permanent parallel pair. That pair is now the zone's primary pair; no keys were generated.\n", targetAlgorithm)
		fmt.Printf("Both algorithms keep signing every RRset until the %s DS has left the parent and its TTL has passed.\n\n", oldAlgorithm)
		fmt.Printf("The DS record for the %s KSK is:\n", targetAlgorithm)
		fmt.Println()
		fmt.Println(ds.String())
		fmt.Println()
		fmt.Printf("If it is already at every parent server, run: sigillum-signer rollover complete %s\n", domain)
		fmt.Println("Otherwise publish it once `sigillum-signer status` reports that it may be published (with registrar automation it is added")
		fmt.Println("automatically), then run that command. Without --force it checks every parent server and refuses while that DS is missing from")
		fmt.Printf("any of them; the %s DS is removed only after that.\n", oldAlgorithm)
		if !hookOK {
			fmt.Println("The post-sign hook failed, so this generation is not confirmed served yet; the daemon re-runs the hook every cycle.")
		}
		return nil
	}
	fmt.Println("The new DS record for your registrar will be:")
	fmt.Println()
	fmt.Println(ds.String())
	fmt.Println()
	// RFC 6781 §4.1.4 / RM51X-001: the new-algorithm DS may appear at the
	// parent only after every authoritative server serves the new keys and
	// signatures and cached data without them has expired; a validator that
	// enforces algorithm signalling would otherwise go bogus. The daemon (or
	// `sign`) reports in status when that holds and, with registrar
	// automation, adds the DS itself then.
	fmt.Println("Do NOT publish it yet: the new algorithm's keys and signatures must first be confirmed served by every authoritative server and")
	fmt.Println("cached data without them must expire (one DNSKEY/RRSIG TTL). `sigillum-signer status` reports when the DS may be published;")
	fmt.Println("with registrar automation it is added automatically at that point.")
	fmt.Printf("Once the new DS is at every parent server, run: sigillum-signer rollover complete %s\n", domain)
	if !hookOK {
		fmt.Println("The post-sign hook failed, so the new keys are not confirmed served yet; the daemon re-runs the hook every cycle.")
	}

	return nil
}

// runDS prints DS records for a domain
func runDS(cmd *cobra.Command, args []string) error {
	domain := args[0]
	jsonOutput, _ := cmd.Flags().GetBool("json")

	cfg, state, err := loadConfigAndState()
	if err != nil {
		return err
	}

	zoneState := state.GetZone(domain)
	if zoneState == nil {
		return fmt.Errorf("domain %q is not managed", domain)
	}

	if zoneState.KSK == nil {
		return fmt.Errorf("no KSK found for %s", domain)
	}

	// Load the permanent KSKs (public halves only). Rollover-only old keys are
	// intentionally omitted; registrar commands remain phase-aware for those.
	keyGen := signerpkg.NewKeyGenerator(cfg)
	ksk, err := keyGen.LoadPublicKey(domain, "ksk")
	if err != nil {
		return fmt.Errorf("loading KSK: %w", err)
	}

	ksks := []*dns.DNSKEY{ksk}
	if zoneState.ParallelKSK != nil {
		parallel, err := keyGen.LoadPublicKeyByID(domain, "ksk", zoneState.ParallelKSK.ID)
		if err != nil {
			return fmt.Errorf("loading parallel KSK: %w", err)
		}
		ksks = append(ksks, parallel)
	}

	if jsonOutput {
		type dsJSON struct {
			Domain     string `json:"domain"`
			KeyTag     uint16 `json:"key_tag"`
			Algorithm  uint8  `json:"algorithm"`
			DigestType uint8  `json:"digest_type"`
			Digest     string `json:"digest"`
			Record     string `json:"record"`
			// Parallel is set on the permanent parallel KSK's record, with
			// whether that DS belongs at the parent now.
			Parallel *ParallelDSStatus `json:"parallel,omitempty"`
		}
		out := struct {
			Domain     string   `json:"domain"`
			KeyTag     uint16   `json:"key_tag"`
			Algorithm  uint8    `json:"algorithm"`
			DigestType uint8    `json:"digest_type"`
			Digest     string   `json:"digest"`
			Record     string   `json:"record"`
			Records    []dsJSON `json:"records"`
		}{Domain: domain}
		for i, key := range ksks {
			ds := signerpkg.ComputeDS(domain, key, dns.SHA256)
			record := dsJSON{
				Domain: domain, KeyTag: ds.KeyTag, Algorithm: ds.Algorithm,
				DigestType: ds.DigestType, Digest: ds.Digest, Record: ds.String(),
			}
			if i > 0 {
				record.Parallel = parallelDSStatus(zoneState)
			}
			out.Records = append(out.Records, record)
		}
		// Preserve the pre-1.3 single-record fields for existing consumers;
		// records is the complete permanent set.
		first := out.Records[0]
		out.KeyTag, out.Algorithm, out.DigestType = first.KeyTag, first.Algorithm, first.DigestType
		out.Digest, out.Record = first.Digest, first.Record
		data, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			return fmt.Errorf("marshaling DS: %w", err)
		}
		fmt.Println(string(data))
		return nil
	}

	for i, key := range ksks {
		if i > 0 {
			// The second record is the permanent parallel KSK's: say whether
			// it belongs at the parent before anyone copies it there.
			fmt.Println()
			fmt.Println(";; Permanent parallel KSK. " + parallelDSNote(zoneState))
		}
		fmt.Println(signerpkg.FormatDSRecordsFromKey(domain, key))
	}
	return nil
}

// runDNSKEY prints DNSKEY records for a domain
func runDNSKEY(cmd *cobra.Command, args []string) error {
	domain := args[0]
	jsonOutput, _ := cmd.Flags().GetBool("json")

	cfg, state, err := loadConfigAndState()
	if err != nil {
		return err
	}

	zoneState := state.GetZone(domain)
	if zoneState == nil {
		return fmt.Errorf("domain %q is not managed", domain)
	}

	// Load the actual keys (public halves only)
	keyGen := signerpkg.NewKeyGenerator(cfg)
	var ksk, zsk, parallelKSK, parallelZSK *dns.DNSKEY

	if zoneState.KSK != nil {
		ksk, err = keyGen.LoadPublicKey(domain, "ksk")
		if err != nil {
			slog.Warn("[CLI] Failed to load KSK", "error", err)
		}
	}

	if zoneState.ZSK != nil {
		zsk, err = keyGen.LoadPublicKey(domain, "zsk")
		if err != nil {
			slog.Warn("[CLI] Failed to load ZSK", "error", err)
		}
	}
	if zoneState.ParallelKSK != nil {
		parallelKSK, err = keyGen.LoadPublicKeyByID(domain, "ksk", zoneState.ParallelKSK.ID)
		if err != nil {
			slog.Warn("[CLI] Failed to load parallel KSK", "error", err)
		}
	}
	if zoneState.ParallelZSK != nil {
		parallelZSK, err = keyGen.LoadPublicKeyByID(domain, "zsk", zoneState.ParallelZSK.ID)
		if err != nil {
			slog.Warn("[CLI] Failed to load parallel ZSK", "error", err)
		}
	}

	if jsonOutput {
		type keyJSON struct {
			Flags     uint16 `json:"flags"`
			Protocol  uint8  `json:"protocol"`
			Algorithm uint8  `json:"algorithm"`
			PublicKey string `json:"public_key"`
			KeyTag    uint16 `json:"key_tag"`
			Record    string `json:"record"`
		}
		out := struct {
			Domain      string   `json:"domain"`
			KSK         *keyJSON `json:"ksk,omitempty"`
			ZSK         *keyJSON `json:"zsk,omitempty"`
			ParallelKSK *keyJSON `json:"parallel_ksk,omitempty"`
			ParallelZSK *keyJSON `json:"parallel_zsk,omitempty"`
		}{Domain: domain}

		if ksk != nil {
			out.KSK = &keyJSON{
				Flags: ksk.Flags, Protocol: ksk.Protocol,
				Algorithm: ksk.Algorithm, PublicKey: ksk.PublicKey,
				KeyTag: ksk.KeyTag(), Record: ksk.String(),
			}
		}
		if zsk != nil {
			out.ZSK = &keyJSON{
				Flags: zsk.Flags, Protocol: zsk.Protocol,
				Algorithm: zsk.Algorithm, PublicKey: zsk.PublicKey,
				KeyTag: zsk.KeyTag(), Record: zsk.String(),
			}
		}
		if parallelKSK != nil {
			out.ParallelKSK = &keyJSON{
				Flags: parallelKSK.Flags, Protocol: parallelKSK.Protocol,
				Algorithm: parallelKSK.Algorithm, PublicKey: parallelKSK.PublicKey,
				KeyTag: parallelKSK.KeyTag(), Record: parallelKSK.String(),
			}
		}
		if parallelZSK != nil {
			out.ParallelZSK = &keyJSON{
				Flags: parallelZSK.Flags, Protocol: parallelZSK.Protocol,
				Algorithm: parallelZSK.Algorithm, PublicKey: parallelZSK.PublicKey,
				KeyTag: parallelZSK.KeyTag(), Record: parallelZSK.String(),
			}
		}

		data, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			return fmt.Errorf("marshaling DNSKEY: %w", err)
		}
		fmt.Println(string(data))
		return nil
	}

	dnskeyOutput := signerpkg.FormatDNSKEYRecordsFromKeys(domain, ksk, zsk)
	fmt.Println(dnskeyOutput)
	if parallelKSK != nil || parallelZSK != nil {
		fmt.Println()
		fmt.Println(";; Permanent parallel key pair")
		fmt.Println(signerpkg.FormatDNSKEYRecordsFromKeys(domain, parallelKSK, parallelZSK))
	}
	return nil
}
