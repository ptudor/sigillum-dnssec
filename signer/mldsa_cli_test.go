package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"
	signerpkg "github.com/ptudor/sigillum-dnssec/signer/internal/signer"
	statepkg "github.com/ptudor/sigillum-dnssec/signer/internal/state"
	"github.com/spf13/cobra"
)

// mldsaCLIFixture writes a config with the given default algorithm and a zone
// file, points the CLI at the config, and returns the directory and zone path.
func mldsaCLIFixture(t *testing.T, algorithm string) (dir, zonePath string) {
	t.Helper()
	dir = t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")
	content := fmt.Sprintf("output_dir = %q\ndata_dir = %q\n\n[dnssec]\nalgorithm = %q\npublication = \"immediate\"\n",
		filepath.Join(dir, "signed"), dir, algorithm)
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	zonePath = filepath.Join(dir, "pq.example.db")
	zone := "pq.example. 3600 IN SOA ns.pq.example. admin.pq.example. 1 3600 600 86400 3600\n" +
		"pq.example. 3600 IN NS ns.pq.example.\n" +
		"ns.pq.example. 3600 IN A 192.0.2.1\n" +
		"www.pq.example. 3600 IN A 192.0.2.80\n"
	if err := os.WriteFile(zonePath, []byte(zone), 0o644); err != nil {
		t.Fatal(err)
	}
	origConfigPath := configPath
	configPath = cfgPath
	t.Cleanup(func() { configPath = origConfigPath })
	return dir, zonePath
}

// signedAlgorithms returns, per algorithm, how many DNSKEYs and RRSIGs the
// signed zone file holds.
func signedAlgorithms(t *testing.T, dir, domain string) (keys, sigs map[uint8]int) {
	t.Helper()
	path := filepath.Join(dir, "signed", domain+".zone.signed")
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	keys, sigs = map[uint8]int{}, map[uint8]int{}
	zp := dns.NewZoneParser(f, dns.Fqdn(domain), path)
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		switch v := rr.(type) {
		case *dns.DNSKEY:
			keys[v.Algorithm]++
		case *dns.RRSIG:
			sigs[v.Algorithm]++
		}
	}
	if err := zp.Err(); err != nil {
		t.Fatalf("signed zone does not parse: %v", err)
	}
	return keys, sigs
}

const mldsaAdvisoryMarker = "MLDSA44 is DNSSEC algorithm 18"

// `add` with MLDSA44 as the configured algorithm signs the zone with it,
// prints the algorithm 18 DS record, and tells the operator once what the
// algorithm asks of the zone's servers, parent and resolvers.
func TestMLDSA44_AddPrintsDSAndAdvisory(t *testing.T) {
	dir, zonePath := mldsaCLIFixture(t, "MLDSA44")
	var err error
	out := captureStdout(t, func() { err = runAdd(nil, []string{"pq.example", zonePath}) })
	if err != nil {
		t.Fatalf("add: %v\n%s", err, out)
	}
	for _, want := range []string{"Algorithm: 18 (MLDSA44)", " 18 2 ", mldsaAdvisoryMarker, "unsigned", "TCP port 53", "delegated trust path", "parent to accept a DS"} {
		if !strings.Contains(out, want) {
			t.Errorf("add output lacks %q:\n%s", want, out)
		}
	}
	if n := strings.Count(out, mldsaAdvisoryMarker); n != 1 {
		t.Errorf("the advisory was printed %d times", n)
	}
	keys, sigs := signedAlgorithms(t, dir, "pq.example")
	if len(keys) != 1 || keys[18] != 2 || len(sigs) != 1 || sigs[18] == 0 {
		t.Fatalf("signed zone: DNSKEY algorithms %v, RRSIG algorithms %v", keys, sigs)
	}
	st, err := statepkg.LoadState(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	zs := st.GetZone("pq.example")
	if zs == nil || zs.KSK.Algorithm != "MLDSA44" || zs.ZSK.Algorithm != "MLDSA44" {
		t.Fatalf("zone state: %+v", zs)
	}
}

// A mixed deployment can create an ML-DSA-only child without changing the
// default algorithm for every other zone. The override must survive in the
// appended zone table so future key generation keeps using ML-DSA-44.
func TestMLDSA44_AddAlgorithmOverride(t *testing.T) {
	dir, zonePath := mldsaCLIFixture(t, "ED25519")
	cmd := &cobra.Command{}
	cmd.Flags().String("algorithm", "", "")
	if err := cmd.Flags().Set("algorithm", "MLDSA44"); err != nil {
		t.Fatal(err)
	}
	var err error
	out := captureStdout(t, func() { err = runAdd(cmd, []string{"pq.example", zonePath}) })
	if err != nil {
		t.Fatalf("add --algorithm: %v\n%s", err, out)
	}
	keys, sigs := signedAlgorithms(t, dir, "pq.example")
	if len(keys) != 1 || keys[18] != 2 || len(sigs) != 1 || sigs[18] == 0 {
		t.Fatalf("signed zone: DNSKEY algorithms %v, RRSIG algorithms %v", keys, sigs)
	}
	configBytes, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`[zones."pq.example"]`, `algorithm = "MLDSA44"`} {
		if !strings.Contains(string(configBytes), want) {
			t.Fatalf("config lacks %q:\n%s", want, configBytes)
		}
	}
	st, err := statepkg.LoadState(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if zs := st.GetZone("pq.example"); zs == nil || zs.KSK.Algorithm != "MLDSA44" || zs.ZSK.Algorithm != "MLDSA44" {
		t.Fatalf("zone state: %+v", zs)
	}
}

// A classical `add` prints no advisory.
func TestMLDSA44_ClassicalAddHasNoAdvisory(t *testing.T) {
	_, zonePath := mldsaCLIFixture(t, "ED25519")
	var err error
	out := captureStdout(t, func() { err = runAdd(nil, []string{"pq.example", zonePath}) })
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	if strings.Contains(out, "post-quantum") || strings.Contains(out, mldsaAdvisoryMarker) {
		t.Fatalf("a classical add printed the post-quantum advisory:\n%s", out)
	}
}

func TestMLDSA44_ParallelEnableCLI(t *testing.T) {
	dir, zonePath := mldsaCLIFixture(t, "ED25519")
	var err error
	_ = captureStdout(t, func() { err = runAdd(nil, []string{"pq.example", zonePath}) })
	if err != nil {
		t.Fatalf("add: %v", err)
	}

	out := captureStdout(t, func() { err = runParallelEnable(nil, []string{"pq.example", "MLDSA44"}) })
	if err != nil {
		t.Fatalf("parallel enable: %v\n%s", err, out)
	}
	for _, want := range []string{
		"Permanent parallel signing enabled",
		"Primary algorithm:  ED25519",
		"Parallel algorithm: MLDSA44",
		"Algorithm: 18 (MLDSA44)",
		"Do not publish the parallel DS before",
		"existing primary parent trust path is unchanged",
		"The algorithm 18 DS is optional",
		mldsaAdvisoryMarker,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("parallel-enable output lacks %q:\n%s", want, out)
		}
	}
	for _, wrong := range []string{"without DNSSEC protection", "delegated trust path through it requires", "classical parent path"} {
		if strings.Contains(out, wrong) {
			t.Errorf("parallel-enable output contains single-algorithm warning %q:\n%s", wrong, out)
		}
	}
	keys, sigs := signedAlgorithms(t, dir, "pq.example")
	if keys[dns.ED25519] != 2 || keys[18] != 2 || sigs[dns.ED25519] == 0 || sigs[dns.ED25519] != sigs[18] {
		t.Fatalf("parallel zone: DNSKEY algorithms %v, RRSIG algorithms %v", keys, sigs)
	}
	st, err := statepkg.LoadState(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	zs := st.GetZone("pq.example")
	if zs == nil || !zs.HasParallelSigning() || zs.KSK.Algorithm != "ED25519" || zs.ParallelKSK.Algorithm != "MLDSA44" || zs.Rollover != nil {
		t.Fatalf("permanent parallel state: %+v", zs)
	}
}

func TestMLDSA44_ParallelEnableClassicalPairOnMLDSAPrimary(t *testing.T) {
	_, zonePath := mldsaCLIFixture(t, "MLDSA44")
	var err error
	_ = captureStdout(t, func() { err = runAdd(nil, []string{"pq.example", zonePath}) })
	if err != nil {
		t.Fatalf("add: %v", err)
	}

	out := captureStdout(t, func() { err = runParallelEnable(nil, []string{"pq.example", "ED25519"}) })
	if err != nil {
		t.Fatalf("parallel enable: %v\n%s", err, out)
	}
	for _, want := range []string{
		"Primary algorithm:  MLDSA44",
		"Parallel algorithm: ED25519",
		"existing primary parent trust path is unchanged",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("parallel-enable output lacks %q:\n%s", want, out)
		}
	}
	for _, wrong := range []string{"classical parent path", mldsaAdvisoryMarker} {
		if strings.Contains(out, wrong) {
			t.Errorf("parallel-enable output contains inapplicable text %q:\n%s", wrong, out)
		}
	}
}

// `rollover algorithm <zone> MLDSA44` signs with both algorithms, prints the
// new DS record and the advisory; a rollover that cannot start prints neither.
func TestMLDSA44_RolloverAlgorithmCLI(t *testing.T) {
	dir, zonePath := mldsaCLIFixture(t, "ED25519")
	var err error
	_ = captureStdout(t, func() { err = runAdd(nil, []string{"pq.example", zonePath}) })
	if err != nil {
		t.Fatalf("add: %v", err)
	}

	// Rolling to the algorithm the zone already has is refused, quietly.
	out := captureStdout(t, func() { err = runRolloverAlgorithm(nil, []string{"pq.example", "ED25519"}) })
	if err == nil {
		t.Fatal("a rollover to the zone's own algorithm started")
	}
	if strings.Contains(out, mldsaAdvisoryMarker) {
		t.Fatalf("a refused rollover printed the advisory:\n%s", out)
	}
	if err := runRolloverAlgorithm(nil, []string{"pq.example", "MTLMLDSA44"}); err == nil || !strings.Contains(err.Error(), "MLDSA44") {
		t.Fatalf("an unsupported algorithm must be refused naming the supported ones, got %v", err)
	}

	out = captureStdout(t, func() { err = runRolloverAlgorithm(nil, []string{"pq.example", "MLDSA44"}) })
	if err != nil {
		t.Fatalf("rollover algorithm: %v\n%s", err, out)
	}
	for _, want := range []string{mldsaAdvisoryMarker, "Old algorithm: ED25519", "New algorithm: MLDSA44", " 18 2 ", "Do NOT publish it yet"} {
		if !strings.Contains(out, want) {
			t.Errorf("rollover output lacks %q:\n%s", want, out)
		}
	}
	if strings.Index(out, mldsaAdvisoryMarker) > strings.Index(out, "Algorithm rollover started") {
		t.Errorf("the advisory must come before the rollover's own instructions:\n%s", out)
	}
	keys, sigs := signedAlgorithms(t, dir, "pq.example")
	if keys[dns.ED25519] != 2 || keys[18] != 2 || sigs[dns.ED25519] == 0 || sigs[dns.ED25519] != sigs[18] {
		t.Fatalf("mid-rollover zone: DNSKEY algorithms %v, RRSIG algorithms %v", keys, sigs)
	}

	// The help text lists every supported algorithm, including the new one.
	if !strings.Contains(strings.Join(signerpkg.SupportedAlgorithmNames, ", "), "MLDSA44") {
		t.Fatal("MLDSA44 is not among the supported algorithm names")
	}
}

// On a zone already signed by ED25519 and a permanent parallel ML-DSA-44 pair,
// `rollover algorithm <zone> MLDSA44` is how the classical pair is dropped:
// the existing pair is adopted, the DS printed is the one `parallel enable`
// printed, and the operator is not told to hold back a DS that may already be
// at the parent.
func TestMLDSA44_RolloverAlgorithmAdoptsParallelPairCLI(t *testing.T) {
	dir, zonePath := mldsaCLIFixture(t, "ED25519")
	var err error
	_ = captureStdout(t, func() { err = runAdd(nil, []string{"pq.example", zonePath}) })
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	_ = captureStdout(t, func() { err = runParallelEnable(nil, []string{"pq.example", "MLDSA44"}) })
	if err != nil {
		t.Fatalf("parallel enable: %v", err)
	}
	st, err := statepkg.LoadState(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	before := st.GetZone("pq.example")
	classicalKSK, pqKSK, pqZSK := before.KSK.ID, before.ParallelKSK.ID, before.ParallelZSK.ID

	out := captureStdout(t, func() { err = runRolloverAlgorithm(nil, []string{"pq.example", "MLDSA44"}) })
	if err != nil {
		t.Fatalf("rollover algorithm to the parallel algorithm: %v\n%s", err, out)
	}
	for _, want := range []string{
		mldsaAdvisoryMarker,
		"Old algorithm: ED25519",
		"New algorithm: MLDSA44",
		"no keys were generated",
		fmt.Sprintf("\tDS\t%d 18 2 ", pqKSK),
		"If it is already at every parent server, run: sigillum-signer rollover complete pq.example",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("adoption output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Do NOT publish it yet") {
		t.Errorf("adoption output tells the operator to hold back a DS that may already be published:\n%s", out)
	}
	if n := strings.Count(out, mldsaAdvisoryMarker); n != 1 {
		t.Errorf("the advisory was printed %d times", n)
	}

	keys, sigs := signedAlgorithms(t, dir, "pq.example")
	if keys[dns.ED25519] != 2 || keys[18] != 2 || sigs[dns.ED25519] == 0 || sigs[dns.ED25519] != sigs[18] {
		t.Fatalf("zone during the rollover: DNSKEY algorithms %v, RRSIG algorithms %v", keys, sigs)
	}
	st, err = statepkg.LoadState(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	zs := st.GetZone("pq.example")
	if zs.HasParallelSigning() || zs.KSK.ID != pqKSK || zs.ZSK.ID != pqZSK ||
		zs.Rollover == nil || zs.Rollover.Type != "algorithm" || zs.Rollover.OldKeyID != classicalKSK || zs.Rollover.NewKeyID != pqKSK {
		t.Fatalf("state after adoption: KSK %+v ZSK %+v parallel %v rollover %+v", zs.KSK, zs.ZSK, zs.HasParallelSigning(), zs.Rollover)
	}

}

// `rollover cancel` undoes a rollover that had adopted the zone's parallel
// pair: ED25519 is the zone's algorithm again, ML-DSA-44 is its permanent
// parallel pair again, and the zone was dual-signed throughout.
func TestMLDSA44_RolloverCancelRestoresParallelSigningCLI(t *testing.T) {
	dir, zonePath := mldsaCLIFixture(t, "ED25519")
	var err error
	_ = captureStdout(t, func() { err = runAdd(nil, []string{"pq.example", zonePath}) })
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	_ = captureStdout(t, func() { err = runParallelEnable(nil, []string{"pq.example", "MLDSA44"}) })
	if err != nil {
		t.Fatalf("parallel enable: %v", err)
	}
	st, err := statepkg.LoadState(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	before := st.GetZone("pq.example")
	if before.ParallelDS.SafeAfter.IsZero() {
		t.Fatal("`parallel enable` must record from when the DS may be published once its zone is served")
	}

	// Nothing to cancel yet.
	if err := runRolloverCancel(nil, []string{"pq.example"}); err == nil {
		t.Fatal("cancelled a rollover that does not exist")
	}
	_ = captureStdout(t, func() { err = runRolloverAlgorithm(nil, []string{"pq.example", "MLDSA44"}) })
	if err != nil {
		t.Fatalf("rollover algorithm: %v", err)
	}

	out := captureStdout(t, func() { err = runRolloverCancel(nil, []string{"pq.example"}) })
	if err != nil {
		t.Fatalf("rollover cancel: %v\n%s", err, out)
	}
	for _, want := range []string{
		"Algorithm rollover cancelled for pq.example: ED25519 is the zone's algorithm again.",
		"MLDSA44 is its permanent parallel pair again",
		"no key was removed",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("cancel output lacks %q:\n%s", want, out)
		}
	}
	st, err = statepkg.LoadState(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	zs := st.GetZone("pq.example")
	if zs.Rollover != nil || zs.KSK.ID != before.KSK.ID || zs.ZSK.ID != before.ZSK.ID ||
		!zs.HasParallelSigning() || zs.ParallelKSK.ID != before.ParallelKSK.ID || zs.ParallelZSK.ID != before.ParallelZSK.ID {
		t.Fatalf("state after cancel: KSK %+v ZSK %+v parallel %+v/%+v rollover %+v", zs.KSK, zs.ZSK, zs.ParallelKSK, zs.ParallelZSK, zs.Rollover)
	}
	if !zs.ParallelDS.SafeAfter.Equal(before.ParallelDS.SafeAfter) {
		t.Fatalf("parallel DS horizon after cancel = %s, want the original %s", zs.ParallelDS.SafeAfter, before.ParallelDS.SafeAfter)
	}
	keys, sigs := signedAlgorithms(t, dir, "pq.example")
	if keys[dns.ED25519] != 2 || keys[18] != 2 || sigs[dns.ED25519] == 0 || sigs[dns.ED25519] != sigs[18] {
		t.Fatalf("zone after cancel: DNSKEY algorithms %v, RRSIG algorithms %v", keys, sigs)
	}

	// Only an algorithm rollover can be cancelled. Any other transition is
	// refused outright: nothing is printed as if it had worked, and the
	// transition is left as it was.
	cfg, live, err := loadConfigAndState()
	if err != nil {
		t.Fatal(err)
	}
	if err := signerpkg.NewRolloverManager(cfg, live).BeginParallelDisable("pq.example"); err != nil {
		t.Fatalf("starting a parallel removal: %v", err)
	}
	out = captureStdout(t, func() { err = runRolloverCancel(nil, []string{"pq.example"}) })
	if err == nil || !strings.Contains(err.Error(), "only an algorithm rollover can be cancelled") {
		t.Fatalf("cancelling a parallel removal: error = %v, want a refusal", err)
	}
	if strings.Contains(out, "cancelled") {
		t.Fatalf("a refused cancel reported success:\n%s", out)
	}
	st, err = statepkg.LoadState(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if r := st.GetZone("pq.example").Rollover; r == nil || r.Type != "parallel" {
		t.Fatalf("the parallel removal was disturbed by a refused cancel: %+v", r)
	}
}

// Without a registrar the operator decides about the parallel DS by hand:
// `parallel ds` reports, `withhold` and `publish` record the decision, and
// `ds` says on the record itself whether it belongs at the parent.
func TestMLDSA44_ParallelDSCLI(t *testing.T) {
	dir, zonePath := mldsaCLIFixture(t, "ED25519")
	var err error
	_ = captureStdout(t, func() { err = runAdd(nil, []string{"pq.example", zonePath}) })
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	if err := runParallelDS(nil, []string{"pq.example"}); err == nil {
		t.Fatal("`parallel ds` reported on a zone without a parallel pair")
	}
	_ = captureStdout(t, func() { err = runParallelEnable(nil, []string{"pq.example", "MLDSA44"}) })
	if err != nil {
		t.Fatalf("parallel enable: %v", err)
	}
	dsCmd := &cobra.Command{}
	dsCmd.Flags().Bool("json", false, "")

	out := captureStdout(t, func() { err = runParallelDS(nil, []string{"pq.example"}) })
	if err != nil || !strings.Contains(out, "Do not publish before") || !strings.Contains(out, "Algorithm: 18 (MLDSA44)") {
		t.Fatalf("report right after enable (err %v):\n%s", err, out)
	}
	out = captureStdout(t, func() { err = runDS(dsCmd, []string{"pq.example"}) })
	if err != nil || !strings.Contains(out, ";; Permanent parallel KSK. Do not publish before") {
		t.Fatalf("`ds` must head the parallel record with its state (err %v):\n%s", err, out)
	}

	out = captureStdout(t, func() { err = runParallelDS(nil, []string{"pq.example", "withhold"}) })
	if err != nil || !strings.Contains(out, "is withheld") || !strings.Contains(out, "remove it there") {
		t.Fatalf("withhold (err %v):\n%s", err, out)
	}
	st, err := statepkg.LoadState(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if zs := st.GetZone("pq.example"); !zs.ParallelDS.Withheld || !zs.HasParallelSigning() {
		t.Fatalf("state after withhold: %+v", zs.ParallelDS)
	}
	out = captureStdout(t, func() { err = runDS(dsCmd, []string{"pq.example"}) })
	if err != nil || !strings.Contains(out, ";; Permanent parallel KSK. Withheld, not to be published") {
		t.Fatalf("`ds` after withhold (err %v):\n%s", err, out)
	}
	// A zone whose second DS is withheld cannot be rolled to that algorithm.
	if err := runRolloverAlgorithm(nil, []string{"pq.example", "MLDSA44"}); err == nil || !strings.Contains(err.Error(), "withheld") {
		t.Fatalf("rollover to a withheld algorithm: %v", err)
	}

	out = captureStdout(t, func() { err = runParallelDS(nil, []string{"pq.example", "publish"}) })
	if err != nil || !strings.Contains(out, "wanted at the parent again") {
		t.Fatalf("publish (err %v):\n%s", err, out)
	}
	st, err = statepkg.LoadState(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if zs := st.GetZone("pq.example"); zs.ParallelDS.Withheld || zs.ParallelDS.WithheldReason != "" {
		t.Fatalf("state after publish: %+v", zs.ParallelDS)
	}
}
