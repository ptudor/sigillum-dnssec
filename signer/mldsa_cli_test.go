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
	for _, want := range []string{"Algorithm: 18 (MLDSA44)", " 18 2 ", mldsaAdvisoryMarker, "unsigned", "TCP port 53", "DS record with algorithm 18"} {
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
		mldsaAdvisoryMarker,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("parallel-enable output lacks %q:\n%s", want, out)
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
