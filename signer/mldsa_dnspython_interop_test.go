package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/miekg/dns"
	signerpkg "github.com/ptudor/sigillum-dnssec/signer/internal/signer"
)

// TestMLDSA44DnspythonInterop is enabled explicitly by the dedicated CI job.
// dnspython (2.9 and later) implements DNSSEC algorithm 18 with no code in
// common with this project, so it is the outside reader the draft's single
// example cannot be: it verifies every signature of zones the compiled CLI
// signed with MLDSA44 — alone and beside ED25519 in an algorithm rollover —
// and its own keys and signatures are taken over and verified here. The zone
// spells some names with escaped letters, which a signer has to fold to lower
// case exactly as a reader of the wire form does, whatever the algorithm. The
// ordinary unit-test jobs do not need Python.
func TestMLDSA44DnspythonInterop(t *testing.T) {
	if os.Getenv("SIGILLUM_MLDSA_INTEROP") != "1" {
		t.Skip("set SIGILLUM_MLDSA_INTEROP=1 to run the dnspython ML-DSA-44 interoperability test")
	}
	python := os.Getenv("SIGILLUM_PYTHON")
	if python == "" {
		python = "python3"
	}
	probe := exec.Command(python, "-I", "-c", "import dns.dnssec, sys; sys.exit(0 if hasattr(dns.dnssec.Algorithm, 'MLDSA44') else 1)")
	if out, err := probe.CombinedOutput(); err != nil {
		t.Fatalf("SIGILLUM_MLDSA_INTEROP=1 requires dnspython with ML-DSA-44 support in %s: %v\n%s", python, err, out)
	}
	scripts, err := filepath.Abs(filepath.Join("testdata", "interop"))
	if err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	binary := os.Getenv("SIGILLUM_SIGNER_BINARY")
	if binary == "" {
		binary = filepath.Join(root, "sigillum-signer")
		mldsaInteropRun(t, "go", "build", "-o", binary, ".")
	} else if _, err := os.Stat(binary); err != nil {
		t.Fatalf("SIGILLUM_SIGNER_BINARY %s is not usable: %v", binary, err)
	}

	const zoneTemplate = `$ORIGIN %[1]s.
$TTL 300
@ IN SOA ns.%[1]s. hostmaster.%[1]s. 2026120701 3600 600 86400 300
@ IN NS ns.%[1]s.
@ IN MX 10 Mail.%[1]s.
@ IN TXT "v=spf1 mx -all"
ns IN A 192.0.2.1
mail IN A 192.0.2.25
www IN A 192.0.2.80
www IN A 192.0.2.81
www IN AAAA 2001:db8::80
alias IN CNAME WWW.%[1]s.
*.wild IN TXT "wildcard"
deep.under.ent IN TXT "below an empty non-terminal"
_sip._tcp IN SRV 10 60 5060 SIP.%[1]s.
sip IN A 192.0.2.60
naptr IN NAPTR 100 10 "s" "SIP+D2U" "" _sip._udp.%[1]s.
sub IN NS ns.sub.%[1]s.
sub IN DS 12345 15 2 E2D3C916F6DEEAC73294E8268FB5885044A833FC5459588F4A9184CFC41A5766
ns.sub IN A 192.0.2.53
; Letters written as decimal escapes. On the wire they are the same names as
; "Backup", "Escaped" and "WWW", and the signature covers them in lower case.
@ IN MX 20 \066ackup.%[1]s.
backup IN A 192.0.2.26
\069scaped IN CNAME \087\087\087.%[1]s.
`
	// setup lays out one zone's working directory and returns the paths.
	setup := func(t *testing.T, domain, algorithm, denial string) (work, zonePath, configPath, signedPath string) {
		t.Helper()
		work = filepath.Join(root, domain)
		dataDir, outputDir := filepath.Join(work, "data"), filepath.Join(work, "signed")
		for _, dir := range []string{dataDir, outputDir} {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		zonePath = filepath.Join(work, "zone.db")
		if err := os.WriteFile(zonePath, []byte(fmt.Sprintf(zoneTemplate, domain)), 0o600); err != nil {
			t.Fatal(err)
		}
		configPath = filepath.Join(work, "config.toml")
		configText := fmt.Sprintf("output_dir = %q\ndata_dir = %q\n\n[dnssec]\nalgorithm = %q\nnsec_version = %q\npublication = \"immediate\"\n",
			outputDir, dataDir, algorithm, denial)
		if err := os.WriteFile(configPath, []byte(configText), 0o600); err != nil {
			t.Fatal(err)
		}
		return work, zonePath, configPath, filepath.Join(outputDir, domain+".zone.signed")
	}
	signer := func(t *testing.T, configPath string, args ...string) string {
		t.Helper()
		return mldsaInteropRun(t, binary, append(args, "--config", configPath)...)
	}
	// verify has dnspython check every signature and returns the number it
	// verified per algorithm.
	verify := func(t *testing.T, domain, signedPath string) map[int]int {
		t.Helper()
		out := mldsaInteropRun(t, python, "-I", filepath.Join(scripts, "dnspython_verify_zone.py"), domain, signedPath)
		m := regexp.MustCompile(`verified (\d+) signatures; algorithms ([0-9=,]*); unsigned (\d+)`).FindStringSubmatch(out)
		if m == nil {
			t.Fatalf("unexpected output from dnspython:\n%s", out)
		}
		counts := map[int]int{}
		for _, pair := range strings.Split(m[2], ",") {
			alg, n, ok := strings.Cut(pair, "=")
			if !ok {
				continue
			}
			a, _ := strconv.Atoi(alg)
			c, _ := strconv.Atoi(n)
			counts[a] = c
		}
		// Glue and the delegation NS RRset are the only unsigned RRsets.
		if m[3] != "2" {
			t.Fatalf("dnspython found %s unsigned RRsets, want 2 (glue and delegation NS):\n%s", m[3], out)
		}
		return counts
	}

	for _, denial := range []string{"nsec", "nsec3"} {
		t.Run("signed here, verified by dnspython/"+denial, func(t *testing.T) {
			domain := "mldsa-" + denial + ".example"
			_, zonePath, configPath, signedPath := setup(t, domain, "MLDSA44", denial)
			out := signer(t, configPath, "add", domain, zonePath)
			if !strings.Contains(out, "Algorithm: 18 (MLDSA44)") || !strings.Contains(out, "TCP port 53") {
				t.Fatalf("add did not print the algorithm 18 DS and the advisory:\n%s", out)
			}
			counts := verify(t, domain, signedPath)
			if len(counts) != 1 || counts[18] < 15 {
				t.Fatalf("dnspython verified %v, want only algorithm 18 signatures over the whole zone", counts)
			}
			// A new process reloads the seed-format private files and the
			// result is still accepted.
			signer(t, configPath, "resign", domain)
			if counts := verify(t, domain, signedPath); len(counts) != 1 || counts[18] < 15 {
				t.Fatalf("after resign dnspython verified %v", counts)
			}
		})
	}

	t.Run("algorithm rollover verified by dnspython", func(t *testing.T) {
		domain := "rollover.example"
		_, zonePath, configPath, signedPath := setup(t, domain, "ED25519", "nsec3")
		signer(t, configPath, "add", domain, zonePath)
		if counts := verify(t, domain, signedPath); len(counts) != 1 || counts[15] == 0 {
			t.Fatalf("before the rollover dnspython verified %v", counts)
		}
		before := verify(t, domain, signedPath)[15]
		signer(t, configPath, "rollover", "algorithm", domain, "MLDSA44")
		counts := verify(t, domain, signedPath)
		// Every RRset carries one signature of each algorithm; the DNSKEY
		// RRset grew by the two new keys but is still one RRset.
		if len(counts) != 2 || counts[15] != before || counts[18] != before {
			t.Fatalf("mid-rollover dnspython verified %v, want %d signatures of each of algorithms 15 and 18", counts, before)
		}
	})

	t.Run("signed and keyed by dnspython, taken over here", func(t *testing.T) {
		domain := "takeover.example"
		work, zonePath, configPath, signedPath := setup(t, domain, "ED25519", "nsec")
		keysDir := filepath.Join(work, "dnspython-keys")
		theirs := filepath.Join(work, "dnspython-signed.zone")
		out := mldsaInteropRun(t, python, "-I", filepath.Join(scripts, "dnspython_sign_zone.py"), domain, zonePath, theirs, keysDir)
		m := regexp.MustCompile(`ksk (\d+) zsk (\d+)`).FindStringSubmatch(out)
		if m == nil {
			t.Fatalf("unexpected output from dnspython:\n%s", out)
		}
		kskTag, _ := strconv.Atoi(m[1])
		zskTag, _ := strconv.Atoi(m[2])

		// dnspython's signatures verify here.
		verified := mldsaInteropVerifyZone(t, domain, theirs)
		if verified < 15 {
			t.Fatalf("only %d of dnspython's signatures were verified", verified)
		}

		// dnspython's keys are usable here, and what this signer then signs
		// with them dnspython accepts again.
		candidates, err := signerpkg.ScanBindKeys(keysDir, domain)
		if err != nil {
			t.Fatal(err)
		}
		if len(candidates) != 2 {
			t.Fatalf("found %d key pairs, want 2", len(candidates))
		}
		for _, c := range candidates {
			if !c.Usable() || c.Algorithm != 18 {
				t.Fatalf("dnspython key %d: usable=%v algorithm=%d problem=%q", c.Tag, c.Usable(), c.Algorithm, c.Problem)
			}
		}
		importOut := signer(t, configPath, "import", domain, zonePath, "--keys-dir", keysDir, "--offline")
		for _, want := range []string{fmt.Sprintf("KSK: %d (MLDSA44)", kskTag), fmt.Sprintf("ZSK: %d (MLDSA44)", zskTag)} {
			if !strings.Contains(importOut, want) {
				t.Fatalf("import output lacks %q:\n%s", want, importOut)
			}
		}
		if counts := verify(t, domain, signedPath); len(counts) != 1 || counts[18] < 15 {
			t.Fatalf("dnspython verified %v of the zone signed with its own keys", counts)
		}
	})
}

// mldsaInteropVerifyZone verifies every RRSIG of a zone file through the
// signer's own verification entry point and returns how many it verified.
func mldsaInteropVerifyZone(t *testing.T, domain, path string) int {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	type rrsetKey struct {
		name   string
		rrtype uint16
	}
	sets := map[rrsetKey][]dns.RR{}
	var sigs []*dns.RRSIG
	var keys []*dns.DNSKEY
	zp := dns.NewZoneParser(f, dns.Fqdn(domain), path)
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		switch v := rr.(type) {
		case *dns.RRSIG:
			sigs = append(sigs, v)
			continue
		case *dns.DNSKEY:
			keys = append(keys, v)
		}
		k := rrsetKey{dns.CanonicalName(rr.Header().Name), rr.Header().Rrtype}
		sets[k] = append(sets[k], rr)
	}
	if err := zp.Err(); err != nil {
		t.Fatalf("parsing %s: %v", path, err)
	}
	verified := 0
	for _, sig := range sigs {
		if sig.Algorithm != 18 {
			t.Fatalf("RRSIG over %s %s has algorithm %d", sig.Hdr.Name, dns.TypeToString[sig.TypeCovered], sig.Algorithm)
		}
		rrset := sets[rrsetKey{dns.CanonicalName(sig.Hdr.Name), sig.TypeCovered}]
		var last error = fmt.Errorf("no DNSKEY with key tag %d", sig.KeyTag)
		ok := false
		for _, key := range keys {
			if key.KeyTag() != sig.KeyTag {
				continue
			}
			if last = signerpkg.VerifyRRSIG(sig, key, rrset); last == nil {
				ok = true
				break
			}
		}
		if !ok {
			t.Fatalf("dnspython's RRSIG over %s %s does not verify here: %v", sig.Hdr.Name, dns.TypeToString[sig.TypeCovered], last)
		}
		verified++
	}
	return verified
}

func mldsaInteropRun(t *testing.T, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}
