package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The DNS library's (*dns.RRSIG).Verify does not implement ML-DSA-44
// (algorithm 18). Every signature check therefore goes through
// verifyRRSIG (internal/validator), which sends that algorithm to
// internal/mldsa44 and everything else to the library. A direct call to the
// library's Verify anywhere else would compile, pass every classical test, and
// fail each signature of a post-quantum zone — so the source is checked for it.
func TestSignatureChecksUseTheDispatcher(t *testing.T) {
	const dispatcher = "internal/validator/dnssec.go"
	// The dispatcher's two branches: the library, and internal/mldsa44.
	const dispatcherCall = "return sig.Verify(key, rrset)"
	const mldsaCall = "return mldsa44.Verify(sig, key, rrset)"
	direct := regexp.MustCompile(`\.Verify\(`)

	dispatcherCalls := 0
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			// internal/mldsa44 implements the algorithm itself.
			if path == filepath.Join("internal", "mldsa44") || d.Name() == "testdata" || d.Name() == "dist" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(data), "\n") {
			code, _, _ := strings.Cut(line, "//")
			if !direct.MatchString(code) {
				continue
			}
			if filepath.ToSlash(path) == dispatcher {
				switch strings.TrimSpace(code) {
				case dispatcherCall:
					dispatcherCalls++
					continue
				case mldsaCall:
					continue
				}
			}
			t.Errorf("%s:%d calls a Verify method directly: %s\n\tuse the dispatcher so ML-DSA-44 signatures are verified too", path, i+1, strings.TrimSpace(line))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if dispatcherCalls != 1 {
		t.Fatalf("found %d library Verify calls in %s, want exactly the dispatcher's one", dispatcherCalls, dispatcher)
	}
}
