package validate

import (
	"fmt"
	"net"
	"testing"
	"time"

	statepkg "github.com/ptudor/sigillum-dnssec/signer/internal/state"

	"github.com/miekg/dns"
	"github.com/ptudor/sigillum-dnssec/signer/internal/config"
	signerpkg "github.com/ptudor/sigillum-dnssec/signer/internal/signer"
)

func TestFindParentZone(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"example.com", "com."},
		{"example.com.", "com."},
		{"sub.example.com", "example.com."},
		{"deep.sub.example.com", "sub.example.com."},
		{"com", "."},
		{"com.", "."},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := findParentZone(tt.input)
			if got != tt.want {
				t.Errorf("findParentZone(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestComputeOverall(t *testing.T) {
	tests := []struct {
		name     string
		statuses []string
		want     string
	}{
		{"all pass", []string{"pass", "pass", "pass", "pass"}, "pass"},
		{"all fail", []string{"fail", "fail", "fail", "fail"}, "fail"},
		{"all error", []string{"error", "error", "error", "error"}, "error"},
		{"mix pass and fail", []string{"pass", "fail", "pass", "pass"}, "partial"},
		{"mix pass and error", []string{"pass", "error", "pass", "pass"}, "partial"},
		{"errors and fails no pass", []string{"error", "fail", "error", "fail"}, "partial"},
		{"one partial rest pass", []string{"pass", "pass", "partial", "pass"}, "partial"},
		{"errors only no pass", []string{"error", "error", "error", "fail"}, "partial"},
		{"only errors no fails", []string{"error", "error"}, "error"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := computeOverall(tt.statuses...)
			if got != tt.want {
				t.Errorf("computeOverall(%v) = %q, want %q", tt.statuses, got, tt.want)
			}
		})
	}
}

func TestResolverAddr(t *testing.T) {
	t.Run("explicit resolver with port", func(t *testing.T) {
		v := &Validator{resolver: "127.0.0.1:53", timeout: 5 * time.Second}
		got := v.resolverAddr()
		if got != "127.0.0.1:53" {
			t.Errorf("resolverAddr() = %q, want %q", got, "127.0.0.1:53")
		}
	})

	t.Run("explicit resolver without port", func(t *testing.T) {
		v := &Validator{resolver: "127.0.0.1", timeout: 5 * time.Second}
		got := v.resolverAddr()
		if got != "127.0.0.1:53" {
			t.Errorf("resolverAddr() = %q, want %q", got, "127.0.0.1:53")
		}
	})

	t.Run("empty resolver uses system or fallback", func(t *testing.T) {
		v := &Validator{resolver: "", timeout: 5 * time.Second}
		got := v.resolverAddr()
		// Should return either a system resolver or 9.9.9.9:53
		if got == "" {
			t.Error("resolverAddr() returned empty string")
		}
		_, _, err := net.SplitHostPort(got)
		if err != nil {
			t.Errorf("resolverAddr() returned invalid host:port %q: %v", got, err)
		}
	})
}

// startMockDNS starts a DNS server on a random UDP port and returns the address and a cleanup function.
func startMockDNS(t *testing.T, handler dns.HandlerFunc) (string, func()) {
	t.Helper()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}

	srv := &dns.Server{
		PacketConn: pc,
		Handler:    handler,
	}

	go func() {
		if err := srv.ActivateAndServe(); err != nil {
			// Server was shut down
		}
	}()

	// Wait for server to be ready
	time.Sleep(10 * time.Millisecond)

	addr := pc.LocalAddr().String()
	return addr, func() { srv.Shutdown() }
}

func TestDSCheck(t *testing.T) {
	// Use hardcoded DS record values for the mock
	testKeyTag := uint16(12345)
	testAlgorithm := uint8(dns.ED25519)
	testDigestType := uint8(dns.SHA256)
	testDigest := "AABBCCDD00112233AABBCCDD00112233AABBCCDD00112233AABBCCDD00112233"

	// Mock parent NS that returns DS records
	parentAddr, parentCleanup := startMockDNS(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		if r.Question[0].Qtype == dns.TypeDS {
			m.Answer = append(m.Answer, &dns.DS{
				Hdr: dns.RR_Header{
					Name:   r.Question[0].Name,
					Rrtype: dns.TypeDS,
					Class:  dns.ClassINET,
					Ttl:    3600,
				},
				KeyTag:     testKeyTag,
				Algorithm:  testAlgorithm,
				DigestType: testDigestType,
				Digest:     testDigest,
			})
		}
		w.WriteMsg(m)
	})
	defer parentCleanup()

	// Test queryDirect returns DS records from mock
	msg, err := queryDirect(parentAddr, "example.com.", dns.TypeDS, 2*time.Second)
	if err != nil {
		t.Fatalf("queryDirect failed: %v", err)
	}

	var found bool
	for _, rr := range msg.Answer {
		if ds, ok := rr.(*dns.DS); ok {
			if ds.KeyTag == testKeyTag && ds.DigestType == testDigestType {
				found = true
			}
		}
	}
	if !found {
		t.Error("expected DS record not found in mock response")
	}

	// CheckDSAtParent with an unreachable resolver to verify error handling
	v := &Validator{resolver: "192.0.2.1:53", timeout: 1 * time.Second}
	result := v.CheckDSAtParent("test.invalid.", nil, false)
	if result.Status != "error" {
		t.Errorf("expected status=error for unreachable resolver, got %q (details: %s)", result.Status, result.Details)
	}
}

func TestDNSKEYCheck(t *testing.T) {
	// The check runs against a hermetic authoritative server reached through
	// the mock recursive resolver — the real decision path — and every
	// outcome is asserted (RA6X-050).
	z := newServedZone(t)
	kg := signerpkg.NewKeyGenerator(z.cfg)
	zs := z.state.GetZone(z.domain)
	localKSK, err := kg.LoadPublicKey(z.domain, "ksk")
	if err != nil {
		t.Fatal(err)
	}
	localZSK, err := kg.LoadPublicKey(z.domain, "zsk")
	if err != nil {
		t.Fatal(err)
	}

	res := z.v.checkDNSKEYVisible(z.domain, zs.KSK.ID, zs.ZSK.ID, localKSK, localZSK)
	if res.Status != "pass" || !res.KSKFound || !res.ZSKFound || !res.MaterialMatched {
		t.Fatalf("both served keys must be found by material: %+v", res)
	}
	if z.queries(dns.TypeDNSKEY) == 0 {
		t.Fatal("the authoritative server must have received the DNSKEY query")
	}

	// Permanent parallel signing is an operational promise: every configured
	// key must be visible, not merely one valid pair. The extra pair uses the
	// same algorithm here because this check compares complete key material;
	// algorithm coverage is asserted separately by the RRSIG tests.
	parallelKSK := newSignedFixture(t, dns.Fqdn(z.domain), 257).key
	parallelZSK := newSignedFixture(t, dns.Fqdn(z.domain), 256).key
	z.edit(func() { z.dnskeys = []dns.RR{z.ksk, z.zsk, parallelKSK, parallelZSK} })
	res = z.v.checkDNSKEYVisible(z.domain, zs.KSK.ID, zs.ZSK.ID, localKSK, localZSK, parallelKSK, parallelZSK)
	if res.Status != "pass" || !res.KSKFound || !res.ZSKFound {
		t.Fatalf("all permanent keys must be visible: %+v", res)
	}
	z.edit(func() { z.dnskeys = []dns.RR{z.ksk, z.zsk, parallelKSK} })
	res = z.v.checkDNSKEYVisible(z.domain, zs.KSK.ID, zs.ZSK.ID, localKSK, localZSK, parallelKSK, parallelZSK)
	if res.Status != "partial" || !res.KSKFound || res.ZSKFound {
		t.Fatalf("a missing parallel ZSK must be partial: %+v", res)
	}

	// ZSK missing from the served set → partial.
	z.edit(func() { z.dnskeys = []dns.RR{z.ksk} })
	res = z.v.checkDNSKEYVisible(z.domain, zs.KSK.ID, zs.ZSK.ID, localKSK, localZSK)
	if res.Status != "partial" || !res.KSKFound || res.ZSKFound {
		t.Fatalf("a missing ZSK must be partial: %+v", res)
	}

	// A served key sharing nothing but the role with ours → fail.
	impostor := newSignedFixture(t, dns.Fqdn(z.domain), 257)
	z.edit(func() { z.dnskeys = []dns.RR{impostor.key} })
	res = z.v.checkDNSKEYVisible(z.domain, zs.KSK.ID, zs.ZSK.ID, localKSK, localZSK)
	if res.Status != "fail" || res.KSKFound || res.ZSKFound {
		t.Fatalf("foreign keys must not be found: %+v", res)
	}

	// Empty DNSKEY RRset → fail; unreachable resolver → error.
	z.edit(func() { z.dnskeys = nil })
	if res = z.v.checkDNSKEYVisible(z.domain, zs.KSK.ID, zs.ZSK.ID, localKSK, localZSK); res.Status != "fail" {
		t.Fatalf("no DNSKEY records must be a fail: %+v", res)
	}
	z.servers[1].Shutdown()
	z.v.timeout = 300 * time.Millisecond
	if res = z.v.checkDNSKEYVisible(z.domain, zs.KSK.ID, zs.ZSK.ID, localKSK, localZSK); res.Status != "error" {
		t.Fatalf("an unreachable resolver must be an error, not a verdict: %+v", res)
	}
}

func TestRRSIGCheck(t *testing.T) {
	// Mock auth NS returning SOA with RRSIG
	authAddr, authCleanup := startMockDNS(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		switch r.Question[0].Qtype {
		case dns.TypeSOA:
			m.Answer = append(m.Answer, &dns.SOA{
				Hdr: dns.RR_Header{
					Name:   r.Question[0].Name,
					Rrtype: dns.TypeSOA,
					Class:  dns.ClassINET,
					Ttl:    3600,
				},
				Ns:      "ns1.example.com.",
				Mbox:    "admin.example.com.",
				Serial:  2024010101,
				Refresh: 3600,
				Retry:   900,
				Expire:  604800,
				Minttl:  300,
			})
			m.Answer = append(m.Answer, &dns.RRSIG{
				Hdr: dns.RR_Header{
					Name:   r.Question[0].Name,
					Rrtype: dns.TypeRRSIG,
					Class:  dns.ClassINET,
					Ttl:    3600,
				},
				TypeCovered: dns.TypeSOA,
				Algorithm:   dns.ED25519,
				Labels:      2,
				OrigTtl:     3600,
				Expiration:  uint32(time.Now().Add(14 * 24 * time.Hour).Unix()),
				Inception:   uint32(time.Now().Unix()),
				KeyTag:      12345,
				SignerName:  "example.com.",
			})
		case dns.TypeDNSKEY:
			m.Answer = append(m.Answer, &dns.RRSIG{
				Hdr: dns.RR_Header{
					Name:   r.Question[0].Name,
					Rrtype: dns.TypeRRSIG,
					Class:  dns.ClassINET,
					Ttl:    3600,
				},
				TypeCovered: dns.TypeDNSKEY,
				Algorithm:   dns.ED25519,
				Labels:      2,
				OrigTtl:     3600,
				Expiration:  uint32(time.Now().Add(14 * 24 * time.Hour).Unix()),
				Inception:   uint32(time.Now().Unix()),
				KeyTag:      12345,
				SignerName:  "example.com.",
			})
		}
		w.WriteMsg(m)
	})
	defer authCleanup()

	// Verify RRSIG records are properly returned from mock
	soaMsg, err := queryDirect(authAddr, "example.com.", dns.TypeSOA, 2*time.Second)
	if err != nil {
		t.Fatalf("SOA query failed: %v", err)
	}

	var soaSigned bool
	for _, rr := range soaMsg.Answer {
		if rrsig, ok := rr.(*dns.RRSIG); ok && rrsig.TypeCovered == dns.TypeSOA {
			soaSigned = true
		}
	}
	if !soaSigned {
		t.Error("expected RRSIG for SOA in mock response")
	}

	dnskeyMsg, err := queryDirect(authAddr, "example.com.", dns.TypeDNSKEY, 2*time.Second)
	if err != nil {
		t.Fatalf("DNSKEY query failed: %v", err)
	}

	var dnskeySigned bool
	for _, rr := range dnskeyMsg.Answer {
		if rrsig, ok := rr.(*dns.RRSIG); ok && rrsig.TypeCovered == dns.TypeDNSKEY {
			dnskeySigned = true
		}
	}
	if !dnskeySigned {
		t.Error("expected RRSIG for DNSKEY in mock response")
	}
}

func TestSOACheck(t *testing.T) {
	localSerial := uint32(2024010101)

	// Mock auth NS returning matching SOA
	authAddr, authCleanup := startMockDNS(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		if r.Question[0].Qtype == dns.TypeSOA {
			m.Answer = append(m.Answer, &dns.SOA{
				Hdr: dns.RR_Header{
					Name:   r.Question[0].Name,
					Rrtype: dns.TypeSOA,
					Class:  dns.ClassINET,
					Ttl:    3600,
				},
				Ns:      "ns1.example.com.",
				Mbox:    "admin.example.com.",
				Serial:  localSerial,
				Refresh: 3600,
				Retry:   900,
				Expire:  604800,
				Minttl:  300,
			})
		}
		w.WriteMsg(m)
	})
	defer authCleanup()

	msg, err := queryDirect(authAddr, "example.com.", dns.TypeSOA, 2*time.Second)
	if err != nil {
		t.Fatalf("SOA query failed: %v", err)
	}

	for _, rr := range msg.Answer {
		if soa, ok := rr.(*dns.SOA); ok {
			if soa.Serial != localSerial {
				t.Errorf("SOA serial = %d, want %d", soa.Serial, localSerial)
			}
			return
		}
	}
	t.Error("no SOA record in mock response")
}

func TestQueryDirectDOBit(t *testing.T) {
	// Verify that queryDirect sets the DO bit
	addr, cleanup := startMockDNS(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true

		// Check that DO bit is set
		opt := r.IsEdns0()
		hasDO := opt != nil && opt.Do()

		m.Answer = append(m.Answer, &dns.TXT{
			Hdr: dns.RR_Header{
				Name:   r.Question[0].Name,
				Rrtype: dns.TypeTXT,
				Class:  dns.ClassINET,
				Ttl:    60,
			},
			Txt: []string{fmt.Sprintf("do=%v", hasDO)},
		})
		w.WriteMsg(m)
	})
	defer cleanup()

	msg, err := queryDirect(addr, "test.example.com.", dns.TypeTXT, 2*time.Second)
	if err != nil {
		t.Fatalf("queryDirect failed: %v", err)
	}

	for _, rr := range msg.Answer {
		if txt, ok := rr.(*dns.TXT); ok {
			if len(txt.Txt) > 0 && txt.Txt[0] != "do=true" {
				t.Errorf("DO bit not set in query: got %s", txt.Txt[0])
			}
			return
		}
	}
	t.Error("no TXT record in response")
}

func TestValidateZoneNotFound(t *testing.T) {
	cfg := config.DefaultConfig()
	state := statepkg.NewState("/tmp/test-state.json")

	v := NewValidator(cfg, state, "127.0.0.1:53", 5*time.Second)
	result := v.ValidateZone("nonexistent.example.com")

	if result.Overall != "error" {
		t.Errorf("expected overall=error for nonexistent zone, got %q", result.Overall)
	}
	if len(result.Errors) == 0 {
		t.Error("expected errors for nonexistent zone")
	}
}

// TestQueryDirect_RetriesTCPOnTruncation (R-050): a UDP answer with TC=1 must
// trigger a TCP retry so large DNSKEY/RRSIG answers aren't silently lost.
func TestQueryDirect_RetriesTCPOnTruncation(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udp listen: %v", err)
	}
	addr := pc.LocalAddr().String()
	ln, err := net.Listen("tcp", addr) // same host:port, TCP side
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}

	// UDP: reply truncated with no answer. TCP: reply with the full DNSKEY.
	udpSrv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		m.Truncated = true
		w.WriteMsg(m)
	})}
	tcpSrv := &dns.Server{Listener: ln, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		m.Answer = append(m.Answer, &dns.DNSKEY{
			Hdr:       dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
			Flags:     257,
			Protocol:  3,
			Algorithm: dns.ED25519,
			PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		})
		w.WriteMsg(m)
	})}
	go udpSrv.ActivateAndServe()
	go tcpSrv.ActivateAndServe()
	time.Sleep(10 * time.Millisecond)
	defer udpSrv.Shutdown()
	defer tcpSrv.Shutdown()

	msg, err := queryDirect(addr, "example.com.", dns.TypeDNSKEY, 2*time.Second)
	if err != nil {
		t.Fatalf("queryDirect: %v", err)
	}
	if msg.Truncated {
		t.Error("expected the non-truncated TCP answer after retry")
	}
	if len(msg.Answer) == 0 {
		t.Error("expected the full DNSKEY answer from the TCP retry, got none")
	}
}

// TestResolveNS_CaseInsensitiveGlue (R-051): glue whose owner name differs only
// in case from the NS target must still be matched (DNS names are
// case-insensitive).
func TestResolveNS_CaseInsensitiveGlue(t *testing.T) {
	addr, cleanup := startMockDNS(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		if r.Question[0].Qtype == dns.TypeNS {
			m.Answer = append(m.Answer, &dns.NS{
				Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 3600},
				Ns:  "ns1.example.com.",
			})
			// Glue with an UPPERCASE owner name (different case than the NS target).
			m.Extra = append(m.Extra, &dns.A{
				Hdr: dns.RR_Header{Name: "NS1.EXAMPLE.COM.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 3600},
				A:   net.ParseIP("192.0.2.53"),
			})
		}
		w.WriteMsg(m)
	})
	defer cleanup()

	v := &Validator{resolver: addr, timeout: 2 * time.Second}
	got, err := v.resolveNS("example.com")
	if err != nil {
		t.Fatalf("resolveNS: %v", err)
	}
	if got != "192.0.2.53:53" {
		t.Errorf("expected case-insensitively matched glue 192.0.2.53:53, got %q", got)
	}
}

// TestResolverReachable (R-049): a responding resolver is reachable; a
// blackholed one is not — the distinction lets ValidateZone avoid mislabeling a
// validator-side resolver outage as a bogus zone.
func TestResolverReachable(t *testing.T) {
	addr, cleanup := startMockDNS(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		w.WriteMsg(m)
	})
	defer cleanup()

	if !(&Validator{resolver: addr, timeout: 2 * time.Second}).resolverReachable() {
		t.Error("a responding resolver must be reported reachable")
	}
	if (&Validator{resolver: "192.0.2.1:53", timeout: 200 * time.Millisecond}).resolverReachable() {
		t.Error("a blackholed resolver (TEST-NET-1) must be reported unreachable")
	}
}
