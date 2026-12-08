package validate

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/ptudor/sigillum-dnssec/signer/internal/config"
	"github.com/ptudor/sigillum-dnssec/signer/internal/dnssectest"
	"github.com/ptudor/sigillum-dnssec/signer/internal/mldsa44"
	signerpkg "github.com/ptudor/sigillum-dnssec/signer/internal/signer"
	statepkg "github.com/ptudor/sigillum-dnssec/signer/internal/state"
)

// mldsaServedZone is an authoritative server for one zone signed with
// ML-DSA-44. Unlike the classical fixture it behaves like a real server over
// UDP: an answer larger than the payload size the query advertises is sent
// truncated, and the complete answer is served over TCP.
type mldsaServedZone struct {
	mu         sync.Mutex
	domain     string
	dnskeys    []dns.RR
	dnskeySigs []dns.RR
	soa        []dns.RR
	soaSigs    []dns.RR
	parentDS   []dns.RR
	v          *Validator

	advertised map[uint16]bool // EDNS payload sizes seen on UDP queries
	truncated  map[uint16]int  // UDP answers sent truncated, by type
	overTCP    map[uint16]int  // TCP queries received, by type
}

func newMLDSAServedZone(t *testing.T) *mldsaServedZone {
	t.Helper()
	cfg := dnssectest.Config(t, t.TempDir())
	cfg.DNSSEC.Algorithm = "MLDSA44"
	cfg.DNSSEC.SignatureRefresh = config.Duration{Duration: time.Hour}
	domain := "pq.example"
	if err := signerpkg.EnsureDir(cfg.KeysDir()); err != nil {
		t.Fatal(err)
	}
	kg := signerpkg.NewKeyGenerator(cfg)
	kskState, err := kg.GenerateKSK(domain)
	if err != nil {
		t.Fatal(err)
	}
	zskState, err := kg.GenerateZSK(domain)
	if err != nil {
		t.Fatal(err)
	}
	ksk, kskSeed, err := kg.LoadKeyPair(domain, "ksk")
	if err != nil {
		t.Fatal(err)
	}
	zsk, zskSeed, err := kg.LoadKeyPair(domain, "zsk")
	if err != nil {
		t.Fatal(err)
	}
	st := statepkg.NewState(cfg.StatePath())
	st.SetZone(domain, &statepkg.ZoneState{Path: "/unused", KSK: kskState, ZSK: zskState, Serial: 7, PublishedSerial: 7})

	z := &mldsaServedZone{
		domain:     domain,
		advertised: map[uint16]bool{},
		truncated:  map[uint16]int{},
		overTCP:    map[uint16]int{},
	}
	ksk.Hdr.Ttl, zsk.Hdr.Ttl = 3600, 3600
	z.dnskeys = []dns.RR{ksk, zsk}
	z.soa = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: dns.Fqdn(domain), Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 3600},
		Ns: "ns1." + dns.Fqdn(domain), Mbox: "admin." + dns.Fqdn(domain), Serial: 7, Refresh: 3600, Retry: 900, Expire: 604800, Minttl: 300}}
	sign := func(rrset []dns.RR, key *dns.DNSKEY, seed []byte) *dns.RRSIG {
		h := rrset[0].Header()
		sig := &dns.RRSIG{
			Hdr:         dns.RR_Header{Name: h.Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: h.Ttl},
			TypeCovered: h.Rrtype, Algorithm: mldsa44.Algorithm, Labels: uint8(dns.CountLabel(h.Name)), OrigTtl: h.Ttl,
			Expiration: uint32(time.Now().Add(24 * time.Hour).Unix()), Inception: uint32(time.Now().Add(-time.Hour).Unix()),
			KeyTag: key.KeyTag(), SignerName: h.Name,
		}
		if err := mldsa44.Sign(sig, rrset, seed); err != nil {
			t.Fatal(err)
		}
		return sig
	}
	z.dnskeySigs = []dns.RR{sign(z.dnskeys, ksk, kskSeed)}
	z.soaSigs = []dns.RR{sign(z.soa, zsk, zskSeed)}
	z.parentDS = []dns.RR{ksk.ToDS(dns.SHA256)}
	z.parentDS[0].Header().Ttl = 3600

	// UDP and TCP on one port, as an authoritative server listens.
	var pc net.PacketConn
	var ln net.Listener
	for attempt := 0; ; attempt++ {
		var err error
		if pc, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if ln, err = net.Listen("tcp", pc.LocalAddr().String()); err == nil {
			break
		}
		_ = pc.Close()
		if attempt == 20 {
			t.Fatalf("no free UDP/TCP port pair: %v", err)
		}
	}
	_, port, _ := net.SplitHostPort(pc.LocalAddr().String())
	handler := func(tcp bool) dns.HandlerFunc {
		return func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Authoritative = true
			z.mu.Lock()
			defer z.mu.Unlock()
			q := r.Question[0]
			switch q.Qtype {
			case dns.TypeDS:
				m.Answer = append(m.Answer, z.parentDS...)
			case dns.TypeDNSKEY:
				m.Answer = append(append(m.Answer, z.dnskeys...), z.dnskeySigs...)
			case dns.TypeSOA:
				m.Answer = append(append(m.Answer, z.soa...), z.soaSigs...)
			}
			if tcp {
				z.overTCP[q.Qtype]++
			} else {
				size := uint16(dns.MinMsgSize)
				if opt := r.IsEdns0(); opt != nil {
					size = opt.UDPSize()
				}
				z.advertised[size] = true
				m.Truncate(int(size))
				if m.Truncated {
					z.truncated[q.Qtype]++
				}
			}
			_ = w.WriteMsg(m)
		}
	}
	started := make(chan struct{}, 3)
	notify := func() { started <- struct{}{} }
	udp := &dns.Server{PacketConn: pc, Handler: handler(false), NotifyStartedFunc: notify}
	tcp := &dns.Server{Listener: ln, Handler: handler(true), NotifyStartedFunc: notify}
	rpc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	res := &dns.Server{PacketConn: rpc, NotifyStartedFunc: notify, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		if q.Qtype == dns.TypeNS {
			m.Answer = append(m.Answer, &dns.NS{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 60}, Ns: "ns.lab."})
			m.Extra = append(m.Extra, &dns.A{Hdr: dns.RR_Header{Name: "ns.lab.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("127.0.0.1")})
		}
		_ = w.WriteMsg(m)
	})}
	servers := []*dns.Server{udp, tcp, res}
	for _, s := range servers {
		go func() { _ = s.ActivateAndServe() }()
	}
	for range servers {
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("fixture DNS server did not start")
		}
	}
	t.Cleanup(func() {
		for _, s := range servers {
			_ = s.Shutdown()
		}
	})
	z.v = &Validator{cfg: cfg, state: st, resolver: rpc.LocalAddr().String(), timeout: 2 * time.Second, authPort: port}
	return z
}

// The health check of a zone signed with ML-DSA-44 has to cope with what the
// algorithm does to the transport and to the cryptography at once: the DNSKEY
// answer is some five kilobytes and the SOA answer about two and a half, so
// neither fits the UDP payload size the probes advertise; both come back
// truncated, are fetched again over TCP, and their signatures are verified
// through the ML-DSA-44 path the DNS library does not have.
func TestValidateZone_MLDSA44(t *testing.T) {
	z := newMLDSAServedZone(t)
	r := z.v.ValidateZone(z.domain)
	if r.Overall != "pass" || r.Servfail {
		t.Fatalf("a correctly served ML-DSA-44 zone must pass: overall=%s servfail=%v errors=%v\n ds=%+v\n dnskey=%+v\n rrsig=%+v\n soa=%+v",
			r.Overall, r.Servfail, r.Errors, r.DSCheck, r.DNSKEYCheck, r.RRSIGCheck, r.SOACheck)
	}
	if !r.DSCheck.MatchesKSK || !r.DNSKEYCheck.MaterialMatched || !r.RRSIGCheck.Verified || !r.RRSIGCheck.DNSKEYSigned || !r.RRSIGCheck.SOASigned {
		t.Fatalf("checks: ds=%+v dnskey=%+v rrsig=%+v", r.DSCheck, r.DNSKEYCheck, r.RRSIGCheck)
	}

	z.mu.Lock()
	defer z.mu.Unlock()
	if len(z.advertised) != 1 || !z.advertised[1232] {
		t.Fatalf("probes advertised UDP payload sizes %v, want only 1232", z.advertised)
	}
	for _, qtype := range []uint16{dns.TypeDNSKEY, dns.TypeSOA} {
		if z.truncated[qtype] == 0 || z.overTCP[qtype] == 0 {
			t.Fatalf("%s: %d truncated UDP answers and %d TCP queries; the answer cannot have fitted in UDP",
				dns.TypeToString[qtype], z.truncated[qtype], z.overTCP[qtype])
		}
	}
	// The DS answer is small and must not have needed TCP.
	if z.truncated[dns.TypeDS] != 0 {
		t.Fatalf("the DS answer was truncated %d times", z.truncated[dns.TypeDS])
	}
}

func TestValidateZone_MLDSA44BrokenSignatureFails(t *testing.T) {
	z := newMLDSAServedZone(t)
	z.mu.Lock()
	corrupt(z.soaSigs[0].(*dns.RRSIG))
	z.mu.Unlock()
	r := z.v.ValidateZone(z.domain)
	if r.Overall != "fail" || !r.Servfail || r.RRSIGCheck.SOASigned || !r.RRSIGCheck.Broken {
		t.Fatalf("a corrupt ML-DSA-44 signature must fail the zone: overall=%s rrsig=%+v", r.Overall, r.RRSIGCheck)
	}
}
