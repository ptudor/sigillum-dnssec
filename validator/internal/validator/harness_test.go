package validator

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"encoding/base64"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	dnspkg "github.com/ptudor/sigillum-dnssec/validator/internal/dns"
	"github.com/ptudor/sigillum-dnssec/validator/internal/mldsa44"
)

// This file is the hermetic caller-level harness the Astra 6 review asked for
// (RA6X-050): a loopback DNS server that stands in for the recursive resolver
// AND for every authoritative server the validator discovers, so crafted,
// genuinely signed responses can be driven through the real orchestration
// path (validateZone, verifyActualRecord, Validate) without any network.

// qkey identifies a question the mock knows how to answer.
type qkey struct {
	name  string
	qtype uint16
}

// mockDNS is a hermetic loopback DNS server.
type mockDNS struct {
	t    *testing.T
	srv  *dns.Server
	ip   string
	port string

	tcp *dns.Server
	// IPv6 loopback listeners (enableDualStack) let one mock act as two
	// distinct servers, ::1 and 127.0.0.1, sharing one port.
	udp6, tcp6 *dns.Server
	ip6        string
	byFamily   map[string]map[qkey]func(req *dns.Msg) *dns.Msg

	mu            sync.Mutex
	handlers      map[qkey]func(req *dns.Msg) *dns.Msg
	dropped       map[qkey]bool // questions that get no reply at all
	truncate      map[qkey]bool // questions answered truncated (empty) over UDP only
	seen          []dns.Question
	seenRecursive []bool          // RD flag of each question in seen (false = an authoritative dial)
	seenTCP       []bool          // whether each question in seen arrived over TCP
	udpSizes      map[uint16]bool // EDNS payload sizes advertised on UDP queries
}

// newMockDNS starts a DNS server on an ephemeral loopback port over both UDP
// and TCP. Questions without a registered handler get an empty NOERROR answer.
func newMockDNS(t *testing.T) *mockDNS {
	t.Helper()
	pc, ln, host, port := listenPair(t, "127.0.0.1")
	m := &mockDNS{
		t: t, ip: host, port: port,
		handlers: make(map[qkey]func(*dns.Msg) *dns.Msg),
		dropped:  make(map[qkey]bool),
		truncate: make(map[qkey]bool),
		byFamily: make(map[string]map[qkey]func(*dns.Msg) *dns.Msg),
	}

	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, req *dns.Msg) {
		if len(req.Question) != 1 {
			return
		}
		q := req.Question[0]
		key := qkey{dns.CanonicalName(q.Name), q.Qtype}
		family := "v4"
		if host, _, err := net.SplitHostPort(w.LocalAddr().String()); err == nil && strings.Contains(host, ":") {
			family = "v6"
		}
		overUDP := w.RemoteAddr().Network() == "udp"
		udpSize := dns.MinMsgSize
		if opt := req.IsEdns0(); opt != nil {
			udpSize = int(opt.UDPSize())
		}
		m.mu.Lock()
		m.seen = append(m.seen, q)
		m.seenRecursive = append(m.seenRecursive, req.RecursionDesired)
		m.seenTCP = append(m.seenTCP, !overUDP)
		if overUDP {
			if m.udpSizes == nil {
				m.udpSizes = make(map[uint16]bool)
			}
			m.udpSizes[uint16(udpSize)] = true
		}
		h := m.handlers[key]
		if fam := m.byFamily[family]; fam != nil {
			if fh, ok := fam[key]; ok {
				h = fh
			}
		}
		drop := m.dropped[key]
		trunc := m.truncate[key]
		m.mu.Unlock()

		if drop {
			return // simulate a server that never answers
		}
		if trunc && w.RemoteAddr().Network() == "udp" {
			resp := new(dns.Msg)
			resp.SetReply(req)
			resp.Truncated = true
			_ = w.WriteMsg(resp)
			return
		}

		var resp *dns.Msg
		if h != nil {
			resp = h(req)
		}
		if resp == nil {
			resp = new(dns.Msg)
			resp.SetReply(req)
		} else {
			// SetReply fixes up the header fields but also resets Rcode to
			// NOERROR; keep the handler's rcode and sections.
			rcode := resp.Rcode
			resp.SetReply(req)
			resp.Rcode = rcode
		}
		resp.Authoritative = true
		if opt := req.IsEdns0(); opt != nil {
			resp.SetEdns0(4096, opt.Do())
		}
		// Like a real server, never send more over UDP than the query's
		// advertised payload size: a larger answer goes out truncated and
		// the client comes back over TCP.
		if overUDP {
			resp.Truncate(udpSize)
		}
		_ = w.WriteMsg(resp)
	})

	started := make(chan struct{})
	m.srv = &dns.Server{PacketConn: pc, Handler: mux, NotifyStartedFunc: func() { close(started) }}
	go func() { _ = m.srv.ActivateAndServe() }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("mock DNS server did not start")
	}
	startedTCP := make(chan struct{})
	m.tcp = &dns.Server{Listener: ln, Handler: mux, NotifyStartedFunc: func() { close(startedTCP) }}
	go func() { _ = m.tcp.ActivateAndServe() }()
	select {
	case <-startedTCP:
	case <-time.After(5 * time.Second):
		t.Fatal("mock DNS TCP server did not start")
	}
	t.Cleanup(func() { _ = m.srv.Shutdown(); _ = m.tcp.Shutdown() })
	return m
}

// enableDualStack adds IPv6 loopback listeners on the mock's port so the mock
// answers as two servers (127.0.0.1 and ::1). It returns false when IPv6
// loopback is unavailable on this host; callers then skip.
func (m *mockDNS) enableDualStack(t *testing.T) bool {
	t.Helper()
	pc, err := net.ListenPacket("udp", net.JoinHostPort("::1", m.port))
	if err != nil {
		return false
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("::1", m.port))
	if err != nil {
		_ = pc.Close()
		return false
	}
	handler := m.srv.Handler
	started := make(chan struct{}, 2)
	m.udp6 = &dns.Server{PacketConn: pc, Handler: handler, NotifyStartedFunc: func() { started <- struct{}{} }}
	m.tcp6 = &dns.Server{Listener: ln, Handler: handler, NotifyStartedFunc: func() { started <- struct{}{} }}
	go func() { _ = m.udp6.ActivateAndServe() }()
	go func() { _ = m.tcp6.ActivateAndServe() }()
	for i := 0; i < 2; i++ {
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("mock DNS IPv6 server did not start")
		}
	}
	t.Cleanup(func() { _ = m.udp6.Shutdown(); _ = m.tcp6.Shutdown() })
	m.ip6 = "::1"
	return true
}

// onFamily registers a handler that applies only when the query arrived on the
// given address family ("v4" = 127.0.0.1, "v6" = ::1), overriding on().
func (m *mockDNS) onFamily(family, name string, qtype uint16, fn func(req *dns.Msg) *dns.Msg) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.byFamily[family] == nil {
		m.byFamily[family] = make(map[qkey]func(*dns.Msg) *dns.Msg)
	}
	m.byFamily[family][qkey{dns.CanonicalName(name), qtype}] = fn
}

// clearFamilyOverrides removes every per-family handler override.
func (m *mockDNS) clearFamilyOverrides() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.byFamily = make(map[string]map[qkey]func(*dns.Msg) *dns.Msg)
}

// listenPair binds a UDP socket on an ephemeral port and a TCP listener on the
// same port, retrying with a fresh port when the TCP side is already taken by
// another process.
func listenPair(t *testing.T, host string) (net.PacketConn, net.Listener, string, string) {
	t.Helper()
	for attempt := 0; attempt < 20; attempt++ {
		pc, err := net.ListenPacket("udp", net.JoinHostPort(host, "0"))
		if err != nil {
			t.Fatalf("listen udp: %v", err)
		}
		h, port, err := net.SplitHostPort(pc.LocalAddr().String())
		if err != nil {
			t.Fatalf("split addr: %v", err)
		}
		ln, err := net.Listen("tcp", net.JoinHostPort(h, port))
		if err == nil {
			return pc, ln, h, port
		}
		_ = pc.Close()
	}
	t.Fatal("could not bind a UDP/TCP port pair")
	return nil, nil, "", ""
}

// drop makes the mock never answer the question (client-side timeout).
func (m *mockDNS) drop(name string, qtype uint16) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dropped[qkey{dns.CanonicalName(name), qtype}] = true
}

// truncateOverUDP makes the mock answer the question truncated and empty over
// UDP while serving the registered handler's full answer over TCP.
func (m *mockDNS) truncateOverUDP(name string, qtype uint16) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.truncate[qkey{dns.CanonicalName(name), qtype}] = true
}

// on registers a handler for one question. The handler returns a message whose
// Rcode and sections are used as the response.
func (m *mockDNS) on(name string, qtype uint16, fn func(req *dns.Msg) *dns.Msg) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.handlers[qkey{dns.CanonicalName(name), qtype}] = fn
}

// answer registers a NOERROR response with the given Answer-section records.
func (m *mockDNS) answer(name string, qtype uint16, rrs ...dns.RR) {
	m.on(name, qtype, func(req *dns.Msg) *dns.Msg {
		resp := new(dns.Msg)
		resp.Answer = append(resp.Answer, rrs...)
		return resp
	})
}

// respond registers a fully specified response: rcode plus the three sections.
func (m *mockDNS) respond(name string, qtype uint16, rcode int, answer, authority, additional []dns.RR) {
	m.on(name, qtype, func(req *dns.Msg) *dns.Msg {
		resp := new(dns.Msg)
		resp.Rcode = rcode
		resp.Answer = append(resp.Answer, answer...)
		resp.Ns = append(resp.Ns, authority...)
		resp.Extra = append(resp.Extra, additional...)
		return resp
	})
}

// serveInfra makes the mock answer the recursive infrastructure questions for
// zone: NS zone → ns.<zone>, and A ns.<zone> → the mock's own address. AAAA
// gets an empty NOERROR by default.
func (m *mockDNS) serveInfra(zone string) {
	zone = dns.Fqdn(zone)
	nsName := "ns." + strings.TrimPrefix(zone, ".")
	if zone == "." {
		nsName = "ns.root-fixture.invalid."
	}
	m.answer(zone, dns.TypeNS, &dns.NS{Hdr: rrHdr(zone, dns.TypeNS), Ns: nsName})
	m.answer(nsName, dns.TypeA, &dns.A{Hdr: rrHdr(nsName, dns.TypeA), A: net.ParseIP(m.ip)})
	if m.ip6 != "" {
		m.answer(nsName, dns.TypeAAAA, &dns.AAAA{Hdr: rrHdr(nsName, dns.TypeAAAA), AAAA: net.ParseIP(m.ip6)})
	}
}

// questions returns a copy of every question the mock has received.
func (m *mockDNS) questions() []dns.Question {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]dns.Question(nil), m.seen...)
}

// tcpQuestions counts the questions for name/qtype that arrived over TCP.
func (m *mockDNS) tcpQuestions(name string, qtype uint16) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for i, q := range m.seen {
		if m.seenTCP[i] && q.Qtype == qtype && dns.CanonicalName(q.Name) == dns.CanonicalName(name) {
			n++
		}
	}
	return n
}

// advertisedUDPSizes returns the EDNS payload sizes seen on UDP queries.
func (m *mockDNS) advertisedUDPSizes() []uint16 {
	m.mu.Lock()
	defer m.mu.Unlock()
	sizes := make([]uint16, 0, len(m.udpSizes))
	for s := range m.udpSizes {
		sizes = append(sizes, s)
	}
	return sizes
}

// newValidator builds a Validator whose recursive resolver, authoritative
// servers and root servers are all the mock, using the port seam.
func (m *mockDNS) newValidator() *Validator {
	return m.newValidatorWithTimeout(2 * time.Second)
}

// newValidatorWithTimeout is newValidator with an explicit per-query timeout.
func (m *mockDNS) newValidatorWithTimeout(queryTimeout time.Duration) *Validator {
	v := NewValidator(queryTimeout, 20*time.Second, 4, &dnspkg.RootAnchors{Zone: "."}, m.ip)
	v.resolver.SetDefaultPort(m.port)
	// The hermetic fixture lives on loopback, which the public-only egress
	// policy refuses; allow it explicitly as a private deployment would.
	loopback := dnspkg.PublicOnlyPolicy(m.ip)
	loopback.AllowPrivate = true
	v.SetEgressPolicy(loopback)
	v.rootServers = []string{m.ip}
	v.SetQuickMode(false)
	return v
}

// chainFixture drives the full validateWithCache path hermetically. The root
// and the TLD-like parent "test." are seeded into the validated-zone cache as
// secure zones holding the fixture's keys (the cache is an existing seam of
// the walk), so everything from the delegation to the leaf — DS at the parent,
// DNSKEY, leaf records, aliases — is fetched and verified live from the mock.
type chainFixture struct {
	m      *mockDNS
	root   *testZone
	parent *testZone
	v      *Validator
	zones  map[string]*testZone
}

func newChainFixture(t *testing.T) *chainFixture {
	t.Helper()
	m := newMockDNS(t)
	f := &chainFixture{
		m:      m,
		root:   newTestZone(t, "."),
		parent: newTestZone(t, "test."),
		zones:  make(map[string]*testZone),
	}
	m.serveInfra("test.")
	f.useTimeout(2 * time.Second)
	return f
}

// useTimeout rebuilds the fixture's validator with the given per-query timeout.
func (f *chainFixture) useTimeout(d time.Duration) {
	f.v = f.m.newValidatorWithTimeout(d)
	// The walk refuses to start without an anchor set; the root itself is
	// served from the cache below, so any pinned anchor satisfies the gate.
	f.v.SetAnchors(&dnspkg.RootAnchors{Zone: ".", Anchors: []dnspkg.Anchor{
		{ID: "KSK-2017", KeyTag: 20326, Algorithm: 8, DigestType: 2, Digest: realKSK2017Digest, ValidFrom: "2017-02-02T00:00:00Z"},
	}})
}

// addChild delegates a signed child of test. and serves its DNSKEY.
func (f *chainFixture) addChild(t *testing.T, name string) *testZone {
	t.Helper()
	z := newTestZone(t, name)
	f.zones[dns.Fqdn(name)] = z
	f.m.serveInfra(name)
	f.parent.serveDS(t, f.m, z, nil, nil)
	z.serveDNSKEY(t, f.m)
	return z
}

// addInsecureChild delegates an unsigned child of test.: the parent proves DS
// absence with a signed delegation NSEC.
func (f *chainFixture) addInsecureChild(t *testing.T, name string) *testZone {
	t.Helper()
	z := newTestZone(t, name)
	f.zones[dns.Fqdn(name)] = z
	f.m.serveInfra(name)
	deleg := nsecRR(name, "zzz.test.", dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC)
	f.m.respond(name, dns.TypeDS, dns.RcodeSuccess, nil, f.parent.signedAuthority(t, deleg), nil)
	return z
}

// seedCache returns a fresh validated-zone cache holding the secure root and
// parent so each validation run starts from the same trusted state.
func (f *chainFixture) seedCache() map[string]*ZoneResult {
	mk := func(zone string, keys []dnspkg.DNSKEYRecord) *ZoneResult {
		zr := NewZoneResult(zone)
		zr.Status = StatusSecure
		zr.DNSKEY = keys
		return zr
	}
	return map[string]*ZoneResult{
		".":     mk(".", f.root.keyRecords()),
		"test.": mk("test.", f.parent.keyRecords()),
	}
}

// validate runs the full validation for domain.
func (f *chainFixture) validate(t *testing.T, domain string) *ValidationResult {
	t.Helper()
	res, err := f.v.validateWithCache(testCtx(t), domain, 0, make(map[string]bool), f.seedCache())
	if err != nil && res == nil {
		t.Fatalf("validate %s: %v", domain, err)
	}
	return res
}

func rrHdr(name string, rrtype uint16) dns.RR_Header {
	return dns.RR_Header{Name: dns.Fqdn(name), Rrtype: rrtype, Class: dns.ClassINET, Ttl: 300}
}

// testZone is a signed test zone: a KSK and a ZSK with signers. The keys are
// ECDSA P-256 unless the zone was made with newTestZoneWithAlgorithm.
type testZone struct {
	name      string
	ksk, zsk  *dns.DNSKEY
	kskSigner crypto.Signer
	zskSigner crypto.Signer
}

func newTestZone(t *testing.T, name string) *testZone {
	t.Helper()
	return newTestZoneWithAlgorithm(t, name, dns.ECDSAP256SHA256)
}

// newTestZoneWithAlgorithm is newTestZone with keys of the given algorithm:
// ECDSA P-256 or ML-DSA-44.
func newTestZoneWithAlgorithm(t *testing.T, name string, alg uint8) *testZone {
	t.Helper()
	name = dns.Fqdn(name)
	z := &testZone{name: name}
	z.ksk, z.kskSigner = genSigningKeyWithAlgorithm(t, name, 257, alg)
	z.zsk, z.zskSigner = genSigningKeyWithAlgorithm(t, name, 256, alg)
	return z
}

func genSigningKey(t *testing.T, zone string, flags uint16) (*dns.DNSKEY, crypto.Signer) {
	t.Helper()
	return genSigningKeyWithAlgorithm(t, zone, flags, dns.ECDSAP256SHA256)
}

func genSigningKeyWithAlgorithm(t *testing.T, zone string, flags uint16, alg uint8) (*dns.DNSKEY, crypto.Signer) {
	t.Helper()
	k := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: zone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags:     flags,
		Protocol:  3,
		Algorithm: alg,
	}
	if alg == mldsa44.Algorithm {
		// The DNS library cannot generate this algorithm. The standard
		// library's key is a crypto.Signer; signWith takes its seed.
		priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatalf("generate ML-DSA-44 key: %v", err)
		}
		k.PublicKey = base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
		return k, priv
	}
	if alg != dns.ECDSAP256SHA256 {
		t.Fatalf("test fixture has no keys of algorithm %d", alg)
	}
	priv, err := k.Generate(256)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	signer, ok := priv.(crypto.Signer)
	if !ok {
		t.Fatal("generated key is not a crypto.Signer")
	}
	return k, signer
}

// dnskeyRRset returns the zone's DNSKEY RRset as wire records.
func (z *testZone) dnskeyRRset() []dns.RR {
	return []dns.RR{z.ksk, z.zsk}
}

// keyRecords returns the parsed-style DNSKEY records a real Answer-section parse
// of the zone's DNSKEY RRset would produce.
func (z *testZone) keyRecords() []dnspkg.DNSKEYRecord {
	return []dnspkg.DNSKEYRecord{
		dnspkg.DNSKEYFromRR(z.ksk, dnspkg.SectionAnswer),
		dnspkg.DNSKEYFromRR(z.zsk, dnspkg.SectionAnswer),
	}
}

// ds returns the SHA-256 DS record for the zone's KSK.
func (z *testZone) ds(t *testing.T) *dns.DS {
	t.Helper()
	d := z.ksk.ToDS(dns.SHA256)
	if d == nil {
		t.Fatal("ToDS returned nil")
	}
	d.Hdr.Ttl = 300
	return d
}

// signWith signs rrs (one RRset) with the given key/signer, naming the zone as
// signer. Labels is derived from the owner (wildcard label excluded).
func signWith(t *testing.T, zone string, key *dns.DNSKEY, signer crypto.Signer, rrs []dns.RR) *dns.RRSIG {
	t.Helper()
	if len(rrs) == 0 {
		t.Fatal("signWith: empty RRset")
	}
	owner := rrs[0].Header().Name
	labels := dns.CountLabel(owner)
	if strings.HasPrefix(owner, "*.") {
		labels--
	}
	sig := &dns.RRSIG{
		Hdr:         dns.RR_Header{Name: owner, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: rrs[0].Header().Ttl},
		TypeCovered: rrs[0].Header().Rrtype,
		Algorithm:   key.Algorithm,
		Labels:      uint8(labels),
		OrigTtl:     rrs[0].Header().Ttl,
		Expiration:  uint32(time.Now().Add(24 * time.Hour).Unix()),
		Inception:   uint32(time.Now().Add(-time.Hour).Unix()),
		KeyTag:      key.KeyTag(),
		SignerName:  dns.Fqdn(zone),
	}
	if pq, ok := signer.(*mldsa.PrivateKey); ok {
		if err := mldsa44.Sign(sig, rrs, pq.Bytes()); err != nil {
			t.Fatalf("sign %s %s with ML-DSA-44: %v", owner, dns.TypeToString[sig.TypeCovered], err)
		}
		return sig
	}
	if err := sig.Sign(signer, rrs); err != nil {
		t.Fatalf("sign %s %s: %v", owner, dns.TypeToString[sig.TypeCovered], err)
	}
	return sig
}

// signKSK signs rrs with the zone's KSK.
func (z *testZone) signKSK(t *testing.T, rrs ...dns.RR) *dns.RRSIG {
	return signWith(t, z.name, z.ksk, z.kskSigner, rrs)
}

// signZSK signs rrs with the zone's ZSK.
func (z *testZone) signZSK(t *testing.T, rrs ...dns.RR) *dns.RRSIG {
	return signWith(t, z.name, z.zsk, z.zskSigner, rrs)
}

// serveDNSKEY makes the mock serve the zone's DNSKEY RRset signed by its KSK.
func (z *testZone) serveDNSKEY(t *testing.T, m *mockDNS) {
	t.Helper()
	rrset := z.dnskeyRRset()
	sig := z.signKSK(t, rrset...)
	m.answer(z.name, dns.TypeDNSKEY, append(rrset, sig)...)
}

// serveDS makes parent serve the signed DS RRset for child, with optional extra
// Authority/Additional records (the injection surface under test).
func (parent *testZone) serveDS(t *testing.T, m *mockDNS, child *testZone, authority, additional []dns.RR) {
	t.Helper()
	ds := child.ds(t)
	sig := parent.signZSK(t, ds)
	m.respond(child.name, dns.TypeDS, dns.RcodeSuccess, []dns.RR{ds, sig}, authority, additional)
}

// testCtx returns a context bounded for a hermetic test.
func testCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// dnsQueryResultRaw wraps a packed response as a QueryResult for fingerprinting.
func dnsQueryResultRaw(raw []byte) dnspkg.QueryResult {
	var msg dns.Msg
	_ = msg.Unpack(raw)
	return dnspkg.QueryResult{RCode: msg.Rcode, RCodeName: dnspkg.RCodeName(msg.Rcode), RawResponse: raw}
}
