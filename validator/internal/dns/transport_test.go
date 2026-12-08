package dns

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// sizedServer is a loopback authoritative server that, like a real one, never
// sends more over UDP than the payload size the query advertises. It can be
// started with or without a TCP listener on the same port.
type sizedServer struct {
	mu       sync.Mutex
	addr     string
	udpSizes []uint16
	tcpSeen  int
	answer   []dns.RR
}

func startSizedServer(t *testing.T, withTCP bool, answer []dns.RR) *sizedServer {
	t.Helper()
	s := &sizedServer{answer: answer}
	var pc net.PacketConn
	var ln net.Listener
	for attempt := 0; ; attempt++ {
		var err error
		if pc, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if !withTCP {
			break
		}
		if ln, err = net.Listen("tcp", pc.LocalAddr().String()); err == nil {
			break
		}
		_ = pc.Close()
		if attempt == 20 {
			t.Fatalf("no free UDP/TCP port pair: %v", err)
		}
	}
	s.addr = pc.LocalAddr().String()
	handler := func(tcp bool) dns.HandlerFunc {
		return func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Authoritative = true
			m.Answer = append(m.Answer, s.answer...)
			s.mu.Lock()
			if tcp {
				s.tcpSeen++
			} else {
				size := uint16(dns.MinMsgSize)
				if opt := r.IsEdns0(); opt != nil {
					size = opt.UDPSize()
				}
				s.udpSizes = append(s.udpSizes, size)
				m.Truncate(int(size))
			}
			s.mu.Unlock()
			_ = w.WriteMsg(m)
		}
	}
	started := make(chan struct{}, 2)
	servers := []*dns.Server{{PacketConn: pc, Handler: handler(false), NotifyStartedFunc: func() { started <- struct{}{} }}}
	if withTCP {
		servers = append(servers, &dns.Server{Listener: ln, Handler: handler(true), NotifyStartedFunc: func() { started <- struct{}{} }})
	}
	for _, srv := range servers {
		go func() { _ = srv.ActivateAndServe() }()
	}
	for range servers {
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("test DNS server did not start")
		}
	}
	t.Cleanup(func() {
		for _, srv := range servers {
			_ = srv.Shutdown()
		}
	})
	return s
}

// largeAnswer is a TXT RRset of about three kilobytes: the size of a signed
// answer once one ML-DSA-44 signature is in it.
func largeAnswer() []dns.RR {
	var rrs []dns.RR
	for i := 0; i < 12; i++ {
		rrs = append(rrs, &dns.TXT{
			Hdr: dns.RR_Header{Name: "big.example.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
			Txt: []string{strings.Repeat(string(rune('a'+i)), 250)},
		})
	}
	return rrs
}

// Every query advertises EDNSUDPSize, so an answer that does not fit arrives
// truncated and is fetched whole over TCP — never as IP fragments.
func TestQuery_LargeAnswerComesOverTCP(t *testing.T) {
	srv := startSizedServer(t, true, largeAnswer())
	q := NewQuerier(2 * time.Second)
	res, err := q.Query(context.Background(), srv.addr, "big.example.", dns.TypeTXT)
	if err != nil {
		t.Fatal(err)
	}
	if res.Error != "" {
		t.Fatalf("query failed: %s", res.Error)
	}
	if !res.Truncated {
		t.Fatal("the UDP answer cannot have fitted, yet the result does not record a truncation")
	}
	var msg dns.Msg
	if err := msg.Unpack(res.RawResponse); err != nil {
		t.Fatal(err)
	}
	if len(msg.Answer) != 12 {
		t.Fatalf("got %d records, want the complete 12", len(msg.Answer))
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.udpSizes) != 1 || srv.udpSizes[0] != EDNSUDPSize || EDNSUDPSize != 1232 {
		t.Fatalf("advertised UDP payload sizes %v, want one query advertising 1232", srv.udpSizes)
	}
	if srv.tcpSeen != 1 {
		t.Fatalf("%d TCP queries, want 1", srv.tcpSeen)
	}
}

// The recursive lookups advertise the same size.
func TestResolver_AdvertisesTheSameUDPSize(t *testing.T) {
	srv := startSizedServer(t, true, nil)
	r := NewResolver(2*time.Second, srv.addr)
	if _, err := r.exchangeRecursive(context.Background(), "example.", dns.TypeNS); err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.udpSizes) != 1 || srv.udpSizes[0] != EDNSUDPSize {
		t.Fatalf("advertised UDP payload sizes %v, want %d", srv.udpSizes, EDNSUDPSize)
	}
}

// A server that truncates over UDP and does not answer over TCP is a server
// resolvers cannot get a large answer from. The error has to say that, not
// just report the TCP dial failure.
func TestQuery_TruncatedAnswerWithoutTCPSaysSo(t *testing.T) {
	srv := startSizedServer(t, false, largeAnswer())
	q := NewQuerier(time.Second)
	res, err := q.Query(context.Background(), srv.addr, "big.example.", dns.TypeTXT)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated {
		t.Fatal("the truncation is not recorded")
	}
	if !strings.Contains(res.Error, "truncated") || !strings.Contains(res.Error, "TCP") {
		t.Fatalf("error does not explain the failed TCP retry: %q", res.Error)
	}
	if len(res.RawResponse) != 0 {
		t.Fatal("a truncated answer was kept as if it were complete")
	}
}
