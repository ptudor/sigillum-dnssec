package signer

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/ptudor/sigillum-dnssec/signer/internal/mldsa44"
)

// A signature covers the domain names in the RDATA of the RFC 4034 §6.2 types
// in lower case. The DNS library lowercases them on the presentation string,
// where a letter written as a decimal escape (`\077ail` is "Mail") does not
// look like a letter: it reached the signed data in upper case, and the
// post-sign check, built on the same code, accepted the result. Every
// validator that reads the record from the wire sees "Mail", folds it to
// "mail" and rejects the signature.
//
// These tests therefore never ask the library whether a signature is right.
// The reference is internal/mldsa44.SignedData, which builds the signed data
// from the packed wire form and shares nothing with the library's
// canonicalisation.

// escapeUpper rewrites every ASCII upper-case letter of a name as a decimal
// escape, the spelling the library's lowercasing cannot see.
func escapeUpper(name string) string {
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		if c := name[i]; c >= 'A' && c <= 'Z' {
			fmt.Fprintf(&b, `\%03d`, c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// foldedRdataNames holds one record for every type whose RDATA names the
// signature covers in lower case, with each of those names marked by braces.
// SIG is absent: it has no place in a zone file and is covered by
// TestCanonicalRRset_SIGSignerName.
var foldedRdataNames = []struct {
	rrtype uint16
	record string
}{
	{dns.TypeNS, "@ IN NS {Ns1.Example.COM.}"},
	{dns.TypeMD, "md IN MD {Host.Example.Com.}"},
	{dns.TypeMF, "mf IN MF {Host.Example.Com.}"},
	{dns.TypeCNAME, "alias IN CNAME {Target.EXAMPLE.Net.}"},
	{dns.TypeSOA, "@ IN SOA {Ns1.Example.Com.} {Host\\.Master.Example.Com.} 2024011501 3600 1800 604800 86400"},
	{dns.TypeMB, "mb IN MB {Host.Example.Com.}"},
	{dns.TypeMG, "mg IN MG {Member.Example.Com.}"},
	{dns.TypeMR, "mr IN MR {Renamed.Example.Com.}"},
	{dns.TypePTR, "1.2.0.192 IN PTR {Host.Example.Com.}"},
	{dns.TypeMINFO, "minfo IN MINFO {Rmail.Example.Com.} {Email.Example.Com.}"},
	{dns.TypeMX, "mx IN MX 10 {Mail.Example.Com.}"},
	{dns.TypeRP, "rp IN RP {Mbox.Example.Com.} {Txt.Example.Com.}"},
	{dns.TypeAFSDB, "afsdb IN AFSDB 1 {Afs.Example.Com.}"},
	{dns.TypeRT, "rt IN RT 10 {Relay.Example.Com.}"},
	{dns.TypePX, "px IN PX 10 {Map822.Example.Com.} {Mapx400.Example.Com.}"},
	{dns.TypeNAPTR, `naptr IN NAPTR 100 10 "S" "SIP+D2U" "" {_sip._udp.Example.Com.}`},
	{dns.TypeKX, "kx IN KX 10 {Kx.Example.Com.}"},
	{dns.TypeSRV, "_sip._tcp IN SRV 10 60 5060 {SipServer.Example.Com.}"},
	{dns.TypeDNAME, "dname IN DNAME {Elsewhere.Example.Net.}"},
}

// spell renders a foldedRdataNames record with its marked names passed
// through f.
func spell(record string, f func(string) string) string {
	var b strings.Builder
	for {
		open := strings.IndexByte(record, '{')
		if open < 0 {
			b.WriteString(record)
			return b.String()
		}
		end := strings.IndexByte(record, '}')
		b.WriteString(record[:open])
		b.WriteString(f(record[open+1 : end]))
		record = record[end+1:]
	}
}

// wireVerifyEd25519 verifies every ED25519 RRSIG in records over signed data
// built at the wire level, grouping the RRsets by wire owner as a server
// does, and returns how many RRSIGs cover each type.
func wireVerifyEd25519(t *testing.T, records []dns.RR) map[uint16]int {
	t.Helper()
	sets := map[wireRRset][]dns.RR{}
	keys := map[uint16]ed25519.PublicKey{}
	var sigs []*dns.RRSIG
	for _, rr := range records {
		switch v := rr.(type) {
		case *dns.RRSIG:
			sigs = append(sigs, v)
			continue
		case *dns.DNSKEY:
			public, err := base64.StdEncoding.DecodeString(v.PublicKey)
			if err != nil || len(public) != ed25519.PublicKeySize || v.Algorithm != dns.ED25519 {
				t.Fatalf("DNSKEY %d is not a usable ED25519 key", v.KeyTag())
			}
			keys[v.KeyTag()] = public
		}
		k := wireRRset{wireKey(t, rr.Header().Name), rr.Header().Rrtype}
		sets[k] = append(sets[k], rr)
	}
	verified := map[uint16]int{}
	for _, sig := range sigs {
		what := fmt.Sprintf("RRSIG over %s %s", sig.Hdr.Name, dns.TypeToString[sig.TypeCovered])
		set := sets[wireRRset{wireKey(t, sig.Hdr.Name), sig.TypeCovered}]
		if len(set) == 0 {
			t.Fatalf("%s covers no RRset", what)
		}
		public, ok := keys[sig.KeyTag]
		if !ok {
			t.Fatalf("%s names key tag %d, which is not published", what, sig.KeyTag)
		}
		data, err := mldsa44.SignedData(sig, set)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		signature, err := base64.StdEncoding.DecodeString(sig.Signature)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if !ed25519.Verify(public, data, signature) {
			t.Errorf("%s does not verify over the wire-form signed data (records as published: %v)", what, set)
			continue
		}
		verified[sig.TypeCovered]++
	}
	return verified
}

// The whole pipeline: a zone whose RDATA names are spelled with escaped
// letters is signed, written and read back, and every signature must hold
// over the records as a validator receives them.
func TestSignZone_EscapedLettersInRdataNames(t *testing.T) {
	for _, spelling := range []struct {
		name string
		f    func(string) string
	}{
		{"decimal escapes", escapeUpper},
		{"mixed case", func(s string) string { return s }},
		{"lower case", strings.ToLower},
	} {
		for _, mode := range []string{"nsec", "nsec3"} {
			t.Run(spelling.name+"/"+mode, func(t *testing.T) {
				var zone strings.Builder
				zone.WriteString("$ORIGIN example.com.\n$TTL 3600\nns1 IN A 192.0.2.1\n")
				for _, c := range foldedRdataNames {
					zone.WriteString(spell(c.record, spelling.f) + "\n")
				}
				// Names in the RDATA of later types keep their case in the
				// signed data (RFC 3597 §7), however they are spelled.
				zone.WriteString(spell("svcb IN SVCB 1 {Svc.Example.Net.} alpn=\"dot\"\nhttps IN HTTPS 1 {Cdn.Example.Net.}\n", spelling.f))

				z := newSemZone(t, mode, zone.String())
				if err := z.signer.SignZone(z.domain); err != nil {
					t.Fatalf("SignZone: %v", err)
				}
				verified := wireVerifyEd25519(t, parseSigned(t, z.outputPath(), z.domain))
				for _, c := range foldedRdataNames {
					if verified[c.rrtype] != 1 {
						t.Errorf("%d verified signatures over %s RRsets, want 1", verified[c.rrtype], dns.TypeToString[c.rrtype])
					}
				}
				for _, rrtype := range []uint16{dns.TypeSVCB, dns.TypeHTTPS, dns.TypeDNSKEY, dns.TypeA} {
					if verified[rrtype] == 0 {
						t.Errorf("no verified signature over a %s RRset", dns.TypeToString[rrtype])
					}
				}
			})
		}
	}
}

// packRR returns a record's wire form, for comparing what two spellings put
// on the wire.
func packRR(t *testing.T, rr dns.RR) []byte {
	t.Helper()
	buf := make([]byte, dns.Len(rr)+1)
	n, err := dns.PackRR(rr, buf, 0, nil, false)
	if err != nil {
		t.Fatalf("packing %v: %v", rr, err)
	}
	return buf[:n]
}

func mustZoneRR(t *testing.T, line string) dns.RR {
	t.Helper()
	rr, err := dns.NewRR("$ORIGIN example.com.\n$TTL 3600\n" + line + "\n")
	if err != nil || rr == nil {
		t.Fatalf("parsing %q: %v", line, err)
	}
	return rr
}

// canonicalRRset is where the spelling is settled: for every folded type the
// escaped and the plain spelling of a record come out as the same lower-case
// wire form, and the record handed in is left as it was written.
func TestCanonicalRRset_RdataNames(t *testing.T) {
	for _, c := range foldedRdataNames {
		t.Run(dns.TypeToString[c.rrtype], func(t *testing.T) {
			escaped := mustZoneRR(t, spell(c.record, escapeUpper))
			written := escaped.String()
			if !strings.Contains(written, `\0`) {
				t.Fatalf("the fixture carries no escaped letter: %s", written)
			}
			want := packRR(t, mustZoneRR(t, spell(c.record, strings.ToLower)))

			got := canonicalRRset([]dns.RR{escaped})
			if len(got) != 1 {
				t.Fatalf("got %d records", len(got))
			}
			if wire := packRR(t, got[0]); !bytes.Equal(wire, want) {
				t.Errorf("canonical form of %s\n got %x\nwant %x", written, wire, want)
			}
			if escaped.String() != written {
				t.Errorf("the input record was rewritten: %s, was %s", escaped.String(), written)
			}
		})
	}
}

// SIG (RFC 2535) carries a signer name the signature covers in lower case.
// It cannot be written in a zone file, so it is built directly.
func TestCanonicalRRset_SIGSignerName(t *testing.T) {
	mk := func(signer string) dns.RR {
		return &dns.SIG{RRSIG: dns.RRSIG{
			Hdr:         dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeSIG, Class: dns.ClassINET, Ttl: 300},
			TypeCovered: dns.TypeA, Algorithm: dns.ED25519, Labels: 2, OrigTtl: 300,
			Expiration: 1900000000, Inception: 1800000000, KeyTag: 4711,
			SignerName: signer,
			Signature:  base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xA5}, 64)),
		}}
	}
	got := canonicalRRset([]dns.RR{mk(escapeUpper("Signer.Example.NET."))})
	if wire, want := packRR(t, got[0]), packRR(t, mk("signer.example.net.")); !bytes.Equal(wire, want) {
		t.Errorf("canonical SIG\n got %x\nwant %x", wire, want)
	}
}

// Names in the RDATA of every other type are signed exactly as they are on
// the wire: canonicalRRset must leave them alone, escaped or not.
func TestCanonicalRRset_OtherRdataNamesKeepTheirCase(t *testing.T) {
	for _, record := range []string{
		"a IN NSEC {Next.Example.Com.} A RRSIG NSEC",
		`svcb IN SVCB 1 {Svc.Example.Net.} alpn="dot"`,
		"https IN HTTPS 1 {Cdn.Example.Net.}",
		"lp IN LP 10 {L64.Example.Com.}",
		"talink IN TALINK {Prev.Example.Com.} {Next.Example.Com.}",
		"ipseckey IN IPSECKEY 10 3 2 {Gateway.Example.Com.} AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==",
		"amtrelay IN AMTRELAY 10 0 3 {Relay.Example.Com.}",
		"nsapptr IN NSAP-PTR {Host.Example.Com.}",
	} {
		rr := mustZoneRR(t, spell(record, escapeUpper))
		t.Run(dns.TypeToString[rr.Header().Rrtype], func(t *testing.T) {
			want := packRR(t, mustZoneRR(t, spell(record, func(s string) string { return s })))
			if !bytes.Contains(want, []byte("Example")) {
				t.Fatalf("the fixture does not carry an upper-case letter on the wire: %x", want)
			}
			got := canonicalRRset([]dns.RR{rr})
			if wire := packRR(t, got[0]); !bytes.Equal(wire, want) {
				t.Errorf("canonical form of %s\n got %x\nwant %x", rr, wire, want)
			}
		})
	}
}
