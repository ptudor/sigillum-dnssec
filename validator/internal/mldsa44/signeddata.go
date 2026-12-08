package mldsa44

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"

	"github.com/miekg/dns"
)

// rrFixedLen is what follows the owner name in a wire-format RR before its
// RDATA: type (2), class (2), TTL (4) and RDATA length (2).
const rrFixedLen = 10

// rrsigFixedLen is the RRSIG RDATA before the signer's name: type covered
// (2), algorithm (1), labels (1), original TTL (4), expiration (4), inception
// (4) and key tag (2).
const rrsigFixedLen = 18

// SignedData returns the octets an RRSIG covers (RFC 4034 §3.1.8.1): the RRSIG
// RDATA without its Signature field and with the signer's name in canonical
// form, followed by every record of the RRset in canonical form (RFC 4034
// §6.2, as corrected by RFC 6840 §5.1) and canonical order with duplicates
// removed (RFC 4034 §6.3).
//
// Canonicalisation is done on the packed wire form rather than on the
// presentation strings the DNS library keeps, so a name spelled with escapes
// (`\065` for "A") folds to lower case like any other.
func SignedData(sig *dns.RRSIG, rrset []dns.RR) ([]byte, error) {
	if sig == nil {
		return nil, errors.New("no RRSIG")
	}
	if len(rrset) == 0 {
		return nil, errors.New("empty RRset")
	}

	data := make([]byte, rrsigFixedLen, rrsigFixedLen+256)
	binary.BigEndian.PutUint16(data[0:], sig.TypeCovered)
	data[2] = sig.Algorithm
	data[3] = sig.Labels
	binary.BigEndian.PutUint32(data[4:], sig.OrigTtl)
	binary.BigEndian.PutUint32(data[8:], sig.Expiration)
	binary.BigEndian.PutUint32(data[12:], sig.Inception)
	binary.BigEndian.PutUint16(data[16:], sig.KeyTag)
	signer, err := canonicalNameWire(sig.SignerName)
	if err != nil {
		return nil, fmt.Errorf("RRSIG signer name: %w", err)
	}
	data = append(data, signer...)

	records := make([]canonicalRecord, 0, len(rrset))
	for _, rr := range rrset {
		rec, err := canonicalRR(rr, sig)
		if err != nil {
			return nil, err
		}
		records = append(records, rec)
	}
	// RFC 4034 §6.3: order by RDATA as a left-justified octet sequence.
	sort.SliceStable(records, func(i, j int) bool {
		return bytes.Compare(records[i].rdata(), records[j].rdata()) < 0
	})
	for i, rec := range records {
		if i > 0 && bytes.Equal(rec.wire, records[i-1].wire) {
			continue
		}
		data = append(data, rec.wire...)
	}
	return data, nil
}

// canonicalRecord is one RR in canonical wire form and where its RDATA starts.
type canonicalRecord struct {
	wire     []byte
	rdataOff int
}

func (r canonicalRecord) rdata() []byte { return r.wire[r.rdataOff:] }

// canonicalRR packs rr and rewrites the result into the canonical form the
// signature covers: owner in lower case and replaced by the wildcard it was
// expanded from when it has more labels than the RRSIG's Labels field, TTL set
// to the RRSIG's Original TTL, and the domain names in the RDATA of the RFC
// 4034 §6.2 types folded to lower case.
func canonicalRR(rr dns.RR, sig *dns.RRSIG) (canonicalRecord, error) {
	if rr == nil {
		return canonicalRecord{}, errors.New("nil record in RRset")
	}
	h := rr.Header()
	buf := make([]byte, dns.Len(rr)+1)
	n, err := dns.PackRR(rr, buf, 0, nil, false)
	if err != nil {
		return canonicalRecord{}, fmt.Errorf("packing %s %s: %w", h.Name, dns.Type(h.Rrtype), err)
	}
	buf = buf[:n]

	nameEnd, labels, err := lowerName(buf, 0)
	if err != nil {
		return canonicalRecord{}, fmt.Errorf("owner of %s %s: %w", h.Name, dns.Type(h.Rrtype), err)
	}
	if len(buf) < nameEnd+rrFixedLen {
		return canonicalRecord{}, fmt.Errorf("%s %s: record is shorter than its header", h.Name, dns.Type(h.Rrtype))
	}
	if labels < int(sig.Labels) {
		return canonicalRecord{}, fmt.Errorf("RRSIG Labels field %d exceeds the %d labels of owner %s", sig.Labels, labels, h.Name)
	}
	binary.BigEndian.PutUint32(buf[nameEnd+4:], sig.OrigTtl)
	if err := lowerRdataNames(h.Rrtype, buf[nameEnd+rrFixedLen:]); err != nil {
		return canonicalRecord{}, fmt.Errorf("RDATA of %s %s: %w", h.Name, dns.Type(h.Rrtype), err)
	}

	if labels == int(sig.Labels) {
		return canonicalRecord{wire: buf, rdataOff: nameEnd + rrFixedLen}, nil
	}
	// RFC 4035 §5.3.2: the owner has more labels than the signature covers, so
	// the RRset was synthesised from a wildcard; the signed owner is "*"
	// followed by the rightmost Labels labels.
	off := 0
	for skip := labels - int(sig.Labels); skip > 0; skip-- {
		off += 1 + int(buf[off])
	}
	wire := make([]byte, 0, 2+len(buf)-off)
	wire = append(wire, 1, '*')
	wire = append(wire, buf[off:]...)
	return canonicalRecord{wire: wire, rdataOff: 2 + nameEnd - off + rrFixedLen}, nil
}

// canonicalNameWire returns name in uncompressed wire form with its ASCII
// letters in lower case.
func canonicalNameWire(name string) ([]byte, error) {
	buf := make([]byte, 256)
	n, err := dns.PackDomainName(dns.Fqdn(name), buf, 0, nil, false)
	if err != nil {
		return nil, err
	}
	buf = buf[:n]
	if _, _, err := lowerName(buf, 0); err != nil {
		return nil, err
	}
	return buf, nil
}

// lowerName folds the ASCII letters of the uncompressed domain name at
// msg[off:] to lower case in place. It returns the offset just past the name
// and the number of labels, not counting the root.
func lowerName(msg []byte, off int) (end, labels int, err error) {
	for {
		if off >= len(msg) {
			return 0, 0, errors.New("domain name runs past the end of the data")
		}
		length := int(msg[off])
		off++
		if length == 0 {
			return off, labels, nil
		}
		if length > 63 {
			return 0, 0, errors.New("domain name is compressed or uses an unknown label type")
		}
		if off+length > len(msg) {
			return 0, 0, errors.New("domain name runs past the end of the data")
		}
		for i := off; i < off+length; i++ {
			if c := msg[i]; c >= 'A' && c <= 'Z' {
				msg[i] = c + ('a' - 'A')
			}
		}
		off += length
		labels++
	}
}

// lowerRdataNames folds to lower case the domain names inside the RDATA of the
// types RFC 4034 §6.2 (item 3) lists. RFC 6840 §5.1 corrects that list: HINFO
// carries no name, and the Next Domain Name of an NSEC record keeps its case.
// A6 and NXT, both long obsolete, are left alone, as the DNS library leaves
// them for the algorithms it implements; RRSIG is absent because an RRSIG
// RRset is never itself signed (RFC 4035 §2.2). Every other type, including
// any defined after RFC 3597, is signed exactly as it is on the wire.
func lowerRdataNames(rrtype uint16, rdata []byte) error {
	// skip is the fixed-size prefix before the first name; names is how many
	// consecutive names follow it.
	var skip, names int
	switch rrtype {
	case dns.TypeNS, dns.TypeMD, dns.TypeMF, dns.TypeCNAME, dns.TypeMB,
		dns.TypeMG, dns.TypeMR, dns.TypePTR, dns.TypeDNAME:
		skip, names = 0, 1
	case dns.TypeSOA, dns.TypeMINFO, dns.TypeRP:
		skip, names = 0, 2
	case dns.TypeMX, dns.TypeAFSDB, dns.TypeRT, dns.TypeKX:
		skip, names = 2, 1
	case dns.TypePX:
		skip, names = 2, 2
	case dns.TypeSRV:
		skip, names = 6, 1
	case dns.TypeSIG:
		skip, names = rrsigFixedLen, 1
	case dns.TypeNAPTR:
		// Order (2), preference (2), then three character-strings (flags,
		// services, regexp) precede the replacement name.
		skip, names = 4, 1
		for i := 0; i < 3; i++ {
			if skip >= len(rdata) {
				return errors.New("NAPTR character-string runs past the end of the data")
			}
			skip += 1 + int(rdata[skip])
		}
	default:
		return nil
	}
	off := skip
	for ; names > 0; names-- {
		var err error
		if off, _, err = lowerName(rdata, off); err != nil {
			return err
		}
	}
	return nil
}
