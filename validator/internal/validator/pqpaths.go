package validator

import (
	"fmt"
	"sort"
	"strings"

	"github.com/miekg/dns"
	dnspkg "github.com/ptudor/sigillum-dnssec/validator/internal/dns"
)

// Post-quantum path analysis.
//
// RFC 6840 §5.11 lets a validator accept a zone through any one valid path,
// and that is how this validator reaches its verdict. While a zone moves to a
// post-quantum algorithm that leniency hides two faults which real resolvers
// turn into outages:
//
//   - The parent's DS RRset names ML-DSA-44, yet the zone only authenticates
//     through a classical algorithm. Validators that defend against a
//     downgrade require the post-quantum path once the DS RRset advertises one
//     (draft-westerbaan-dnssec-mldsa §7.2); they treat the zone as bogus.
//   - The zone authenticates through ML-DSA-44 while its classical path is
//     broken. Validators that do not implement algorithm 18 have only the
//     classical DS record to follow; they treat the zone as bogus.
//
// A delegation whose DS RRset names only ML-DSA-44 has a third property worth
// stating: validators without the algorithm treat the zone as unsigned.
//
// So for every zone whose authenticated DS RRset names a post-quantum
// algorithm, each family's path is evaluated on its own — for the zone's
// DNSKEY RRset and for the queried answer — and reported beside the verdict.
// A family is evaluated on the response as a validator of that kind sees it:
// with the other family's keys and signatures left out (familyView).
//
// The verdict itself is never changed by this analysis, and the analysis has
// its own work budget so it cannot exhaust the one the verdict depends on.

// postQuantumAnalysisBudget is the cryptographic work, in the units of
// DefaultVerificationBudget, that one validation may spend on this analysis.
// Two families at each of a handful of zones and one answer need a few dozen.
const postQuantumAnalysisBudget = 200

// AlgorithmPath is the outcome of authenticating an RRset using only the keys
// of one algorithm family.
type AlgorithmPath struct {
	// Algorithms are the mnemonics of the family's algorithms involved: those
	// the DS RRset names for a zone, those of the zone's keys for an answer.
	Algorithms []string `json:"algorithms"`
	// Valid reports that the RRset authenticates through this family alone.
	Valid bool `json:"valid"`
	// Error says why it does not.
	Error string `json:"error,omitempty"`
}

// PostQuantumStatus reports, for a zone whose authenticated DS RRset names a
// post-quantum algorithm, how an RRset fares on each kind of validator. On a
// ZoneResult it describes the zone's DNSKEY RRset; on a RecordValidation, the
// queried answer.
type PostQuantumStatus struct {
	// PostQuantum is the path a validator requiring the post-quantum algorithm
	// follows.
	PostQuantum AlgorithmPath `json:"post_quantum"`
	// Classical is the path a validator without the post-quantum algorithm
	// follows. It is absent when the DS RRset names no classical algorithm:
	// such a validator then treats the zone as unsigned.
	Classical *AlgorithmPath `json:"classical,omitempty"`
}

// isClassicalAlgorithm reports whether alg is an algorithm this validator
// verifies that is not post-quantum.
func isClassicalAlgorithm(alg uint8) bool {
	return SupportedDNSKEYAlgorithm(alg) && !IsPostQuantumAlgorithm(alg)
}

// algorithmNames returns the distinct mnemonics of algs in numeric order.
func algorithmNames(algs []uint8) []string {
	seen := make(map[uint8]bool, len(algs))
	distinct := make([]uint8, 0, len(algs))
	for _, a := range algs {
		if !seen[a] {
			seen[a] = true
			distinct = append(distinct, a)
		}
	}
	sort.Slice(distinct, func(i, j int) bool { return distinct[i] < distinct[j] })
	names := make([]string, len(distinct))
	for i, a := range distinct {
		names[i] = dnspkg.AlgorithmName(a)
	}
	return names
}

// dsOfFamily returns the DS records whose algorithm belongs to the family.
func dsOfFamily(ds []dnspkg.DSRecord, inFamily func(uint8) bool) []dnspkg.DSRecord {
	var out []dnspkg.DSRecord
	for _, d := range ds {
		if inFamily(d.Algorithm) {
			out = append(out, d)
		}
	}
	return out
}

// keysOfFamily returns the keys whose algorithm belongs to the family.
func keysOfFamily(keys []dnspkg.DNSKEYRecord, inFamily func(uint8) bool) []dnspkg.DNSKEYRecord {
	var out []dnspkg.DNSKEYRecord
	for _, k := range keys {
		if inFamily(k.Algorithm) {
			out = append(out, k)
		}
	}
	return out
}

// familyView returns the response as a validator restricted to one algorithm
// family sees it: every RRSIG made with an algorithm outside the family is
// removed, everything else is kept. The verification that follows then fails,
// or succeeds, for reasons that concern this family's signatures only.
func familyView(response *dnspkg.QueryResult, inFamily func(uint8) bool) (*dnspkg.QueryResult, error) {
	if response == nil || len(response.RawResponse) == 0 {
		return nil, fmt.Errorf("raw DNS response unavailable")
	}
	var msg dns.Msg
	if err := msg.Unpack(response.RawResponse); err != nil {
		return nil, fmt.Errorf("failed to unpack DNS response: %w", err)
	}
	keep := func(rrs []dns.RR) []dns.RR {
		out := make([]dns.RR, 0, len(rrs))
		for _, rr := range rrs {
			if sig, ok := rr.(*dns.RRSIG); ok && !inFamily(sig.Algorithm) {
				continue
			}
			out = append(out, rr)
		}
		return out
	}
	msg.Answer, msg.Ns, msg.Extra = keep(msg.Answer), keep(msg.Ns), keep(msg.Extra)
	raw, err := msg.Pack()
	if err != nil {
		return nil, fmt.Errorf("failed to repack DNS response: %w", err)
	}
	view := *response
	view.RawResponse = raw
	view.RRSIG = nil
	for _, sig := range response.RRSIG {
		if inFamily(sig.Algorithm) {
			view.RRSIG = append(view.RRSIG, sig)
		}
	}
	return &view, nil
}

// zonePostQuantumStatus evaluates each algorithm family's path to an
// authenticated zone's DNSKEY RRset: the family's DS records must match keys
// in the RRset, and one of those keys must have signed it. ds is the
// authenticated, supported DS RRset; keys and response are the DNSKEY answer
// the zone was authenticated from.
//
// It returns nil when the DS RRset names no post-quantum algorithm this
// validator verifies. incomplete is non-empty when the analysis could not be
// carried out (its work budget ran out); no status is reported then, since
// half an analysis would read as a finding.
func (v *Validator) zonePostQuantumStatus(ds []dnspkg.DSRecord, keys []dnspkg.DNSKEYRecord, zone string, response *dnspkg.QueryResult) (status *PostQuantumStatus, incomplete string) {
	pqDS := dsOfFamily(ds, IsPostQuantumAlgorithm)
	if len(pqDS) == 0 {
		return nil, ""
	}
	keys = dedupeKeys(keys)

	path := func(family []dnspkg.DSRecord, inFamily func(uint8) bool) (AlgorithmPath, error) {
		algs := make([]uint8, len(family))
		for i, d := range family {
			algs[i] = d.Algorithm
		}
		p := AlgorithmPath{Algorithms: algorithmNames(algs)}
		if err := v.pqBudget.charge(int64(len(family)) * int64(len(keys)) * 2); err != nil {
			return p, err
		}
		authenticated := CollectDSMatchedKeys(family, keys, zone)
		if len(authenticated) == 0 {
			p.Error = fmt.Sprintf("no DNSKEY matches any %s DS record", strings.Join(p.Algorithms, "/"))
			return p, nil
		}
		view, err := familyView(response, inFamily)
		if err != nil {
			return p, err
		}
		if _, err := verifyDNSKEYRRsetFromResponseB(v.pqBudget, view.RawResponse, zone, authenticated); err != nil {
			if IsBudgetExhausted(err) {
				return p, err
			}
			p.Error = err.Error()
			return p, nil
		}
		p.Valid = true
		return p, nil
	}

	status = &PostQuantumStatus{}
	var err error
	if status.PostQuantum, err = path(pqDS, IsPostQuantumAlgorithm); err != nil {
		return nil, err.Error()
	}
	if classicalDS := dsOfFamily(ds, isClassicalAlgorithm); len(classicalDS) > 0 {
		classical, err := path(classicalDS, isClassicalAlgorithm)
		if err != nil {
			return nil, err.Error()
		}
		status.Classical = &classical
	}
	return status, ""
}

// zonePostQuantumWarnings turns a zone's status into the warnings an operator
// needs: which validators fail the zone, or leave it unprotected, and why.
func zonePostQuantumWarnings(status *PostQuantumStatus) []string {
	if status == nil {
		return nil
	}
	pq := strings.Join(status.PostQuantum.Algorithms, "/")
	if status.Classical == nil {
		if !status.PostQuantum.Valid {
			return nil // the zone did not authenticate at all; the verdict says so
		}
		return []string{fmt.Sprintf(
			"the parent's DS RRset names only %s: validators that do not implement it treat this zone as unsigned (RFC 4035 §5.2), so its data is not protected there",
			pq)}
	}
	classical := strings.Join(status.Classical.Algorithms, "/")
	switch {
	case !status.PostQuantum.Valid && status.Classical.Valid:
		return []string{fmt.Sprintf(
			"the parent's DS RRset names %s, but the DNSKEY RRset does not authenticate through it (%s); the zone validates only through %s. Validators that require the post-quantum path whenever the DS RRset advertises one (downgrade protection, draft-westerbaan-dnssec-mldsa §7.2) treat this zone as bogus",
			pq, status.PostQuantum.Error, classical)}
	case status.PostQuantum.Valid && !status.Classical.Valid:
		return []string{fmt.Sprintf(
			"the DNSKEY RRset authenticates through %s but not through %s (%s). Validators that do not implement %s have only the %s DS record to follow and treat this zone as bogus",
			pq, classical, status.Classical.Error, pq, classical)}
	}
	return nil
}

// leafPostQuantumStatus evaluates each family's path to the queried answer by
// repeating the answer's verification with only that family's zone keys. The
// answer is the response base was derived from, so no server is asked again.
//
// A family whose path to the zone's DNSKEY RRset is already broken is not
// evaluated further: a validator on that path never gets as far as the
// answer. It returns nil when the zone has no post-quantum status or the
// answer did not authenticate in the first place.
func (v *Validator) leafPostQuantumStatus(zone *ZoneResult, base *RecordValidation, response *dnspkg.QueryResult, domain string) (status *PostQuantumStatus, incomplete string) {
	if zone == nil || zone.PostQuantum == nil || base == nil || response == nil || !base.RRSIGVerified {
		return nil, ""
	}
	baseVerdict, _ := recordValidationVerdict(base)
	if baseVerdict != StatusSecure && baseVerdict != StatusInsecure {
		return nil, ""
	}
	// The repeated verification is charged to the analysis budget.
	analysis := *v
	analysis.budget = v.pqBudget

	path := func(zonePath AlgorithmPath, inFamily func(uint8) bool) (AlgorithmPath, error) {
		keys := keysOfFamily(zone.DNSKEY, inFamily)
		algs := make([]uint8, len(keys))
		for i, k := range keys {
			algs[i] = k.Algorithm
		}
		p := AlgorithmPath{Algorithms: algorithmNames(algs)}
		if !zonePath.Valid {
			p.Algorithms = zonePath.Algorithms
			p.Error = "the zone's DNSKEY RRset does not authenticate through this path"
			return p, nil
		}
		view, err := familyView(response, inFamily)
		if err != nil {
			return p, err
		}
		rv := analysis.verifyLeafResponse(&RecordValidation{Name: base.Name, RecordType: analysis.leafTypeName()}, view, domain, zone.Zone, keys)
		verdict, msg := recordValidationVerdict(rv)
		switch {
		case verdict == baseVerdict:
			p.Valid = true
		case isBudgetExhaustedText(msg):
			return p, fmt.Errorf("%s", msg)
		default:
			p.Error = msg
		}
		return p, nil
	}

	status = &PostQuantumStatus{}
	var err error
	if status.PostQuantum, err = path(zone.PostQuantum.PostQuantum, IsPostQuantumAlgorithm); err != nil {
		return nil, err.Error()
	}
	if zone.PostQuantum.Classical != nil {
		classical, err := path(*zone.PostQuantum.Classical, isClassicalAlgorithm)
		if err != nil {
			return nil, err.Error()
		}
		status.Classical = &classical
	}
	return status, ""
}

// leafPostQuantumWarnings reports an answer that validates overall but not on
// a path the zone itself offers. A path already broken at the zone's DNSKEY
// RRset has its warning there and is not repeated for the answer.
func leafPostQuantumWarnings(zone *ZoneResult, rv *RecordValidation) []string {
	if zone == nil || zone.PostQuantum == nil || rv == nil || rv.PostQuantum == nil || rv.PostQuantum.Classical == nil || zone.PostQuantum.Classical == nil {
		return nil
	}
	answer := fmt.Sprintf("the %s answer for %s", rv.RecordType, rv.Name)
	pq, classical := rv.PostQuantum.PostQuantum, *rv.PostQuantum.Classical
	pqNames := strings.Join(zone.PostQuantum.PostQuantum.Algorithms, "/")
	classicalNames := strings.Join(zone.PostQuantum.Classical.Algorithms, "/")
	switch {
	case zone.PostQuantum.PostQuantum.Valid && !pq.Valid && classical.Valid:
		return []string{fmt.Sprintf(
			"%s has no valid %s signature (%s); it validates only through %s. Validators that require the post-quantum path whenever the DS RRset advertises one (downgrade protection, draft-westerbaan-dnssec-mldsa §7.2) treat this answer as bogus",
			answer, pqNames, pq.Error, strings.Join(classical.Algorithms, "/"))}
	case zone.PostQuantum.Classical.Valid && !classical.Valid && pq.Valid:
		return []string{fmt.Sprintf(
			"%s has no valid %s signature (%s); it validates only through %s. Validators that do not implement %s treat this answer as bogus",
			answer, classicalNames, classical.Error, strings.Join(pq.Algorithms, "/"), pqNames)}
	}
	return nil
}
