package metrics

import (
	"testing"

	statepkg "github.com/ptudor/sigillum-dnssec/signer/internal/state"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/ptudor/sigillum-dnssec/signer/internal/config"
)

// R-060: an unsupported registrar digest_type is rejected at validation, not
// silently coerced to SHA-256.
func TestR060_ValidateRejectsInvalidDigestType(t *testing.T) {
	for _, dt := range []int{1, 3, 5, 255, -1} {
		c := config.DefaultConfig()
		c.Registrar.DigestTypeVal = dt
		if err := c.Validate(); err == nil {
			t.Errorf("digest_type=%d must be rejected", dt)
		}
	}
	for _, dt := range []int{0, 2, 4} {
		c := config.DefaultConfig()
		c.Registrar.DigestTypeVal = dt
		if err := c.Validate(); err != nil {
			t.Errorf("digest_type=%d must be accepted: %v", dt, err)
		}
	}
}

// R-021: a direct rollover type transition (ksk -> algorithm) must leave exactly
// one type series at 1 — the old type must be zeroed.
func TestR021_RolloverMetricsNoStaleType(t *testing.T) {
	const domain = "r021.example"
	st := statepkg.NewState("/tmp/does-not-matter")

	gauge := func(rtype string) float64 {
		m := &dto.Metric{}
		g, err := rolloversInProgress.GetMetricWithLabelValues(domain, rtype)
		if err != nil {
			t.Fatal(err)
		}
		if err := g.(prometheus.Metric).Write(m); err != nil {
			t.Fatal(err)
		}
		return m.GetGauge().GetValue()
	}

	// KSK rollover in progress.
	st.SetZone(domain, &statepkg.ZoneState{Rollover: &statepkg.RolloverState{Type: "ksk"}})
	UpdateZoneMetrics(st)
	if gauge("ksk") != 1 || gauge("algorithm") != 0 || gauge("zsk") != 0 {
		t.Fatalf("after ksk: ksk=%v algorithm=%v zsk=%v", gauge("ksk"), gauge("algorithm"), gauge("zsk"))
	}

	// Transition directly to an algorithm rollover — ksk must be zeroed.
	st.UpdateZone(domain, func(zs *statepkg.ZoneState) { zs.Rollover = &statepkg.RolloverState{Type: "algorithm"} })
	UpdateZoneMetrics(st)
	if gauge("algorithm") != 1 || gauge("ksk") != 0 || gauge("zsk") != 0 {
		t.Fatalf("after algorithm: algorithm=%v ksk=%v zsk=%v (ksk should be 0)", gauge("algorithm"), gauge("ksk"), gauge("zsk"))
	}

	// No rollover — all zeroed.
	st.UpdateZone(domain, func(zs *statepkg.ZoneState) { zs.Rollover = nil })
	UpdateZoneMetrics(st)
	if gauge("ksk") != 0 || gauge("zsk") != 0 || gauge("algorithm") != 0 {
		t.Fatalf("after nil: expected all zero, got ksk=%v zsk=%v algorithm=%v", gauge("ksk"), gauge("zsk"), gauge("algorithm"))
	}
}

// The same rule covers the removal of a permanent parallel pair: once that
// transition ends, its series returns to 0 rather than reporting a rollover
// that is no longer running.
func TestR021_ParallelRemovalMetricIsCleared(t *testing.T) {
	const domain = "r021-parallel.example"
	st := statepkg.NewState("/tmp/does-not-matter")

	gauge := func(rtype string) float64 {
		m := &dto.Metric{}
		g, err := rolloversInProgress.GetMetricWithLabelValues(domain, rtype)
		if err != nil {
			t.Fatal(err)
		}
		if err := g.(prometheus.Metric).Write(m); err != nil {
			t.Fatal(err)
		}
		return m.GetGauge().GetValue()
	}

	st.SetZone(domain, &statepkg.ZoneState{Rollover: &statepkg.RolloverState{Type: "parallel"}})
	UpdateZoneMetrics(st)
	if gauge("parallel") != 1 {
		t.Fatalf("during parallel removal: parallel=%v, want 1", gauge("parallel"))
	}

	st.UpdateZone(domain, func(zs *statepkg.ZoneState) { zs.Rollover = nil })
	UpdateZoneMetrics(st)
	if gauge("parallel") != 0 {
		t.Fatalf("after parallel removal completed: parallel=%v, want 0", gauge("parallel"))
	}

	// A ZSK rollover that starts right after the removal ends must be the only
	// series at 1.
	st.UpdateZone(domain, func(zs *statepkg.ZoneState) { zs.Rollover = &statepkg.RolloverState{Type: "zsk"} })
	UpdateZoneMetrics(st)
	if gauge("zsk") != 1 || gauge("parallel") != 0 {
		t.Fatalf("after zsk start: zsk=%v parallel=%v, want 1 and 0", gauge("zsk"), gauge("parallel"))
	}
}
