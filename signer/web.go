package main

import (
	"embed"
	"encoding/json"
	"html/template"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/ptudor/sigillum-dnssec/signer/internal/validate"

	signerpkg "github.com/ptudor/sigillum-dnssec/signer/internal/signer"

	statepkg "github.com/ptudor/sigillum-dnssec/signer/internal/state"

	"github.com/ptudor/sigillum-dnssec/signer/internal/config"
)

// Live-DNS validation of every zone is expensive (NS + DS/DNSKEY/SOA queries
// per zone, each with a multi-second timeout). Running it inline in the request
// on every `?validate=true` / `/api/validate` hit lets a client trigger repeated
// many-second, many-query runs and can blow past the 30s WriteTimeout. These
// bound it (R-043): results are cached for a short TTL, only one validation runs
// at a time (single-flight), and a request waits at most validationMaxWait for a
// fresh result before returning whatever is cached (possibly stale/nil) while
// the run finishes in the background.
const validationCacheTTL = 30 * time.Second

// validationMaxWait is a variable only so tests can shorten the budget.
var validationMaxWait = 20 * time.Second // < the 30s WriteTimeout

// Both caches are keyed by the daemon generation (RDAYBLUEX-025): a result
// computed under one config/state generation is never served for another,
// a computation still in flight when a reload publishes a new generation
// cannot fill the new generation's slot, and every entry of a superseded
// generation is evicted at the first request of the new one. Within a
// generation the 30-second cache and single-flight behaviour are unchanged.
type validationCache struct {
	mu       sync.Mutex
	gen      uint64
	result   *validate.ValidateOutput
	computed time.Time
	inflight chan struct{} // non-nil while a computation for gen runs; closed on completion
}

var dashboardValidationCache = &validationCache{}

// get returns a recent ValidateAll result for generation gen. It serves a
// fresh cached result immediately, runs at most one computation at a time,
// and never blocks the caller longer than maxWait — on timeout it returns the
// last cached result of this generation (which may be nil on a cold start)
// while the in-flight computation continues.
func (c *validationCache) get(gen uint64, compute func() *validate.ValidateOutput, ttl, maxWait time.Duration) *validate.ValidateOutput {
	c.mu.Lock()
	if c.gen != gen {
		// A new generation: nothing computed before it may be served, and a
		// computation still running for the old one is detached (its
		// completion checks the generation before storing).
		c.gen = gen
		c.result = nil
		c.computed = time.Time{}
		c.inflight = nil
	}
	if c.result != nil && time.Since(c.computed) < ttl {
		r := c.result
		c.mu.Unlock()
		return r
	}
	done := c.inflight
	if done == nil {
		done = make(chan struct{})
		c.inflight = done
		go func() {
			var out *validate.ValidateOutput
			// The cleanup runs in a defer so it happens even if compute panics:
			// cache the result (when there is one and the generation is still
			// current), clear inflight so a later get starts a fresh run, and
			// close done so current waiters unblock. A panic in validation is
			// recovered here — matching checkAndSignZoneSafe's isolation
			// discipline — rather than killing the daemon; nothing is cached,
			// so waiters get the stale/nil fallback exactly like the timeout
			// path.
			defer func() {
				if r := recover(); r != nil {
					slog.Error("[WEB] Panic in dashboard validation (recovered)", "panic", r, "stack", string(debug.Stack()))
				}
				c.mu.Lock()
				if c.gen == gen {
					if out != nil {
						c.result = out
						c.computed = time.Now()
					}
					if c.inflight == done {
						c.inflight = nil
					}
				}
				c.mu.Unlock()
				close(done)
			}()
			out = compute()
		}()
	}
	stale := c.result
	c.mu.Unlock()

	select {
	case <-done:
		c.mu.Lock()
		var r *validate.ValidateOutput
		if c.gen == gen {
			r = c.result
		}
		c.mu.Unlock()
		return r
	case <-time.After(maxWait):
		return stale // may be nil; the background run will refresh the cache
	}
}

// cachedValidateAll is the bounded entry point the web handlers use instead of
// calling v.ValidateAll() directly.
func cachedValidateAll(v *validate.Validator, gen uint64) *validate.ValidateOutput {
	return dashboardValidationCache.get(gen, v.ValidateAll, validationCacheTTL, validationMaxWait)
}

// zoneValidationCache bounds the per-zone /api/validate/{domain} endpoint the same
// way dashboardValidationCache bounds the aggregate one (R-018): one single-flight
// slot per domain with a short result TTL, so repeated or concurrent requests for a
// zone coalesce into one live-DNS run instead of each spawning fresh many-query,
// many-second validations. Entries are scoped to the daemon generation and
// expired entries are swept on every lookup (RDAYBLUEX-025), so neither a
// reload nor remove/re-add churn can grow the map for the life of the process.
type zoneValidationCache struct {
	mu     sync.Mutex
	gen    uint64
	byZone map[string]*zoneValEntry
}

type zoneValEntry struct {
	result   *validate.ValidationResult
	computed time.Time
	inflight chan struct{}
}

var dashboardZoneValidationCache = &zoneValidationCache{byZone: map[string]*zoneValEntry{}}

func (c *zoneValidationCache) get(gen uint64, domain string, compute func() *validate.ValidationResult, ttl, maxWait time.Duration) *validate.ValidationResult {
	c.mu.Lock()
	if c.gen != gen {
		// A new generation evicts every entry of the old one (removed zones
		// included); in-flight old computations are detached.
		c.gen = gen
		c.byZone = map[string]*zoneValEntry{}
	}
	for name, old := range c.byZone {
		if name != domain && old.inflight == nil && time.Since(old.computed) >= ttl {
			delete(c.byZone, name)
		}
	}
	e := c.byZone[domain]
	if e == nil {
		e = &zoneValEntry{}
		c.byZone[domain] = e
	}
	if e.result != nil && time.Since(e.computed) < ttl {
		r := e.result
		c.mu.Unlock()
		return r
	}
	done := e.inflight
	if done == nil {
		done = make(chan struct{})
		e.inflight = done
		go func() {
			var out *validate.ValidationResult
			defer func() {
				if r := recover(); r != nil {
					slog.Error("[WEB] Panic in per-zone dashboard validation (recovered)",
						"domain", domain, "panic", r, "stack", string(debug.Stack()))
				}
				c.mu.Lock()
				// Store only into the entry of the generation that started
				// this computation; an evicted entry is left orphaned.
				if c.gen == gen && c.byZone[domain] == e {
					if out != nil {
						e.result = out
						e.computed = time.Now()
					}
					e.inflight = nil
				}
				c.mu.Unlock()
				close(done)
			}()
			out = compute()
		}()
	}
	stale := e.result
	c.mu.Unlock()

	select {
	case <-done:
		c.mu.Lock()
		var r *validate.ValidationResult
		if c.gen == gen && c.byZone[domain] == e {
			r = e.result
		}
		c.mu.Unlock()
		return r
	case <-time.After(maxWait):
		return stale // may be nil on a cold start; the background run refreshes the cache
	}
}

// zoneValidateFn is a test seam standing in for Validator.ValidateZone; nil
// in production.
var zoneValidateFn func(v *validate.Validator, domain string) *validate.ValidationResult

// cachedValidateZone is the bounded entry point for per-zone validation.
func cachedValidateZone(v *validate.Validator, domain string, gen uint64) *validate.ValidationResult {
	return dashboardZoneValidationCache.get(gen, domain, func() *validate.ValidationResult {
		if zoneValidateFn != nil {
			return zoneValidateFn(v, domain)
		}
		return v.ValidateZone(domain)
	}, validationCacheTTL, validationMaxWait)
}

//go:embed templates/*.html
var templateFS embed.FS

// dashboardTemplate is parsed once at init and reused for every request.
var dashboardTemplate *template.Template

func init() {
	var err error
	dashboardTemplate, err = template.ParseFS(templateFS, "templates/index.html")
	if err != nil {
		// Template is embedded; a parse failure here is a build-time bug.
		panic("failed to parse embedded dashboard template: " + err.Error())
	}
}

// securityHeaders wraps a handler to add security headers and enforce GET-only.
func securityHeaders(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "interest-cohort=()")
		w.Header().Set("Cache-Control", "no-store")
		next(w, r)
	}
}

// NewWebServer creates a new HTTP server for the web UI. Handlers resolve the
// daemon's live cfg/state per request (d.current()) rather than closing over the
// pointers captured at startup, so the dashboard and health endpoints reflect a
// SIGHUP reload instead of serving frozen pre-reload state (R-006).
func NewWebServer(d *Daemon) *http.Server {
	mux := http.NewServeMux()

	// Register handlers with security headers
	mux.HandleFunc("/", securityHeaders(func(w http.ResponseWriter, r *http.Request) {
		cfg, state := d.current()
		dashboardHandler(w, r, cfg, state, d.Generation())
	}))
	mux.HandleFunc("/api/status", securityHeaders(func(w http.ResponseWriter, r *http.Request) {
		_, state := d.current()
		apiStatusHandler(w, r, state)
	}))
	mux.HandleFunc("/api/zone/", securityHeaders(func(w http.ResponseWriter, r *http.Request) {
		cfg, state := d.current()
		apiZoneHandler(w, r, cfg, state)
	}))
	mux.HandleFunc("/api/validate", securityHeaders(func(w http.ResponseWriter, r *http.Request) {
		cfg, state := d.current()
		apiValidateHandler(w, r, cfg, state, d.Generation())
	}))
	mux.HandleFunc("/api/validate/", securityHeaders(func(w http.ResponseWriter, r *http.Request) {
		cfg, state := d.current()
		apiValidateZoneHandler(w, r, cfg, state, d.Generation())
	}))

	// Health endpoints
	RegisterHealthHandlersWithDaemon(mux, d)

	// Addr is read once at construction — changing web.listen still requires a
	// restart (the listener is bound in Run before this server is created).
	cfg, _ := d.current()
	return &http.Server{
		Addr:              cfg.Web.Listen,
		Handler:           mux,
		ReadTimeout:       10 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
}

// The gen argument of the validating handlers is the daemon generation the
// request's cfg/state belong to (RDAYBLUEX-025); the caches are scoped to it.
func dashboardHandler(w http.ResponseWriter, r *http.Request, cfg *config.Config, state *statepkg.State, gen uint64) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}

	status := buildStatusOutput(state)

	// Compute DS records for each zone to display inline. Only the public
	// key halves are read — the dashboard must never touch .private files.
	dsRecords := make(map[string]string)
	keyGen := signerpkg.NewKeyGenerator(cfg)
	for domain, zone := range status.Zones {
		if zone.KSK != nil {
			var records []string
			if ksk, err := keyGen.LoadPublicKey(domain, "ksk"); err == nil {
				records = append(records, signerpkg.FormatDSRecordsFromKey(domain, ksk))
			}
			if zone.ParallelKSK != nil {
				if ksk, err := keyGen.LoadPublicKeyByID(domain, "ksk", zone.ParallelKSK.ID); err == nil {
					records = append(records, ";; Permanent parallel KSK. "+zone.ParallelDS.note(zone.ParallelKSK.Algorithm)+"\n"+signerpkg.FormatDSRecordsFromKey(domain, ksk))
				}
			}
			dsRecords[domain] = strings.Join(records, "\n\n")
		}
	}

	// Run validation if requested via query parameter (bounded + cached, R-043).
	var validation map[string]*validate.ValidationResult
	if r.URL.Query().Get("validate") == "true" {
		v := validate.NewValidator(cfg, state, cfg.Validation.Resolver, cfg.Validation.Timeout.Duration)
		if valOutput := cachedValidateAll(v, gen); valOutput != nil {
			validation = valOutput.Zones
		}
	}

	// The template renders no secret-bearing config fields, so the full *Config
	// (which holds the Dynadot api_key/api_secret and heartbeat api_key) is
	// deliberately NOT passed to the template — only the data the dashboard
	// actually needs (R-067).
	data := struct {
		Status     *StatusOutput
		DSRecords  map[string]string
		Validation map[string]*validate.ValidationResult
	}{
		Status:     status,
		DSRecords:  dsRecords,
		Validation: validation,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := dashboardTemplate.Execute(w, data); err != nil {
		slog.Error("[WEB] Failed to execute template", "error", err)
	}
}

func apiStatusHandler(w http.ResponseWriter, r *http.Request, state *statepkg.State) {
	w.Header().Set("Content-Type", "application/json")

	data, err := statusJSON(state)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	if _, err := w.Write(data); err != nil {
		slog.Debug("[WEB] Failed to write response", "error", err)
	}
}

func apiZoneHandler(w http.ResponseWriter, r *http.Request, cfg *config.Config, state *statepkg.State) {
	// Extract domain from path: /api/zone/{domain}
	domain := strings.TrimPrefix(r.URL.Path, "/api/zone/")
	if domain == "" {
		http.Error(w, "Domain required", http.StatusBadRequest)
		return
	}

	// Deep copy — this handler runs concurrently with the signing loop,
	// which mutates the live ZoneState in place.
	zoneState := state.GetZoneCopy(domain)
	if zoneState == nil {
		http.Error(w, "Zone not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")

	// Build detailed zone response
	response := struct {
		Domain    string              `json:"domain"`
		Status    string              `json:"status"`
		Zone      *statepkg.ZoneState `json:"zone"`
		DSRecords string              `json:"ds_records,omitempty"`
	}{
		Domain: domain,
		Status: zoneState.Status(),
		Zone:   zoneState,
	}

	// Try to get DS records if KSK exists
	if zoneState.KSK != nil {
		keyGen := signerpkg.NewKeyGenerator(cfg)
		var records []string
		if ksk, err := keyGen.LoadPublicKey(domain, "ksk"); err == nil {
			records = append(records, signerpkg.FormatDSRecordsFromKey(domain, ksk))
		}
		if zoneState.ParallelKSK != nil {
			if ksk, err := keyGen.LoadPublicKeyByID(domain, "ksk", zoneState.ParallelKSK.ID); err == nil {
				records = append(records, ";; Permanent parallel KSK. "+parallelDSNote(zoneState)+"\n"+signerpkg.FormatDSRecordsFromKey(domain, ksk))
			}
		}
		response.DSRecords = strings.Join(records, "\n\n")
	}

	if err := json.NewEncoder(w).Encode(response); err != nil {
		slog.Debug("[WEB] Failed to encode response", "error", err)
	}
}

func apiValidateHandler(w http.ResponseWriter, r *http.Request, cfg *config.Config, state *statepkg.State, gen uint64) {
	v := validate.NewValidator(cfg, state, cfg.Validation.Resolver, cfg.Validation.Timeout.Duration)
	output := cachedValidateAll(v, gen) // bounded + cached (R-043)
	if output == nil {
		// Cold start still running past the wait budget — tell the client to retry
		// rather than block the handler or emit a null body.
		w.Header().Set("Retry-After", "5")
		http.Error(w, "validation in progress, retry shortly", http.StatusServiceUnavailable)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(output); err != nil {
		slog.Debug("[WEB] Failed to encode validation response", "error", err)
	}
}

func apiValidateZoneHandler(w http.ResponseWriter, r *http.Request, cfg *config.Config, state *statepkg.State, gen uint64) {
	domain := strings.TrimPrefix(r.URL.Path, "/api/validate/")
	if domain == "" {
		http.Error(w, "Domain required", http.StatusBadRequest)
		return
	}

	if state.GetZone(domain) == nil {
		http.Error(w, "Zone not found", http.StatusNotFound)
		return
	}

	v := validate.NewValidator(cfg, state, cfg.Validation.Resolver, cfg.Validation.Timeout.Duration)
	// R-018: route through the bounded per-zone single-flight cache instead of
	// running a fresh live validation on every request.
	result := cachedValidateZone(v, domain, gen)
	if result == nil {
		// Cold start still running past the wait budget (RDAYBLUEX-026): the
		// same contract as the aggregate endpoint — tell the client to retry
		// rather than encode a null success body. The background run seeds
		// the cache; a stale result, when one exists, is still served above.
		w.Header().Set("Retry-After", "5")
		http.Error(w, "validation in progress, retry shortly", http.StatusServiceUnavailable)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(result); err != nil {
		slog.Debug("[WEB] Failed to encode validation response", "error", err)
	}
}
