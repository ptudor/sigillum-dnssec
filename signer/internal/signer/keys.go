package signer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	statepkg "github.com/ptudor/sigillum-dnssec/signer/internal/state"

	"github.com/miekg/dns"
	"github.com/ptudor/sigillum-dnssec/signer/internal/config"
	"github.com/ptudor/sigillum-dnssec/signer/internal/fsutil"
	"github.com/ptudor/sigillum-dnssec/signer/internal/mldsa44"
)

// KeyGenerator handles DNSSEC key generation and storage
type KeyGenerator struct {
	cfg *config.Config
	// failpoint is a test-only fault-injection seam consulted at each key
	// transaction step (see keytx.go); nil in production.
	failpoint func(step string) error
}

// NewKeyGenerator creates a new key generator
func NewKeyGenerator(cfg *config.Config) *KeyGenerator {
	return &KeyGenerator{cfg: cfg}
}

// GenerateKSK generates a new Key Signing Key
func (kg *KeyGenerator) GenerateKSK(domain string) (*statepkg.KeyState, error) {
	return kg.generateKey(domain, true, "")
}

// GenerateZSK generates a new Zone Signing Key
func (kg *KeyGenerator) GenerateZSK(domain string) (*statepkg.KeyState, error) {
	return kg.generateKey(domain, false, "")
}

// GenerateKSKWithAlgorithm generates a new Key Signing Key with a specific algorithm
func (kg *KeyGenerator) GenerateKSKWithAlgorithm(domain, algorithm string) (*statepkg.KeyState, error) {
	return kg.generateKey(domain, true, algorithm)
}

// GenerateZSKWithAlgorithm generates a new Zone Signing Key with a specific algorithm
func (kg *KeyGenerator) GenerateZSKWithAlgorithm(domain, algorithm string) (*statepkg.KeyState, error) {
	return kg.generateKey(domain, false, algorithm)
}

func (kg *KeyGenerator) generateKey(domain string, isKSK bool, algorithmOverride string) (*statepkg.KeyState, error) {
	dnskey, privateKey, ks, err := kg.generateKeyMaterial(domain, isKSK, algorithmOverride)
	if err != nil {
		return nil, err
	}
	if err := kg.SaveKeyFiles(domain, keyRole(isKSK), dnskey, privateKey); err != nil {
		return nil, fmt.Errorf("saving key files: %w", err)
	}
	return ks, nil
}

// StageKSK mints a new KSK and writes it to its tag-named slot WITHOUT
// touching the live pair (RA6X-002). An empty algorithm selects the zone's
// configured one. The returned KeyState identifies the staged generation; the
// caller persists the transition record and then activates it with
// ActivateKeyPair.
func (kg *KeyGenerator) StageKSK(domain, algorithm string) (*statepkg.KeyState, error) {
	return kg.stageNewKey(domain, true, algorithm)
}

// StageZSK is the ZSK counterpart of StageKSK.
func (kg *KeyGenerator) StageZSK(domain, algorithm string) (*statepkg.KeyState, error) {
	return kg.stageNewKey(domain, false, algorithm)
}

func (kg *KeyGenerator) stageNewKey(domain string, isKSK bool, algorithmOverride string) (*statepkg.KeyState, error) {
	dnskey, privateKey, ks, err := kg.generateKeyMaterial(domain, isKSK, algorithmOverride)
	if err != nil {
		return nil, err
	}
	if _, err := kg.StageKeyPair(domain, keyRole(isKSK), dnskey, privateKey); err != nil {
		return nil, err
	}
	return ks, nil
}

// keyRole maps the KSK flag to the on-disk role name.
func keyRole(isKSK bool) string {
	if isKSK {
		return "ksk"
	}
	return "zsk"
}

// generateKeyMaterial mints a key pair with a non-zero key tag unused by the
// zone and returns it together with its KeyState. Nothing is written to disk.
func (kg *KeyGenerator) generateKeyMaterial(domain string, isKSK bool, algorithmOverride string) (*dns.DNSKEY, []byte, *statepkg.KeyState, error) {
	algorithm := algorithmOverride
	if algorithm == "" {
		algorithm = kg.cfg.GetZoneAlgorithm(domain)
	}

	var lifetime time.Duration
	var flags uint16
	keyType := keyRole(isKSK)
	if isKSK {
		lifetime = kg.cfg.GetZoneKSKLifetime(domain)
		flags = 257 // KSK flag
	} else {
		lifetime = kg.cfg.GetZoneZSKLifetime(domain)
		flags = 256 // ZSK flag
	}

	slog.Info("[KEY] Generating key", "domain", domain, "type", keyType, "algorithm", algorithm)

	// Regenerate on a key-tag collision or tag zero (bounded). A 16-bit key tag
	// is not unique (RFC 4034 App. B); a collision with the zone's current keys
	// or a backed-up key would corrupt rollover identity (OldKeyID == NewKeyID),
	// clobber a backup file named by tag, and make Dynadot's upsert-by-key_tag
	// replace the old DS instead of adding. Tag zero is a valid DNSSEC key tag,
	// but the DNS signing library rejects it and the signer's state uses zero as
	// the unset key identity. Mint a fresh key until the tag is usable (R-029).
	// Either case is about a 1/65536 event, so this loop almost never iterates.
	existingTags := kg.existingKeyTags(domain)
	const maxTagAttempts = 10
	var dnskey *dns.DNSKEY
	var privateKey []byte
	var keyTag uint16
	for attempt := 1; ; attempt++ {
		var err error
		dnskey, privateKey, err = generateDNSSECKey(domain, algorithm, flags)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("generating %s: %w", keyType, err)
		}
		keyTag = dnskey.KeyTag()
		if keyTagAvailable(keyTag, existingTags) {
			break
		}
		if attempt >= maxTagAttempts {
			// R-022: a colliding tag corrupts rollover identity (OldKeyID ==
			// NewKeyID), clobbers a tag-named backup, and makes registrar upsert
			// replace the old DS. Rather than install that unsafe key (the previous
			// warn+break), fail closed and leave every live/backup key and state
			// entry unchanged — no files have been written yet at this point.
			return nil, nil, nil, fmt.Errorf("could not generate a %s for %q with a unique non-zero key tag after %d attempts (last unusable tag %d); aborting without changing any key or state",
				keyType, domain, attempt, keyTag)
		}
		slog.Debug("[KEY] regenerating on unusable key tag",
			"domain", domain, "type", keyType, "tag", keyTag, "attempt", attempt)
	}

	now := time.Now().UTC()
	return dnskey, privateKey, &statepkg.KeyState{
		ID:          keyTag,
		Algorithm:   algorithm,
		Created:     now,
		Expires:     now.Add(lifetime),
		RolloverDue: now.Add(time.Duration(float64(lifetime) * 0.75)), // 75% of lifetime
	}, nil
}

// tagInUse reports whether keyTag collides with a tag already used by the zone.
// Pure so it can be unit-tested (R-029); the set is built by existingKeyTags.
func tagInUse(keyTag uint16, existingTags map[uint16]bool) bool {
	return existingTags[keyTag]
}

// keyTagAvailable reports whether a newly generated key can use keyTag. Zero
// is reserved as the signer's unset key identity and is rejected by the DNS
// library's signing path; every other tag is available when the zone does not
// already use it.
func keyTagAvailable(keyTag uint16, existingTags map[uint16]bool) bool {
	return keyTag != 0 && !tagInUse(keyTag, existingTags)
}

// existingKeyTags collects every key tag currently in use for a domain: the tags
// of its live KSK/ZSK plus the tags of every backed-up key file. Rollover backs
// up old keys as <domain>.<type>.<tag>.key (the numeric field IS the key tag,
// since KeyState.ID == keytag), so scanning those filenames also covers an
// in-progress rollover's old key. A read/parse failure just yields fewer known
// tags (collision avoidance is best-effort, never fatal).
func (kg *KeyGenerator) existingKeyTags(domain string) map[uint16]bool {
	tags := make(map[uint16]bool)
	dir := kg.cfg.KeysDir()

	// Backup files: <domain>.<ksk|zsk>.<tag>.key
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			name := e.Name()
			if !strings.HasSuffix(name, ".key") {
				continue
			}
			for _, kt := range []string{"ksk", "zsk"} {
				prefix := domain + "." + kt + "."
				if !strings.HasPrefix(name, prefix) {
					continue
				}
				mid := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".key")
				if n, err := strconv.ParseUint(mid, 10, 16); err == nil {
					tags[uint16(n)] = true
				}
			}
		}
	}

	// Current live keys (not tag-named): parse them for their tags.
	for _, kt := range []string{"ksk", "zsk"} {
		if dk, err := kg.loadPublicKeyFromPath(filepath.Join(dir, domain+"."+kt)); err == nil {
			tags[dk.KeyTag()] = true
		}
	}

	return tags
}

// generateDNSSECKey generates a DNSKEY and corresponding private key
func generateDNSSECKey(domain, algorithm string, flags uint16) (*dns.DNSKEY, []byte, error) {
	dnskey := &dns.DNSKEY{
		Hdr: dns.RR_Header{
			Name:   dns.Fqdn(domain),
			Rrtype: dns.TypeDNSKEY,
			Class:  dns.ClassINET,
			Ttl:    3600,
		},
		Flags:    flags,
		Protocol: 3, // DNSSEC
	}

	var privateKey []byte

	switch algorithm {
	case "ED25519":
		dnskey.Algorithm = dns.ED25519
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, fmt.Errorf("generating ED25519 key: %w", err)
		}
		dnskey.PublicKey = base64.StdEncoding.EncodeToString(pub)
		privateKey = priv

	case "ECDSAP256SHA256":
		dnskey.Algorithm = dns.ECDSAP256SHA256
		privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, fmt.Errorf("generating ECDSA P-256 key: %w", err)
		}
		// Public key for P-256: X || Y (32 bytes each, zero-padded)
		pubBytes := make([]byte, 64)
		privKey.PublicKey.X.FillBytes(pubBytes[:32])
		privKey.PublicKey.Y.FillBytes(pubBytes[32:])
		dnskey.PublicKey = base64.StdEncoding.EncodeToString(pubBytes)
		// Private key D also needs zero-padding
		privateKey = make([]byte, 32)
		privKey.D.FillBytes(privateKey)

	case "ECDSAP384SHA384":
		dnskey.Algorithm = dns.ECDSAP384SHA384
		privKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, nil, fmt.Errorf("generating ECDSA P-384 key: %w", err)
		}
		// Public key for P-384: X || Y (48 bytes each, zero-padded)
		pubBytes := make([]byte, 96)
		privKey.PublicKey.X.FillBytes(pubBytes[:48])
		privKey.PublicKey.Y.FillBytes(pubBytes[48:])
		dnskey.PublicKey = base64.StdEncoding.EncodeToString(pubBytes)
		// Private key D also needs zero-padding
		privateKey = make([]byte, 48)
		privKey.D.FillBytes(privateKey)

	case "RSASHA256", "RSASHA512":
		// RSA is supported so a zone imported from another signer keeps its
		// algorithm through ordinary rollovers; new zones should use ED25519.
		dnskey.Algorithm = dns.RSASHA256
		if algorithm == "RSASHA512" {
			dnskey.Algorithm = dns.RSASHA512
		}
		var err error
		privateKey, err = generateRSAKey(dnskey)
		if err != nil {
			return nil, nil, err
		}

	case mldsa44.Mnemonic:
		// Post-quantum, and never the default: see mldsa.go for what choosing
		// it means for a zone.
		dnskey.Algorithm = mldsa44.Algorithm
		seed, public, err := mldsa44.GenerateKey()
		if err != nil {
			return nil, nil, err
		}
		dnskey.PublicKey = base64.StdEncoding.EncodeToString(public)
		privateKey = seed

	default:
		return nil, nil, fmt.Errorf("unsupported algorithm: %s", algorithm)
	}

	return dnskey, privateKey, nil
}

// SaveKeyFiles installs a key pair as the zone's live pair for the role. It
// runs the same two-step transaction every generation goes through
// (RA6X-002): the pair is staged and verified at its tag-named slot, then
// activated over the live slot — whose previous occupant is preserved with a
// verified backup first (RA6X-023). The tag-named copy is also the backup the
// rollover signing phases load by ID.
func (kg *KeyGenerator) SaveKeyFiles(domain, keyType string, dnskey *dns.DNSKEY, privateKey []byte) error {
	if _, err := kg.StageKeyPair(domain, keyType, dnskey, privateKey); err != nil {
		return err
	}
	if err := kg.ActivateKeyPair(domain, keyType, dnskey.KeyTag()); err != nil {
		return err
	}
	slog.Debug("[KEY] Saved key files", "domain", domain, "type", keyType, "key_tag", dnskey.KeyTag())
	return nil
}

// durabilityWarning reports whether err is a visible-but-unsynced commit
// (RA6X-049). The file is in place and is the current generation; the
// uncertainty is logged and the operation continues rather than rolling back
// a possibly committed file.
func durabilityWarning(err error, path string) bool {
	if !fsutil.IsCommitted(err) {
		return false
	}
	slog.Warn("[FS] file replaced but directory sync failed; durability across power loss uncertain", "path", path, "error", err)
	return true
}

// Filesystem seams for fault injection in the key-transaction tests
// (RDAYBLUEX-033). Production never reassigns them.
var (
	osStat   = os.Stat
	osLink   = os.Link
	osRename = os.Rename
	osRemove = os.Remove
)

// uniqueBackupBase returns a base path derived from prefix whose .key and
// .private names this process has just claimed, so a backup pair can be
// written without clobbering an existing one. The claim is a no-clobber
// creation (O_CREATE|O_EXCL) of both halves — an existing file of either
// name, whatever its state, makes the candidate unavailable, and any other
// error aborts (RDAYBLUEX-033): a stat or create failure never reads as "free".
// The claimed halves are empty placeholders the caller replaces atomically;
// releaseReservation drops one that ends up unused.
func uniqueBackupBase(prefix string) (string, error) {
	for i := 0; i < 10000; i++ {
		candidate := fmt.Sprintf("%s.%d", prefix, i)
		claimed, err := reservePair(candidate)
		if err != nil {
			return "", err
		}
		if claimed {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("could not allocate a unique backup path for %s", prefix)
}

// reservePair claims base.key and base.private atomically, releasing the
// first when the second cannot be claimed.
func reservePair(base string) (bool, error) {
	keyFile, privFile := base+".key", base+".private"
	claimed, err := reserveFile(keyFile)
	if err != nil || !claimed {
		return claimed, err
	}
	claimed, err = reserveFile(privFile)
	if err != nil || !claimed {
		releaseReservation(keyFile)
		return claimed, err
	}
	return true, nil
}

// reserveFile creates path with no-clobber semantics. It reports false when
// the name is already taken and an error for any other failure.
func reserveFile(path string) (bool, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return false, nil
		}
		return false, fmt.Errorf("reserving %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return false, fmt.Errorf("reserving %s: %w", path, err)
	}
	return true, nil
}

// releaseReservation removes a placeholder this process claimed, and only
// while it is still the empty placeholder: a name that has since received
// content is never deleted.
func releaseReservation(path string) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() != 0 {
		return
	}
	_ = osRemove(path)
}

// formatPrivateKey formats a private key in BIND-compatible format. An
// ED25519 key is written as the 32-byte seed the BIND/ldns/RFC 8080 format
// carries (RA6X-047), so the file is readable by standard tools for recovery
// or migration; Go's 64-byte expanded form is reduced to its seed only when
// the embedded public suffix is consistent with it (RA6X-030). Files written
// earlier in the 64-byte form remain readable by this signer. An RSA key is
// written in BIND's multi-field form (see rsa.go). An ML-DSA-44 key is its
// 32-byte seed in the same PrivateKey field, as in the example of
// draft-westerbaan-dnssec-mldsa and as dnspython and the DNS library's
// successor write it.
func formatPrivateKey(dnskey *dns.DNSKEY, privateKey []byte) (string, error) {
	created := time.Now().UTC().Format("20060102150405")
	if isRSA(dnskey.Algorithm) {
		return formatRSAPrivateKey(dnskey, privateKey, created)
	}
	if dnskey.Algorithm == dns.ED25519 && len(privateKey) == ed25519.PrivateKeySize {
		seed := privateKey[:ed25519.SeedSize]
		if bytes.Equal(ed25519.NewKeyFromSeed(seed)[ed25519.SeedSize:], privateKey[ed25519.SeedSize:]) {
			privateKey = seed
		}
	}
	return fmt.Sprintf(`Private-key-format: v1.3
Algorithm: %d (%s)
PrivateKey: %s
Created: %s
`,
		dnskey.Algorithm,
		AlgorithmName(dnskey.Algorithm),
		base64.StdEncoding.EncodeToString(privateKey),
		created), nil
}

// RecoverKeyState attempts to load an existing key pair from disk and reconstruct
// a KeyState from it. This is used when a zone has no state entry but key files
// already exist on disk — recovering the existing keys preserves the DS chain of
// trust instead of generating new keys that would cause a SERVFAIL.
//
// Returns nil (no error) if key files don't exist — the caller should generate
// new keys in that case. Returns an error only if files exist but are corrupt.
func (kg *KeyGenerator) RecoverKeyState(domain string, isKSK bool) (*statepkg.KeyState, error) {
	var keyType string
	var lifetime time.Duration
	if isKSK {
		keyType = "ksk"
		lifetime = kg.cfg.GetZoneKSKLifetime(domain)
	} else {
		keyType = "zsk"
		lifetime = kg.cfg.GetZoneZSKLifetime(domain)
	}

	keysDir := kg.cfg.KeysDir()
	baseName := filepath.Join(keysDir, fmt.Sprintf("%s.%s", domain, keyType))
	keyFile := baseName + ".key"
	privFile := baseName + ".private"

	// Return "caller should generate" ONLY when both halves are absent (a genuinely new
	// domain). When exactly one half exists — the artifact of the R-009 crash window or a
	// botched restore — refuse: regenerating would mint a brand-new KSK while the parent
	// DS still matches the surviving on-disk .key, silently breaking the chain (R-028).
	keyExists, err := statExists(keyFile)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", keyFile, err)
	}
	privExists, err := statExists(privFile)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", privFile, err)
	}
	if !keyExists && !privExists {
		return nil, nil // No key files, caller should generate.
	}
	if keyExists != privExists {
		present, missing := keyFile, privFile
		if !keyExists {
			present, missing = privFile, keyFile
		}
		return nil, fmt.Errorf("incomplete %s key pair: %s exists but %s is missing; refusing to regenerate (restore the missing half, or remove the zone and re-add to mint fresh keys)", keyType, present, missing)
	}

	// Try to load and validate the key pair. A read failure here (e.g.
	// permission denied from a root-owned file) is reported as "cannot
	// read" rather than "corrupt" — callers decide whether to regenerate
	// based on the error type, and misclassifying permission issues as
	// corruption previously led to silent KSK regeneration.
	dnskey, _, err := kg.loadKeyPairFromPath(baseName)
	if err != nil {
		return nil, fmt.Errorf("cannot read existing %s key files: %w", keyType, err)
	}

	keyTag := dnskey.KeyTag()

	// Parse creation date from key file comments ("; Created: <RFC3339>")
	created := kg.parseKeyFileCreatedDate(keyFile)

	// Reconstruct KeyState with recovered metadata
	state := &statepkg.KeyState{
		ID:          keyTag,
		Algorithm:   AlgorithmName(dnskey.Algorithm),
		Created:     created,
		Expires:     created.Add(lifetime),
		RolloverDue: created.Add(time.Duration(float64(lifetime) * 0.75)),
	}

	slog.Warn("[KEY] Recovered existing key from disk (state was missing)",
		"domain", domain, "type", keyType, "key_tag", keyTag,
		"algorithm", state.Algorithm, "created", created.Format(time.RFC3339))

	return state, nil
}

// KeyStateByID reconstructs the state record of a key generation from its
// tag-named pair: the identity from the key itself, the creation time from the
// key file (its "; Created:" comment, else its modification time), and the
// lifetime from the current configuration. A rollover record names its old
// generation by tag only, so this is how a cancelled rollover restores it.
// Both halves must verify.
func (kg *KeyGenerator) KeyStateByID(domain, keyType string, keyID uint16) (*statepkg.KeyState, error) {
	dnskey, _, err := kg.LoadKeyPairByID(domain, keyType, keyID)
	if err != nil {
		return nil, err
	}
	lifetime := kg.cfg.GetZoneZSKLifetime(domain)
	if keyType == "ksk" {
		lifetime = kg.cfg.GetZoneKSKLifetime(domain)
	}
	created := kg.parseKeyFileCreatedDate(kg.taggedBase(domain, keyType, keyID) + ".key")
	return &statepkg.KeyState{
		ID:          dnskey.KeyTag(),
		Algorithm:   AlgorithmName(dnskey.Algorithm),
		Created:     created,
		Expires:     created.Add(lifetime),
		RolloverDue: created.Add(time.Duration(float64(lifetime) * 0.75)),
	}, nil
}

// parseKeyFileCreatedDate extracts the creation timestamp from a key file's
// comment header. Returns the file's mtime as fallback if parsing fails.
func (kg *KeyGenerator) parseKeyFileCreatedDate(keyFile string) time.Time {
	data, err := os.ReadFile(keyFile)
	if err != nil {
		return kg.keyFileMtime(keyFile)
	}

	for _, line := range splitLines(string(data)) {
		if strings.HasPrefix(line, "; Created: ") {
			dateStr := strings.TrimPrefix(line, "; Created: ")
			if t, err := time.Parse(time.RFC3339, dateStr); err == nil {
				return t
			}
		}
	}

	return kg.keyFileMtime(keyFile)
}

// keyFileMtime returns a file's modification time, or time.Now() as last resort.
func (kg *KeyGenerator) keyFileMtime(path string) time.Time {
	info, err := os.Stat(path)
	if err != nil {
		return time.Now().UTC()
	}
	return info.ModTime().UTC()
}

// RecoverOrGenerateKeys attempts to recover existing key files from disk before
// falling back to generating new keys. This prevents DS chain of trust breakage
// when a zone's state entry is lost but key files still exist on disk.
//
// If the key files exist but cannot be read or parsed, this function now
// returns an error rather than regenerating — silently minting a new KSK
// over an unreadable existing one breaks the DS chain at the registrar and
// causes SERVFAIL until the operator notices. Regeneration is reserved for
// the "no key files present" case only. An operator who truly wants new
// keys should `sigillum-signer remove <domain>` + re-add.
func RecoverOrGenerateKeys(keyGen *KeyGenerator, domain string) (ksk *statepkg.KeyState, zsk *statepkg.KeyState, err error) {
	ksk, zsk, _, err = RecoverOrGenerateKeysReport(keyGen, domain)
	return ksk, zsk, err
}

// KeyGeneration records which pairs one RecoverOrGenerateKeysReport call
// minted — nil for a pair recovered from disk — so a caller that must roll
// back removes exactly the generations this transaction created, never a
// pair that merely looked absent beforehand (RDAYBLUEX-033). It is filled as
// soon as a pair is generated, so it is accurate even when a later step
// fails.
type KeyGeneration struct {
	KSK *statepkg.KeyState
	ZSK *statepkg.KeyState
}

// RecoverOrGenerateKeysReport is RecoverOrGenerateKeys plus the record of
// what it generated.
func RecoverOrGenerateKeysReport(keyGen *KeyGenerator, domain string) (ksk *statepkg.KeyState, zsk *statepkg.KeyState, generated KeyGeneration, err error) {
	ksk, err = keyGen.RecoverKeyState(domain, true)
	if err != nil {
		slog.Error("[KEY] Existing KSK files present but unreadable; refusing to regenerate",
			"domain", domain, "error", err,
			"hint", "check file permissions / ownership, or remove the zone and re-add to mint fresh keys")
		return nil, nil, generated, fmt.Errorf("KSK recovery failed for %s (refusing to regenerate): %w", domain, err)
	}
	if ksk == nil {
		ksk, err = keyGen.GenerateKSK(domain)
		if err != nil {
			return nil, nil, generated, fmt.Errorf("generating KSK for %s: %w", domain, err)
		}
		generated.KSK = ksk
	}

	zsk, err = keyGen.RecoverKeyState(domain, false)
	if err != nil {
		slog.Error("[KEY] Existing ZSK files present but unreadable; refusing to regenerate",
			"domain", domain, "error", err,
			"hint", "check file permissions / ownership, or remove the zone and re-add to mint fresh keys")
		return nil, nil, generated, fmt.Errorf("ZSK recovery failed for %s (refusing to regenerate): %w", domain, err)
	}
	if zsk == nil {
		zsk, err = keyGen.GenerateZSK(domain)
		if err != nil {
			return nil, nil, generated, fmt.Errorf("generating ZSK for %s: %w", domain, err)
		}
		generated.ZSK = zsk
	}

	return ksk, zsk, generated, nil
}

// LivePairHoldsKeyTag reports whether the live pair for domain/keyType is the
// generation with the given key tag: its public half parses and carries that
// tag. A missing or unreadable public half is "no", never "yes".
func (kg *KeyGenerator) LivePairHoldsKeyTag(domain, keyType string, tag uint16) bool {
	pub, err := kg.loadPublicKeyFromPath(kg.liveBase(domain, keyType))
	return err == nil && pub != nil && pub.KeyTag() == tag
}

// LoadKeyPair loads a key pair from disk
func (kg *KeyGenerator) LoadKeyPair(domain, keyType string) (*dns.DNSKEY, []byte, error) {
	return kg.loadVerifiedPair(kg.liveBase(domain, keyType), domain, keyType)
}

// LoadPublicKey loads only the public half of a key. Callers that just need
// to display or compute DS/DNSKEY records (CLI output, web UI, registrar
// pushes, validation) should use this instead of LoadKeyPair so private key
// files aren't read — and don't need to be readable — on those paths.
func (kg *KeyGenerator) LoadPublicKey(domain, keyType string) (*dns.DNSKEY, error) {
	keysDir := kg.cfg.KeysDir()
	dnskey, err := kg.loadPublicKeyFromPath(filepath.Join(keysDir, fmt.Sprintf("%s.%s", domain, keyType)))
	if err != nil {
		return nil, err
	}
	if err := validateLoadedKey(dnskey, domain, keyType); err != nil {
		return nil, fmt.Errorf("%s key for %s: %w", keyType, domain, err)
	}
	return dnskey, nil
}

// LoadPublicKeyByID loads the public half of a backed-up key by its key tag
// (the rollover backup naming convention: <domain>.<type>.<tag>.key).
func (kg *KeyGenerator) LoadPublicKeyByID(domain, keyType string, keyID uint16) (*dns.DNSKEY, error) {
	keysDir := kg.cfg.KeysDir()
	dnskey, err := kg.loadPublicKeyFromPath(filepath.Join(keysDir, fmt.Sprintf("%s.%s.%d", domain, keyType, keyID)))
	if err != nil {
		return nil, err
	}
	if err := validateLoadedKey(dnskey, domain, keyType); err != nil {
		return nil, fmt.Errorf("%s key %d for %s: %w", keyType, keyID, domain, err)
	}
	if err := checkKeyTag(dnskey, keyID); err != nil {
		return nil, fmt.Errorf("%s key %d for %s: %w", keyType, keyID, domain, err)
	}
	return dnskey, nil
}

// checkKeyTag rejects a key loaded from a tag-named file whose actual key tag
// differs from the name: the persisted rollover record names generations by
// tag, and a file renamed or restored to the wrong slot must not stand in for
// the recorded key (RA6X-002).
func checkKeyTag(dnskey *dns.DNSKEY, want uint16) error {
	if got := dnskey.KeyTag(); got != want {
		return fmt.Errorf("file named for key tag %d holds key tag %d", want, got)
	}
	return nil
}

func (kg *KeyGenerator) loadPublicKeyFromPath(baseName string) (*dns.DNSKEY, error) {
	keyData, err := os.ReadFile(baseName + ".key")
	if err != nil {
		return nil, fmt.Errorf("reading public key: %w", err)
	}
	dnskey, err := ParseDNSKEYFromFile(string(keyData))
	if err != nil {
		return nil, fmt.Errorf("parsing public key: %w", err)
	}
	return dnskey, nil
}

// validateLoadedKey rejects a DNSKEY loaded from disk that does not match the
// domain and role it was loaded for: the owner name must be the zone apex, the
// flags must match the role (257 for a KSK, 256 for a ZSK), and the algorithm
// must be one this signer supports. Without this a wrong file — a mismatched
// owner, a ZSK in a KSK slot, or an unexpected algorithm — would be used
// silently (R-061). The signer's own generated keys always satisfy this.
func validateLoadedKey(dnskey *dns.DNSKEY, domain, keyType string) error {
	if !strings.EqualFold(dnskey.Hdr.Name, dns.Fqdn(domain)) {
		return fmt.Errorf("key owner %q does not match zone %q", dnskey.Hdr.Name, dns.Fqdn(domain))
	}
	var wantFlags uint16
	switch keyType {
	case "ksk":
		wantFlags = 257
	case "zsk":
		wantFlags = 256
	default:
		return fmt.Errorf("unknown key role %q", keyType)
	}
	if dnskey.Flags != wantFlags {
		return fmt.Errorf("key flags %d do not match role %q (want %d)", dnskey.Flags, keyType, wantFlags)
	}
	switch dnskey.Algorithm {
	case dns.ED25519, dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.RSASHA256, dns.RSASHA512, mldsa44.Algorithm:
	case dns.RSASHA1, dns.RSASHA1NSEC3SHA1:
		// The key material is ordinary RSA and would sign, but validating
		// resolvers no longer accept SHA-1 signatures as secure (RFC 8624
		// §3.1), so signing with it buys nothing and risks a bogus zone.
		return fmt.Errorf("%s key for %s uses %s (algorithm %d): SHA-1 signatures are no longer treated as secure by validating resolvers (RFC 8624 §3.1), so this signer will not sign with it; roll the zone to RSASHA256 or a current algorithm with its present signer first, or import a key of a current algorithm whose DS the parent already holds",
			keyType, domain, AlgorithmName(dnskey.Algorithm), dnskey.Algorithm)
	default:
		return fmt.Errorf("unsupported key algorithm %d in %s key for %s", dnskey.Algorithm, keyType, domain)
	}
	return nil
}

// FileExists reports whether path exists (as any file type).
func FileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// loadKeyPairByID loads a backup key pair by its key ID
func (kg *KeyGenerator) LoadKeyPairByID(domain, keyType string, keyID uint16) (*dns.DNSKEY, []byte, error) {
	keysDir := kg.cfg.KeysDir()
	baseName := filepath.Join(keysDir, fmt.Sprintf("%s.%s.%d", domain, keyType, keyID))
	dnskey, priv, err := kg.loadVerifiedPair(baseName, domain, keyType)
	if err != nil {
		return nil, nil, fmt.Errorf("%s key %d for %s: %w", keyType, keyID, domain, err)
	}
	if err := checkKeyTag(dnskey, keyID); err != nil {
		return nil, nil, fmt.Errorf("%s key %d for %s: %w", keyType, keyID, domain, err)
	}
	return dnskey, priv, nil
}

// loadKeyPairFromPath loads a key pair from the given base path
func (kg *KeyGenerator) loadKeyPairFromPath(baseName string) (*dns.DNSKEY, []byte, error) {
	// Read public key
	keyFile := baseName + ".key"
	keyData, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("reading public key: %w", err)
	}

	// Parse DNSKEY from file
	dnskey, err := ParseDNSKEYFromFile(string(keyData))
	if err != nil {
		return nil, nil, fmt.Errorf("parsing public key: %w", err)
	}

	// Read private key
	privFile := baseName + ".private"
	privData, err := os.ReadFile(privFile)
	if err != nil {
		return nil, nil, fmt.Errorf("reading private key: %w", err)
	}

	privateKey, err := ParsePrivateKeyFromFile(string(privData))
	if err != nil {
		return nil, nil, fmt.Errorf("parsing private key: %w", err)
	}

	// R-009: reject a mismatched pair (e.g. a new .key beside a stale .private left by a
	// crashed write) before it is used to sign. The ECDSA signing path derives the public
	// point from the private scalar, so a mismatch would otherwise "sign" and emit RRSIGs
	// that don't verify against the published DNSKEY — a silent SERVFAIL.
	if err := VerifyKeyPairCorrespondence(dnskey, privateKey); err != nil {
		return nil, nil, fmt.Errorf("key pair at %s: %w", baseName, err)
	}

	return dnskey, privateKey, nil
}

// statExists reports whether path exists, distinguishing a genuine absence (false, nil)
// from a stat error such as permission denied (false, err).
func statExists(path string) (bool, error) {
	_, err := osStat(path)
	if err == nil {
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, err
}

// ParseDNSKEYFromFile parses a DNSKEY record from a key file
func ParseDNSKEYFromFile(content string) (*dns.DNSKEY, error) {
	for _, line := range splitLines(content) {
		if len(line) == 0 || line[0] == ';' {
			continue
		}
		rr, err := dns.NewRR(line)
		if err != nil {
			continue
		}
		if dnskey, ok := rr.(*dns.DNSKEY); ok {
			return dnskey, nil
		}
	}
	return nil, fmt.Errorf("no DNSKEY record found in file")
}

// VerifyKeyPairCorrespondence checks that the private key material actually corresponds to
// the public key in the DNSKEY. Two failures this guards against: a crash or restore can
// pair a freshly written .key with a stale .private of a different key (R-009), and a
// standard BIND/ldns ED25519 key stores the private half as a 32-byte seed the raw signer
// would otherwise reject (R-010). It accepts every key form this signer generates or
// imports: 64-byte or 32-byte-seed ED25519, 32/48-byte ECDSA P-256/P-384, RSA as
// PKCS #1 DER (the SHA-1 variants included, so an import can report on them; they
// are refused for signing by validateLoadedKey), and the 32-byte seed of ML-DSA-44.
func VerifyKeyPairCorrespondence(dnskey *dns.DNSKEY, privateKey []byte) error {
	if isRSA(dnskey.Algorithm) || isSHA1RSA(dnskey.Algorithm) {
		return verifyRSACorrespondence(dnskey, privateKey)
	}
	if dnskey.Algorithm == mldsa44.Algorithm {
		return verifyMLDSA44Correspondence(dnskey, privateKey)
	}
	pubBytes, err := base64.StdEncoding.DecodeString(dnskey.PublicKey)
	if err != nil {
		return fmt.Errorf("decoding DNSKEY public key: %w", err)
	}

	switch dnskey.Algorithm {
	case dns.ED25519:
		var derived ed25519.PublicKey
		switch len(privateKey) {
		case ed25519.SeedSize: // 32-byte seed (BIND/ldns/RFC 8080)
			derived = ed25519.NewKeyFromSeed(privateKey).Public().(ed25519.PublicKey)
		case ed25519.PrivateKeySize: // 64-byte expanded key: seed || public key
			// Derive from the seed and require the stored public suffix to match
			// it (RA6X-030). Trusting the suffix would accept a corrupted seed
			// whose suffix still equals the DNSKEY — a key that "verifies" but
			// produces signatures no resolver can validate.
			fromSeed := ed25519.NewKeyFromSeed(privateKey[:ed25519.SeedSize])
			if !bytes.Equal(fromSeed[ed25519.SeedSize:], privateKey[ed25519.SeedSize:]) {
				return fmt.Errorf("expanded ED25519 private key is inconsistent: its public suffix does not match the key derived from its seed (key tag %d)", dnskey.KeyTag())
			}
			derived = fromSeed.Public().(ed25519.PublicKey)
		default:
			return fmt.Errorf("invalid ED25519 private key length %d (want %d or %d)", len(privateKey), ed25519.SeedSize, ed25519.PrivateKeySize)
		}
		if len(pubBytes) != ed25519.PublicKeySize || !bytes.Equal(derived, pubBytes) {
			return fmt.Errorf("ED25519 private key does not correspond to the DNSKEY public key (key tag %d)", dnskey.KeyTag())
		}
		return nil
	case dns.ECDSAP256SHA256:
		return verifyECDSACorrespondence(elliptic.P256(), 32, privateKey, pubBytes, dnskey.KeyTag())
	case dns.ECDSAP384SHA384:
		return verifyECDSACorrespondence(elliptic.P384(), 48, privateKey, pubBytes, dnskey.KeyTag())
	default:
		return fmt.Errorf("unsupported algorithm %d for key-pair verification", dnskey.Algorithm)
	}
}

// verifyECDSACorrespondence derives the public point from an ECDSA private scalar and
// compares it to the DNSKEY's X||Y public key. size is the coordinate/scalar byte length
// (32 for P-256, 48 for P-384).
func verifyECDSACorrespondence(curve elliptic.Curve, size int, privateKey, pubBytes []byte, keyTag uint16) error {
	if len(privateKey) != size {
		return fmt.Errorf("invalid ECDSA private key length %d (want %d)", len(privateKey), size)
	}
	if len(pubBytes) != 2*size {
		return fmt.Errorf("invalid ECDSA public key length %d (want %d)", len(pubBytes), 2*size)
	}
	// The private scalar must lie in [1, n-1] (RA6X-030): zero and values at or
	// above the group order are not valid keys even though ScalarBaseMult would
	// happily reduce them, and a reduced scalar signs under a different key.
	d := new(big.Int).SetBytes(privateKey)
	if d.Sign() == 0 || d.Cmp(curve.Params().N) >= 0 {
		return fmt.Errorf("ECDSA private scalar is out of range [1, n-1] (key tag %d)", keyTag)
	}
	x, y := curve.ScalarBaseMult(privateKey)
	derived := make([]byte, 2*size)
	x.FillBytes(derived[:size])
	y.FillBytes(derived[size:])
	if !bytes.Equal(derived, pubBytes) {
		return fmt.Errorf("ECDSA private key does not correspond to the DNSKEY public key (key tag %d)", keyTag)
	}
	return nil
}

// ParsePrivateKeyFromFile parses a private key from BIND format into the
// in-memory form signing uses: the raw PrivateKey field for ED25519/ECDSA, or
// PKCS #1 DER assembled from the multi-field RSA layout when the file's
// Algorithm field names an RSA algorithm.
func ParsePrivateKeyFromFile(content string) ([]byte, error) {
	fields := parsePrivateKeyFields(content)
	if alg, ok := privateKeyFileAlgorithm(fields); ok && (isRSA(alg) || isSHA1RSA(alg)) {
		return parseBindRSAPrivateKey(fields)
	}
	if v, ok := fields["privatekey"]; ok {
		return base64.StdEncoding.DecodeString(v)
	}
	return nil, fmt.Errorf("no PrivateKey field found in file")
}

// parsePrivateKeyFields splits a BIND private-key file into lowercase field
// name → trimmed value. Later duplicates win, matching BIND's own reader.
func parsePrivateKeyFields(content string) map[string]string {
	fields := make(map[string]string)
	for _, line := range splitLines(content) {
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields[strings.ToLower(strings.TrimSpace(name))] = strings.TrimSpace(value)
	}
	return fields
}

// privateKeyFileAlgorithm reads the numeric algorithm from an "Algorithm: 8
// (RSASHA256)" field.
func privateKeyFileAlgorithm(fields map[string]string) (uint8, bool) {
	v, ok := fields["algorithm"]
	if !ok {
		return 0, false
	}
	num, _, _ := strings.Cut(v, " ")
	alg, err := strconv.ParseUint(num, 10, 8)
	if err != nil {
		return 0, false
	}
	return uint8(alg), true
}

// splitLines splits content into lines
func splitLines(content string) []string {
	return strings.Split(content, "\n")
}

// AlgorithmName returns the name of a DNSSEC algorithm
func AlgorithmName(alg uint8) string {
	names := map[uint8]string{
		dns.RSAMD5:           "RSAMD5",
		dns.DH:               "DH",
		dns.DSA:              "DSA",
		dns.RSASHA1:          "RSASHA1",
		dns.DSANSEC3SHA1:     "DSA-NSEC3-SHA1",
		dns.RSASHA1NSEC3SHA1: "RSASHA1-NSEC3-SHA1",
		dns.RSASHA256:        "RSASHA256",
		dns.RSASHA512:        "RSASHA512",
		dns.ECCGOST:          "ECC-GOST",
		dns.ECDSAP256SHA256:  "ECDSAP256SHA256",
		dns.ECDSAP384SHA384:  "ECDSAP384SHA384",
		dns.ED25519:          "ED25519",
		dns.ED448:            "ED448",
		17:                   "SM2SM3",
		mldsa44.Algorithm:    mldsa44.Mnemonic,
		19:                   "MTLMLDSA44",
		23:                   "ECC-GOST12",
	}
	if name, ok := names[alg]; ok {
		return name
	}
	return fmt.Sprintf("Unknown(%d)", alg)
}

// SupportedAlgorithmNames lists, in preference order, the algorithms this
// signer can generate and sign with (R-062: the set must stay in lockstep
// with generateDNSSECKey, signRRSIG and validateLoadedKey). RSA is here for
// zones taken over from other signers and for registrars that accept nothing
// else; ED25519 is the recommendation for anything new. MLDSA44 is the
// post-quantum algorithm, for operators who choose it knowingly (mldsa.go).
var SupportedAlgorithmNames = []string{"ED25519", "ECDSAP256SHA256", "ECDSAP384SHA384", "RSASHA256", "RSASHA512", mldsa44.Mnemonic}

// AlgorithmFromName returns the algorithm number for one of
// SupportedAlgorithmNames. Names are case-sensitive, as in the config file.
func AlgorithmFromName(name string) (uint8, error) {
	names := map[string]uint8{
		"ED25519":         dns.ED25519,
		"ECDSAP256SHA256": dns.ECDSAP256SHA256,
		"ECDSAP384SHA384": dns.ECDSAP384SHA384,
		"RSASHA256":       dns.RSASHA256,
		"RSASHA512":       dns.RSASHA512,
		mldsa44.Mnemonic:  mldsa44.Algorithm,
	}
	alg, ok := names[name]
	if !ok {
		return 0, fmt.Errorf("unsupported algorithm: %q (supported: %s)", name, strings.Join(SupportedAlgorithmNames, ", "))
	}
	return alg, nil
}

// EnsureDir creates a directory if it doesn't exist. A directory created by a
// root-run CLI is assigned daemon ownership like any other write (RA6X-044).
func EnsureDir(path string) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	if err := os.MkdirAll(path, 0755); err != nil {
		return fmt.Errorf("creating directory %s: %w", path, err)
	}
	if err := fsutil.ChownToTarget(path); err != nil {
		return fmt.Errorf("assigning ownership of created directory %s: %w", path, err)
	}
	return nil
}

// EnsureDirSecure creates a directory with 0700 permissions if it doesn't exist,
// and tightens permissions if it already exists with wider access. A directory
// created by a root-run CLI is assigned daemon ownership (RA6X-044) — a
// root-owned 0700 keys directory is unusable by an unprivileged daemon.
func EnsureDirSecure(path string) error {
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		if err := os.MkdirAll(path, 0700); err != nil {
			return fmt.Errorf("creating directory %s: %w", path, err)
		}
		if err := fsutil.ChownToTarget(path); err != nil {
			return fmt.Errorf("assigning ownership of created directory %s: %w", path, err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s exists but is not a directory", path)
	}
	// Tighten permissions if too open
	perm := info.Mode().Perm()
	if perm&0077 != 0 {
		slog.Warn("[SECURITY] Tightening directory permissions", "path", path, "old", fmt.Sprintf("%04o", perm), "new", "0700")
		if err := os.Chmod(path, 0700); err != nil {
			return fmt.Errorf("chmod %s: %w", path, err)
		}
	}
	return nil
}
