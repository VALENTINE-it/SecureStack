package config

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Precomputed SHA-256 digests of previously exposed legacy dev defaults/passwords that must
// never be accepted in production configurations.
var knownInsecureSecretHashes = map[string]struct{}{
	"307e38636ad16ac0af6606fed6269df842b655cc14fed40992c3c202e40bd82f": {},
	"87ccce8b6a252af31c4d6f9b6938314b6629b9e7b6dc0b83c3fa5f12a2f04b28": {},
	"81d9871c01c811364b6c0cfc020b6b45d9ed0b32a7117944873cc5a8d108808b": {},
	"9896f1d7491e7023011ba600528587a5ba9bf3768e6bbbec9660ff1692cf7b67": {},
	"dd10ff18cab2f505d5299b22f0c01dfecdffdb1b1eeec0d93b503081aa6e223b": {},
	"00c123a2cb68a03b476cc9c04cd33de56b36f1f3fe204656e0f8e2fadf5f0f9d": {},
	"53545bf7952931aa8655200124742dd14afdc6b13aee658670441039b42379b5": {},
}

var insecureSecretMarkers = []string{
	"dev-only",
	"dev_only",
	"change_me",
	"changeme",
	"placeholder",
}

// GitHubAppConfig holds validated GitHub App configuration (Stage A).
type GitHubAppConfig struct {
	Enabled       bool
	AppID         int64
	AppSlug       string
	ClientID      string
	ClientSecret  []byte
	PrivateKeyPEM []byte
}

var githubAppSlugRegex = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$`)

const maxGitHubPrivateKeyBytes = 64 * 1024

// Config holds validated runtime configuration for api, worker, and admin binaries.
type Config struct {
	DevMode            bool
	DevSeed            bool
	HTTPAddr           string
	DatabaseURL        string
	AdvisorySyncDBURL  string
	UseMemStore        bool
	FrontendOrigin     string
	CookieSecure       bool
	JWTActiveKID       string
	JWTKeys            map[string][]byte
	CredentialKey      []byte
	CredentialKeyVer   int
	SecretPepper       []byte
	BlobDir            string
	OSVMode            string // "online" or "offline"
	OSVBundlePath      string
	OSVFeedURL         string
	OSVSyncInterval    time.Duration
	OSVStaleAfterHours int
	ScanRetentionDays  int
	AuditRetentionDays int
	WorkerID           string
	MaxOrgRunningScans int
	DASTEnabled        bool
	GitHubApp          GitHubAppConfig
}

// IsDevModeEnv returns true only when SECURESTACK_DEV_MODE is explicitly enabled.
func IsDevModeEnv() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("SECURESTACK_DEV_MODE")), "true")
}

// Load reads environment variables, enforces fail-closed production invariants,
// and rejects hardcoded/placeholder secrets outside explicit development mode.
func Load(allowDevDefaults bool) (Config, error) {
	cfg := Config{
		DevMode:            allowDevDefaults,
		DevSeed:            strings.EqualFold(strings.TrimSpace(os.Getenv("SECURESTACK_DEV_SEED")), "true"),
		HTTPAddr:           envOr("SECURESTACK_HTTP_ADDR", ":8080"),
		DatabaseURL:        strings.TrimSpace(os.Getenv("SECURESTACK_DATABASE_URL")),
		AdvisorySyncDBURL:  strings.TrimSpace(os.Getenv("SECURESTACK_ADVISORY_SYNC_DATABASE_URL")),
		UseMemStore:        strings.EqualFold(strings.TrimSpace(os.Getenv("SECURESTACK_USE_MEMSTORE")), "true"),
		FrontendOrigin:     envOr("SECURESTACK_FRONTEND_ORIGIN", "http://localhost:5173"),
		CookieSecure:       strings.EqualFold(strings.TrimSpace(os.Getenv("SECURESTACK_COOKIE_SECURE")), "true"),
		JWTActiveKID:       envOr("SECURESTACK_JWT_ACTIVE_KID", "k1"),
		CredentialKeyVer:   envIntOr("SECURESTACK_CREDENTIAL_KEY_VERSION", 1),
		BlobDir:            envOr("SECURESTACK_BLOB_DIR", "/tmp/securestack-blobs"),
		OSVMode:            envOr("SECURESTACK_OSV_MODE", "online"),
		OSVBundlePath:      strings.TrimSpace(os.Getenv("SECURESTACK_OSV_BUNDLE_PATH")),
		OSVFeedURL:         strings.TrimSpace(os.Getenv("SECURESTACK_OSV_FEED_URL")),
		OSVSyncInterval:    envDurationOr("SECURESTACK_OSV_SYNC_INTERVAL", 6*time.Hour),
		OSVStaleAfterHours: envIntOr("SECURESTACK_OSV_STALE_HOURS", 48),
		ScanRetentionDays:  envIntOr("SECURESTACK_SCAN_RETENTION_DAYS", 180),
		AuditRetentionDays: envIntOr("SECURESTACK_AUDIT_RETENTION_DAYS", 365),
		WorkerID:           envOr("SECURESTACK_WORKER_ID", "worker-1"),
		MaxOrgRunningScans: envIntOr("SECURESTACK_MAX_ORG_RUNNING", 3),
		DASTEnabled:        envBoolOr("SECURESTACK_DAST_ENABLED", allowDevDefaults),
	}

	if !allowDevDefaults {
		if cfg.UseMemStore {
			return cfg, errors.New("SECURESTACK_USE_MEMSTORE is forbidden when SECURESTACK_DEV_MODE is false")
		}
		if cfg.DevSeed {
			return cfg, errors.New("SECURESTACK_DEV_SEED is forbidden when SECURESTACK_DEV_MODE is false")
		}
	}

	if cfg.UseMemStore {
		// In-memory mode does not require PostgreSQL URLs (only permitted in explicit dev mode).
	} else {
		if err := validateDatabaseURL("SECURESTACK_DATABASE_URL", cfg.DatabaseURL, allowDevDefaults); err != nil {
			return cfg, err
		}
		if cfg.AdvisorySyncDBURL == "" {
			cfg.AdvisorySyncDBURL = cfg.DatabaseURL
		} else if err := validateDatabaseURL("SECURESTACK_ADVISORY_SYNC_DATABASE_URL", cfg.AdvisorySyncDBURL, allowDevDefaults); err != nil {
			return cfg, err
		}
	}

	jwtKeysRaw := strings.TrimSpace(os.Getenv("SECURESTACK_JWT_KEYS"))
	if jwtKeysRaw == "" {
		if !allowDevDefaults {
			return cfg, errors.New("SECURESTACK_JWT_KEYS is required")
		}
		ephemeral, err := randomSecretBytes(32)
		if err != nil {
			return cfg, fmt.Errorf("generate ephemeral dev jwt key: %w", err)
		}
		cfg.JWTKeys = map[string][]byte{
			cfg.JWTActiveKID: ephemeral,
		}
	} else {
		parsed := map[string]string{}
		if err := json.Unmarshal([]byte(jwtKeysRaw), &parsed); err != nil {
			return cfg, fmt.Errorf("invalid SECURESTACK_JWT_KEYS JSON: %w", err)
		}
		if len(parsed) == 0 {
			return cfg, errors.New("SECURESTACK_JWT_KEYS must contain at least one key")
		}
		cfg.JWTKeys = make(map[string][]byte, len(parsed))
		for kid, rawVal := range parsed {
			keyBytes := decodeSecret(rawVal)
			if len(keyBytes) < 32 {
				return cfg, fmt.Errorf("jwt key %q must be >= 32 bytes", kid)
			}
			if !allowDevDefaults && isInsecureSecret(keyBytes) {
				return cfg, fmt.Errorf("jwt key %q uses an insecure development or placeholder secret", kid)
			}
			cfg.JWTKeys[kid] = keyBytes
		}
	}
	if _, ok := cfg.JWTKeys[cfg.JWTActiveKID]; !ok {
		return cfg, fmt.Errorf("SECURESTACK_JWT_ACTIVE_KID %q missing from SECURESTACK_JWT_KEYS", cfg.JWTActiveKID)
	}

	credRaw := strings.TrimSpace(os.Getenv("SECURESTACK_CREDENTIAL_KEY"))
	if credRaw == "" {
		if !allowDevDefaults {
			return cfg, errors.New("SECURESTACK_CREDENTIAL_KEY is required")
		}
		ephemeral, err := randomSecretBytes(32)
		if err != nil {
			return cfg, fmt.Errorf("generate ephemeral dev credential key: %w", err)
		}
		cfg.CredentialKey = ephemeral
	} else {
		cfg.CredentialKey = decodeSecret(credRaw)
	}
	if len(cfg.CredentialKey) != 32 {
		return cfg, fmt.Errorf("SECURESTACK_CREDENTIAL_KEY must be 32 bytes, got %d", len(cfg.CredentialKey))
	}
	if !allowDevDefaults && isInsecureSecret(cfg.CredentialKey) {
		return cfg, errors.New("SECURESTACK_CREDENTIAL_KEY uses an insecure development or placeholder secret")
	}

	pepperRaw := strings.TrimSpace(os.Getenv("SECURESTACK_SECRET_PEPPER"))
	if pepperRaw == "" {
		if !allowDevDefaults {
			return cfg, errors.New("SECURESTACK_SECRET_PEPPER is required")
		}
		ephemeral, err := randomSecretBytes(32)
		if err != nil {
			return cfg, fmt.Errorf("generate ephemeral dev secret pepper: %w", err)
		}
		cfg.SecretPepper = ephemeral
	} else {
		cfg.SecretPepper = decodeSecret(pepperRaw)
	}
	if len(cfg.SecretPepper) < 32 {
		return cfg, errors.New("SECURESTACK_SECRET_PEPPER must be >= 32 bytes")
	}
	if !allowDevDefaults && isInsecureSecret(cfg.SecretPepper) {
		return cfg, errors.New("SECURESTACK_SECRET_PEPPER uses an insecure development or placeholder secret")
	}

	if cfg.OSVMode != "online" && cfg.OSVMode != "offline" {
		return cfg, errors.New("SECURESTACK_OSV_MODE must be online or offline")
	}

	ghCfg, err := loadGitHubAppConfig(allowDevDefaults)
	if err != nil {
		return cfg, err
	}
	cfg.GitHubApp = ghCfg

	return cfg, nil
}

func loadGitHubAppConfig(allowDevDefaults bool) (GitHubAppConfig, error) {
	enabled := strings.EqualFold(strings.TrimSpace(os.Getenv("SECURESTACK_GITHUB_APP_ENABLED")), "true")
	if !enabled {
		return GitHubAppConfig{Enabled: false}, nil
	}

	appIDRaw := strings.TrimSpace(os.Getenv("SECURESTACK_GITHUB_APP_ID"))
	appID, err := strconv.ParseInt(appIDRaw, 10, 64)
	if err != nil || appID <= 0 {
		return GitHubAppConfig{}, errors.New("SECURESTACK_GITHUB_APP_ID must be a positive integer")
	}

	appSlug := strings.ToLower(strings.TrimSpace(os.Getenv("SECURESTACK_GITHUB_APP_SLUG")))
	if !githubAppSlugRegex.MatchString(appSlug) {
		return GitHubAppConfig{}, errors.New("SECURESTACK_GITHUB_APP_SLUG must be a valid GitHub App slug")
	}

	clientID := strings.TrimSpace(os.Getenv("SECURESTACK_GITHUB_APP_CLIENT_ID"))
	if clientID == "" {
		return GitHubAppConfig{}, errors.New("SECURESTACK_GITHUB_APP_CLIENT_ID is required")
	}

	clientSecretRaw := strings.TrimSpace(os.Getenv("SECURESTACK_GITHUB_APP_CLIENT_SECRET"))
	if clientSecretRaw == "" {
		return GitHubAppConfig{}, errors.New("SECURESTACK_GITHUB_APP_CLIENT_SECRET is required")
	}
	clientSecret := decodeSecret(clientSecretRaw)
	if len(clientSecret) < 16 {
		return GitHubAppConfig{}, errors.New("SECURESTACK_GITHUB_APP_CLIENT_SECRET must be at least 16 bytes")
	}
	if !allowDevDefaults && isInsecureSecret(clientSecret) {
		return GitHubAppConfig{}, errors.New("SECURESTACK_GITHUB_APP_CLIENT_SECRET uses an insecure development or placeholder secret")
	}

	pemBytes, err := loadGitHubPrivateKeyPEM()
	if err != nil {
		return GitHubAppConfig{}, err
	}
	if err := validateRSAPrivateKeyPEM(pemBytes); err != nil {
		clear(pemBytes)
		return GitHubAppConfig{}, err
	}

	return GitHubAppConfig{
		Enabled:       true,
		AppID:         appID,
		AppSlug:       appSlug,
		ClientID:      clientID,
		ClientSecret:  clientSecret,
		PrivateKeyPEM: pemBytes,
	}, nil
}

func loadGitHubPrivateKeyPEM() ([]byte, error) {
	inlineRaw := strings.TrimSpace(os.Getenv("SECURESTACK_GITHUB_APP_PRIVATE_KEY_PEM"))
	filePath := strings.TrimSpace(os.Getenv("SECURESTACK_GITHUB_APP_PRIVATE_KEY_FILE"))
	if inlineRaw != "" && filePath != "" {
		return nil, errors.New("specify only one of SECURESTACK_GITHUB_APP_PRIVATE_KEY_PEM or SECURESTACK_GITHUB_APP_PRIVATE_KEY_FILE")
	}
	if inlineRaw != "" {
		decoded := decodeSecret(inlineRaw)
		// Normalize literal \n escapes commonly used in env files
		if bytes.Contains(decoded, []byte(`\n`)) {
			decoded = bytes.ReplaceAll(decoded, []byte(`\n`), []byte("\n"))
		}
		if len(decoded) > maxGitHubPrivateKeyBytes {
			return nil, errors.New("SECURESTACK_GITHUB_APP_PRIVATE_KEY_PEM exceeds 64 KiB limit")
		}
		return decoded, nil
	}
	if filePath != "" {
		f, err := os.Open(filePath)
		if err != nil {
			return nil, fmt.Errorf("open SECURESTACK_GITHUB_APP_PRIVATE_KEY_FILE: %w", err)
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, maxGitHubPrivateKeyBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read SECURESTACK_GITHUB_APP_PRIVATE_KEY_FILE: %w", err)
		}
		if len(data) > maxGitHubPrivateKeyBytes {
			clear(data)
			return nil, errors.New("SECURESTACK_GITHUB_APP_PRIVATE_KEY_FILE exceeds 64 KiB limit")
		}
		return data, nil
	}
	return nil, errors.New("SECURESTACK_GITHUB_APP_PRIVATE_KEY_PEM or SECURESTACK_GITHUB_APP_PRIVATE_KEY_FILE is required")
}

func validateRSAPrivateKeyPEM(pemBytes []byte) error {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return errors.New("GitHub App private key must be valid PEM")
	}
	var rsaKey *rsa.PrivateKey
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		rsaKey = k
	} else if pkcs8, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		k, ok := pkcs8.(*rsa.PrivateKey)
		if !ok {
			return errors.New("GitHub App private key must be an RSA key")
		}
		rsaKey = k
	} else {
		return errors.New("unable to parse GitHub App RSA private key (PKCS#1 or PKCS#8)")
	}
	if rsaKey.N.BitLen() < 2048 {
		return fmt.Errorf("GitHub App RSA key too weak (%d bits; minimum 2048)", rsaKey.N.BitLen())
	}
	return nil
}

func validateDatabaseURL(envName, raw string, allowDevDefaults bool) error {
	if raw == "" {
		return fmt.Errorf("%s is required", envName)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%s is invalid: %w", envName, err)
	}
	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return fmt.Errorf("%s must use postgres:// or postgresql:// scheme", envName)
	}
	if u.Hostname() == "" || strings.Trim(u.Path, "/") == "" {
		return fmt.Errorf("%s must include database host and name", envName)
	}
	if !allowDevDefaults {
		if u.User == nil || u.User.Username() == "" {
			return fmt.Errorf("%s must specify a database user", envName)
		}
		pw, hasPw := u.User.Password()
		if !hasPw || strings.TrimSpace(pw) == "" {
			return fmt.Errorf("%s must specify a non-empty database password", envName)
		}
		if isInsecureSecret([]byte(pw)) {
			return fmt.Errorf("%s database password uses an insecure development or placeholder secret", envName)
		}
	}
	return nil
}

func isInsecureSecret(b []byte) bool {
	if len(b) == 0 {
		return true
	}
	sum := sha256.Sum256(b)
	if _, found := knownInsecureSecretHashes[hex.EncodeToString(sum[:])]; found {
		return true
	}
	lower := strings.ToLower(string(b))
	for _, marker := range insecureSecretMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func randomSecretBytes(n int) ([]byte, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func decodeSecret(raw string) []byte {
	if strings.HasPrefix(raw, "base64:") {
		b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(raw, "base64:"))
		if err == nil {
			return b
		}
	}
	return []byte(raw)
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envIntOr(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}

func envDurationOr(key string, fallback time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < time.Minute {
		return fallback
	}
	return d
}

func envBoolOr(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	switch strings.ToLower(v) {
	case "true", "1", "yes":
		return true
	case "false", "0", "no":
		return false
	default:
		return fallback
	}
}
