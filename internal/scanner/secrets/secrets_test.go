package secrets

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/securestack/securestack/internal/scanner"
)

func testPepper() []byte {
	return []byte("0123456789abcdef0123456789abcdef")
}

func TestAdversarialRedactionAndZeroRawLeakage(t *testing.T) {
	sc, err := NewScanner(testPepper())
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	awsFake := "AKIA" + "Z9X8W7V6U5T4S3R2"
	ghFake := "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890"
	pemFake := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234567890SECRETBODY\n-----END RSA PRIVATE KEY-----\n"

	// Multi-secret same-line + UTF-8 + long >200-char line
	multiLine := "const cfg = { prefix: 'こんにちは世界', aws: \"" + awsFake + "\", gh: \"" + ghFake + "\", pad: \"" + strings.Repeat("x", 220) + "\", tail: \"" + awsFake + "\" };\n"
	_ = os.WriteFile(filepath.Join(dir, "config.ts"), []byte(multiLine), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "key.pem"), []byte(pemFake), 0o600)

	orgA := uuid.New()
	orgB := uuid.New()
	proj := uuid.New()

	findingsA, err := sc.Scan(context.Background(), scanner.ScanTarget{
		OrganizationID: orgA,
		ProjectID:      proj,
		ScanID:         uuid.New(),
		RootDir:        dir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(findingsA) < 3 {
		t.Fatalf("expected >= 3 findings (aws, gh, pem), got %d", len(findingsA))
	}

	// Assert zero-prefix [REDACTED] and zero >=6-char raw secret substrings
	rawSecrets := []string{awsFake, ghFake, "MIIEowIBAAKCAQEA1234567890SECRETBODY"}
	for _, f := range findingsA {
		prev, _ := f.Metadata["redacted_preview"].(string)
		snip, _ := f.Metadata["redacted_snippet"].(string)
		if prev != "[REDACTED]" {
			t.Fatalf("expected strict zero-prefix [REDACTED], got %q", prev)
		}
		if strings.Contains(snip, "AKIA") || strings.Contains(snip, "ghp_") {
			t.Fatalf("prefix leak in snippet: %q", snip)
		}
		for _, raw := range rawSecrets {
			for i := 0; i+6 <= len(raw); i++ {
				sub := raw[i : i+6]
				if strings.Contains(snip, sub) || strings.Contains(f.Description, sub) || strings.Contains(f.Title, sub) {
					t.Fatalf("raw secret substring %q leaked in finding %s", sub, f.RuleID)
				}
			}
		}
	}

	// Cross-tenant HMAC fingerprint isolation
	findingsB, err := sc.Scan(context.Background(), scanner.ScanTarget{
		OrganizationID: orgB,
		ProjectID:      proj,
		ScanID:         uuid.New(),
		RootDir:        dir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if findingsA[0].Fingerprint == findingsB[0].Fingerprint {
		t.Fatalf("expected tenant-scoped HMAC fingerprints to differ across orgs")
	}
}

func TestFalsePositiveBenignCorpus(t *testing.T) {
	sc, err := NewScanner(testPepper())
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	benign := `
package main
import "os"
func load() {
	apiKey := os.Getenv("API_KEY")
	_ = apiKey
}
const placeholder = "example_changeme_api_key_placeholder"
const uuidVal = "550e8400-e29b-41d4-a716-446655440001"
const shaDigest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
const sri = "sha512-2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"
const img = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk"
const lowEntropy = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
`
	_ = os.WriteFile(filepath.Join(dir, "benign.go"), []byte(benign), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "go.sum"), []byte("github.com/foo/bar v1.0.0 h1:aBcDeFgHiJkLmNoPqRsTuVwXyZ1234567890=\n"), 0o600)

	findings, err := sc.Scan(context.Background(), scanner.ScanTarget{
		OrganizationID: uuid.New(),
		ProjectID:      uuid.New(),
		ScanID:         uuid.New(),
		RootDir:        dir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 false positives on benign corpus, got %d: %+v", len(findings), findings)
	}
}

func TestLinearTime1MiBSingleLineLatency(t *testing.T) {
	sc, err := NewScanner(testPepper())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	line := strings.Repeat("a", 900*1024)
	_ = os.WriteFile(filepath.Join(dir, "huge.txt"), []byte(line), 0o600)

	start := time.Now()
	_, err = sc.Scan(context.Background(), scanner.ScanTarget{
		OrganizationID: uuid.New(),
		ProjectID:      uuid.New(),
		ScanID:         uuid.New(),
		RootDir:        dir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("1 MiB scan took too long: %v", elapsed)
	}
}

func TestGAPD07_EnvLineBypassSameLinePEMAndDSNPasswordScope(t *testing.T) {
	sc, err := NewScanner(testPepper())
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	awsFake := "AKIA" + "Z9X8W7V6U5T4S3R2"
	pemBody := "MIIEowIBAAKCAQEA9876543210SAME_LINE_PEM"
	pemOneLine := "-----BEGIN RSA PRIVATE KEY-----" + pemBody + "-----END RSA PRIVATE KEY-----"

	// 1. os.Getenv fallback with real hardcoded AWS key must NOT be bypassed
	// 2. Same-line PEM + AWS key must redact BOTH in redacted_snippet
	// 3. DSN with username 'postgres' and host 'db.example.com' but real password MUST trigger;
	//    DSN with placeholder password 'changeme' must NOT trigger.
	src := strings.Join([]string{
		`const k = os.Getenv("AWS_KEY") || "` + awsFake + `"`,
		`const both = { key: "` + pemOneLine + `", aws: "` + awsFake + `" }`,
		`const realDSN = "postgres://postgres:R3alPr0dS3cret99@db.example.com:5432/app"`,
		`const safeDSN = "postgres://app:changeme@prod.internal:5432/app"`,
	}, "\n")
	_ = os.WriteFile(filepath.Join(dir, "app.go"), []byte(src), 0o600)

	findings, err := sc.Scan(context.Background(), scanner.ScanTarget{
		OrganizationID: uuid.New(),
		ProjectID:      uuid.New(),
		ScanID:         uuid.New(),
		RootDir:        dir,
	})
	if err != nil {
		t.Fatal(err)
	}

	var sawAWS, sawPEM, sawDSN bool
	for _, f := range findings {
		snip, _ := f.Metadata["redacted_snippet"].(string)
		if strings.Contains(snip, pemBody) || strings.Contains(snip, awsFake) || strings.Contains(snip, "R3alPr0dS3cret99") {
			t.Fatalf("raw secret leaked in finding %s snippet: %q", f.RuleID, snip)
		}
		if f.RuleID == "aws-access-key-id" {
			sawAWS = true
		}
		if f.RuleID == "pem-private-key" {
			sawPEM = true
		}
		if f.RuleID == "db-dsn-password" {
			sawDSN = true
		}
	}
	if !sawAWS || !sawPEM || !sawDSN {
		t.Fatalf("expected aws, pem, and real dsn findings; got aws=%v pem=%v dsn=%v (total=%d)", sawAWS, sawPEM, sawDSN, len(findings))
	}
	if len(findings) != 3 {
		t.Fatalf("expected exactly 3 findings (safeDSN suppressed, 1 deduplicated aws finding, 1 pem, 1 realDSN), got %d", len(findings))
	}
}

func TestFalsePositiveTemplateAndDocHardening(t *testing.T) {
	sc, err := NewScanner(testPepper())
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()

	// 1. .env.example template DSNs and dev_only / change_me DSNs -> 0 findings
	envExample := strings.Join([]string{
		`SECURESTACK_API_DATABASE_URL=postgres://securestack_api:<API_DB_PASSWORD>@postgres:5432/securestack?sslmode=require`,
		`ALT_URL=postgres://app:${DB_PASS}@db:5432/app`,
		`HELM_URL=postgres://app:{{DB_PASS}}@db:5432/app`,
		`SHELL_URL=postgres://app:$DB_PASSWORD@db:5432/app`,
		`DEV_URL=postgres://app:securestack_api_dev_only_change_me@postgres:5432/app`,
		`DEV_DASH_URL=postgres://app:dev-only-pass@postgres:5432/app`,
	}, "\n")
	_ = os.WriteFile(filepath.Join(dir, ".env.example"), []byte(envExample), 0o600)

	// 2. Stub PEM & string-concatenated PEM in docs/tests -> 0 PEM findings
	doc := strings.Join([]string{
		`example: pem="-----BEGIN RSA PRIVATE KEY-----SECRET-----END RSA PRIVATE KEY-----"`,
		`code: pemOneLine := "-----BEGIN RSA PRIVATE KEY-----" + pemBody + "-----END RSA PRIVATE KEY-----"`,
	}, "\n")
	_ = os.WriteFile(filepath.Join(dir, "AUDIT.md"), []byte(doc), 0o600)

	// 3. Realistic secret in *_test.go must STILL be detected, with downgraded severity and path_context metadata
	testFile := `package cfg
const realDSN = "postgres://postgres:R3alPr0dS3cret99@db.example.com:5432/app"
`
	_ = os.WriteFile(filepath.Join(dir, "foo_test.go"), []byte(testFile), 0o600)

	findings, err := sc.Scan(context.Background(), scanner.ScanTarget{
		OrganizationID: uuid.New(),
		ProjectID:      uuid.New(),
		ScanID:         uuid.New(),
		RootDir:        dir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding (foo_test.go realDSN), got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.FilePath != "foo_test.go" || f.RuleID != "db-dsn-password" {
		t.Fatalf("unexpected finding: %+v", f)
	}
	if f.Severity != scanner.SeverityLow {
		t.Fatalf("expected downgraded severity low for high finding in *_test.go, got %s", f.Severity)
	}
	if f.Metadata["path_context"] != "test_or_doc" {
		t.Fatalf("expected path_context=test_or_doc, got %v", f.Metadata["path_context"])
	}
}
