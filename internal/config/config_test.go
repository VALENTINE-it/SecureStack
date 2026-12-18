package config

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setStrongProdEnv(t *testing.T) {
	t.Helper()
	t.Setenv("SECURESTACK_DEV_MODE", "false")
	t.Setenv("SECURESTACK_USE_MEMSTORE", "false")
	t.Setenv("SECURESTACK_DEV_SEED", "false")
	t.Setenv("SECURESTACK_DATABASE_URL", "postgres://securestack_api:StrongUniqueDbPass!9876@postgres:5432/securestack?sslmode=require")
	t.Setenv("SECURESTACK_JWT_ACTIVE_KID", "k1")
	t.Setenv("SECURESTACK_JWT_KEYS", `{"k1":"base64:`+base64.StdEncoding.EncodeToString([]byte("prod-jwt-key-32-bytes-minimum-ok"))+`"}`)
	t.Setenv("SECURESTACK_CREDENTIAL_KEY", "base64:"+base64.StdEncoding.EncodeToString([]byte("prod-aes-key-32-bytes-minimum-ok")))
	t.Setenv("SECURESTACK_SECRET_PEPPER", "base64:"+base64.StdEncoding.EncodeToString([]byte("prod-hmac-pepper-32-bytes-min-ok")))
}

func TestLoadProductionFailsWhenDatabaseURLMissingOrInvalid(t *testing.T) {
	setStrongProdEnv(t)
	t.Setenv("SECURESTACK_DATABASE_URL", "")
	if _, err := Load(false); err == nil {
		t.Fatalf("expected error when SECURESTACK_DATABASE_URL is missing in production")
	}

	setStrongProdEnv(t)
	t.Setenv("SECURESTACK_DATABASE_URL", "postgres://securestack_api:securestack_api_dev_only_change_me@postgres:5432/securestack?sslmode=disable")
	if _, err := Load(false); err == nil {
		t.Fatalf("expected error when SECURESTACK_DATABASE_URL uses known dev password")
	}

	setStrongProdEnv(t)
	t.Setenv("SECURESTACK_DATABASE_URL", "postgres://securestack_api@postgres:5432/securestack")
	if _, err := Load(false); err == nil {
		t.Fatalf("expected error when SECURESTACK_DATABASE_URL omits password in production")
	}
}

func TestLoadProductionFailsWhenSecretsMissing(t *testing.T) {
	for _, envName := range []string{
		"SECURESTACK_JWT_KEYS",
		"SECURESTACK_CREDENTIAL_KEY",
		"SECURESTACK_SECRET_PEPPER",
	} {
		t.Run("missing_"+envName, func(t *testing.T) {
			setStrongProdEnv(t)
			t.Setenv(envName, "")
			if _, err := Load(false); err == nil {
				t.Fatalf("expected Load(false) to fail when %s is missing", envName)
			}
		})
	}
}

func TestLoadProductionRejectsKnownDevelopmentSecrets(t *testing.T) {
	t.Run("rejects known dev jwt secret", func(t *testing.T) {
		setStrongProdEnv(t)
		t.Setenv("SECURESTACK_JWT_KEYS", `{"k1":"dev-only-jwt-signing-secret-32b!"}`)
		if _, err := Load(false); err == nil {
			t.Fatalf("expected Load(false) to reject legacy dev JWT key")
		}
	})

	t.Run("rejects known dev credential key", func(t *testing.T) {
		setStrongProdEnv(t)
		t.Setenv("SECURESTACK_CREDENTIAL_KEY", "dev-only-aes256-gcm-key-32bytes!")
		if _, err := Load(false); err == nil {
			t.Fatalf("expected Load(false) to reject legacy dev AES credential key")
		}
	})

	t.Run("rejects known dev pepper", func(t *testing.T) {
		setStrongProdEnv(t)
		t.Setenv("SECURESTACK_SECRET_PEPPER", "dev-only-hmac-secret-pepper-32b!")
		if _, err := Load(false); err == nil {
			t.Fatalf("expected Load(false) to reject legacy dev HMAC pepper")
		}
	})
}

func TestLoadProductionRejectsMemStoreAndDevSeed(t *testing.T) {
	setStrongProdEnv(t)
	t.Setenv("SECURESTACK_USE_MEMSTORE", "true")
	if _, err := Load(false); err == nil {
		t.Fatalf("expected Load(false) to reject SECURESTACK_USE_MEMSTORE=true")
	}

	setStrongProdEnv(t)
	t.Setenv("SECURESTACK_DEV_SEED", "true")
	if _, err := Load(false); err == nil {
		t.Fatalf("expected Load(false) to reject SECURESTACK_DEV_SEED=true")
	}
}

func TestLoadProductionAcceptsStrongConfig(t *testing.T) {
	setStrongProdEnv(t)
	cfg, err := Load(false)
	if err != nil {
		t.Fatalf("expected valid production config, got error: %v", err)
	}
	if cfg.DevMode || cfg.UseMemStore || cfg.DevSeed {
		t.Fatalf("unexpected dev flags enabled in production config: %+v", cfg)
	}
}

func TestLoadExplicitDevModeGeneratesEphemeralRandomSecrets(t *testing.T) {
	t.Setenv("SECURESTACK_DEV_MODE", "true")
	t.Setenv("SECURESTACK_USE_MEMSTORE", "true")
	t.Setenv("SECURESTACK_DATABASE_URL", "")
	t.Setenv("SECURESTACK_JWT_KEYS", "")
	t.Setenv("SECURESTACK_CREDENTIAL_KEY", "")
	t.Setenv("SECURESTACK_SECRET_PEPPER", "")

	if !IsDevModeEnv() {
		t.Fatalf("expected IsDevModeEnv() == true")
	}

	cfg1, err := Load(true)
	if err != nil {
		t.Fatalf("expected explicit dev mode to succeed: %v", err)
	}
	cfg2, err := Load(true)
	if err != nil {
		t.Fatalf("expected second explicit dev load to succeed: %v", err)
	}

	if bytes.Equal(cfg1.CredentialKey, cfg2.CredentialKey) {
		t.Fatalf("expected ephemeral dev credential keys to be random, got identical values")
	}
	if bytes.Equal(cfg1.SecretPepper, cfg2.SecretPepper) {
		t.Fatalf("expected ephemeral dev secret peppers to be random, got identical values")
	}
	if bytes.Equal(cfg1.JWTKeys["k1"], cfg2.JWTKeys["k1"]) {
		t.Fatalf("expected ephemeral dev JWT keys to be random, got identical values")
	}
	if strings.Contains(string(cfg1.CredentialKey), "dev-only") {
		t.Fatalf("dev key must be ephemeral random, not hardcoded string")
	}

	// MemStore flag alone does NOT enable IsDevModeEnv()
	t.Setenv("SECURESTACK_DEV_MODE", "")
	t.Setenv("SECURESTACK_USE_MEMSTORE", "true")
	if IsDevModeEnv() {
		t.Fatalf("SECURESTACK_USE_MEMSTORE alone must never enable IsDevModeEnv()")
	}
}

func generateTestRSAPEM(t *testing.T, bits int, pkcs8 bool) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("generate rsa key (%d bits): %v", bits, err)
	}
	if pkcs8 {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatalf("marshal pkcs8: %v", err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	}
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
}

func TestLoadGitHubAppConfigValidation(t *testing.T) {
	t.Run("disabled by default passes without github env vars", func(t *testing.T) {
		setStrongProdEnv(t)
		t.Setenv("SECURESTACK_GITHUB_APP_ENABLED", "false")
		cfg, err := Load(false)
		if err != nil {
			t.Fatalf("Load failed: %v", err)
		}
		if cfg.GitHubApp.Enabled {
			t.Fatalf("expected GitHubApp.Enabled=false")
		}
	})

	pem2048 := generateTestRSAPEM(t, 2048, false)
	pem1024 := generateTestRSAPEM(t, 1024, false)

	setValidGH := func(t *testing.T) {
		t.Helper()
		setStrongProdEnv(t)
		t.Setenv("SECURESTACK_GITHUB_APP_ENABLED", "true")
		t.Setenv("SECURESTACK_GITHUB_APP_ID", "123456")
		t.Setenv("SECURESTACK_GITHUB_APP_SLUG", "securestack-scanner")
		t.Setenv("SECURESTACK_GITHUB_APP_CLIENT_ID", "Iv1.abcdef1234567890")
		t.Setenv("SECURESTACK_GITHUB_APP_CLIENT_SECRET", "prod-oauth-client-secret-32-bytes!!")
		t.Setenv("SECURESTACK_GITHUB_APP_PRIVATE_KEY_PEM", "base64:"+base64.StdEncoding.EncodeToString(pem2048))
		t.Setenv("SECURESTACK_GITHUB_APP_PRIVATE_KEY_FILE", "")
	}

	t.Run("valid base64 PEM succeeds", func(t *testing.T) {
		setValidGH(t)
		cfg, err := Load(false)
		if err != nil {
			t.Fatalf("expected valid GitHub App config to load: %v", err)
		}
		if !cfg.GitHubApp.Enabled || cfg.GitHubApp.AppID != 123456 || cfg.GitHubApp.AppSlug != "securestack-scanner" {
			t.Fatalf("unexpected GitHubApp config: %+v", cfg.GitHubApp)
		}
	})

	t.Run("valid PEM loaded from file succeeds", func(t *testing.T) {
		setValidGH(t)
		p := filepath.Join(t.TempDir(), "gh-app.pem")
		if err := os.WriteFile(p, generateTestRSAPEM(t, 2048, true), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("SECURESTACK_GITHUB_APP_PRIVATE_KEY_PEM", "")
		t.Setenv("SECURESTACK_GITHUB_APP_PRIVATE_KEY_FILE", p)
		cfg, err := Load(false)
		if err != nil {
			t.Fatalf("expected file-based PEM config to succeed: %v", err)
		}
		if len(cfg.GitHubApp.PrivateKeyPEM) == 0 {
			t.Fatalf("expected non-empty PrivateKeyPEM")
		}
	})

	t.Run("rejects weak 1024-bit RSA key", func(t *testing.T) {
		setValidGH(t)
		t.Setenv("SECURESTACK_GITHUB_APP_PRIVATE_KEY_PEM", string(pem1024))
		if _, err := Load(false); err == nil {
			t.Fatalf("expected 1024-bit RSA key to be rejected")
		}
	})

	t.Run("rejects corrupt PEM", func(t *testing.T) {
		setValidGH(t)
		t.Setenv("SECURESTACK_GITHUB_APP_PRIVATE_KEY_PEM", "not-a-valid-pem")
		if _, err := Load(false); err == nil {
			t.Fatalf("expected corrupt PEM to be rejected")
		}
	})

	t.Run("rejects insecure placeholder client secret in production", func(t *testing.T) {
		setValidGH(t)
		t.Setenv("SECURESTACK_GITHUB_APP_CLIENT_SECRET", "dev-only-placeholder-client-secret")
		if _, err := Load(false); err == nil {
			t.Fatalf("expected insecure client secret to be rejected in production")
		}
	})

	t.Run("rejects invalid app id, slug, and missing client id", func(t *testing.T) {
		for _, tc := range []struct{ key, val string }{
			{"SECURESTACK_GITHUB_APP_ID", "0"},
			{"SECURESTACK_GITHUB_APP_SLUG", "../bad"},
			{"SECURESTACK_GITHUB_APP_CLIENT_ID", ""},
			{"SECURESTACK_GITHUB_APP_CLIENT_SECRET", "short"},
		} {
			setValidGH(t)
			t.Setenv(tc.key, tc.val)
			if _, err := Load(false); err == nil {
				t.Fatalf("expected Load to fail for %s=%q", tc.key, tc.val)
			}
		}
	})
}
