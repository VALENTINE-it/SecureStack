package config

import (
	"bytes"
	"encoding/base64"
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
