package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/securestack/securestack/internal/auth"
	"github.com/securestack/securestack/internal/config"
	"github.com/securestack/securestack/internal/store"
)

func testCipher(t *testing.T) *auth.CredentialCipher {
	t.Helper()
	c, err := auth.NewCredentialCipher([]byte("0123456789abcdef0123456789abcdef"), 1)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestInitStoreProductionNeverFallsBackToMemStoreOrSeedsAccount(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	cipher := testCipher(t)

	// Production with UseMemStore=true must fail closed
	_, _, err := initStore(context.Background(), config.Config{
		DevMode:     false,
		UseMemStore: true,
		DevSeed:     true,
	}, cipher, logger)
	if err == nil {
		t.Fatalf("expected production initStore to reject UseMemStore=true")
	}

	// Production with empty DatabaseURL must fail closed (never fall back to MemStore)
	_, _, err = initStore(context.Background(), config.Config{
		DevMode:     false,
		UseMemStore: false,
		DatabaseURL: "",
	}, cipher, logger)
	if err == nil {
		t.Fatalf("expected production initStore to reject empty DatabaseURL")
	}
}

func TestInitStoreExplicitDevModeControlsSeeding(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	cipher := testCipher(t)

	// DevMode + UseMemStore without DevSeed starts empty (zero pre-seeded accounts)
	st, cleanup, err := initStore(context.Background(), config.Config{
		DevMode:     true,
		UseMemStore: true,
		DevSeed:     false,
	}, cipher, logger)
	if err != nil {
		t.Fatalf("unexpected dev MemStore init error: %v", err)
	}
	if cleanup != nil {
		defer cleanup()
	}
	if _, err := st.GetUserByEmail(context.Background(), "dev-owner@local.securestack.test"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected zero seeded accounts when DevSeed=false, got err=%v", err)
	}
	if _, err := st.GetUserByEmail(context.Background(), "alex@acmelabs.dev"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("legacy hardcoded account alex@acmelabs.dev must not exist")
	}

	// Explicit DevSeed=true works with explicit env credentials
	t.Setenv("SECURESTACK_DEV_SEED_EMAIL", "seeded-dev@local.test")
	t.Setenv("SECURESTACK_DEV_SEED_PASSWORD", "explicit-local-dev-passphrase-99")
	seededStore, cleanupSeed, err := initStore(context.Background(), config.Config{
		DevMode:     true,
		UseMemStore: true,
		DevSeed:     true,
	}, cipher, logger)
	if err != nil {
		t.Fatalf("unexpected seeded dev MemStore init error: %v", err)
	}
	if cleanupSeed != nil {
		defer cleanupSeed()
	}
	u, err := seededStore.GetUserByEmail(context.Background(), "seeded-dev@local.test")
	if err != nil {
		t.Fatalf("expected explicit dev seeded user to exist: %v", err)
	}
	ok, verr := auth.VerifyPassword("explicit-local-dev-passphrase-99", u.PasswordHash)
	if verr != nil || !ok {
		t.Fatalf("expected explicit dev password to verify")
	}
}
