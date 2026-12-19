package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/securestack/securestack/internal/auth"
	"github.com/securestack/securestack/internal/config"
	"github.com/securestack/securestack/internal/db"
	"github.com/securestack/securestack/internal/githubapp"
	"github.com/securestack/securestack/internal/httpapi"
	"github.com/securestack/securestack/internal/scanner"
	"github.com/securestack/securestack/internal/scanner/dependency"
	"github.com/securestack/securestack/internal/storage"
	"github.com/securestack/securestack/internal/store"
	"github.com/securestack/securestack/internal/worker"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	cfg, err := config.Load(config.IsDevModeEnv())
	if err != nil {
		logger.Error("invalid configuration", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	credCipher, err := auth.NewCredentialCipher(cfg.CredentialKey, cfg.CredentialKeyVer)
	if err != nil {
		logger.Error("credential cipher init failed", "error", err)
		os.Exit(1)
	}

	st, cleanupStore, err := initStore(ctx, cfg, credCipher, logger)
	if err != nil {
		logger.Error("store initialization failed", "error", err)
		os.Exit(1)
	}
	if cleanupStore != nil {
		defer cleanupStore()
	}

	blobs, err := storage.NewLocalBlobStore(cfg.BlobDir)
	if err != nil {
		logger.Error("blobstore init failed", "error", err)
		os.Exit(1)
	}

	jwtRing, err := auth.NewKeyring(cfg.JWTActiveKID, cfg.JWTKeys)
	if err != nil {
		logger.Error("jwt keyring init failed", "error", err)
		os.Exit(1)
	}

	srv := httpapi.NewServer(st, blobs, jwtRing, credCipher, logger, cfg.FrontendOrigin, cfg.CookieSecure)
	runner, err := worker.NewRunner("api-inline", cfg.MaxOrgRunningScans, st, blobs, credCipher, cfg.SecretPepper, logger)
	if err != nil {
		logger.Error("inline scan runner init failed", "error", err)
		os.Exit(1)
	}
	runner.SetDASTEnabled(cfg.DASTEnabled)
	srv.SetDASTEnabled(cfg.DASTEnabled)
	srv.SetScanRunner(runner)
	if cfg.GitHubApp.Enabled {
		ghClient, err := githubapp.NewClient(githubapp.ClientConfig{
			AppID:         cfg.GitHubApp.AppID,
			AppSlug:       cfg.GitHubApp.AppSlug,
			ClientID:      cfg.GitHubApp.ClientID,
			ClientSecret:  cfg.GitHubApp.ClientSecret,
			PrivateKeyPEM: cfg.GitHubApp.PrivateKeyPEM,
		})
		clear(cfg.GitHubApp.PrivateKeyPEM)
		if err != nil {
			logger.Error("github app client init failed", "error", err)
			os.Exit(1)
		}
		srv.SetGitHubApp(ghClient)
		logger.Info("github app integration enabled", "app_id", cfg.GitHubApp.AppID, "app_slug", cfg.GitHubApp.AppSlug)
	}
	httpSrv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		logger.Info("api server listening", "addr", cfg.HTTPAddr)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("http server error", "error", err)
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	logger.Info("api server stopped cleanly")
}

func initStore(ctx context.Context, cfg config.Config, cipher *auth.CredentialCipher, logger *slog.Logger) (store.Store, func(), error) {
	if cfg.UseMemStore {
		if !cfg.DevMode {
			return nil, nil, errors.New("in-memory store is forbidden in production")
		}
		ms := store.NewMemStore()
		if cfg.DevSeed {
			logger.Warn("starting API with explicit dev in-memory fixture seed")
			if err := seedDevMemStore(ctx, ms, cipher); err != nil {
				return nil, nil, err
			}
		} else {
			logger.Info("starting API with empty explicit dev in-memory store")
		}
		return ms, nil, nil
	}

	if cfg.DatabaseURL == "" {
		return nil, nil, errors.New("SECURESTACK_DATABASE_URL is required")
	}
	pool, err := db.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, nil, fmt.Errorf("postgres connection failed: %w", err)
	}
	return store.NewPGStore(pool, nil), pool.Close, nil
}

func seedDevMemStore(ctx context.Context, st store.Store, cipher *auth.CredentialCipher) error {
	seedEmail := strings.TrimSpace(os.Getenv("SECURESTACK_DEV_SEED_EMAIL"))
	if seedEmail == "" {
		seedEmail = "dev-owner@local.securestack.test"
	}
	seedPass := strings.TrimSpace(os.Getenv("SECURESTACK_DEV_SEED_PASSWORD"))
	if seedPass == "" {
		buf := make([]byte, 18)
		if _, err := rand.Read(buf); err != nil {
			return err
		}
		seedPass = base64.RawURLEncoding.EncodeToString(buf)
		fmt.Fprintf(os.Stderr, "[DEV SEED] Temporary owner account created: %s password=%s\n", seedEmail, seedPass)
	}

	pwHash, err := auth.HashPassword(seedPass)
	if err != nil {
		return err
	}
	owner, err := st.CreateUser(ctx, seedEmail, "Dev Owner", pwHash)
	if err != nil {
		return err
	}
	org, err := st.CreateOrganization(ctx, owner.ID, "Acme Labs", "acme-labs")
	if err != nil {
		return err
	}

	score91 := 9.1
	score75 := 7.5
	score59 := 5.9
	ver, _ := st.ReplaceDataset(ctx, "online", "https://api.osv.dev/v1/vulns", "dev-seed", []dependency.Advisory{
		{
			AdvisoryID:  "GO-2026-3412",
			Ecosystem:   "go",
			PackageName: "golang.org/x/net",
			Severity:    scanner.SeverityCritical,
			CVSSScore:   &score91,
			Summary:     "HTTP/2 CONTINUATION Flood in golang.org/x/net",
		},
		{
			AdvisoryID:  "GHSA-3h5v-q93c-6h6q",
			Ecosystem:   "npm",
			PackageName: "axios",
			Severity:    scanner.SeverityHigh,
			CVSSScore:   &score75,
			Summary:     "Server-Side Request Forgery in axios",
		},
		{
			AdvisoryID:  "PYSEC-2024-110",
			Ecosystem:   "pypi",
			PackageName: "urllib3",
			Severity:    scanner.SeverityMedium,
			CVSSScore:   &score59,
			Summary:     "Header Injection in urllib3",
		},
	}, true)

	strPtr := func(s string) *string { return &s }
	intPtr := func(i int) *int { return &i }

	p1ID := uuid.New()
	ct, nc, kv, _ := cipher.Encrypt(org.ID, p1ID, []byte("dev-fixture-token-placeholder"))
	p1, _ := st.CreateProject(ctx, store.Project{
		ID:                   p1ID,
		OrganizationID:       org.ID,
		Name:                 "api-gateway",
		Slug:                 "api-gateway",
		SourceType:           "git_url",
		RepositoryURL:        strPtr("https://github.com/acme-labs/api-gateway.git"),
		DefaultBranch:        "main",
		EncryptedCredential:  ct,
		CredentialNonce:      nc,
		CredentialKeyVersion: &kv,
	})
	p2, _ := st.CreateProject(ctx, store.Project{
		OrganizationID: org.ID,
		Name:           "customer-portal",
		Slug:           "customer-portal",
		SourceType:     "git_url",
		RepositoryURL:  strPtr("https://github.com/acme-labs/customer-portal.git"),
		DefaultBranch:  "production",
	})
	p3, _ := st.CreateProject(ctx, store.Project{
		OrganizationID: org.ID,
		Name:           "billing-service",
		Slug:           "billing-service",
		SourceType:     "git_url",
		RepositoryURL:  strPtr("https://github.com/acme-labs/billing-service.git"),
		DefaultBranch:  "main",
	})
	_, _ = st.CreateProject(ctx, store.Project{
		OrganizationID: org.ID,
		Name:           "infra-modules",
		Slug:           "infra-modules",
		SourceType:     "archive_upload",
		DefaultBranch:  "release",
	})

	sc1, _ := st.CreateScan(ctx, store.Scan{
		OrganizationID: org.ID,
		ProjectID:      p1.ID,
		TriggeredBy:    &owner.ID,
		TriggerType:    "manual",
		Branch:         strPtr("main"),
	}, 3)
	_, _, _, _ = st.ReconcileScanResults(ctx, org.ID, p1.ID, sc1.ID, "9c12b4a77f013de0", ver, []scanner.RawFinding{
		{
			Fingerprint: "seed-fp-aws-1",
			FindingType: scanner.FindingTypeSecret,
			Severity:    scanner.SeverityCritical,
			RuleID:      "aws-access-key-id",
			Title:       "Hardcoded Cloud IAM Access Key",
			Description: "Detected an embedded cloud IAM access key credential inside source code.",
			FilePath:    "internal/config/storage.go",
			LineStart:   intPtr(24),
			LineEnd:     intPtr(24),
			Metadata: map[string]any{
				"redacted_preview": "[REDACTED]",
				"redacted_snippet": "const storageAccessKey = \"[REDACTED]\"",
			},
		},
		{
			Fingerprint: "seed-fp-go-net",
			FindingType: scanner.FindingTypeDependency,
			Severity:    scanner.SeverityCritical,
			RuleID:      "GO-2026-3412",
			Title:       "HTTP/2 CONTINUATION Flood in golang.org/x/net",
			Description: "Excessive HTTP/2 CONTINUATION frames can trigger unbounded CPU allocation.",
			FilePath:    "go.mod",
			LineStart:   intPtr(14),
			LineEnd:     intPtr(14),
			Metadata: map[string]any{
				"ecosystem":         "go",
				"package_name":      "golang.org/x/net",
				"installed_version": "v0.19.0",
				"fixed_versions":    []string{"v0.23.0"},
				"cvss_score":        9.1,
				"advisory_url":      "https://osv.dev/vulnerability/GO-2026-3412",
			},
		},
	}, []scanner.FindingType{scanner.FindingTypeDependency, scanner.FindingTypeSecret})

	sc2, _ := st.CreateScan(ctx, store.Scan{
		OrganizationID: org.ID,
		ProjectID:      p2.ID,
		TriggeredBy:    &owner.ID,
		TriggerType:    "manual",
		Branch:         strPtr("production"),
	}, 3)
	_, _, _, _ = st.ReconcileScanResults(ctx, org.ID, p2.ID, sc2.ID, "4d91a0e323bd8911", ver, []scanner.RawFinding{
		{
			Fingerprint: "seed-fp-npm-axios",
			FindingType: scanner.FindingTypeDependency,
			Severity:    scanner.SeverityHigh,
			RuleID:      "GHSA-3h5v-q93c-6h6q",
			Title:       "Server-Side Request Forgery in axios",
			Description: "Unexpected protocol/host resolution in axios allows SSRF on crafted redirects.",
			FilePath:    "pnpm-lock.yaml",
			LineStart:   intPtr(211),
			LineEnd:     intPtr(219),
			Metadata: map[string]any{
				"ecosystem":         "npm",
				"package_name":      "axios",
				"installed_version": "1.6.2",
				"fixed_versions":    []string{"1.7.4"},
				"cvss_score":        7.5,
				"advisory_url":      "https://osv.dev/vulnerability/GHSA-3h5v-q93c-6h6q",
			},
		},
	}, []scanner.FindingType{scanner.FindingTypeDependency, scanner.FindingTypeSecret})

	sc3, _ := st.CreateScan(ctx, store.Scan{
		OrganizationID: org.ID,
		ProjectID:      p3.ID,
		TriggeredBy:    &owner.ID,
		TriggerType:    "manual",
		Branch:         strPtr("main"),
	}, 3)
	_, _, _, _ = st.ReconcileScanResults(ctx, org.ID, p3.ID, sc3.ID, "7e12a0e323bd1234", ver, []scanner.RawFinding{
		{
			Fingerprint: "seed-fp-pypi-urllib3",
			FindingType: scanner.FindingTypeDependency,
			Severity:    scanner.SeverityMedium,
			RuleID:      "PYSEC-2024-110",
			Title:       "Header Injection in urllib3",
			Description: "Proxy-Authorization header is not stripped across cross-origin redirects.",
			FilePath:    "poetry.lock",
			LineStart:   intPtr(1020),
			LineEnd:     intPtr(1032),
			Metadata: map[string]any{
				"ecosystem":         "pypi",
				"package_name":      "urllib3",
				"installed_version": "2.0.6",
				"fixed_versions":    []string{"2.2.2"},
				"cvss_score":        5.9,
				"advisory_url":      "https://osv.dev/vulnerability/PYSEC-2024-110",
			},
		},
	}, []scanner.FindingType{scanner.FindingTypeDependency, scanner.FindingTypeSecret})
	return nil
}
