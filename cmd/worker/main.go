package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/securestack/securestack/internal/advisory"
	"github.com/securestack/securestack/internal/auth"
	"github.com/securestack/securestack/internal/config"
	"github.com/securestack/securestack/internal/db"
	"github.com/securestack/securestack/internal/retention"
	"github.com/securestack/securestack/internal/storage"
	"github.com/securestack/securestack/internal/store"
	"github.com/securestack/securestack/internal/worker"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	cfg, err := config.Load(config.IsDevModeEnv())
	if err != nil {
		logger.Error("invalid worker configuration", "error", err)
		os.Exit(1)
	}
	if cfg.UseMemStore || cfg.DatabaseURL == "" {
		logger.Error("worker requires PostgreSQL configuration")
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pool, err := db.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		logger.Error("postgres worker connect failed", "error", err)
		os.Exit(1)
	}
	defer pool.Close()

	syncPool, err := db.Connect(ctx, cfg.AdvisorySyncDBURL)
	if err != nil {
		logger.Error("postgres advisory sync connect failed", "error", err)
		os.Exit(1)
	}
	defer syncPool.Close()

	st := store.NewPGStore(pool, syncPool)
	blobs, err := storage.NewLocalBlobStore(cfg.BlobDir)
	if err != nil {
		logger.Error("blobstore init failed", "error", err)
		os.Exit(1)
	}

	credCipher, err := auth.NewCredentialCipher(cfg.CredentialKey, cfg.CredentialKeyVer)
	if err != nil {
		logger.Error("credential cipher init failed", "error", err)
		os.Exit(1)
	}

	// If offline bundle configured at startup, load atomically before polling
	advSvc := advisory.NewService(st)
	if cfg.OSVMode == "offline" && cfg.OSVBundlePath != "" {
		ver, err := advSvc.ImportOfflineBundle(ctx, cfg.OSVBundlePath, os.Getenv("SECURESTACK_OSV_BUNDLE_SHA256"), false)
		if err != nil {
			logger.Warn("offline OSV startup import failed", "error", err)
		} else {
			logger.Info("offline OSV dataset imported", "dataset_version", ver)
		}
	}
	if cfg.OSVMode == "online" && cfg.OSVFeedURL != "" {
		sched := advisory.NewScheduler(advSvc, cfg.OSVFeedURL, cfg.OSVSyncInterval, logger)
		go sched.Run(ctx)
	}

	retRunner := retention.NewRunner(st, blobs, st, logger, cfg.ScanRetentionDays, cfg.AuditRetentionDays)
	go func() {
		t := time.NewTicker(1 * time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				retRunner.RunOnce(ctx)
			}
		}
	}()

	runner, err := worker.NewRunner(cfg.WorkerID, cfg.MaxOrgRunningScans, st, blobs, credCipher, cfg.SecretPepper, logger)
	if err != nil {
		logger.Error("worker init failed", "error", err)
		os.Exit(1)
	}
	runner.SetDASTEnabled(cfg.DASTEnabled)

	logger.Info("worker started", "worker_id", cfg.WorkerID, "osv_mode", cfg.OSVMode, "dast_enabled", cfg.DASTEnabled)
	runner.RunPollLoop(ctx)
	logger.Info("worker stopped cleanly")
}
