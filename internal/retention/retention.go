package retention

import (
	"context"
	"log/slog"
	"time"

	"github.com/securestack/securestack/internal/advisory"
	"github.com/securestack/securestack/internal/storage"
	"github.com/securestack/securestack/internal/store"
)

// Runner executes periodic retention cleanup, orphan blob reaping, and old OSV generation GC.
type Runner struct {
	store          store.Store
	blobs          storage.BlobStore
	advisories     advisory.Repository
	logger         *slog.Logger
	scanRetention  time.Duration
	auditRetention time.Duration
}

func NewRunner(st store.Store, blobs storage.BlobStore, adv advisory.Repository, logger *slog.Logger, scanDays, auditDays int) *Runner {
	return &Runner{
		store:          st,
		blobs:          blobs,
		advisories:     adv,
		logger:         logger,
		scanRetention:  time.Duration(scanDays) * 24 * time.Hour,
		auditRetention: time.Duration(auditDays) * 24 * time.Hour,
	}
}

// RunOnce runs all bounded retention passes synchronously.
func (r *Runner) RunOnce(ctx context.Context) {
	if r.blobs != nil {
		keys, err := r.blobs.ListExpiredKeys(ctx, 24*time.Hour)
		if err != nil {
			r.logger.Warn("orphan blob scan failed", "error", err)
		} else {
			for _, k := range keys {
				if derr := r.blobs.Delete(ctx, k); derr != nil {
					r.logger.Warn("orphan blob delete failed", "key", k, "error", derr)
				}
			}
		}
	}

	if err := r.store.PurgeRetention(ctx, 30*24*time.Hour, 30*24*time.Hour, r.scanRetention, r.auditRetention); err != nil {
		r.logger.Warn("database retention purge failed", "error", err)
	}

	if r.advisories != nil {
		if err := r.advisories.CleanupOldGenerations(ctx, 15*time.Minute); err != nil {
			r.logger.Warn("advisory generation cleanup failed", "error", err)
		}
	}
}
