package advisory

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"
)

// Scheduler executes periodic online OSV synchronization independently of scan jobs,
// preserving the last known good advisory dataset whenever a sync fails.
type Scheduler struct {
	svc      *Service
	feedURL  string
	interval time.Duration
	logger   *slog.Logger
}

func NewScheduler(svc *Service, feedURL string, interval time.Duration, logger *slog.Logger) *Scheduler {
	if interval <= 0 {
		interval = 6 * time.Hour
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Scheduler{
		svc:      svc,
		feedURL:  strings.TrimSpace(feedURL),
		interval: interval,
		logger:   logger,
	}
}

// SyncOnce fetches, validates, and atomically swaps the OSV dataset once, then cleans up
// superseded generations older than the 15-minute grace period.
func (s *Scheduler) SyncOnce(ctx context.Context) error {
	if s.feedURL == "" {
		return errors.New("osv feed URL is empty")
	}
	ver, err := s.svc.FetchOnlineManifest(ctx, s.feedURL)
	if err != nil {
		s.logger.Warn("scheduled OSV sync failed; preserving last known good dataset", "error", err)
		return err
	}
	s.logger.Info("scheduled OSV dataset synced", "dataset_version", ver)
	if cerr := s.svc.repo.CleanupOldGenerations(ctx, 15*time.Minute); cerr != nil {
		s.logger.Warn("post-sync advisory cleanup failed", "error", cerr)
	}
	return nil
}

// Run performs an immediate sync attempt and repeats on s.interval until ctx is canceled.
func (s *Scheduler) Run(ctx context.Context) {
	if s.feedURL == "" {
		return
	}
	_ = s.SyncOnce(ctx)
	t := time.NewTicker(s.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = s.SyncOnce(ctx)
		}
	}
}
