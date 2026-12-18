package advisory_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/securestack/securestack/internal/advisory"
	"github.com/securestack/securestack/internal/scanner/dependency"
	"github.com/securestack/securestack/internal/store"
)

func makeBundleJSON(t *testing.T, count int) []byte {
	t.Helper()
	advs := make([]advisory.BundleAdvisory, 0, count)
	for i := 0; i < count; i++ {
		advs = append(advs, advisory.BundleAdvisory{
			AdvisoryID:  "GO-2026-" + string(rune('A'+(i%26))) + string(rune('0'+(i/26))),
			Ecosystem:   "go",
			PackageName: "example.com/pkg",
			Summary:     "Test advisory",
			AffectedRanges: [][]dependency.RangeEvent{{
				{Introduced: "0"},
				{Fixed: "v1.2.0"},
			}},
		})
	}
	raw, err := json.Marshal(advisory.OfflineBundle{Advisories: advs})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestOfflineImportChecksumSanityGateAndLastKnownGood(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemStore()
	svc := advisory.NewService(st)

	dir := t.TempDir()
	goodRaw := makeBundleJSON(t, 4)
	sum := sha256.Sum256(goodRaw)
	goodSHA := hex.EncodeToString(sum[:])

	bundlePath := filepath.Join(dir, "osv.json")
	_ = os.WriteFile(bundlePath, goodRaw, 0o600)

	// 1. Checksum mismatch must fail without swapping
	if _, err := svc.ImportOfflineBundle(ctx, bundlePath, "0000deadbeef", false); err == nil {
		t.Fatalf("expected sha256 mismatch error")
	}

	// 2. Valid checksum imports cleanly and bumps version
	v1, err := svc.ImportOfflineBundle(ctx, bundlePath, goodSHA, false)
	if err != nil {
		t.Fatalf("expected clean import, got %v", err)
	}
	state1, _ := st.GetDatasetState(ctx)
	if state1.ActiveVersion != v1 || state1.AdvisoryCount != 4 || state1.LastStatus != "succeeded" {
		t.Fatalf("unexpected state after import: %+v", state1)
	}

	// 3. >50% drop (1 < 4/2) must abort and preserve last known good dataset
	smallRaw := makeBundleJSON(t, 1)
	smallPath := filepath.Join(dir, "small.json")
	_ = os.WriteFile(smallPath, smallRaw, 0o600)
	if _, err := svc.ImportOfflineBundle(ctx, smallPath, "", false); err == nil {
		t.Fatalf("expected >50%% sanity gate rejection")
	}
	stateAfterDrop, _ := st.GetDatasetState(ctx)
	if stateAfterDrop.ActiveVersion != v1 || stateAfterDrop.AdvisoryCount != 4 {
		t.Fatalf("expected last-known-good dataset preserved on sanity gate failure, got %+v", stateAfterDrop)
	}
	if stateAfterDrop.LastStatus != "failed" {
		t.Fatalf("expected LastStatus='failed' recorded, got %q", stateAfterDrop.LastStatus)
	}
}

func TestScheduledOnlineSyncPreservesLastKnownGoodOnFailure(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemStore()

	statusCode := http.StatusOK
	body := makeBundleJSON(t, 3)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(statusCode)
		if statusCode == http.StatusOK {
			_, _ = w.Write(body)
		}
	}))
	defer srv.Close()

	svc := advisory.NewServiceWithClient(st, srv.Client())
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	sched := advisory.NewScheduler(svc, srv.URL, time.Minute, logger)

	// Initial online sync succeeds
	if err := sched.SyncOnce(ctx); err != nil {
		t.Fatalf("expected initial sync success, got %v", err)
	}
	st1, _ := st.GetDatasetState(ctx)
	if st1.AdvisoryCount != 3 || st1.LastStatus != "succeeded" {
		t.Fatalf("unexpected state after online sync: %+v", st1)
	}

	// Subsequent upstream outage must fail cleanly and keep v2 (3 advisories) intact
	statusCode = http.StatusServiceUnavailable
	if err := sched.SyncOnce(ctx); err == nil {
		t.Fatalf("expected sync error on HTTP 503")
	}
	st2, _ := st.GetDatasetState(ctx)
	if st2.ActiveVersion != st1.ActiveVersion || st2.AdvisoryCount != 3 {
		t.Fatalf("expected last-known-good dataset preserved on outage, got %+v", st2)
	}
	if st2.LastStatus != "failed" {
		t.Fatalf("expected LastStatus='failed', got %q", st2.LastStatus)
	}
}
