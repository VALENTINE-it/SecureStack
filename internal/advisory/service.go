package advisory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/securestack/securestack/internal/netguard"
	"github.com/securestack/securestack/internal/scanner/dependency"
)

type FreshnessStatus string

const (
	FreshnessFresh   FreshnessStatus = "fresh"
	FreshnessStale   FreshnessStatus = "stale"
	FreshnessMissing FreshnessStatus = "missing"
)

// DatasetState mirrors advisory_dataset_state.
type DatasetState struct {
	ActiveVersion   int64          `json:"active_version"`
	SourceMode      string         `json:"source_mode"`
	SourceRef       string         `json:"source_ref,omitempty"`
	BundleSHA256    string         `json:"bundle_sha256,omitempty"`
	EcosystemCounts map[string]int `json:"ecosystem_counts,omitempty"`
	AdvisoryCount   int            `json:"advisory_count"`
	LastSyncedAt    *time.Time     `json:"last_synced_at"`
	LastStatus      string         `json:"last_status"`
	StaleAfterHours int            `json:"stale_after_hours"`
}

// IntelligenceSummary is surfaced on /ready and /dashboard/summary.
type IntelligenceSummary struct {
	FreshnessStatus FreshnessStatus `json:"freshness_status"`
	ActiveVersion   int64           `json:"active_version"`
	SourceMode      string          `json:"source_mode"`
	LastSyncedAt    *time.Time      `json:"last_synced_at"`
	AdvisoryCount   int             `json:"advisory_count"`
	StaleAfterHours int             `json:"stale_after_hours"`
}

// ComputeFreshness derives missing / fresh / stale deterministically.
func ComputeFreshness(st DatasetState, now time.Time) IntelligenceSummary {
	status := FreshnessMissing
	if st.ActiveVersion > 0 && st.LastSyncedAt != nil {
		threshold := time.Duration(st.StaleAfterHours) * time.Hour
		if threshold <= 0 {
			threshold = 48 * time.Hour
		}
		if now.Sub(*st.LastSyncedAt) <= threshold {
			status = FreshnessFresh
		} else {
			status = FreshnessStale
		}
	} else if st.ActiveVersion > 0 {
		status = FreshnessStale
	}
	return IntelligenceSummary{
		FreshnessStatus: status,
		ActiveVersion:   st.ActiveVersion,
		SourceMode:      st.SourceMode,
		LastSyncedAt:    st.LastSyncedAt,
		AdvisoryCount:   st.AdvisoryCount,
		StaleAfterHours: st.StaleAfterHours,
	}
}

// OfflineBundle represents an air-gapped OSV advisory JSON bundle + manifest checksum.
type OfflineBundle struct {
	Advisories []BundleAdvisory `json:"advisories"`
}

type BundleAdvisory struct {
	AdvisoryID     string                    `json:"advisory_id"`
	Ecosystem      string                    `json:"ecosystem"`
	PackageName    string                    `json:"package_name"`
	Aliases        []string                  `json:"aliases"`
	CVSSScore      *float64                  `json:"cvss_score"`
	CVSSVector     string                    `json:"cvss_vector"`
	SeverityLabel  string                    `json:"severity_label"`
	Summary        string                    `json:"summary"`
	Details        string                    `json:"details"`
	AffectedRanges [][]dependency.RangeEvent `json:"affected_ranges"`
	FixedVersions  []string                  `json:"fixed_versions"`
	AdvisoryURL    string                    `json:"advisory_url"`
}

// Repository handles atomic OSV dataset replacement and cleanup.
type Repository interface {
	GetDatasetState(ctx context.Context) (DatasetState, error)
	ReplaceDataset(ctx context.Context, mode, sourceRef, sha256Hex string, advisories []dependency.Advisory, force bool) (int64, error)
	CleanupOldGenerations(ctx context.Context, grace time.Duration) error
}

// Service coordinates online HTTPS OSV syncs and offline SHA-256-verified imports.
type Service struct {
	repo       Repository
	httpClient *http.Client
}

func NewService(repo Repository) *Service {
	return &Service{
		repo:       repo,
		httpClient: netguard.SafeHTTPClient(nil, []string{"osv-vulnerabilities.storage.googleapis.com", "api.osv.dev"}),
	}
}

// ImportOfflineBundle verifies SHA-256 checksum (if provided) and atomically swaps dataset_version.
func (s *Service) ImportOfflineBundle(ctx context.Context, bundlePath, expectedSHA256 string, force bool) (int64, error) {
	f, err := os.Open(bundlePath)
	if err != nil {
		return 0, fmt.Errorf("open offline bundle: %w", err)
	}
	defer f.Close()

	h := sha256.New()
	raw, err := io.ReadAll(io.TeeReader(io.LimitReader(f, 256*1024*1024), h))
	if err != nil {
		return 0, fmt.Errorf("read offline bundle: %w", err)
	}
	actualSHA := hex.EncodeToString(h.Sum(nil))
	if expectedSHA256 != "" && !strings.EqualFold(actualSHA, strings.TrimSpace(expectedSHA256)) {
		return 0, errors.New("offline OSV bundle sha256 mismatch")
	}

	var bundle OfflineBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return 0, fmt.Errorf("decode offline bundle: %w", err)
	}
	if len(bundle.Advisories) == 0 {
		return 0, errors.New("offline bundle contains zero advisories")
	}

	out := make([]dependency.Advisory, 0, len(bundle.Advisories))
	for _, ba := range bundle.Advisories {
		sev, src := dependency.MapCVSSSeverity(ba.CVSSScore, ba.SeverityLabel)
		out = append(out, dependency.Advisory{
			AdvisoryID:     ba.AdvisoryID,
			Ecosystem:      ba.Ecosystem,
			PackageName:    ba.PackageName,
			Aliases:        ba.Aliases,
			Severity:       sev,
			CVSSScore:      ba.CVSSScore,
			CVSSVector:     ba.CVSSVector,
			Summary:        ba.Summary,
			Details:        ba.Details,
			AffectedRanges: ba.AffectedRanges,
			FixedVersions:  ba.FixedVersions,
			AdvisoryURL:    ba.AdvisoryURL,
			SeveritySource: src,
		})
	}

	return s.repo.ReplaceDataset(ctx, "offline", bundlePath, actualSHA, out, force)
}

// FetchOnlineManifest retrieves and validates an online OSV JSON bundle URL via netguard.
func (s *Service) FetchOnlineManifest(ctx context.Context, feedURL string) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feedURL, nil)
	if err != nil {
		return 0, err
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("osv feed returned HTTP %d", resp.StatusCode)
	}
	h := sha256.New()
	raw, err := io.ReadAll(io.TeeReader(io.LimitReader(resp.Body, 256*1024*1024), h))
	if err != nil {
		return 0, err
	}
	var bundle OfflineBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return 0, err
	}
	out := make([]dependency.Advisory, 0, len(bundle.Advisories))
	for _, ba := range bundle.Advisories {
		sev, src := dependency.MapCVSSSeverity(ba.CVSSScore, ba.SeverityLabel)
		out = append(out, dependency.Advisory{
			AdvisoryID:     ba.AdvisoryID,
			Ecosystem:      ba.Ecosystem,
			PackageName:    ba.PackageName,
			Aliases:        ba.Aliases,
			Severity:       sev,
			CVSSScore:      ba.CVSSScore,
			CVSSVector:     ba.CVSSVector,
			Summary:        ba.Summary,
			Details:        ba.Details,
			AffectedRanges: ba.AffectedRanges,
			FixedVersions:  ba.FixedVersions,
			AdvisoryURL:    ba.AdvisoryURL,
			SeveritySource: src,
		})
	}
	return s.repo.ReplaceDataset(ctx, "online", feedURL, hex.EncodeToString(h.Sum(nil)), out, false)
}
