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
	RecordSyncFailure(ctx context.Context, mode, sourceRef, errMsg string) error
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

// NewServiceWithClient constructs an advisory Service using a caller-provided HTTP client (e.g. for tests).
func NewServiceWithClient(repo Repository, client *http.Client) *Service {
	if client == nil {
		return NewService(repo)
	}
	return &Service{
		repo:       repo,
		httpClient: client,
	}
}

// ImportOfflineBundle verifies SHA-256 checksum (if provided) and atomically swaps dataset_version.
func (s *Service) ImportOfflineBundle(ctx context.Context, bundlePath, expectedSHA256 string, force bool) (int64, error) {
	f, err := os.Open(bundlePath)
	if err != nil {
		_ = s.repo.RecordSyncFailure(ctx, "offline", bundlePath, err.Error())
		return 0, fmt.Errorf("open offline bundle: %w", err)
	}
	defer f.Close()

	h := sha256.New()
	raw, err := io.ReadAll(io.TeeReader(io.LimitReader(f, 256*1024*1024), h))
	if err != nil {
		_ = s.repo.RecordSyncFailure(ctx, "offline", bundlePath, err.Error())
		return 0, fmt.Errorf("read offline bundle: %w", err)
	}
	actualSHA := hex.EncodeToString(h.Sum(nil))
	if expectedSHA256 != "" && !strings.EqualFold(actualSHA, strings.TrimSpace(expectedSHA256)) {
		err := errors.New("offline OSV bundle sha256 mismatch")
		_ = s.repo.RecordSyncFailure(ctx, "offline", bundlePath, err.Error())
		return 0, err
	}

	out, err := parseAndValidateBundle(raw)
	if err != nil {
		_ = s.repo.RecordSyncFailure(ctx, "offline", bundlePath, err.Error())
		return 0, err
	}

	ver, err := s.repo.ReplaceDataset(ctx, "offline", bundlePath, actualSHA, out, force)
	if err != nil {
		_ = s.repo.RecordSyncFailure(ctx, "offline", bundlePath, err.Error())
		return 0, err
	}
	return ver, nil
}

// FetchOnlineManifest retrieves and validates an online OSV JSON bundle URL via netguard.
func (s *Service) FetchOnlineManifest(ctx context.Context, feedURL string) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feedURL, nil)
	if err != nil {
		_ = s.repo.RecordSyncFailure(ctx, "online", feedURL, err.Error())
		return 0, err
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		_ = s.repo.RecordSyncFailure(ctx, "online", feedURL, err.Error())
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("osv feed returned HTTP %d", resp.StatusCode)
		_ = s.repo.RecordSyncFailure(ctx, "online", feedURL, err.Error())
		return 0, err
	}
	h := sha256.New()
	raw, err := io.ReadAll(io.TeeReader(io.LimitReader(resp.Body, 256*1024*1024), h))
	if err != nil {
		_ = s.repo.RecordSyncFailure(ctx, "online", feedURL, err.Error())
		return 0, err
	}
	out, err := parseAndValidateBundle(raw)
	if err != nil {
		_ = s.repo.RecordSyncFailure(ctx, "online", feedURL, err.Error())
		return 0, err
	}
	ver, err := s.repo.ReplaceDataset(ctx, "online", feedURL, hex.EncodeToString(h.Sum(nil)), out, false)
	if err != nil {
		_ = s.repo.RecordSyncFailure(ctx, "online", feedURL, err.Error())
		return 0, err
	}
	return ver, nil
}

func parseAndValidateBundle(raw []byte) ([]dependency.Advisory, error) {
	var bundle OfflineBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return nil, fmt.Errorf("decode osv bundle: %w", err)
	}
	if len(bundle.Advisories) == 0 {
		return nil, errors.New("osv bundle contains zero advisories")
	}
	out := make([]dependency.Advisory, 0, len(bundle.Advisories))
	for i, ba := range bundle.Advisories {
		id := strings.TrimSpace(ba.AdvisoryID)
		eco := strings.ToLower(strings.TrimSpace(ba.Ecosystem))
		pkg := strings.TrimSpace(ba.PackageName)
		if id == "" || pkg == "" {
			return nil, fmt.Errorf("osv bundle entry %d missing advisory_id or package_name", i)
		}
		switch eco {
		case "go", "npm", "pypi":
		default:
			return nil, fmt.Errorf("osv bundle entry %d has unsupported ecosystem %q", i, ba.Ecosystem)
		}
		sev, src := dependency.MapCVSSSeverity(ba.CVSSScore, ba.SeverityLabel)
		out = append(out, dependency.Advisory{
			AdvisoryID:     id,
			Ecosystem:      eco,
			PackageName:    pkg,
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
	return out, nil
}
