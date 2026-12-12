package dependency

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/securestack/securestack/internal/scanner"
)

type stubLookup struct {
	data map[string]map[string][]Advisory
}

func (s *stubLookup) LookupAdvisories(_ context.Context, _ int64, eco string, pkgs []string) (map[string][]Advisory, error) {
	res := make(map[string][]Advisory)
	for _, p := range pkgs {
		if advs, ok := s.data[eco][p]; ok {
			res[p] = advs
		}
	}
	return res, nil
}

func TestDependencyParsersAndPatchedBoundaryFalsePositives(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte(`module example.com/svc

go 1.22

require (
	golang.org/x/net v0.19.0
	golang.org/x/text v0.14.0
)
`), 0o600)

	_ = os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{
  "packages": {
    "node_modules/axios": { "version": "1.6.2" },
    "node_modules/lodash": { "version": "4.17.21" }
  }
}`), 0o600)

	_ = os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("urllib3==2.0.6\nrequests==2.32.3\n"), 0o600)

	score91 := 9.1
	score75 := 7.5
	score59 := 5.9
	lookup := &stubLookup{
		data: map[string]map[string][]Advisory{
			"go": {
				"golang.org/x/net": {{
					AdvisoryID:     "GO-2026-3412",
					Ecosystem:      "go",
					PackageName:    "golang.org/x/net",
					Severity:       scanner.SeverityCritical,
					CVSSScore:      &score91,
					Summary:        "HTTP/2 Flood",
					AffectedRanges: [][]RangeEvent{{{Introduced: "0"}, {Fixed: "v0.23.0"}}},
					FixedVersions:  []string{"v0.23.0"},
				}},
				// Patched version v0.14.0 >= fixed v0.14.0 -> must NOT trigger false positive
				"golang.org/x/text": {{
					AdvisoryID:     "GO-2022-1059",
					Ecosystem:      "go",
					PackageName:    "golang.org/x/text",
					Severity:       scanner.SeverityHigh,
					AffectedRanges: [][]RangeEvent{{{Introduced: "0"}, {Fixed: "v0.14.0"}}},
					FixedVersions:  []string{"v0.14.0"},
				}},
			},
			"npm": {
				"axios": {{
					AdvisoryID:     "GHSA-3h5v-q93c-6h6q",
					Ecosystem:      "npm",
					PackageName:    "axios",
					Severity:       scanner.SeverityHigh,
					CVSSScore:      &score75,
					Summary:        "Axios SSRF",
					AffectedRanges: [][]RangeEvent{{{Introduced: "1.0.0"}, {Fixed: "1.7.4"}}},
					FixedVersions:  []string{"1.7.4"},
				}},
				// Patched lodash 4.17.21 == fixed 4.17.21 -> must NOT trigger
				"lodash": {{
					AdvisoryID:     "GHSA-35jh-r3h4-6jhm",
					Ecosystem:      "npm",
					PackageName:    "lodash",
					Severity:       scanner.SeverityHigh,
					AffectedRanges: [][]RangeEvent{{{Introduced: "0"}, {Fixed: "4.17.21"}}},
					FixedVersions:  []string{"4.17.21"},
				}},
			},
			"pypi": {
				"urllib3": {{
					AdvisoryID:     "PYSEC-2024-110",
					Ecosystem:      "pypi",
					PackageName:    "urllib3",
					Severity:       scanner.SeverityMedium,
					CVSSScore:      &score59,
					Summary:        "urllib3 header leak",
					AffectedRanges: [][]RangeEvent{{{Introduced: "2.0.0"}, {Fixed: "2.2.2"}}},
					FixedVersions:  []string{"2.2.2"},
				}},
			},
		},
	}

	sc := NewScanner(lookup)
	findings, err := sc.Scan(context.Background(), scanner.ScanTarget{
		OrganizationID:         uuid.New(),
		ProjectID:              uuid.New(),
		ScanID:                 uuid.New(),
		RootDir:                dir,
		AdvisoryDatasetVersion: 12,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 3 {
		t.Fatalf("expected 3 findings (go, npm, pypi) with 0 patched false positives, got %d: %+v", len(findings), findings)
	}
}
