package dependency

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

func TestMultiIntervalOSVRangesAndPEP440(t *testing.T) {
	multiRange := [][]RangeEvent{{
		{Introduced: "1.0.0"},
		{Fixed: "1.2.0"},
		{Introduced: "2.0.0"},
		{Fixed: "2.3.0"},
	}}
	if !IsVersionAffected("npm", "1.1.0", multiRange) {
		t.Fatalf("expected 1.1.0 to be affected in first interval [1.0.0, 1.2.0)")
	}
	if IsVersionAffected("npm", "1.5.0", multiRange) {
		t.Fatalf("expected 1.5.0 to NOT be affected between intervals")
	}
	if !IsVersionAffected("npm", "2.1.0", multiRange) {
		t.Fatalf("expected 2.1.0 to be affected in second interval [2.0.0, 2.3.0)")
	}
	if IsVersionAffected("npm", "2.3.0", multiRange) {
		t.Fatalf("expected 2.3.0 to NOT be affected at fixed boundary")
	}

	// PEP 440 ordering: 2.0.0.dev1 < 2.0.0a1 < 2.0.0b1 < 2.0.0rc1 < 2.0.0 < 2.0.0.post1
	pypiRange := [][]RangeEvent{{{Introduced: "2.0.0a1"}, {Fixed: "2.0.0"}}}
	if IsVersionAffected("pypi", "2.0.0.dev1", pypiRange) {
		t.Fatalf("expected 2.0.0.dev1 < 2.0.0a1 to not be affected")
	}
	if !IsVersionAffected("pypi", "2.0.0a1", pypiRange) {
		t.Fatalf("expected 2.0.0a1 to be affected")
	}
	if !IsVersionAffected("pypi", "2.0.0rc1", pypiRange) {
		t.Fatalf("expected 2.0.0rc1 < 2.0.0 to be affected")
	}
	if IsVersionAffected("pypi", "2.0.0", pypiRange) {
		t.Fatalf("expected 2.0.0 (final) to NOT be affected when fixed in 2.0.0")
	}
	if IsVersionAffected("pypi", "2.0.0.post1", pypiRange) {
		t.Fatalf("expected 2.0.0.post1 > 2.0.0 to NOT be affected")
	}
	if cmp, ok := comparePEP440("1!1.0.0", "9.9.9"); !ok || cmp <= 0 {
		t.Fatalf("expected epoch 1!1.0.0 > 9.9.9, got cmp=%d ok=%v", cmp, ok)
	}
}

func TestManifestSizeCapAndYAMLAliasBomb(t *testing.T) {
	dir := t.TempDir()

	// 1. Oversized manifest (> 10 MiB) rejected
	hugePath := filepath.Join(dir, "package-lock.json")
	f, err := os.Create(hugePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(MaxManifestFileBytes + 1024); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	if _, err := parseManifestFile(hugePath, "package-lock.json", "package-lock.json"); !errors.Is(err, ErrManifestTooLarge) {
		t.Fatalf("expected ErrManifestTooLarge, got %v", err)
	}

	// 2. Billion-laughs YAML alias bomb rejected rapidly without OOM
	var bomb strings.Builder
	bomb.WriteString("packages:\n  a: &a [\"x\", \"x\", \"x\"]\n")
	for i := 0; i < 120; i++ {
		bomb.WriteString("  k")
		bomb.WriteString(strings.Repeat("a", (i%5)+1))
		bomb.WriteString(string(rune('a'+(i%26))) + string(rune('0'+(i/26))) + ": *a\n")
	}
	bombPath := filepath.Join(dir, "pnpm-lock.yaml")
	_ = os.WriteFile(bombPath, []byte(bomb.String()), 0o600)

	start := time.Now()
	_, err = parseManifestFile(bombPath, "pnpm-lock.yaml", "pnpm-lock.yaml")
	if !errors.Is(err, ErrYAMLBomb) {
		t.Fatalf("expected ErrYAMLBomb, got %v", err)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("YAML alias bomb rejection took too long: %v", time.Since(start))
	}
}

func TestAdditionalLockfileParsers(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "go.sum"), []byte("golang.org/x/net v0.19.0 h1:abc=\ngolang.org/x/net v0.19.0/go.mod h1:def=\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "yarn.lock"), []byte("\"@scope/pkg@^1.0.0\":\n  version \"1.2.3\"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "pnpm-lock.yaml"), []byte("packages:\n  /axios@1.6.2:\n    resolution: {}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "poetry.lock"), []byte("[[package]]\nname = \"urllib3\"\nversion = \"2.0.6\"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "Pipfile.lock"), []byte(`{"default":{"requests":{"version":"==2.31.0"}}}`), 0o600)

	for _, name := range []string{"go.sum", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock"} {
		deps, err := parseManifestFile(filepath.Join(dir, name), name, name)
		if err != nil {
			t.Fatalf("%s parse error: %v", name, err)
		}
		if len(deps) != 1 {
			t.Fatalf("%s expected 1 parsed dep, got %d: %+v", name, len(deps), deps)
		}
	}
}
