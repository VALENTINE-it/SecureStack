package dependency

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/securestack/securestack/internal/scanner"
	"golang.org/x/mod/modfile"
	"golang.org/x/mod/semver"
	"gopkg.in/yaml.v3"
)

// RangeEvent represents a normalized OSV affected version range event.
type RangeEvent struct {
	Introduced string `json:"introduced,omitempty"`
	Fixed      string `json:"fixed,omitempty"`
	LastEffect string `json:"last_affected,omitempty"`
}

// Advisory represents a single OSV record for dependency matching.
type Advisory struct {
	AdvisoryID     string
	Ecosystem      string // "go" | "npm" | "pypi"
	PackageName    string
	Aliases        []string
	Severity       scanner.Severity
	CVSSScore      *float64
	CVSSVector     string
	Summary        string
	Details        string
	AffectedRanges [][]RangeEvent
	FixedVersions  []string
	AdvisoryURL    string
	SeveritySource string
}

// AdvisoryLookup provides version-pinned OSV queries without runtime package manager execution.
type AdvisoryLookup interface {
	LookupAdvisories(ctx context.Context, datasetVersion int64, ecosystem string, packageNames []string) (map[string][]Advisory, error)
}

type parsedDep struct {
	Ecosystem   string
	PackageName string
	Version     string
	FilePath    string
	Line        int
}

// Scanner statically parses Go, npm, and PyPI manifests and matches against OSV advisories.
type Scanner struct {
	lookup AdvisoryLookup
}

func NewScanner(lookup AdvisoryLookup) *Scanner {
	return &Scanner{lookup: lookup}
}

func (s *Scanner) Name() string {
	return "dependency"
}

func (s *Scanner) Scan(ctx context.Context, target scanner.ScanTarget) ([]scanner.RawFinding, error) {
	var deps []parsedDep
	err := filepath.WalkDir(target.RootDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			switch name {
			case ".git", "node_modules", "vendor", ".venv", "__pycache__":
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(target.RootDir, path)
		if err != nil {
			return nil
		}
		relPosix := filepath.ToSlash(rel)
		parsed, err := parseManifestFile(path, relPosix, name)
		if err != nil {
			return nil // Skip malformed manifest gracefully
		}
		deps = append(deps, parsed...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(deps) == 0 || s.lookup == nil {
		return nil, nil
	}

	byEco := map[string]map[string]struct{}{
		"go":   {},
		"npm":  {},
		"pypi": {},
	}
	for _, d := range deps {
		byEco[d.Ecosystem][d.PackageName] = struct{}{}
	}

	advByEco := make(map[string]map[string][]Advisory, 3)
	for eco, pkgSet := range byEco {
		if len(pkgSet) == 0 {
			continue
		}
		pkgs := make([]string, 0, len(pkgSet))
		for p := range pkgSet {
			pkgs = append(pkgs, p)
		}
		res, err := s.lookup.LookupAdvisories(ctx, target.AdvisoryDatasetVersion, eco, pkgs)
		if err != nil {
			return nil, err
		}
		advByEco[eco] = res
	}

	var findings []scanner.RawFinding
	seenFP := make(map[string]struct{})
	for _, dep := range deps {
		advList := advByEco[dep.Ecosystem][dep.PackageName]
		for _, adv := range advList {
			if !IsVersionAffected(dep.Ecosystem, dep.Version, adv.AffectedRanges) {
				continue
			}
			fp := depFingerprint(dep.Ecosystem, dep.PackageName, dep.FilePath, adv.AdvisoryID)
			if _, dup := seenFP[fp]; dup {
				continue
			}
			seenFP[fp] = struct{}{}
			var linePtr *int
			if dep.Line > 0 {
				l := dep.Line
				linePtr = &l
			}
			findings = append(findings, scanner.RawFinding{
				Fingerprint: fp,
				FindingType: scanner.FindingTypeDependency,
				Severity:    adv.Severity,
				RuleID:      adv.AdvisoryID,
				Title:       adv.Summary,
				Description: adv.Details,
				FilePath:    dep.FilePath,
				LineStart:   linePtr,
				LineEnd:     linePtr,
				Metadata: map[string]any{
					"ecosystem":         dep.Ecosystem,
					"package_name":      dep.PackageName,
					"installed_version": dep.Version,
					"fixed_versions":    adv.FixedVersions,
					"cvss_score":        adv.CVSSScore,
					"cvss_vector":       adv.CVSSVector,
					"advisory_url":      adv.AdvisoryURL,
					"aliases":           adv.Aliases,
					"severity_source":   adv.SeveritySource,
				},
			})
		}
	}
	return findings, nil
}

func depFingerprint(eco, pkg, filePath, advID string) string {
	sum := sha256.Sum256([]byte("dep:" + eco + ":" + pkg + ":" + filePath + ":" + advID))
	return hex.EncodeToString(sum[:])
}

func parseManifestFile(fullPath, relPosix, baseName string) ([]parsedDep, error) {
	data, err := os.ReadFile(fullPath)
	if err != nil {
		return nil, err
	}
	switch baseName {
	case "go.mod":
		return parseGoMod(relPosix, data)
	case "go.sum":
		return parseGoSum(relPosix, data), nil
	case "package-lock.json":
		return parsePackageLock(relPosix, data)
	case "yarn.lock":
		return parseYarnLock(relPosix, data), nil
	case "pnpm-lock.yaml":
		return parsePnpmLock(relPosix, data)
	case "requirements.txt":
		return parseRequirementsTxt(relPosix, data), nil
	case "poetry.lock":
		return parsePoetryLock(relPosix, data), nil
	case "Pipfile.lock":
		return parsePipfileLock(relPosix, data)
	default:
		return nil, nil
	}
}

func parseGoMod(rel string, data []byte) ([]parsedDep, error) {
	mf, err := modfile.Parse(rel, data, nil)
	if err != nil {
		return nil, err
	}
	var out []parsedDep
	for _, r := range mf.Require {
		out = append(out, parsedDep{
			Ecosystem:   "go",
			PackageName: r.Mod.Path,
			Version:     r.Mod.Version,
			FilePath:    rel,
			Line:        r.Syntax.Start.Line,
		})
	}
	return out, nil
}

func parseGoSum(rel string, data []byte) []parsedDep {
	var out []parsedDep
	seen := make(map[string]struct{})
	for i, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ver := strings.TrimSuffix(fields[1], "/go.mod")
		key := fields[0] + "@" + ver
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, parsedDep{
			Ecosystem:   "go",
			PackageName: fields[0],
			Version:     ver,
			FilePath:    rel,
			Line:        i + 1,
		})
	}
	return out
}

func parsePackageLock(rel string, data []byte) ([]parsedDep, error) {
	var raw struct {
		Packages map[string]struct {
			Version string `json:"version"`
		} `json:"packages"`
		Dependencies map[string]struct {
			Version string `json:"version"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	var out []parsedDep
	for k, v := range raw.Packages {
		if k == "" || v.Version == "" {
			continue
		}
		pkg := k
		if idx := strings.LastIndex(k, "node_modules/"); idx != -1 {
			pkg = k[idx+len("node_modules/"):]
		}
		out = append(out, parsedDep{Ecosystem: "npm", PackageName: pkg, Version: v.Version, FilePath: rel})
	}
	if len(out) == 0 {
		for k, v := range raw.Dependencies {
			if v.Version != "" {
				out = append(out, parsedDep{Ecosystem: "npm", PackageName: k, Version: v.Version, FilePath: rel})
			}
		}
	}
	return out, nil
}

var yarnHeaderRe = regexp.MustCompile(`^"?(@?[^@\s"]+)@[^:]+:$`)

func parseYarnLock(rel string, data []byte) []parsedDep {
	var out []parsedDep
	var curPkg string
	for i, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(line, " ") && strings.HasSuffix(trimmed, ":") {
			firstSpec := strings.Split(trimmed, ",")[0]
			firstSpec = strings.TrimSpace(strings.TrimSuffix(firstSpec, ":"))
			firstSpec = strings.Trim(firstSpec, `"`)
			if idx := strings.LastIndex(firstSpec, "@"); idx > 0 {
				curPkg = firstSpec[:idx]
			}
			continue
		}
		if curPkg != "" && strings.HasPrefix(trimmed, "version") {
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 {
				ver := strings.Trim(fields[1], `":`)
				out = append(out, parsedDep{Ecosystem: "npm", PackageName: curPkg, Version: ver, FilePath: rel, Line: i + 1})
				curPkg = ""
			}
		}
	}
	_ = yarnHeaderRe
	return out
}

func parsePnpmLock(rel string, data []byte) ([]parsedDep, error) {
	var doc struct {
		Packages map[string]any `yaml:"packages"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var out []parsedDep
	for key := range doc.Packages {
		clean := strings.TrimPrefix(key, "/")
		if idx := strings.Index(clean, "("); idx != -1 {
			clean = clean[:idx]
		}
		sep := strings.LastIndex(clean, "@")
		if sep <= 0 {
			continue
		}
		out = append(out, parsedDep{
			Ecosystem:   "npm",
			PackageName: clean[:sep],
			Version:     clean[sep+1:],
			FilePath:    rel,
		})
	}
	return out, nil
}

var reqPinRe = regexp.MustCompile(`^([A-Za-z0-9._-]+)\s*==\s*([^\s;#]+)`)

func parseRequirementsTxt(rel string, data []byte) []parsedDep {
	var out []parsedDep
	for i, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "-") {
			continue
		}
		if m := reqPinRe.FindStringSubmatch(trimmed); len(m) == 3 {
			out = append(out, parsedDep{
				Ecosystem:   "pypi",
				PackageName: normalizePyPI(m[1]),
				Version:     m[2],
				FilePath:    rel,
				Line:        i + 1,
			})
		}
	}
	return out
}

func parsePoetryLock(rel string, data []byte) []parsedDep {
	var out []parsedDep
	var curName string
	for i, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "[[package]]" {
			curName = ""
			continue
		}
		if strings.HasPrefix(trimmed, "name = ") {
			curName = strings.Trim(strings.TrimPrefix(trimmed, "name = "), `"`)
		} else if curName != "" && strings.HasPrefix(trimmed, "version = ") {
			ver := strings.Trim(strings.TrimPrefix(trimmed, "version = "), `"`)
			out = append(out, parsedDep{
				Ecosystem:   "pypi",
				PackageName: normalizePyPI(curName),
				Version:     ver,
				FilePath:    rel,
				Line:        i + 1,
			})
			curName = ""
		}
	}
	return out
}

func parsePipfileLock(rel string, data []byte) ([]parsedDep, error) {
	var doc struct {
		Default map[string]struct {
			Version string `json:"version"`
		} `json:"default"`
		Develop map[string]struct {
			Version string `json:"version"`
		} `json:"develop"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var out []parsedDep
	for name, entry := range doc.Default {
		v := strings.TrimPrefix(entry.Version, "==")
		if v != "" {
			out = append(out, parsedDep{Ecosystem: "pypi", PackageName: normalizePyPI(name), Version: v, FilePath: rel})
		}
	}
	for name, entry := range doc.Develop {
		v := strings.TrimPrefix(entry.Version, "==")
		if v != "" {
			out = append(out, parsedDep{Ecosystem: "pypi", PackageName: normalizePyPI(name), Version: v, FilePath: rel})
		}
	}
	return out, nil
}

func normalizePyPI(name string) string {
	return strings.ToLower(strings.ReplaceAll(name, "_", "-"))
}

// IsVersionAffected evaluates OSV range events using ecosystem version semantics.
func IsVersionAffected(ecosystem, installed string, ranges [][]RangeEvent) bool {
	for _, r := range ranges {
		var introduced string
		var fixed string
		var lastAffected string
		for _, ev := range r {
			if ev.Introduced != "" {
				introduced = ev.Introduced
			}
			if ev.Fixed != "" {
				fixed = ev.Fixed
			}
			if ev.LastEffect != "" {
				lastAffected = ev.LastEffect
			}
		}
		if introduced != "" && introduced != "0" {
			if compareVersion(ecosystem, installed, introduced) < 0 {
				continue
			}
		}
		if fixed != "" {
			if compareVersion(ecosystem, installed, fixed) < 0 {
				return true
			}
			continue
		}
		if lastAffected != "" {
			if compareVersion(ecosystem, installed, lastAffected) <= 0 {
				return true
			}
			continue
		}
		if introduced != "" {
			return true
		}
	}
	return false
}

func compareVersion(ecosystem, a, b string) int {
	if ecosystem == "go" || ecosystem == "npm" {
		va := ensureV(a)
		vb := ensureV(b)
		if semver.IsValid(va) && semver.IsValid(vb) {
			return semver.Compare(va, vb)
		}
	}
	return compareNumericParts(a, b)
}

func ensureV(v string) string {
	v = strings.TrimSpace(v)
	if !strings.HasPrefix(v, "v") {
		return "v" + v
	}
	return v
}

func compareNumericParts(a, b string) int {
	pa := strings.FieldsFunc(a, func(r rune) bool { return r == '.' || r == '-' || r == '+' })
	pb := strings.FieldsFunc(b, func(r rune) bool { return r == '.' || r == '-' || r == '+' })
	maxLen := len(pa)
	if len(pb) > maxLen {
		maxLen = len(pb)
	}
	for i := 0; i < maxLen; i++ {
		var sa, sb string
		if i < len(pa) {
			sa = pa[i]
		}
		if i < len(pb) {
			sb = pb[i]
		}
		na, erra := strconv.Atoi(sa)
		nb, errb := strconv.Atoi(sb)
		if erra == nil && errb == nil {
			if na < nb {
				return -1
			}
			if na > nb {
				return 1
			}
			continue
		}
		if sa < sb {
			return -1
		}
		if sa > sb {
			return 1
		}
	}
	return 0
}

// MapCVSSSeverity converts CVSS v3.1 score or OSV label to canonical Severity.
func MapCVSSSeverity(score *float64, fallbackLabel string) (scanner.Severity, string) {
	if score != nil {
		s := *score
		switch {
		case s >= 9.0:
			return scanner.SeverityCritical, "cvss"
		case s >= 7.0:
			return scanner.SeverityHigh, "cvss"
		case s >= 4.0:
			return scanner.SeverityMedium, "cvss"
		case s > 0.0:
			return scanner.SeverityLow, "cvss"
		default:
			return scanner.SeverityInfo, "cvss"
		}
	}
	switch strings.ToUpper(strings.TrimSpace(fallbackLabel)) {
	case "CRITICAL":
		return scanner.SeverityCritical, "label"
	case "HIGH":
		return scanner.SeverityHigh, "label"
	case "MODERATE", "MEDIUM":
		return scanner.SeverityMedium, "label"
	case "LOW":
		return scanner.SeverityLow, "label"
	case "INFO", "NONE":
		return scanner.SeverityInfo, "label"
	default:
		return scanner.SeverityMedium, "fallback"
	}
}
