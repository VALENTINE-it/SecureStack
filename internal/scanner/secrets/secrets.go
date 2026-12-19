package secrets

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/securestack/securestack/internal/scanner"
)

const (
	MaxFileSizeBytes = 1024 * 1024 // 1 MiB
	MaxSnippetRunes  = 200
)

type ruleDef struct {
	ID              string
	Title           string
	Description     string
	Severity        scanner.Severity
	Pattern         *regexp.Regexp
	FastHint        func([]byte) bool
	MatchGroup      int
	RequireEntropy  bool
	MinEntropy      float64
	IsPEM           bool
	ContextKeywords []string
}

var builtInRules = []ruleDef{
	{
		ID:          "pem-private-key",
		Title:       "Asymmetric Private Key Material Committed",
		Description: "PEM-encoded private key material detected in source tree.",
		Severity:    scanner.SeverityCritical,
		Pattern:     regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
		FastHint:    func(b []byte) bool { return bytes.Contains(b, []byte("PRIVATE KEY-----")) },
		IsPEM:       true,
	},
	{
		ID:          "aws-access-key-id",
		Title:       "Hardcoded AWS Access Key ID",
		Description: "AWS IAM Access Key ID detected in source code.",
		Severity:    scanner.SeverityCritical,
		Pattern:     regexp.MustCompile(`\b((?:AKIA|ASIA)[0-9A-Z]{16})\b`),
		FastHint:    func(b []byte) bool { return bytes.Contains(b, []byte("AKIA")) || bytes.Contains(b, []byte("ASIA")) },
		MatchGroup:  1,
	},
	{
		ID:          "github-token",
		Title:       "Hardcoded GitHub Personal Access or OAuth Token",
		Description: "GitHub token detected in source code.",
		Severity:    scanner.SeverityHigh,
		Pattern:     regexp.MustCompile(`\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`),
		FastHint:    func(b []byte) bool { return bytes.Contains(b, []byte("gh")) || bytes.Contains(b, []byte("github_pat_")) },
		MatchGroup:  1,
	},
	{
		ID:          "gitlab-pat",
		Title:       "Hardcoded GitLab Personal Access Token",
		Description: "GitLab token detected in source code.",
		Severity:    scanner.SeverityHigh,
		Pattern:     regexp.MustCompile(`\b(glpat-[A-Za-z0-9_-]{20,})\b`),
		FastHint:    func(b []byte) bool { return bytes.Contains(b, []byte("glpat-")) },
		MatchGroup:  1,
	},
	{
		ID:          "stripe-live-secret-key",
		Title:       "Hardcoded Stripe Live Secret Key",
		Description: "Production Stripe secret API key detected.",
		Severity:    scanner.SeverityCritical,
		Pattern:     regexp.MustCompile(`\b(sk_live_[A-Za-z0-9]{16,}|rk_live_[A-Za-z0-9]{16,})\b`),
		FastHint:    func(b []byte) bool { return bytes.Contains(b, []byte("sk_live_")) || bytes.Contains(b, []byte("rk_live_")) },
		MatchGroup:  1,
	},
	{
		ID:          "stripe-test-secret-key",
		Title:       "Hardcoded Stripe Test Secret Key",
		Description: "Sandbox Stripe secret API key detected.",
		Severity:    scanner.SeverityMedium,
		Pattern:     regexp.MustCompile(`\b(sk_test_[A-Za-z0-9]{16,})\b`),
		FastHint:    func(b []byte) bool { return bytes.Contains(b, []byte("sk_test_")) },
		MatchGroup:  1,
	},
	{
		ID:          "slack-token",
		Title:       "Hardcoded Slack API Token",
		Description: "Slack bot/user/app token detected.",
		Severity:    scanner.SeverityHigh,
		Pattern:     regexp.MustCompile(`\b(xox[baprs]-[0-9A-Za-z-]{10,})\b`),
		FastHint:    func(b []byte) bool { return bytes.Contains(b, []byte("xox")) },
		MatchGroup:  1,
	},
	{
		ID:          "db-dsn-password",
		Title:       "Database Connection String with Embedded Password",
		Description: "Database URI containing embedded authentication credentials.",
		Severity:    scanner.SeverityHigh,
		Pattern:     regexp.MustCompile(`(?i)\b((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis)://[^:\s/]+:[^@\s]{4,}@[^\s"'` + "`" + `]+)`),
		FastHint:    func(b []byte) bool { return bytes.Contains(b, []byte("://")) && bytes.Contains(b, []byte("@")) },
		MatchGroup:  1,
	},
	{
		ID:             "generic-high-entropy-secret",
		Title:          "High-Entropy Credential Assignment",
		Description:    "High-entropy literal assigned to a sensitive credential identifier.",
		Severity:       scanner.SeverityMedium,
		Pattern:        regexp.MustCompile(`(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd|bearer)\b\s*[:=]\s*["']([A-Za-z0-9+/=_-]{16,})["']`),
		FastHint:       func(b []byte) bool { return bytes.IndexByte(b, '=') != -1 || bytes.IndexByte(b, ':') != -1 },
		MatchGroup:     1,
		RequireEntropy: true,
		MinEntropy:     3.5,
	},
}

var (
	uuidPattern      = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	hexHashPattern   = regexp.MustCompile(`(?i)^[0-9a-f]{32,}$`)
	envVarRefPattern = regexp.MustCompile(`^\$[A-Z_][A-Z0-9_]*$`)
	placeholderWords = []string{"example", "changeme", "change_me", "dev_only", "dev-only", "dummy", "placeholder", "your_key", "your-api-key", "test_key", "xxxx", "000000", "111111"}
)

type span struct {
	start int
	end   int
}

// Scanner detects hardcoded credentials using linear-time Go RE2 + entropy heuristics
// and emits strictly zero-prefix [REDACTED] findings.
type Scanner struct {
	pepper []byte
}

func NewScanner(pepper []byte) (*Scanner, error) {
	if len(pepper) < 32 {
		return nil, errors.New("secret pepper must be >= 32 bytes")
	}
	buf := make([]byte, len(pepper))
	copy(buf, pepper)
	return &Scanner{pepper: buf}, nil
}

func (s *Scanner) Name() string {
	return "secrets"
}

func (s *Scanner) Scan(ctx context.Context, target scanner.ScanTarget) ([]scanner.RawFinding, error) {
	var findings []scanner.RawFinding
	seenFP := make(map[string]struct{})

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
		if isIgnoredLockOrNoiseFile(name) {
			return nil
		}

		info, err := d.Info()
		if err != nil || info.Size() == 0 || info.Size() > MaxFileSizeBytes {
			return nil
		}

		rawBytes, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		defer clear(rawBytes)

		if isBinaryContent(rawBytes) {
			return nil
		}

		rel, err := filepath.Rel(target.RootDir, path)
		if err != nil {
			return nil
		}
		relPosix := filepath.ToSlash(rel)

		fileFindings := s.scanBytes(target.OrganizationID, target.ProjectID, relPosix, rawBytes)
		for _, f := range fileFindings {
			if _, ok := seenFP[f.Fingerprint]; ok {
				continue
			}
			seenFP[f.Fingerprint] = struct{}{}
			findings = append(findings, f)
		}
		return nil
	})
	return findings, err
}

func (s *Scanner) scanBytes(orgID, projectID uuid.UUID, relPath string, content []byte) []scanner.RawFinding {
	var out []scanner.RawFinding

	// 1. Multi-line PEM detection first (collapses to "[REDACTED]" and tracks byte spans)
	pemRule := builtInRules[0]
	var pemSpans []span
	if pemRule.FastHint == nil || pemRule.FastHint(content) {
		for _, loc := range pemRule.Pattern.FindAllIndex(content, -1) {
			matchBytes := content[loc[0]:loc[1]]
			if !isPlausiblePEMBlock(matchBytes) {
				continue
			}
			pemSpans = append(pemSpans, span{start: loc[0], end: loc[1]})
			lineStart := 1 + bytes.Count(content[:loc[0]], []byte{'\n'})
			lineEnd := 1 + bytes.Count(content[:loc[1]], []byte{'\n'})
			fp := s.fingerprint(orgID, projectID, pemRule.ID, relPath, matchBytes)
			sev, isTestOrDoc := adjustPathSeverity(pemRule.Severity, relPath)
			meta := map[string]any{
				"redacted_preview": "[REDACTED]",
				"redacted_snippet": "[REDACTED]",
			}
			if isTestOrDoc {
				meta["path_context"] = "test_or_doc"
			}
			ls, le := lineStart, lineEnd
			out = append(out, scanner.RawFinding{
				Fingerprint: fp,
				FindingType: scanner.FindingTypeSecret,
				Severity:    sev,
				RuleID:      pemRule.ID,
				Title:       pemRule.Title,
				Description: pemRule.Description,
				FilePath:    relPath,
				LineStart:   &ls,
				LineEnd:     &le,
				Metadata:    meta,
			})
		}
	}

	// 2. Single-line scan across remaining rules
	lineNum := 0
	for offset := 0; offset < len(content); {
		lineNum++
		nlRel := bytes.IndexByte(content[offset:], '\n')
		var lineEndOffset, nextOffset int
		if nlRel == -1 {
			lineEndOffset = len(content)
			nextOffset = len(content)
		} else {
			lineEndOffset = offset + nlRel
			nextOffset = lineEndOffset + 1
		}

		lineBytes := bytes.TrimSuffix(content[offset:lineEndOffset], []byte{'\r'})
		lineLen := len(lineBytes)
		lineOffset := offset
		offset = nextOffset
		if lineLen == 0 {
			continue
		}

		type lineMatch struct {
			rule  ruleDef
			start int
			end   int
		}
		var matches []lineMatch
		var allSpans []span
		benignChecked := false
		benign := false

		for _, rule := range builtInRules[1:] {
			if rule.FastHint != nil && !rule.FastHint(lineBytes) {
				continue
			}
			// Only suppress generic high-entropy matches on benign lines (e.g. os.Getenv fallbacks);
			// explicit provider tokens/DSNs must never be bypassed by benign line context (GAP-D07).
			if rule.ID == "generic-high-entropy-secret" {
				if !benignChecked {
					benign = isBenignLine(lineBytes)
					benignChecked = true
				}
				if benign {
					continue
				}
			}
			locs := rule.Pattern.FindAllSubmatchIndex(lineBytes, -1)
			for _, loc := range locs {
				g := rule.MatchGroup
				if len(loc) <= 2*g+1 || loc[2*g] < 0 {
					continue
				}
				ms, me := loc[2*g], loc[2*g+1]
				secretSlice := lineBytes[ms:me]
				if isBenignMatch(rule, secretSlice) {
					continue
				}
				matches = append(matches, lineMatch{rule: rule, start: ms, end: me})
				allSpans = append(allSpans, span{start: ms, end: me})
			}
		}
		if len(matches) == 0 {
			continue
		}

		// Merge any PEM spans overlapping this line so same-line PEM + token leaks zero PEM bytes (GAP-D07)
		lineAbsEnd := lineOffset + lineLen
		for _, psp := range pemSpans {
			if psp.end > lineOffset && psp.start < lineAbsEnd {
				relStart := psp.start - lineOffset
				if relStart < 0 {
					relStart = 0
				}
				relEnd := psp.end - lineOffset
				if relEnd > lineLen {
					relEnd = lineLen
				}
				if relEnd > relStart {
					allSpans = append(allSpans, span{start: relStart, end: relEnd})
				}
			}
		}

		// Redact ALL secret spans on the line BEFORE truncating to 200 runes
		redactedSnippet := redactLineAndTruncate(lineBytes, allSpans, MaxSnippetRunes)

		for _, m := range matches {
			secretSlice := lineBytes[m.start:m.end]
			fp := s.fingerprint(orgID, projectID, m.rule.ID, relPath, secretSlice)
			sev, isTestOrDoc := adjustPathSeverity(m.rule.Severity, relPath)
			meta := map[string]any{
				"redacted_preview": "[REDACTED]",
				"redacted_snippet": redactedSnippet,
			}
			if isTestOrDoc {
				meta["path_context"] = "test_or_doc"
			}
			ls, le := lineNum, lineNum
			out = append(out, scanner.RawFinding{
				Fingerprint: fp,
				FindingType: scanner.FindingTypeSecret,
				Severity:    sev,
				RuleID:      m.rule.ID,
				Title:       m.rule.Title,
				Description: m.rule.Description,
				FilePath:    relPath,
				LineStart:   &ls,
				LineEnd:     &le,
				Metadata:    meta,
			})
		}
	}

	return out
}

// redactLineAndTruncate merges overlapping spans, replaces all secrets on the line
// completely with "[REDACTED]" (zero prefix/suffix chars), and truncates to maxRunes
// after redaction without ever splitting "[REDACTED]".
func redactLineAndTruncate(line []byte, spans []span, maxRunes int) string {
	if len(spans) == 0 {
		return truncateRunes(string(line), maxRunes)
	}
	sorted := make([]span, len(spans))
	copy(sorted, spans)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].start == sorted[j].start {
			return sorted[i].end < sorted[j].end
		}
		return sorted[i].start < sorted[j].start
	})

	var merged []span
	for _, sp := range sorted {
		if len(merged) == 0 || sp.start > merged[len(merged)-1].end {
			merged = append(merged, sp)
		} else if sp.end > merged[len(merged)-1].end {
			merged[len(merged)-1].end = sp.end
		}
	}

	var b strings.Builder
	cursor := 0
	for _, sp := range merged {
		if sp.start > cursor {
			b.Write(line[cursor:sp.start])
		}
		b.WriteString("[REDACTED]")
		cursor = sp.end
	}
	if cursor < len(line) {
		b.Write(line[cursor:])
	}

	return truncateRunes(b.String(), maxRunes)
}

func truncateRunes(s string, maxRunes int) string {
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	var count int
	for idx := range s {
		if count == maxRunes {
			prefix := s[:idx]
			// Ensure we never truncate mid-placeholder
			if lastOpen := strings.LastIndex(prefix, "[REDACTED"); lastOpen != -1 && !strings.HasSuffix(prefix[lastOpen:], "[REDACTED]") {
				prefix = prefix[:lastOpen] + "[REDACTED]"
			}
			return prefix
		}
		count++
	}
	return s
}

func (s *Scanner) fingerprint(orgID, projectID uuid.UUID, ruleID, filePath string, rawSecret []byte) string {
	mac := hmac.New(sha256.New, s.pepper)
	mac.Write([]byte(orgID.String()))
	mac.Write([]byte{':'})
	mac.Write([]byte(projectID.String()))
	mac.Write([]byte{':'})
	mac.Write([]byte(ruleID))
	mac.Write([]byte{':'})
	mac.Write([]byte(filePath))
	mac.Write([]byte{':'})
	mac.Write(rawSecret)
	sum := mac.Sum(nil)
	defer clear(sum)
	return hex.EncodeToString(sum)
}

func isBinaryContent(data []byte) bool {
	limit := len(data)
	if limit > 8192 {
		limit = 8192
	}
	return bytes.IndexByte(data[:limit], 0) != -1
}

func isIgnoredLockOrNoiseFile(name string) bool {
	lower := strings.ToLower(name)
	switch lower {
	case "go.sum", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "pipfile.lock":
		return true
	default:
		return strings.HasSuffix(lower, ".min.js") || strings.HasSuffix(lower, ".min.css")
	}
}

func isBenignLine(line []byte) bool {
	lower := strings.ToLower(string(line))
	if strings.Contains(lower, "data:image/") || strings.Contains(lower, ";base64,") {
		return true
	}
	if strings.Contains(lower, "sha256-") || strings.Contains(lower, "sha512-") || strings.Contains(lower, "integrity") {
		return true
	}
	if strings.Contains(lower, "os.getenv(") || strings.Contains(lower, "process.env.") || strings.Contains(lower, "os.environ") {
		return true
	}
	return false
}

func isBenignMatch(rule ruleDef, secret []byte) bool {
	s := string(secret)
	lower := strings.ToLower(s)
	if rule.ID == "db-dsn-password" {
		// Scope placeholder checks strictly to the password segment (between ':' and '@')
		// so usernames like 'postgres' or hostnames like 'db.example.com' do not suppress real credentials (GAP-D07).
		schemeSep := strings.Index(lower, "://")
		atIdx := strings.LastIndex(lower, "@")
		if schemeSep == -1 || atIdx <= schemeSep+3 {
			return false
		}
		userinfo := lower[schemeSep+3 : atIdx]
		colonIdx := strings.Index(userinfo, ":")
		if colonIdx == -1 {
			return true
		}
		pass := userinfo[colonIdx+1:]
		rawPass := s[schemeSep+3+colonIdx+1 : atIdx]
		if (strings.HasPrefix(pass, "<") && strings.HasSuffix(pass, ">")) ||
			(strings.HasPrefix(pass, "${") && strings.HasSuffix(pass, "}")) ||
			(strings.HasPrefix(pass, "{{") && strings.HasSuffix(pass, "}}")) ||
			envVarRefPattern.MatchString(rawPass) {
			return true
		}
		if pass == "password" || pass == "postgres" || pass == "secret" {
			return true
		}
		for _, w := range placeholderWords {
			if strings.Contains(pass, w) {
				return true
			}
		}
		return false
	}
	for _, w := range placeholderWords {
		if strings.Contains(lower, w) {
			return true
		}
	}
	if uuidPattern.MatchString(s) {
		return true
	}
	if rule.ID == "generic-high-entropy-secret" {
		if hexHashPattern.MatchString(s) && len(s) >= 32 {
			// Skip pure hex SHA digests without explicit secret prefix
			return true
		}
		if shannonEntropy(secret) < rule.MinEntropy {
			return true
		}
	}
	return false
}

func shannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	n := float64(len(data))
	var ent float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

// isPlausiblePEMBlock rejects stub documentation PEM markers (e.g. "SECRET")
// and source-code string-concatenated expressions (e.g. `" + pemBody + "`).
func isPlausiblePEMBlock(match []byte) bool {
	endIdx := bytes.Index(match, []byte("-----END"))
	if endIdx <= 0 {
		return false
	}
	beginPrefix := bytes.Index(match[:endIdx], []byte("-----BEGIN "))
	if beginPrefix < 0 {
		return false
	}
	afterBegin := beginPrefix + len("-----BEGIN ")
	headerCloseRel := bytes.Index(match[afterBegin:endIdx], []byte("-----"))
	if headerCloseRel < 0 {
		return false
	}
	bodyStart := afterBegin + headerCloseRel + len("-----")
	body := match[bodyStart:endIdx]
	if bytes.ContainsAny(body, "\"'`") {
		return false
	}
	var compact int
	for _, b := range body {
		if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
			compact++
		}
	}
	return compact >= 24
}

func adjustPathSeverity(base scanner.Severity, relPath string) (scanner.Severity, bool) {
	lower := strings.ToLower(relPath)
	baseName := lower
	if slash := strings.LastIndex(lower, "/"); slash >= 0 {
		baseName = lower[slash+1:]
	}
	isTestOrDoc := strings.Contains(lower, "test/") ||
		strings.Contains(lower, "tests/") ||
		strings.Contains(lower, "fixtures/") ||
		strings.Contains(lower, "examples/") ||
		strings.HasSuffix(baseName, "_test.go") ||
		strings.Contains(baseName, ".test.") ||
		strings.Contains(baseName, ".spec.") ||
		strings.HasSuffix(baseName, ".md") ||
		strings.HasSuffix(baseName, ".example")
	if !isTestOrDoc {
		return base, false
	}
	switch base {
	case scanner.SeverityCritical:
		return scanner.SeverityMedium, true
	case scanner.SeverityHigh:
		return scanner.SeverityLow, true
	case scanner.SeverityMedium:
		return scanner.SeverityLow, true
	default:
		return base, true
	}
}
