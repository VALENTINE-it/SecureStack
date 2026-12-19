package dast

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/securestack/securestack/internal/netguard"
	"github.com/securestack/securestack/internal/scanner"
)

// Config bounds passive crawling and per-request timeouts.
type Config struct {
	MaxPages         int
	MaxDepth         int
	RateLimitPerSec  int
	RequestTimeout   time.Duration
	MaxResponseBytes int64
}

// DefaultConfig returns conservative read-only passive scan defaults.
func DefaultConfig() Config {
	return Config{
		MaxPages:         25,
		MaxDepth:         2,
		RateLimitPerSec:  5,
		RequestTimeout:   15 * time.Second,
		MaxResponseBytes: 2 << 20, // 2 MiB
	}
}

// Target represents an already-verified public HTTPS origin to scan passively.
type Target struct {
	OrganizationID uuid.UUID
	ProjectID      uuid.UUID
	ScanID         uuid.UUID
	TargetID       uuid.UUID
	Origin         string
	Hostname       string
}

// Scanner performs strictly passive, read-only (GET/HEAD/OPTIONS) security posture checks
// on domain-verified public HTTPS origins.
type Scanner struct {
	Config            Config
	SecretPepper      []byte
	HTTPClientFactory func(allowedHost string) *http.Client
	LookupCNAME       func(ctx context.Context, host string) (string, error)
	LookupIPAddr      func(ctx context.Context, host string) ([]net.IPAddr, error)
	Now               func() time.Time
}

// NewScanner returns a production passive DAST scanner backed by netguard.
func NewScanner(cfg Config, pepper []byte) *Scanner {
	def := DefaultConfig()
	if cfg.MaxPages <= 0 {
		cfg.MaxPages = def.MaxPages
	}
	if cfg.MaxDepth < 0 {
		cfg.MaxDepth = def.MaxDepth
	}
	if cfg.RateLimitPerSec <= 0 {
		cfg.RateLimitPerSec = def.RateLimitPerSec
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = def.RequestTimeout
	}
	if cfg.MaxResponseBytes <= 0 {
		cfg.MaxResponseBytes = def.MaxResponseBytes
	}
	return &Scanner{
		Config:       cfg,
		SecretPepper: append([]byte(nil), pepper...),
	}
}

func (s *Scanner) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Scanner) httpClient(hostname string) *http.Client {
	if s.HTTPClientFactory != nil {
		return s.HTTPClientFactory(hostname)
	}
	client := netguard.SafeHTTPClient(netguard.NewPinnedDialer(nil), []string{hostname})
	client.Timeout = s.Config.RequestTimeout
	return client
}

type crawlItem struct {
	rawURL string
	depth  int
}

var (
	hrefRegex   = regexp.MustCompile(`(?i)\b(?:href|action)\s*=\s*["']([^"'#]+)["']`)
	scriptSrcRe = regexp.MustCompile(`(?i)<script\b[^>]*\bsrc\s*=\s*["']([^"'#]+)["']`)
)

// Scan crawls up to MaxPages same-origin endpoints using read-only GET requests, performs
// passive header/TLS/DNS/CORS/content posture checks, and returns deduplicated findings.
func (s *Scanner) Scan(ctx context.Context, target Target) ([]scanner.RawFinding, error) {
	origin := strings.TrimRight(strings.TrimSpace(target.Origin), "/")
	originURL, err := url.Parse(origin)
	if err != nil || originURL.Scheme != "https" || originURL.Hostname() == "" {
		return nil, fmt.Errorf("invalid scan origin")
	}
	hostname := strings.ToLower(strings.TrimSuffix(originURL.Hostname(), "."))
	if target.Hostname != "" {
		hostname = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(target.Hostname), "."))
	}

	client := s.httpClient(hostname)
	interval := time.Second / time.Duration(s.Config.RateLimitPerSec)
	var lastReq time.Time

	waitRate := func() error {
		if interval <= 0 {
			return nil
		}
		if !lastReq.IsZero() {
			wait := time.Until(lastReq.Add(interval))
			if wait > 0 {
				t := time.NewTimer(wait)
				defer t.Stop()
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-t.C:
				}
			}
		}
		lastReq = time.Now()
		return nil
	}

	seenFindings := make(map[string]struct{})
	var findings []scanner.RawFinding
	addFinding := func(f scanner.RawFinding) {
		if _, exists := seenFindings[f.Fingerprint]; exists {
			return
		}
		seenFindings[f.Fingerprint] = struct{}{}
		findings = append(findings, f)
	}

	// 1. Passive DNS CNAME dangling record check (#40)
	for _, f := range s.checkDanglingCNAME(ctx, origin, hostname) {
		addFinding(f)
	}

	// 2. Scope-pinned read-only crawl
	rootURL := origin + "/"
	visited := map[string]bool{rootURL: true}
	queue := []crawlItem{{rawURL: rootURL, depth: 0}}
	pagesScanned := 0
	var rootHeaders http.Header

	for len(queue) > 0 && pagesScanned < s.Config.MaxPages {
		if err := ctx.Err(); err != nil {
			return findings, err
		}
		item := queue[0]
		queue = queue[1:]

		if err := waitRate(); err != nil {
			return findings, err
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, item.rawURL, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "SecureStack-PassiveScanner/1.0")
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8")

		resp, err := client.Do(req)
		if err != nil {
			// Fail the scan if the root page itself cannot be reached.
			if pagesScanned == 0 {
				return nil, fmt.Errorf("fetch target root failed: %w", err)
			}
			continue
		}

		body, _ := io.ReadAll(io.LimitReader(resp.Body, s.Config.MaxResponseBytes))
		_ = resp.Body.Close()

		// Enforce same-origin after any allowed redirect
		if resp.Request != nil && resp.Request.URL != nil {
			if !sameOrigin(originURL, resp.Request.URL) {
				continue
			}
		}

		pagesScanned++
		if item.rawURL == rootURL {
			rootHeaders = resp.Header.Clone()
		}

		pageFindings := s.analyzeResponse(origin, item.rawURL, resp, body)
		for _, f := range pageFindings {
			addFinding(f)
		}

		// Discover same-origin HTML links for passive crawling
		contentType := strings.ToLower(resp.Header.Get("Content-Type"))
		if item.depth < s.Config.MaxDepth && (strings.Contains(contentType, "text/html") || strings.Contains(contentType, "xhtml")) {
			nextURLs := extractSameOriginLinks(originURL, item.rawURL, body)
			for _, u := range nextURLs {
				if len(visited) >= s.Config.MaxPages*3 {
					break
				}
				if !visited[u] {
					visited[u] = true
					queue = append(queue, crawlItem{rawURL: u, depth: item.depth + 1})
				}
			}
		}
	}

	// 3. Single passive CORS header inspection on root with untrusted Origin (#41)
	if err := waitRate(); err == nil {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rootURL, nil)
		if err == nil {
			req.Header.Set("User-Agent", "SecureStack-PassiveScanner/1.0")
			req.Header.Set("Origin", "https://untrusted.invalid")
			if resp, derr := client.Do(req); derr == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				for _, f := range checkCORSHeaders(origin, rootURL, resp.Header, "https://untrusted.invalid") {
					addFinding(f)
				}
			}
		}
	}

	// 4. Single read-only OPTIONS / check for dangerous HTTP methods (#8)
	if err := waitRate(); err == nil {
		req, err := http.NewRequestWithContext(ctx, http.MethodOptions, rootURL, nil)
		if err == nil {
			req.Header.Set("User-Agent", "SecureStack-PassiveScanner/1.0")
			if resp, derr := client.Do(req); derr == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				for _, f := range checkAllowedMethods(origin, rootURL, resp.Header) {
					addFinding(f)
				}
			}
		}
	}

	// 5. Passive robots.txt inspection for disclosed sensitive paths (#22, #54, #56)
	robotsURL := origin + "/robots.txt"
	if err := waitRate(); err == nil {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, robotsURL, nil)
		if err == nil {
			req.Header.Set("User-Agent", "SecureStack-PassiveScanner/1.0")
			if resp, derr := client.Do(req); derr == nil {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK && strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/plain") {
					for _, f := range checkRobotsTxt(origin, robotsURL, string(body)) {
						addFinding(f)
					}
				}
			}
		}
	}

	// Ensure root-level CORS findings are also checked if root already returned ACAO
	if rootHeaders != nil {
		for _, f := range checkCORSHeaders(origin, rootURL, rootHeaders, "") {
			addFinding(f)
		}
	}

	return findings, nil
}

func sameOrigin(originURL, candidate *url.URL) bool {
	if originURL == nil || candidate == nil {
		return false
	}
	if !strings.EqualFold(originURL.Scheme, candidate.Scheme) {
		return false
	}
	if !strings.EqualFold(strings.TrimSuffix(originURL.Hostname(), "."), strings.TrimSuffix(candidate.Hostname(), ".")) {
		return false
	}
	p1 := originURL.Port()
	if p1 == "" {
		p1 = "443"
	}
	p2 := candidate.Port()
	if p2 == "" {
		p2 = "443"
	}
	return p1 == p2
}

func extractSameOriginLinks(originURL *url.URL, pageURL string, body []byte) []string {
	base, err := url.Parse(pageURL)
	if err != nil {
		return nil
	}
	var out []string
	seen := make(map[string]bool)

	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.HasPrefix(raw, "javascript:") || strings.HasPrefix(raw, "mailto:") || strings.HasPrefix(raw, "data:") || strings.HasPrefix(raw, "tel:") {
			return
		}
		ref, err := url.Parse(raw)
		if err != nil {
			return
		}
		resolved := base.ResolveReference(ref)
		resolved.Fragment = ""
		if !sameOrigin(originURL, resolved) {
			return
		}
		norm := resolved.String()
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}

	for _, m := range hrefRegex.FindAllSubmatch(body, 200) {
		if len(m) >= 2 {
			add(string(m[1]))
		}
	}
	for _, m := range scriptSrcRe.FindAllSubmatch(body, 50) {
		if len(m) >= 2 {
			add(string(m[1]))
		}
	}
	return out
}

func fingerprint(ruleID, origin, pageURL string) string {
	path := "/"
	if u, err := url.Parse(pageURL); err == nil {
		if u.Path != "" {
			path = u.Path
		}
	}
	sum := sha256.Sum256([]byte(ruleID + "|" + strings.ToLower(origin) + "|" + path))
	return "dast:" + hex.EncodeToString(sum[:16])
}
