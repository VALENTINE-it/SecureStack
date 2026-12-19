package dast

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/securestack/securestack/internal/netguard"
	"github.com/securestack/securestack/internal/scanner"
)

func TestVerifierDNSTXT(t *testing.T) {
	token, err := GenerateVerificationToken()
	if err != nil {
		t.Fatal(err)
	}
	record, expected := VerificationInstructions("example.com", VerificationMethodDNS, token)
	if record != "_securestack-verify.example.com" {
		t.Fatalf("unexpected DNS record %q", record)
	}

	v := &Verifier{
		LookupTXT: func(_ context.Context, name string) ([]string, error) {
			if name != record {
				t.Fatalf("unexpected lookup name %q", name)
			}
			return []string{"v=spf1 -all", expected}, nil
		},
	}
	if err := v.Verify(context.Background(), "example.com", VerificationMethodDNS, token); err != nil {
		t.Fatalf("expected DNS TXT verification to succeed, got %v", err)
	}

	vBad := &Verifier{
		LookupTXT: func(_ context.Context, _ string) ([]string, error) {
			return []string{"securestack-site-verification=wrong"}, nil
		},
	}
	if err := vBad.Verify(context.Background(), "example.com", VerificationMethodDNS, token); !errors.Is(err, ErrVerificationFailed) {
		t.Fatalf("expected ErrVerificationFailed for wrong TXT, got %v", err)
	}
}

func TestVerifierWellKnown(t *testing.T) {
	token := "ss-verify-test123456"
	_, expected := VerificationInstructions("app.example.com", VerificationMethodWellKnown, token)

	var mode atomic.Int32 // 0=ok, 1=404, 2=wrong, 3=oversized
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/securestack-verify.txt" {
			http.NotFound(w, r)
			return
		}
		switch mode.Load() {
		case 0:
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("\n" + expected + "\n"))
		case 1:
			http.NotFound(w, r)
		case 2:
			_, _ = w.Write([]byte("securestack-site-verification=nope\n"))
		case 3:
			_, _ = w.Write([]byte(strings.Repeat("a", MaxVerificationBodyBytes+10)))
		}
	}))
	defer ts.Close()
	tsURL, _ := url.Parse(ts.URL)

	v := &Verifier{
		HTTPClientFactory: func(_ string) *http.Client {
			return rewriteClientForTest(ts, tsURL.Host)
		},
	}
	if err := v.Verify(context.Background(), "app.example.com", VerificationMethodWellKnown, token); err != nil {
		t.Fatalf("expected well-known verification success, got %v", err)
	}
	for _, m := range []int32{1, 2, 3} {
		mode.Store(m)
		if err := v.Verify(context.Background(), "app.example.com", VerificationMethodWellKnown, token); !errors.Is(err, ErrVerificationFailed) {
			t.Fatalf("mode %d: expected ErrVerificationFailed, got %v", m, err)
		}
	}
}

func rewriteClientForTest(ts *httptest.Server, targetHost string) *http.Client {
	base := ts.Client().Transport.(*http.Transport).Clone()
	if base.TLSClientConfig == nil {
		base.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	return &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			clone := req.Clone(req.Context())
			clone.URL.Scheme = "https"
			clone.URL.Host = targetHost
			clone.Host = targetHost
			resp, err := base.RoundTrip(clone)
			if err == nil && resp != nil {
				// Restore original request URL as a real DNS-resolved connection would.
				resp.Request = req
			}
			return resp, err
		}),
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestScannerPassiveChecksAndRedactionAndScope(t *testing.T) {
	fakeAWS := "AKIA" + "IOSFODNN7EXAMPLE"
	var externalHit atomic.Bool
	var apiHits atomic.Int32

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			if r.Method == http.MethodOptions {
				w.Header().Set("Allow", "GET, HEAD, OPTIONS, TRACE")
				w.WriteHeader(http.StatusOK)
				return
			}
			w.Header().Set("Server", "nginx/1.24.0")
			w.Header().Set("X-Powered-By", "Express")
			if r.Header.Get("Origin") == "https://untrusted.invalid" {
				w.Header().Set("Access-Control-Allow-Origin", "https://untrusted.invalid")
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}
			http.SetCookie(w, &http.Cookie{Name: "sessionid", Value: "abc"})
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!doctype html><html><head><title>Index of /</title>
<link rel="stylesheet" href="https://cdn.other.example/app.css">
<script src="http://insecure.example/legacy.js"></script>
<script src="https://cdn.other.example/bundle.js"></script>
</head><body>
<a href="/api/info">API</a>
<a href="https://evil.other.example/offsite">Offsite</a>
<form method="post" action="http://plain.example/login" novalidate>
  <input type="password" name="pw">
</form>
<p>Traceback (most recent call last): ValueError</p>
<script>const k = "` + fakeAWS + `"; const ws = new WebSocket("ws://app.example.com/ws"); const gql = "/graphql";</script>
</body></html>`))
		case "/api/info":
			apiHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/robots.txt":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("User-agent: *\nDisallow: /admin/\nDisallow: /.env\n"))
		default:
			if strings.Contains(r.Host, "evil.other.example") {
				externalHit.Store(true)
			}
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	tsURL, _ := url.Parse(ts.URL)

	cfg := DefaultConfig()
	cfg.RateLimitPerSec = 100
	sc := NewScanner(cfg, []byte("test-pepper-32-bytes-minimum-ok!"))
	sc.HTTPClientFactory = func(allowedHost string) *http.Client {
		if allowedHost != "app.example.com" {
			t.Fatalf("unexpected allowedHost %q", allowedHost)
		}
		return rewriteClientForTest(ts, tsURL.Host)
	}
	sc.LookupCNAME = func(_ context.Context, host string) (string, error) {
		return "dangling.saas.example.", nil
	}
	sc.LookupIPAddr = func(_ context.Context, host string) ([]net.IPAddr, error) {
		return nil, errors.New("no such host")
	}

	findings, err := sc.Scan(context.Background(), Target{
		OrganizationID: uuid.New(),
		ProjectID:      uuid.New(),
		ScanID:         uuid.New(),
		TargetID:       uuid.New(),
		Origin:         "https://app.example.com",
		Hostname:       "app.example.com",
	})
	if err != nil {
		t.Fatalf("unexpected scan error: %v", err)
	}
	if externalHit.Load() {
		t.Fatalf("scanner crawled cross-origin link!")
	}
	if apiHits.Load() == 0 {
		t.Fatalf("expected same-origin link /api/info to be crawled")
	}

	rules := map[string]scanner.RawFinding{}
	for _, f := range findings {
		rules[f.RuleID] = f
		// Assert zero raw secret leakage across all fields
		if strings.Contains(f.Title, fakeAWS) || strings.Contains(f.Description, fakeAWS) {
			t.Fatalf("raw secret leaked in finding %s", f.RuleID)
		}
		if ev, ok := f.Metadata["evidence"].(string); ok && strings.Contains(ev, fakeAWS) {
			t.Fatalf("raw secret leaked in evidence of %s", f.RuleID)
		}
		if f.FindingType != scanner.FindingTypeDAST {
			t.Fatalf("expected FindingTypeDAST, got %s", f.FindingType)
		}
		if f.Metadata["evidence_source"] != "live_authorized_passive" {
			t.Fatalf("expected evidence_source=live_authorized_passive on %s", f.RuleID)
		}
	}

	expectedRules := []string{
		"dast-dangling-cname",
		"dast-missing-hsts",
		"dast-missing-xcto",
		"dast-missing-referrer-policy",
		"dast-missing-permissions-policy",
		"dast-missing-csp",
		"dast-clickjacking-missing-header",
		"dast-cookie-missing-secure",
		"dast-cookie-missing-httponly",
		"dast-cookie-missing-samesite",
		"dast-tech-banner-disclosure",
		"dast-insecure-cache-control",
		"dast-api-missing-ratelimit-headers",
		"dast-directory-listing",
		"dast-verbose-error-python_traceback",
		"dast-exposed-aws-key",
		"dast-form-missing-csrf-token",
		"dast-form-novalidate",
		"dast-mixed-content-form",
		"dast-password-autocomplete-hygiene",
		"dast-mixed-content-script",
		"dast-missing-sri-script",
		"dast-missing-sri-stylesheet",
		"dast-insecure-websocket",
		"dast-graphql-endpoint-referenced",
		"dast-cors-origin-reflection",
		"dast-dangerous-http-methods",
		"dast-robots-sensitive-paths",
	}
	for _, rID := range expectedRules {
		if _, ok := rules[rID]; !ok {
			t.Errorf("expected rule %q to fire", rID)
		}
	}
}

func TestProductionClientBlocksPrivateAndMetadataIPs(t *testing.T) {
	// Verify production Verifier/Scanner default path uses netguard.PinnedDialer blocking loopback/metadata.
	v := NewVerifier()
	if err := v.Verify(context.Background(), "127.0.0.1", VerificationMethodWellKnown, "tok"); !errors.Is(err, ErrVerificationFailed) {
		t.Fatalf("expected loopback well-known verification to fail, got %v", err)
	}
	d := netguard.NewPinnedDialer(nil)
	if _, err := d.DialContext(context.Background(), "tcp", "169.254.169.254:443"); !errors.Is(err, netguard.ErrSSRFBlocked) {
		t.Fatalf("expected metadata IP to be blocked by SSRF policy, got %v", err)
	}
	if _, err := netguard.SafeHTTPClient(d, []string{"example.com"}).Get("http://example.com/"); !errors.Is(err, netguard.ErrRedirectBlocked) {
		t.Fatalf("expected non-HTTPS request to be blocked, got %v", err)
	}
	if _, err := NewScanner(DefaultConfig(), nil).Scan(context.Background(), Target{
		Origin:   "http://example.com",
		Hostname: "example.com",
	}); err == nil {
		t.Fatalf("expected http:// origin to be rejected by Scanner.Scan")
	}
	_ = time.Second
}
