package netguard

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type rebindResolver struct {
	calls atomic.Int32
}

func (r *rebindResolver) LookupIPAddr(_ context.Context, _ string) ([]net.IPAddr, error) {
	n := r.calls.Add(1)
	if n == 1 {
		// First call returns public IP, second returns loopback (DNS rebinding attack)
		return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
	}
	return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
}

func TestValidateRepositoryURLAndBranch(t *testing.T) {
	valid := []string{
		"https://github.com/acme/repo.git",
		"https://gitlab.com:443/org/app",
	}
	for _, u := range valid {
		if _, err := ValidateRepositoryURL(u); err != nil {
			t.Fatalf("expected valid URL %q, got %v", u, err)
		}
	}

	invalid := []string{
		"http://github.com/acme/repo.git",
		"file:///etc/passwd",
		"https://127.0.0.1/repo.git",
		"https://169.254.169.254/latest/meta-data",
		"https://[::1]/repo.git",
		"https://2130706433/repo.git",
		"https://0x7f000001/repo.git",
		"https://user:pass@github.com/acme/repo.git",
		"https://github.com:8443/acme/repo.git",
		"https://localhost/acme/repo.git",
	}
	for _, u := range invalid {
		if _, err := ValidateRepositoryURL(u); err == nil {
			t.Fatalf("expected URL %q to be rejected", u)
		}
	}

	if err := ValidateBranchRef("main"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"-u=evil", "feat/../main", "main@{1}", "/leading", "trailing/"} {
		if err := ValidateBranchRef(bad); err == nil {
			t.Fatalf("expected branch %q to be rejected", bad)
		}
	}
}

func TestBlockedIPAndDNSRebinding(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"10.0.0.5",
		"172.16.4.2",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"64:ff9b::127.0.0.1",
		"fc00::1",
		"fe80::1",
	}
	for _, s := range blocked {
		ip := net.ParseIP(s)
		if !IsBlockedIP(ip) {
			t.Fatalf("expected IP %s to be blocked", s)
		}
	}

	// Simulate DNS rebinding: PinnedDialer blocks the loopback lookup directly
	res := &rebindResolver{}
	d := NewPinnedDialer(res)
	_, _ = d.Resolver.LookupIPAddr(context.Background(), "evil.example") // consume 1st public answer
	if _, err := d.DialContext(context.Background(), "tcp", "evil.example:443"); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked on rebinded loopback IP, got %v", err)
	}
}

func TestSafeHTTPClientBlocksUnsafeRedirects(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest", http.StatusFound)
	}))
	defer ts.Close()

	client := SafeHTTPClient(nil, []string{"api.osv.dev"})
	_, err := client.Get(ts.URL)
	if err == nil {
		t.Fatalf("expected redirect/SSRF block")
	}
}

func TestSafeHTTPClientEnforcesHop0AllowlistBeforeDial(t *testing.T) {
	dialCalled := false
	d := NewPinnedDialer(nil)
	client := SafeHTTPClient(d, []string{"api.osv.dev"})
	// Replace dialer check by wrapping resolver: if hop-0 allowlist fails first, resolver is never hit
	d.Resolver = &countingResolver{onCall: func() { dialCalled = true }}

	if _, err := client.Get("https://evil.example.com/feed.json"); !errors.Is(err, ErrRedirectBlocked) {
		t.Fatalf("expected ErrRedirectBlocked on hop-0 disallowed host, got %v", err)
	}
	if dialCalled {
		t.Fatalf("expected hop-0 allowlist to block before DNS resolution/dial")
	}
	if _, err := client.Get("http://api.osv.dev/feed.json"); !errors.Is(err, ErrRedirectBlocked) {
		t.Fatalf("expected ErrRedirectBlocked on hop-0 non-https scheme, got %v", err)
	}
}

type countingResolver struct {
	onCall func()
}

func (r *countingResolver) LookupIPAddr(_ context.Context, _ string) ([]net.IPAddr, error) {
	if r.onCall != nil {
		r.onCall()
	}
	return nil, errors.New("should not be called")
}

func TestConnectProxyRequiresAuthAndEnforcesByteCap(t *testing.T) {
	upstreamLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstreamLn.Close()
	go func() {
		for {
			c, err := upstreamLn.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, strings.Repeat("Z", 1024))
			_ = c.Close()
		}
	}()

	proxy, err := StartConnectProxy(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return net.Dial(network, upstreamLn.Addr().String())
	}, 256)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	u, err := url.Parse(proxy.URL())
	if err != nil {
		t.Fatal(err)
	}

	// 1. Missing Proxy-Authorization -> 407
	conn1, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn1, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	resp1, err := http.ReadResponse(bufio.NewReader(conn1), nil)
	_ = conn1.Close()
	if err != nil || resp1.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("expected 407 without Proxy-Authorization, got status=%v err=%v", resp1, err)
	}

	// 2. Wrong Proxy-Authorization -> 407
	conn2, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	badAuth := base64.StdEncoding.EncodeToString([]byte("ss:wrong-token"))
	_, _ = io.WriteString(conn2, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic "+badAuth+"\r\n\r\n")
	resp2, err := http.ReadResponse(bufio.NewReader(conn2), nil)
	_ = conn2.Close()
	if err != nil || resp2.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("expected 407 with wrong Proxy-Authorization, got status=%v err=%v", resp2, err)
	}

	// 3. Valid Proxy-Authorization -> 200 Connection Established & byte cap enforced
	conn3, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer conn3.Close()
	goodAuth := base64.StdEncoding.EncodeToString([]byte("ss:" + proxy.AuthToken()))
	_, _ = io.WriteString(conn3, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic "+goodAuth+"\r\n\r\n")
	br := bufio.NewReader(conn3)
	resp3, err := http.ReadResponse(br, nil)
	if err != nil || resp3.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with valid Proxy-Authorization, got status=%v err=%v", resp3, err)
	}
	received, _ := io.ReadAll(br)
	if len(received) > 256 {
		t.Fatalf("expected proxy byte cap <= 256, got %d bytes", len(received))
	}
}

type staticResolver struct {
	ips []net.IPAddr
}

func (s *staticResolver) LookupIPAddr(_ context.Context, _ string) ([]net.IPAddr, error) {
	return s.ips, nil
}

func TestPinnedDialerNAT64DNS64Handling(t *testing.T) {
	// Malicious NAT64 embedding loopback/metadata/private IPv4 MUST still be blocked with ErrSSRFBlocked.
	for _, malicious := range []string{
		"64:ff9b::127.0.0.1",
		"64:ff9b::169.254.169.254",
		"64:ff9b::10.0.0.1",
	} {
		d := NewPinnedDialer(&staticResolver{ips: []net.IPAddr{
			{IP: net.ParseIP("20.87.245.0")},
			{IP: net.ParseIP(malicious)},
		}})
		if _, err := d.DialContext(context.Background(), "tcp", "github.com:443"); !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("expected ErrSSRFBlocked for NAT64 private IP %s, got %v", malicious, err)
		}
	}

	// Legitimate DNS64 dual-stack response (e.g., public IPv4 + NAT64 public IPv4) passes validation.
	// Use a short-timeout dial context against localhost? No, use a canceled context after validation
	// or check that public NAT64 does NOT return ErrSSRFBlocked.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	d := NewPinnedDialer(&staticResolver{ips: []net.IPAddr{
		{IP: net.ParseIP("20.87.245.0")},
		{IP: net.ParseIP("64:ff9b::1457:f500")},
	}})
	d.Timeout = 50 * time.Millisecond
	_, err := d.DialContext(ctx, "tcp", "github.com:443")
	if errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected DNS64 public NAT64 address not to trigger ErrSSRFBlocked, got %v", err)
	}
}

func TestValidateWebsiteOrigin(t *testing.T) {
	validCases := map[string]string{
		"https://example.com":         "https://example.com",
		"https://EXAMPLE.COM/":        "https://example.com",
		"https://app.example.org:443": "https://app.example.org",
		"https://sub.domain.test.":    "https://sub.domain.test",
	}
	for raw, want := range validCases {
		u, got, err := ValidateWebsiteOrigin(raw)
		if err != nil {
			t.Fatalf("expected valid website origin %q, got error %v", raw, err)
		}
		if got != want || u == nil || u.String() != want {
			t.Fatalf("ValidateWebsiteOrigin(%q) = (%v, %q), want %q", raw, u, got, want)
		}
	}

	invalid := []string{
		"",
		"http://example.com",
		"ftp://example.com",
		"https://example.com:8443",
		"https://example.com/path",
		"https://example.com?a=1",
		"https://example.com#frag",
		"https://user:pass@example.com",
		"https://127.0.0.1",
		"https://169.254.169.254",
		"https://10.0.0.1",
		"https://[::1]",
		"https://2130706433",
		"https://0x7f000001",
		"https://localhost",
		"https://service.internal",
		"https://printer.local",
		"https://intranet",
	}
	for _, raw := range invalid {
		if _, _, err := ValidateWebsiteOrigin(raw); !errors.Is(err, ErrInvalidWebsiteOrigin) {
			t.Fatalf("expected ErrInvalidWebsiteOrigin for %q, got %v", raw, err)
		}
	}
}
