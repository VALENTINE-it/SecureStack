package netguard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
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
