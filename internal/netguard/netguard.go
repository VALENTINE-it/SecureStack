package netguard

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

var (
	ErrInvalidRepoURL       = errors.New("repository_url must be https:// on port 443 with a non-IP hostname")
	ErrInvalidWebsiteOrigin = errors.New("website origin must be https:// on port 443 with a public non-IP hostname")
	ErrInvalidBranchRef     = errors.New("invalid git branch reference")
	ErrSSRFBlocked          = errors.New("destination IP address blocked by SSRF policy")
	ErrRedirectBlocked      = errors.New("HTTP redirect blocked by security policy")
)

var branchRefRegex = regexp.MustCompile(`^[a-zA-Z0-9._/-]{1,255}$`)

var nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")

func extractNAT64EmbeddedIPv4(addr netip.Addr) (netip.Addr, bool) {
	if !addr.Is6() || !nat64WellKnownPrefix.Contains(addr) {
		return netip.Addr{}, false
	}
	b := addr.As16()
	return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
}

var blockedCIDRs = mustParseCIDRs(
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.0.2.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"::/128",
	"::1/128",
	"::ffff:0:0/96",
	"64:ff9b::/96",
	"64:ff9b:1::/48",
	"100::/64",
	"fc00::/7",
	"fe80::/10",
	"ff00::/8",
	"2001:db8::/32",
)

func mustParseCIDRs(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

// IsBlockedIP checks an address (including unmapped IPv4-in-IPv6) against the SSRF deny-list.
func IsBlockedIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	for _, p := range blockedCIDRs {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ValidateRepositoryURL enforces HTTPS-only, port 443, no embedded userinfo, and no IP literals.
func ValidateRepositoryURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, ErrInvalidRepoURL
	}
	if !strings.EqualFold(u.Scheme, "https") || u.User != nil {
		return nil, ErrInvalidRepoURL
	}
	if port := u.Port(); port != "" && port != "443" {
		return nil, ErrInvalidRepoURL
	}
	host := strings.TrimSuffix(u.Hostname(), ".")
	if host == "" || strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".internal") || strings.HasSuffix(strings.ToLower(host), ".local") {
		return nil, ErrInvalidRepoURL
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil, ErrInvalidRepoURL
	}
	// Reject decimal/octal/hex single-label IPv4 representations (e.g. 2130706433 or 0x7f000001)
	if _, err := strconv.ParseUint(host, 0, 64); err == nil {
		return nil, ErrInvalidRepoURL
	}
	if strings.Contains(host, ":") || !strings.Contains(host, ".") {
		return nil, ErrInvalidRepoURL
	}
	return u, nil
}

// ValidateWebsiteOrigin enforces an origin-only public HTTPS URL on port 443,
// with no embedded userinfo, path, query, fragment, IP literal, or local/internal hostname.
func ValidateWebsiteOrigin(raw string) (*url.URL, string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, "", ErrInvalidWebsiteOrigin
	}
	if !strings.EqualFold(u.Scheme, "https") || u.User != nil {
		return nil, "", ErrInvalidWebsiteOrigin
	}
	if port := u.Port(); port != "" && port != "443" {
		return nil, "", ErrInvalidWebsiteOrigin
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, "", ErrInvalidWebsiteOrigin
	}
	if u.Path != "" && u.Path != "/" {
		return nil, "", ErrInvalidWebsiteOrigin
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".local") {
		return nil, "", ErrInvalidWebsiteOrigin
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil, "", ErrInvalidWebsiteOrigin
	}
	// Reject decimal/octal/hex single-label IPv4 representations (e.g. 2130706433 or 0x7f000001)
	if _, err := strconv.ParseUint(host, 0, 64); err == nil {
		return nil, "", ErrInvalidWebsiteOrigin
	}
	if strings.Contains(host, ":") || !strings.Contains(host, ".") {
		return nil, "", ErrInvalidWebsiteOrigin
	}
	origin := "https://" + host
	normalized, err := url.Parse(origin)
	if err != nil {
		return nil, "", ErrInvalidWebsiteOrigin
	}
	return normalized, origin, nil
}

// ValidateBranchRef validates branch refs and rejects Git option injection or traversal.
func ValidateBranchRef(branch string) error {
	b := strings.TrimSpace(branch)
	if b == "" || strings.HasPrefix(b, "-") || strings.HasPrefix(b, "/") || strings.HasSuffix(b, "/") {
		return ErrInvalidBranchRef
	}
	if strings.Contains(b, "..") || strings.Contains(b, "@{") || !branchRefRegex.MatchString(b) {
		return ErrInvalidBranchRef
	}
	return nil
}

// HostResolver abstracts DNS lookup for deterministic DNS-rebinding tests.
type HostResolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// PinnedDialer resolves DNS once, rejects if any resolved IP is blocked, and
// dials the exact validated IP literal directly (eliminating DNS rebinding TOCTOU).
type PinnedDialer struct {
	Resolver HostResolver
	Timeout  time.Duration
}

func NewPinnedDialer(resolver HostResolver) *PinnedDialer {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	return &PinnedDialer{
		Resolver: resolver,
		Timeout:  15 * time.Second,
	}
}

func (d *PinnedDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid target address: %w", err)
	}
	if port != "443" {
		return nil, fmt.Errorf("%w: non-443 port %s", ErrSSRFBlocked, port)
	}

	ips, err := d.Resolver.LookupIPAddr(ctx, host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("%w: lookup failed", ErrSSRFBlocked)
	}

	direct := make([]netip.Addr, 0, len(ips))
	nat64 := make([]netip.Addr, 0, len(ips))
	for _, entry := range ips {
		a, ok := netip.AddrFromSlice(entry.IP)
		if !ok {
			return nil, ErrSSRFBlocked
		}
		a = a.Unmap()
		if v4, isNAT64 := extractNAT64EmbeddedIPv4(a); isNAT64 {
			if IsBlockedIP(v4.AsSlice()) {
				return nil, fmt.Errorf("%w: nat64 %s (%s)", ErrSSRFBlocked, a.String(), v4.String())
			}
			nat64 = append(nat64, a)
			continue
		}
		if IsBlockedIP(entry.IP) {
			return nil, fmt.Errorf("%w: %s", ErrSSRFBlocked, entry.IP.String())
		}
		direct = append(direct, a)
	}
	validated := append(direct, nat64...)

	dialer := &net.Dialer{Timeout: d.Timeout}
	var lastErr error
	for _, ip := range validated {
		target := net.JoinHostPort(ip.String(), port)
		conn, derr := dialer.DialContext(ctx, network, target)
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
	}
	return nil, lastErr
}

type allowedHostRoundTripper struct {
	base         http.RoundTripper
	allowedHosts []string
}

func (rt *allowedHostRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if !strings.EqualFold(req.URL.Scheme, "https") {
		return nil, fmt.Errorf("%w: non-https scheme", ErrRedirectBlocked)
	}
	if len(rt.allowedHosts) > 0 && !slices.Contains(rt.allowedHosts, strings.ToLower(req.URL.Hostname())) {
		return nil, fmt.Errorf("%w: host %s not allowlisted", ErrRedirectBlocked, req.URL.Hostname())
	}
	return rt.base.RoundTrip(req)
}

// SafeHTTPClient returns an HTTP client using PinnedDialer and strict hop-0 & redirect validation.
func SafeHTTPClient(dialer *PinnedDialer, allowedHosts []string) *http.Client {
	if dialer == nil {
		dialer = NewPinnedDialer(nil)
	}
	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		DisableKeepAlives:     true,
	}
	normalized := make([]string, 0, len(allowedHosts))
	for _, h := range allowedHosts {
		if trimmed := strings.ToLower(strings.TrimSpace(h)); trimmed != "" {
			normalized = append(normalized, trimmed)
		}
	}
	return &http.Client{
		Transport: &allowedHostRoundTripper{base: transport, allowedHosts: normalized},
		Timeout:   60 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return fmt.Errorf("%w: too many redirects", ErrRedirectBlocked)
			}
			if !strings.EqualFold(req.URL.Scheme, "https") {
				return fmt.Errorf("%w: non-https redirect", ErrRedirectBlocked)
			}
			if len(normalized) > 0 && !slices.Contains(normalized, strings.ToLower(req.URL.Hostname())) {
				return fmt.Errorf("%w: host %s not allowlisted", ErrRedirectBlocked, req.URL.Hostname())
			}
			if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[len(via)-1].URL.Host) {
				req.Header.Del("Authorization")
				req.Header.Del("Cookie")
			}
			return nil
		},
	}
}

// ConnectProxy is an ephemeral loopback HTTP CONNECT proxy enforcing PinnedDialer,
// per-scan Proxy-Authorization, and a byte cap for external `git` subprocesses.
type ConnectProxy struct {
	listener     net.Listener
	server       *http.Server
	dialer       func(ctx context.Context, network, addr string) (net.Conn, error)
	maxBytes     int64
	bytesUsed    atomic.Int64
	authToken    string
	expectedAuth string
}

// StartConnectProxy launches an authenticated in-process CONNECT proxy on 127.0.0.1:<ephemeral>.
func StartConnectProxy(dialer func(ctx context.Context, network, addr string) (net.Conn, error), maxBytes int64) (*ConnectProxy, error) {
	tokenBuf := make([]byte, 24)
	if _, err := rand.Read(tokenBuf); err != nil {
		return nil, fmt.Errorf("generate proxy auth token: %w", err)
	}
	token := hex.EncodeToString(tokenBuf)
	expectedAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("ss:"+token))

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	cp := &ConnectProxy{
		listener:     ln,
		dialer:       dialer,
		maxBytes:     maxBytes,
		authToken:    token,
		expectedAuth: expectedAuth,
	}
	cp.server = &http.Server{
		Handler:           cp,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = cp.server.Serve(ln)
	}()
	return cp, nil
}

func (p *ConnectProxy) URL() string {
	return "http://ss:" + p.authToken + "@" + p.listener.Addr().String()
}

func (p *ConnectProxy) AuthToken() string {
	return p.authToken
}

func (p *ConnectProxy) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return p.server.Shutdown(ctx)
}

func (p *ConnectProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	authHdr := r.Header.Get("Proxy-Authorization")
	if subtle.ConstantTimeCompare([]byte(authHdr), []byte(p.expectedAuth)) != 1 {
		w.Header().Set("Proxy-Authenticate", `Basic realm="securestack"`)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	if r.Method != http.MethodConnect {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	upstream, err := p.dialer(r.Context(), "tcp", r.Host)
	if err != nil {
		http.Error(w, "blocked by SSRF policy", http.StatusForbidden)
		return
	}
	defer upstream.Close()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")

	errCh := make(chan error, 2)
	go func() {
		_, err := io.Copy(upstream, clientConn)
		errCh <- err
	}()
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, rerr := upstream.Read(buf)
			if n > 0 {
				if p.maxBytes > 0 && p.bytesUsed.Add(int64(n)) > p.maxBytes {
					errCh <- errors.New("pack byte cap exceeded")
					return
				}
				if _, werr := clientConn.Write(buf[:n]); werr != nil {
					errCh <- werr
					return
				}
			}
			if rerr != nil {
				errCh <- rerr
				return
			}
		}
	}()
	<-errCh
}
