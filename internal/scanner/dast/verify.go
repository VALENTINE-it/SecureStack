package dast

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/securestack/securestack/internal/netguard"
)

const (
	VerificationMethodDNS       = "dns_txt"
	VerificationMethodWellKnown = "well_known"
	VerificationPrefix          = "securestack-site-verification="
	VerificationValidity        = 30 * 24 * time.Hour
	MaxVerificationBodyBytes    = 4096
)

var (
	ErrUnsupportedMethod = errors.New("unsupported verification method")
	ErrVerificationFailed = errors.New("domain ownership verification failed")
)

// GenerateVerificationToken creates a CSPRNG token for DNS TXT or .well-known ownership proof.
func GenerateVerificationToken() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate verification token: %w", err)
	}
	return "ss-verify-" + hex.EncodeToString(buf), nil
}

// VerificationInstructions returns the DNS record name or HTTPS URL and the expected token string.
func VerificationInstructions(hostname, method, token string) (recordOrURL, expectedValue string) {
	expectedValue = VerificationPrefix + token
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	switch method {
	case VerificationMethodDNS:
		return "_securestack-verify." + host, expectedValue
	case VerificationMethodWellKnown:
		return "https://" + host + "/.well-known/securestack-verify.txt", expectedValue
	default:
		return "", expectedValue
	}
}

// Verifier checks cryptographic domain ownership proofs before allowing live passive scans.
// Production instances leave LookupTXT and HTTPClientFactory nil so net.DefaultResolver and
// netguard.SafeHTTPClient (PinnedDialer + SSRF/allowlist guards) are always enforced.
type Verifier struct {
	LookupTXT         func(ctx context.Context, name string) ([]string, error)
	HTTPClientFactory func(allowedHost string) *http.Client
	Timeout           time.Duration
}

// NewVerifier creates a production Verifier backed by netguard.
func NewVerifier() *Verifier {
	return &Verifier{
		Timeout: 10 * time.Second,
	}
}

// Verify checks whether hostname publishes the expected token via DNS TXT or /.well-known/securestack-verify.txt.
func (v *Verifier) Verify(ctx context.Context, hostname, method, token string) error {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	if host == "" || strings.TrimSpace(token) == "" {
		return ErrVerificationFailed
	}
	timeout := v.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	vCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	recordOrURL, expected := VerificationInstructions(host, method, token)
	switch method {
	case VerificationMethodDNS:
		lookup := v.LookupTXT
		if lookup == nil {
			lookup = net.DefaultResolver.LookupTXT
		}
		records, err := lookup(vCtx, recordOrURL)
		if err != nil {
			return fmt.Errorf("%w: DNS TXT lookup failed", ErrVerificationFailed)
		}
		for _, rec := range records {
			trimmed := strings.TrimSpace(rec)
			if subtle.ConstantTimeCompare([]byte(trimmed), []byte(expected)) == 1 {
				return nil
			}
		}
		return fmt.Errorf("%w: matching TXT record not found at %s", ErrVerificationFailed, recordOrURL)

	case VerificationMethodWellKnown:
		var client *http.Client
		if v.HTTPClientFactory != nil {
			client = v.HTTPClientFactory(host)
		} else {
			client = netguard.SafeHTTPClient(netguard.NewPinnedDialer(nil), []string{host})
			client.Timeout = timeout
		}
		req, err := http.NewRequestWithContext(vCtx, http.MethodGet, recordOrURL, nil)
		if err != nil {
			return fmt.Errorf("%w: invalid verification URL", ErrVerificationFailed)
		}
		req.Header.Set("User-Agent", "SecureStack-Verifier/1.0")
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("%w: unable to fetch verification file", ErrVerificationFailed)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("%w: verification endpoint returned HTTP %d", ErrVerificationFailed, resp.StatusCode)
		}
		limited := io.LimitReader(resp.Body, MaxVerificationBodyBytes+1)
		body, err := io.ReadAll(limited)
		if err != nil {
			return fmt.Errorf("%w: failed to read verification file", ErrVerificationFailed)
		}
		if len(body) > MaxVerificationBodyBytes {
			return fmt.Errorf("%w: verification file exceeds size limit", ErrVerificationFailed)
		}
		sc := bufio.NewScanner(strings.NewReader(string(body)))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if subtle.ConstantTimeCompare([]byte(line), []byte(expected)) == 1 {
				return nil
			}
		}
		return fmt.Errorf("%w: matching verification token not found at %s", ErrVerificationFailed, recordOrURL)

	default:
		return ErrUnsupportedMethod
	}
}
