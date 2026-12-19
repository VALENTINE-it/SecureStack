package dast

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/securestack/securestack/internal/scanner"
)

var (
	// Header / tech banner regex
	versionDigitRe = regexp.MustCompile(`/\d+\.\d+`)

	// HTML tag patterns (linear-time RE2)
	formTagRe        = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	methodPostRe     = regexp.MustCompile(`(?i)\bmethod\s*=\s*["']?post["']?`)
	noValidateRe     = regexp.MustCompile(`(?i)\bnovalidate\b`)
	actionAttrRe     = regexp.MustCompile(`(?i)\baction\s*=\s*["']([^"']+)["']`)
	passwordInputRe  = regexp.MustCompile(`(?i)<input\b[^>]*type\s*=\s*["']?password["']?[^>]*>`)
	autocompletePwRe = regexp.MustCompile(`(?i)\bautocomplete\s*=\s*["']?(?:current|new)-password["']?`)
	csrfInputRe      = regexp.MustCompile(`(?i)<input\b[^>]*name\s*=\s*["']?(?:[^"']*(?:csrf|xsrf|_token|authenticity_token)[^"']*)["']?[^>]*>`)

	// External asset integrity / mixed content / WebSocket / GraphQL
	extScriptTagRe   = regexp.MustCompile(`(?is)<script\b[^>]*\bsrc\s*=\s*["'](https?://[^"']+)["'][^>]*>`)
	extLinkStyleRe   = regexp.MustCompile(`(?is)<link\b[^>]*>`)
	relStylesheetRe  = regexp.MustCompile(`(?i)\brel\s*=\s*["']stylesheet["']`)
	hrefAttrRe       = regexp.MustCompile(`(?i)\bhref\s*=\s*["'](https?://[^"']+)["']`)
	integrityAttrRe  = regexp.MustCompile(`(?i)\bintegrity\s*=\s*["']sha(?:256|384|512)-[^"']+["']`)
	insecureWSRe     = regexp.MustCompile(`(?i)\bws://[a-z0-9.\-:]+`)
	graphqlRefRe     = regexp.MustCompile(`(?i)["'](/[^"']*graphql[^"']*)["']`)
	dirListingTitle  = regexp.MustCompile(`(?i)<title>\s*index of\s*/`)
	maxAgeRe         = regexp.MustCompile(`(?i)\bmax-age\s*=\s*(\d+)`)

	// Verbose error / stack trace signatures (passive inspection only)
	stackTraceSignatures = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"python_traceback", regexp.MustCompile(`Traceback \(most recent call last\):`)},
		{"java_exception", regexp.MustCompile(`Exception in thread "[^"]+"\s+\S+`)},
		{"go_goroutine", regexp.MustCompile(`goroutine \d+ \[[^\]]+\]:`)},
		{"php_fatal", regexp.MustCompile(`(?i)Fatal error:.* on line \d+`)},
		{"sql_error_state", regexp.MustCompile(`SQLSTATE\[[0-9A-Z]{5}\]`)},
		{"dotnet_stack", regexp.MustCompile(`\bat System\.[A-Za-z0-9_.]+`)},
	}

	// Secret patterns for zero-prefix [REDACTED] checks on served HTML/JS responses (#10)
	servedSecretPatterns = []struct {
		ruleID string
		title  string
		re     *regexp.Regexp
	}{
		{"dast-exposed-aws-key", "Exposed AWS Access Key ID in Web Response", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
		{"dast-exposed-github-token", "Exposed GitHub Token in Web Response", regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b`)},
		{"dast-exposed-stripe-key", "Exposed Stripe Secret Key in Web Response", regexp.MustCompile(`\bsk_live_[0-9a-zA-Z]{24,}\b`)},
		{"dast-exposed-private-key", "Exposed Private Key Block in Web Response", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`)},
	}

	// Sensitive robots.txt path hints (#22, #54, #56)
	sensitiveRobotsPaths = []string{
		"/admin", "/wp-admin", "/administrator", "/backup", "/backups",
		"/.env", "/.git", "/phpmyadmin", "/debug", "/internal", "/actuator",
	}
)

func buildDASTFinding(
	ruleID string,
	severity scanner.Severity,
	title, description, origin, pageURL string,
	cwe, owasp string,
	classIDs []int,
	confidence, classification, evidence, remediation string,
) scanner.RawFinding {
	return scanner.RawFinding{
		Fingerprint: fingerprint(ruleID, origin, pageURL),
		FindingType: scanner.FindingTypeDAST,
		Severity:    severity,
		RuleID:      ruleID,
		Title:       title,
		Description: description,
		FilePath:    pageURL,
		Metadata: map[string]any{
			"cwe_id":                  cwe,
			"owasp":                   owasp,
			"vulnerability_class_ids": classIDs,
			"confidence":              confidence,
			"classification":          classification,
			"evidence_source":         "live_authorized_passive",
			"evidence":                evidence,
			"remediation":             remediation,
		},
	}
}

func (s *Scanner) checkDanglingCNAME(ctx context.Context, origin, hostname string) []scanner.RawFinding {
	lookupCNAME := s.LookupCNAME
	if lookupCNAME == nil {
		lookupCNAME = net.DefaultResolver.LookupCNAME
	}
	lookupIP := s.LookupIPAddr
	if lookupIP == nil {
		lookupIP = net.DefaultResolver.LookupIPAddr
	}

	cname, err := lookupCNAME(ctx, hostname)
	if err != nil {
		return nil
	}
	cnameNorm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cname), "."))
	hostNorm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	if cnameNorm == "" || cnameNorm == hostNorm {
		return nil
	}
	if _, err := lookupIP(ctx, cnameNorm); err != nil {
		return []scanner.RawFinding{
			buildDASTFinding(
				"dast-dangling-cname",
				scanner.SeverityHigh,
				"Potential Dangling DNS CNAME Record (Subdomain Takeover Risk)",
				fmt.Sprintf("The verified hostname %s has a CNAME pointing to %s which failed IP address resolution.", hostNorm, cnameNorm),
				origin, origin+"/",
				"CWE-284", "A05:2021", []int{40},
				"medium", "potential",
				fmt.Sprintf("CNAME %s -> %s (unresolved)", hostNorm, cnameNorm),
				"Remove the unused DNS CNAME record or reclaim the target service hostname to prevent subdomain takeover.",
			),
		}
	}
	return nil
}

func (s *Scanner) analyzeResponse(origin, pageURL string, resp *http.Response, body []byte) []scanner.RawFinding {
	var out []scanner.RawFinding
	hdr := resp.Header
	contentType := strings.ToLower(hdr.Get("Content-Type"))
	isHTML := strings.Contains(contentType, "text/html") || strings.Contains(contentType, "xhtml")
	isJSON := strings.Contains(contentType, "application/json")
	originURL, _ := url.Parse(origin)
	bodyStr := string(body)

	// 1. TLS & Certificate checks (#9)
	if resp.TLS != nil {
		if resp.TLS.Version != 0 && resp.TLS.Version < tls.VersionTLS12 {
			out = append(out, buildDASTFinding(
				"dast-weak-tls-version",
				scanner.SeverityHigh,
				"Deprecated TLS Protocol Version Negotiated",
				"The server negotiated a TLS version older than TLS 1.2, exposing traffic to known cryptographic weaknesses.",
				origin, pageURL,
				"CWE-327", "A02:2021", []int{9},
				"high", "confirmed",
				fmt.Sprintf("Negotiated TLS version: 0x%04x", resp.TLS.Version),
				"Disable TLS 1.0 and TLS 1.1 and enforce TLS 1.2+ (prefer TLS 1.3).",
			))
		}
		if len(resp.TLS.PeerCertificates) > 0 {
			leaf := resp.TLS.PeerCertificates[0]
			remaining := leaf.NotAfter.Sub(s.now())
			if remaining <= 14*24*time.Hour {
				sev := scanner.SeverityMedium
				title := "TLS Certificate Expiring Soon"
				if remaining <= 0 {
					sev = scanner.SeverityHigh
					title = "TLS Certificate Expired"
				}
				out = append(out, buildDASTFinding(
					"dast-tls-cert-expiry",
					sev,
					title,
					"The server TLS leaf certificate is expired or expiring within 14 days.",
					origin, pageURL,
					"CWE-295", "A02:2021", []int{9},
					"high", "confirmed",
					fmt.Sprintf("Certificate NotAfter: %s", leaf.NotAfter.UTC().Format(time.RFC3339)),
					"Renew and rotate the TLS certificate before expiration and automate renewal.",
				))
			}
		}
	}

	// 2. HSTS (#9, #57)
	hsts := hdr.Get("Strict-Transport-Security")
	if hsts == "" {
		out = append(out, buildDASTFinding(
			"dast-missing-hsts",
			scanner.SeverityMedium,
			"Missing Strict-Transport-Security (HSTS) Header",
			"HTTPS responses omit the Strict-Transport-Security header, leaving clients exposed to downgrade attacks on first visit.",
			origin, pageURL,
			"CWE-319", "A05:2021", []int{9, 57},
			"high", "confirmed",
			"Strict-Transport-Security header not present",
			"Add Strict-Transport-Security: max-age=31536000; includeSubDomains on all HTTPS responses.",
		))
	} else {
		m := maxAgeRe.FindStringSubmatch(hsts)
		if len(m) == 2 {
			if age, err := strconv.Atoi(m[1]); err == nil && age < 15768000 {
				out = append(out, buildDASTFinding(
					"dast-weak-hsts",
					scanner.SeverityLow,
					"Weak HSTS max-age Directive",
					"Strict-Transport-Security max-age is shorter than 180 days (15,768,000 seconds).",
					origin, pageURL,
					"CWE-319", "A05:2021", []int{9, 57},
					"high", "confirmed",
					fmt.Sprintf("Strict-Transport-Security: %s", hsts),
					"Increase HSTS max-age to at least 31536000 (1 year) and include includeSubDomains.",
				))
			}
		}
	}

	// 3. X-Content-Type-Options (#57)
	if !strings.EqualFold(strings.TrimSpace(hdr.Get("X-Content-Type-Options")), "nosniff") {
		out = append(out, buildDASTFinding(
			"dast-missing-xcto",
			scanner.SeverityLow,
			"Missing X-Content-Type-Options: nosniff Header",
			"Responses do not disable MIME-type sniffing via X-Content-Type-Options: nosniff.",
			origin, pageURL,
			"CWE-16", "A05:2021", []int{57, 8},
			"high", "confirmed",
			fmt.Sprintf("X-Content-Type-Options: %q", hdr.Get("X-Content-Type-Options")),
			"Set X-Content-Type-Options: nosniff on all HTTP responses.",
		))
	}

	// 4. Referrer-Policy (#57, #22)
	if strings.TrimSpace(hdr.Get("Referrer-Policy")) == "" {
		out = append(out, buildDASTFinding(
			"dast-missing-referrer-policy",
			scanner.SeverityLow,
			"Missing Referrer-Policy Header",
			"Without an explicit Referrer-Policy header, browsers may leak URL paths or query parameters to third-party origins.",
			origin, pageURL,
			"CWE-200", "A05:2021", []int{57, 22},
			"high", "confirmed",
			"Referrer-Policy header not present",
			"Set Referrer-Policy: strict-origin-when-cross-origin or no-referrer.",
		))
	}

	// 5. Permissions-Policy (#57)
	if isHTML && strings.TrimSpace(hdr.Get("Permissions-Policy")) == "" {
		out = append(out, buildDASTFinding(
			"dast-missing-permissions-policy",
			scanner.SeverityInfo,
			"Missing Permissions-Policy Header",
			"HTML responses omit a Permissions-Policy header to restrict browser APIs such as camera, microphone, and geolocation.",
			origin, pageURL,
			"CWE-693", "A05:2021", []int{57},
			"high", "confirmed",
			"Permissions-Policy header not present",
			"Define a minimal Permissions-Policy header disabling unused browser features.",
		))
	}

	// 6. Content-Security-Policy & Clickjacking (#2, #31, #57, #59)
	csp := hdr.Get("Content-Security-Policy")
	xfo := strings.ToUpper(strings.TrimSpace(hdr.Get("X-Frame-Options")))
	if isHTML {
		if strings.TrimSpace(csp) == "" {
			out = append(out, buildDASTFinding(
				"dast-missing-csp",
				scanner.SeverityMedium,
				"Missing Content-Security-Policy (CSP) Header",
				"HTML responses omit a Content-Security-Policy header, weakening defense-in-depth against XSS and data injection.",
				origin, pageURL,
				"CWE-693", "A05:2021", []int{57, 2, 59},
				"high", "confirmed",
				"Content-Security-Policy header not present",
				"Deploy a restrictive Content-Security-Policy using nonces or hashes for scripts and disallowing unsafe-inline/unsafe-eval.",
			))
		} else if cspIsPermissive(csp) {
			out = append(out, buildDASTFinding(
				"dast-permissive-csp",
				scanner.SeverityLow,
				"Overly Permissive Content-Security-Policy Directive",
				"The Content-Security-Policy allows unsafe-inline, unsafe-eval, or wildcard sources in script-src/default-src.",
				origin, pageURL,
				"CWE-693", "A05:2021", []int{57, 2, 59},
				"medium", "confirmed",
				fmt.Sprintf("Content-Security-Policy: %s", truncate(csp, 240)),
				"Remove 'unsafe-inline', 'unsafe-eval', and wildcard '*' script sources in favor of cryptographic nonces or SHA hashes.",
			))
		}

		hasFrameAncestors := strings.Contains(strings.ToLower(csp), "frame-ancestors")
		hasValidXFO := xfo == "DENY" || xfo == "SAMEORIGIN"
		if !hasFrameAncestors && !hasValidXFO {
			out = append(out, buildDASTFinding(
				"dast-clickjacking-missing-header",
				scanner.SeverityMedium,
				"Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)",
				"HTML responses lack both X-Frame-Options (DENY/SAMEORIGIN) and CSP frame-ancestors, allowing framing by untrusted origins.",
				origin, pageURL,
				"CWE-1021", "A05:2021", []int{31, 57},
				"high", "confirmed",
				fmt.Sprintf("X-Frame-Options: %q; CSP frame-ancestors absent", xfo),
				"Set Content-Security-Policy: frame-ancestors 'none' (or 'self') and X-Frame-Options: DENY.",
			))
		}
	}

	// 7. Cookie security attributes (#29, #3)
	hasSessionCookie := false
	for _, rawCookie := range hdr.Values("Set-Cookie") {
		lc := strings.ToLower(rawCookie)
		name := strings.SplitN(rawCookie, "=", 2)[0]
		name = strings.TrimSpace(name)
		lowerName := strings.ToLower(name)
		isSessionLike := strings.Contains(lowerName, "sess") || strings.Contains(lowerName, "auth") || strings.Contains(lowerName, "token") || strings.Contains(lowerName, "jwt")
		if isSessionLike {
			hasSessionCookie = true
		}

		if !strings.Contains(lc, "; secure") && !strings.HasSuffix(lc, ";secure") && !strings.Contains(lc, ";secure") {
			out = append(out, buildDASTFinding(
				"dast-cookie-missing-secure",
				scanner.SeverityMedium,
				"Cookie Set Without Secure Attribute",
				fmt.Sprintf("Cookie %q is set without the Secure attribute and could be sent over plaintext HTTP.", name),
				origin, pageURL,
				"CWE-614", "A02:2021", []int{29, 9},
				"high", "confirmed",
				fmt.Sprintf("Cookie name: %s (Secure flag absent)", name),
				"Add the Secure attribute to all cookies served over HTTPS.",
			))
		}
		if isSessionLike && !strings.Contains(lc, "httponly") {
			out = append(out, buildDASTFinding(
				"dast-cookie-missing-httponly",
				scanner.SeverityMedium,
				"Session Cookie Set Without HttpOnly Attribute",
				fmt.Sprintf("Session-like cookie %q lacks the HttpOnly flag, exposing it to client-side script access.", name),
				origin, pageURL,
				"CWE-1004", "A07:2021", []int{29},
				"medium", "confirmed",
				fmt.Sprintf("Cookie name: %s (HttpOnly flag absent)", name),
				"Set the HttpOnly attribute on authentication and session cookies.",
			))
		}
		if !strings.Contains(lc, "samesite=") {
			out = append(out, buildDASTFinding(
				"dast-cookie-missing-samesite",
				scanner.SeverityLow,
				"Cookie Set Without SameSite Attribute",
				fmt.Sprintf("Cookie %q omits an explicit SameSite attribute, increasing CSRF exposure.", name),
				origin, pageURL,
				"CWE-352", "A01:2021", []int{3, 29},
				"high", "confirmed",
				fmt.Sprintf("Cookie name: %s (SameSite attribute absent)", name),
				"Specify SameSite=Lax or SameSite=Strict (or SameSite=None; Secure where cross-site delivery is required).",
			))
		}
	}

	// 8. Server / Technology Banner Information Disclosure (#8, #22)
	for _, headerName := range []string{"Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"} {
		val := strings.TrimSpace(hdr.Get(headerName))
		if val == "" {
			continue
		}
		if headerName == "Server" && !versionDigitRe.MatchString(val) {
			continue
		}
		out = append(out, buildDASTFinding(
			"dast-tech-banner-disclosure",
			scanner.SeverityLow,
			"Server Technology Version Disclosure",
			fmt.Sprintf("Response header %s reveals server software or framework version details.", headerName),
			origin, pageURL,
			"CWE-200", "A05:2021", []int{8, 22},
			"high", "confirmed",
			fmt.Sprintf("%s: %s", headerName, truncate(val, 120)),
			"Strip or generalize versioned Server, X-Powered-By, and framework headers at the reverse proxy or application layer.",
		))
	}

	// 9. Cache-Control on sensitive responses (#48, #49)
	hasPasswordField := isHTML && passwordInputRe.MatchString(bodyStr)
	if hasSessionCookie || hasPasswordField {
		cc := strings.ToLower(hdr.Get("Cache-Control"))
		if !strings.Contains(cc, "no-store") && !strings.Contains(cc, "private") {
			out = append(out, buildDASTFinding(
				"dast-insecure-cache-control",
				scanner.SeverityMedium,
				"Missing Cache-Control Protection on Sensitive Response",
				"A response containing a password field or setting a session cookie omits Cache-Control: no-store or private.",
				origin, pageURL,
				"CWE-525", "A05:2021", []int{48, 49},
				"medium", "confirmed",
				fmt.Sprintf("Cache-Control: %q", hdr.Get("Cache-Control")),
				"Set Cache-Control: no-store, private on authenticated responses and login pages to prevent cache deception or shared-cache leakage.",
			))
		}
	}

	// 10. Rate-limit header posture on JSON API responses (#12, #13, #47, #60)
	if isJSON {
		hasRL := hdr.Get("RateLimit-Limit") != "" || hdr.Get("X-RateLimit-Limit") != "" || hdr.Get("Retry-After") != ""
		if !hasRL {
			out = append(out, buildDASTFinding(
				"dast-api-missing-ratelimit-headers",
				scanner.SeverityInfo,
				"JSON Endpoint Does Not Advertise Rate-Limit Headers",
				"This JSON endpoint did not return standard rate-limiting headers (RateLimit-Limit, X-RateLimit-Limit, or Retry-After). Verify server-side rate limits defensively without load testing.",
				origin, pageURL,
				"CWE-770", "API4:2023", []int{60, 47, 12, 13},
				"low", "potential",
				fmt.Sprintf("Content-Type: %s; rate-limit headers absent", truncate(contentType, 80)),
				"Enforce per-IP and per-user rate limits and emit standard RateLimit-* / Retry-After response headers.",
			))
		}
	}

	// 11. Directory listing (#8, #22, #54)
	if isHTML && dirListingTitle.MatchString(bodyStr) {
		out = append(out, buildDASTFinding(
			"dast-directory-listing",
			scanner.SeverityMedium,
			"Directory Listing Enabled",
			"The server returned an HTML directory index listing, potentially exposing files that should not be publicly browsable.",
			origin, pageURL,
			"CWE-548", "A05:2021", []int{8, 22, 54},
			"high", "confirmed",
			"Response contains <title>Index of /",
			"Disable autoindex/directory listing in the web server configuration.",
		))
	}

	// 12. Verbose error / stack trace signatures (#28, #22, #1)
	for _, sig := range stackTraceSignatures {
		if sig.re.MatchString(bodyStr) {
			classIDs := []int{28, 22}
			if sig.name == "sql_error_state" {
				classIDs = []int{1, 28, 22}
			}
			out = append(out, buildDASTFinding(
				"dast-verbose-error-"+sig.name,
				scanner.SeverityMedium,
				"Verbose Error or Stack Trace Disclosed",
				fmt.Sprintf("The HTTP response contains a verbose runtime error signature (%s), which aids reconnaissance.", sig.name),
				origin, pageURL,
				"CWE-209", "A05:2021", classIDs,
				"high", "confirmed",
				fmt.Sprintf("Matched signature: %s", sig.name),
				"Handle exceptions centrally and return generic error messages to clients while logging full diagnostics internally.",
			))
			break
		}
	}

	// 13. Secret exposure in served HTML/JS responses — strictly zero-prefix [REDACTED] (#10)
	for _, sp := range servedSecretPatterns {
		if sp.re.Match(body) {
			out = append(out, buildDASTFinding(
				sp.ruleID,
				scanner.SeverityCritical,
				sp.title,
				"A credential-like secret pattern was detected in a publicly served response. The raw value is redacted.",
				origin, pageURL,
				"CWE-798", "A02:2021", []int{10},
				"medium", "confirmed",
				"Matched secret pattern: [REDACTED]",
				"Rotate the exposed credential immediately, remove it from client-served assets, and store secrets strictly server-side.",
			))
		}
	}

	if isHTML {
		// 14. Forms: CSRF token check (#3), HTTP action (#9), novalidate (#58), password autocomplete (#42)
		for _, m := range formTagRe.FindAllStringSubmatch(bodyStr, 50) {
			if len(m) < 3 {
				continue
			}
			attrs, inner := m[1], m[2]
			if methodPostRe.MatchString(attrs) && !csrfInputRe.MatchString(inner) {
				out = append(out, buildDASTFinding(
					"dast-form-missing-csrf-token",
					scanner.SeverityLow,
					"POST Form Without Apparent Anti-CSRF Token Field",
					"An HTML POST form was observed without a hidden input matching common CSRF token names. Confirm whether SameSite cookies or custom headers protect the endpoint.",
					origin, pageURL,
					"CWE-352", "A01:2021", []int{3},
					"low", "potential",
					"HTML <form method=\"post\"> without hidden csrf/xsrf/_token input",
					"Include unpredictable per-session/per-request anti-CSRF tokens on state-changing forms or verify strict SameSite and Origin header checks.",
				))
			}
			if noValidateRe.MatchString(attrs) {
				out = append(out, buildDASTFinding(
					"dast-form-novalidate",
					scanner.SeverityInfo,
					"HTML Form Disables Browser Input Validation (novalidate)",
					"A form uses the novalidate attribute. Ensure comprehensive server-side input validation is enforced.",
					origin, pageURL,
					"CWE-20", "A03:2021", []int{58},
					"low", "informational",
					"HTML form includes novalidate attribute",
					"Validate and normalize all form inputs strictly on the server regardless of client-side attributes.",
				))
			}
			if am := actionAttrRe.FindStringSubmatch(attrs); len(am) == 2 && strings.HasPrefix(strings.ToLower(strings.TrimSpace(am[1])), "http://") {
				out = append(out, buildDASTFinding(
					"dast-mixed-content-form",
					scanner.SeverityHigh,
					"HTTPS Form Submits Over Unencrypted HTTP",
					"An HTML form on an HTTPS page targets an http:// action URL, exposing submitted data in plaintext.",
					origin, pageURL,
					"CWE-319", "A02:2021", []int{9},
					"high", "confirmed",
					"Form action uses http:// scheme",
					"Change the form action URL to use https://.",
				))
			}
			for _, pwInput := range passwordInputRe.FindAllString(inner, 10) {
				if !autocompletePwRe.MatchString(pwInput) {
					out = append(out, buildDASTFinding(
						"dast-password-autocomplete-hygiene",
						scanner.SeverityInfo,
						"Password Input Missing Standard autocomplete Attribute",
						"A password input lacks autocomplete=\"current-password\" or \"new-password\", reducing password manager compatibility.",
						origin, pageURL,
						"CWE-521", "A07:2021", []int{42},
						"low", "informational",
						"Password input missing autocomplete=current-password|new-password",
						"Set autocomplete=\"current-password\" or \"new-password\" on password fields and enforce strong server-side password policies.",
					))
					break
				}
			}
		}

		// 15. External script/stylesheet SRI & Mixed Content (#9, #27)
		for _, m := range extScriptTagRe.FindAllStringSubmatch(bodyStr, 50) {
			tag, src := m[0], m[1]
			if strings.HasPrefix(strings.ToLower(src), "http://") {
				out = append(out, buildDASTFinding(
					"dast-mixed-content-script",
					scanner.SeverityHigh,
					"Mixed Content: Insecure HTTP Script on HTTPS Page",
					"An HTTPS page references an external script over unencrypted http://.",
					origin, pageURL,
					"CWE-319", "A02:2021", []int{9, 27},
					"high", "confirmed",
					fmt.Sprintf("Script src: %s", truncate(src, 160)),
					"Serve all scripts over HTTPS and enforce upgrade-insecure-requests in CSP.",
				))
			} else if isCrossOrigin(originURL, src) && !integrityAttrRe.MatchString(tag) {
				out = append(out, buildDASTFinding(
					"dast-missing-sri-script",
					scanner.SeverityLow,
					"Cross-Origin Script Missing Subresource Integrity (SRI)",
					"An external cross-origin script tag omits an integrity attribute, reducing tamper protection.",
					origin, pageURL,
					"CWE-353", "A08:2021", []int{27, 24},
					"high", "confirmed",
					fmt.Sprintf("External script without integrity: %s", truncate(src, 160)),
					"Add a cryptographic integrity=\"sha384-...\" and crossorigin=\"anonymous\" attribute, or self-host the script.",
				))
			}
		}

		for _, tag := range extLinkStyleRe.FindAllString(bodyStr, 50) {
			if !relStylesheetRe.MatchString(tag) {
				continue
			}
			hm := hrefAttrRe.FindStringSubmatch(tag)
			if len(hm) < 2 {
				continue
			}
			href := hm[1]
			if strings.HasPrefix(strings.ToLower(href), "http://") {
				out = append(out, buildDASTFinding(
					"dast-mixed-content-stylesheet",
					scanner.SeverityMedium,
					"Mixed Content: Insecure HTTP Stylesheet on HTTPS Page",
					"An HTTPS page references a stylesheet over unencrypted http://.",
					origin, pageURL,
					"CWE-319", "A02:2021", []int{9},
					"high", "confirmed",
					fmt.Sprintf("Stylesheet href: %s", truncate(href, 160)),
					"Reference all stylesheets over HTTPS.",
				))
			} else if isCrossOrigin(originURL, href) && !integrityAttrRe.MatchString(tag) {
				out = append(out, buildDASTFinding(
					"dast-missing-sri-stylesheet",
					scanner.SeverityInfo,
					"Cross-Origin Stylesheet Missing Subresource Integrity (SRI)",
					"An external cross-origin stylesheet omits an integrity attribute.",
					origin, pageURL,
					"CWE-353", "A08:2021", []int{27, 24},
					"medium", "informational",
					fmt.Sprintf("External stylesheet without integrity: %s", truncate(href, 160)),
					"Add an integrity=\"sha384-...\" and crossorigin=\"anonymous\" attribute or self-host the stylesheet.",
				))
			}
		}
	}

	// 16. Unencrypted WebSocket references (#53)
	if m := insecureWSRe.FindString(bodyStr); m != "" {
		out = append(out, buildDASTFinding(
			"dast-insecure-websocket",
			scanner.SeverityMedium,
			"Unencrypted WebSocket (ws://) Reference Detected",
			"The response references an unencrypted ws:// WebSocket URL instead of wss://.",
			origin, pageURL,
			"CWE-319", "A02:2021", []int{53, 9},
			"medium", "confirmed",
			fmt.Sprintf("Matched reference: %s", truncate(m, 120)),
			"Use encrypted wss:// WebSocket endpoints and validate Origin headers and authentication tokens on handshake.",
		))
	}

	// 17. Explicitly referenced GraphQL endpoint hygiene (#52)
	if m := graphqlRefRe.FindStringSubmatch(bodyStr); len(m) == 2 {
		out = append(out, buildDASTFinding(
			"dast-graphql-endpoint-referenced",
			scanner.SeverityInfo,
			"GraphQL Endpoint Referenced — Review Introspection & Depth Controls",
			"A GraphQL endpoint path was referenced in served content. Verify that production introspection is disabled and query depth/cost limits are enforced.",
			origin, pageURL,
			"CWE-200", "API8:2023", []int{52, 20},
			"low", "informational",
			fmt.Sprintf("Referenced path: %s", truncate(m[1], 120)),
			"Disable GraphQL introspection in production, enforce query depth/complexity limits, and authorize every resolver.",
		))
	}

	return out
}

func checkCORSHeaders(origin, pageURL string, hdr http.Header, probedOrigin string) []scanner.RawFinding {
	acao := strings.TrimSpace(hdr.Get("Access-Control-Allow-Origin"))
	acac := strings.EqualFold(strings.TrimSpace(hdr.Get("Access-Control-Allow-Credentials")), "true")
	var out []scanner.RawFinding

	if acao == "*" && acac {
		out = append(out, buildDASTFinding(
			"dast-cors-wildcard-credentials",
			scanner.SeverityHigh,
			"CORS Allows Wildcard Origin With Credentials",
			"Access-Control-Allow-Origin is '*' alongside Access-Control-Allow-Credentials: true.",
			origin, pageURL,
			"CWE-942", "A05:2021", []int{41, 20},
			"high", "confirmed",
			"Access-Control-Allow-Origin: *; Access-Control-Allow-Credentials: true",
			"Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.",
		))
	} else if probedOrigin != "" && strings.EqualFold(acao, probedOrigin) {
		sev := scanner.SeverityMedium
		if acac {
			sev = scanner.SeverityHigh
		}
		out = append(out, buildDASTFinding(
			"dast-cors-origin-reflection",
			sev,
			"CORS Reflects Untrusted Origin Header",
			"The server reflected an arbitrary untrusted Origin header in Access-Control-Allow-Origin.",
			origin, pageURL,
			"CWE-942", "A05:2021", []int{41, 20},
			"high", "confirmed",
			fmt.Sprintf("Origin: %s -> ACAO: %s (ACAC: %v)", probedOrigin, acao, acac),
			"Validate Origin headers against a strict server-side allowlist and never echo arbitrary origins.",
		))
	}
	return out
}

func checkAllowedMethods(origin, pageURL string, hdr http.Header) []scanner.RawFinding {
	allow := strings.ToUpper(hdr.Get("Allow"))
	if allow == "" {
		return nil
	}
	var dangerous []string
	for _, m := range []string{"TRACE", "TRACK"} {
		for _, tok := range strings.Split(allow, ",") {
			if strings.TrimSpace(tok) == m {
				dangerous = append(dangerous, m)
			}
		}
	}
	if len(dangerous) == 0 {
		return nil
	}
	return []scanner.RawFinding{
		buildDASTFinding(
			"dast-dangerous-http-methods",
			scanner.SeverityLow,
			"Potentially Dangerous HTTP Methods Advertised",
			"OPTIONS response advertises TRACE/TRACK HTTP methods, which are typically unnecessary and can assist cross-site tracing attacks.",
			origin, pageURL,
			"CWE-749", "A05:2021", []int{8},
			"high", "confirmed",
			fmt.Sprintf("Allow: %s", truncate(allow, 120)),
			"Disable TRACE and TRACK methods on the web server and reverse proxy.",
		),
	}
}

func checkRobotsTxt(origin, robotsURL, body string) []scanner.RawFinding {
	var hits []string
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		if !strings.HasPrefix(lower, "disallow:") {
			continue
		}
		path := strings.TrimSpace(trimmed[len("disallow:"):])
		lowerPath := strings.ToLower(path)
		for _, p := range sensitiveRobotsPaths {
			if strings.HasPrefix(lowerPath, p) {
				hits = append(hits, path)
				break
			}
		}
	}
	if len(hits) == 0 {
		return nil
	}
	return []scanner.RawFinding{
		buildDASTFinding(
			"dast-robots-sensitive-paths",
			scanner.SeverityInfo,
			"Sensitive Administrative or Internal Paths Listed in robots.txt",
			"robots.txt lists paths that appear administrative or sensitive. SecureStack did not probe these paths; verify they require strong authentication and network restriction.",
			origin, robotsURL,
			"CWE-200", "A05:2021", []int{22, 54, 56},
			"medium", "informational",
			fmt.Sprintf("Disallowed hints: %s", truncate(strings.Join(hits, ", "), 200)),
			"Do not rely on robots.txt for access control. Enforce authentication, authorization, and IP/VPN restrictions on admin and internal paths.",
		),
	}
}

func cspIsPermissive(csp string) bool {
	for _, directive := range strings.Split(csp, ";") {
		d := strings.ToLower(strings.TrimSpace(directive))
		if !strings.HasPrefix(d, "script-src ") && !strings.HasPrefix(d, "default-src ") {
			continue
		}
		if strings.Contains(d, "'unsafe-inline'") || strings.Contains(d, "'unsafe-eval'") {
			return true
		}
		fields := strings.Fields(d)
		for _, f := range fields[1:] {
			if f == "*" {
				return true
			}
		}
	}
	return false
}

func isCrossOrigin(originURL *url.URL, raw string) bool {
	if originURL == nil {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return false
	}
	return !strings.EqualFold(strings.TrimSuffix(originURL.Hostname(), "."), strings.TrimSuffix(u.Hostname(), "."))
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}
