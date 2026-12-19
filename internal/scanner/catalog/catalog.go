package catalog

// Assessment methods define how SecureStack safely evaluates a vulnerability class.
const (
	MethodDASTPassive         = "dast_passive"
	MethodSAST                = "sast"
	MethodSCA                 = "sca"
	MethodSecrets             = "secrets"
	MethodIaCConfig           = "iac_config"
	MethodDefensiveResilience = "defensive_resilience"
	MethodManualReview        = "manual_review"
)

// Implementation status taxonomy for Phase 1.
const (
	StatusImplementedDASTPassive = "implemented_dast_passive"
	StatusImplementedSCA         = "implemented_sca"
	StatusImplementedSecrets     = "implemented_secrets"
	StatusPlannedPhase2SAST      = "planned_phase2_sast"
	StatusDefensivePostureCheck  = "defensive_posture_check"
)

// VulnerabilityClass maps a requested web security vulnerability class (1–60)
// to its defensive assessment strategy and current SecureStack coverage status.
type VulnerabilityClass struct {
	ID                int      `json:"id"`
	Slug              string   `json:"slug"`
	Name              string   `json:"name"`
	CWE               string   `json:"cwe"`
	OWASP             string   `json:"owasp"`
	PrimaryMethod     string   `json:"primary_method"`
	SupportedMethods  []string `json:"supported_methods"`
	Phase1Status      string   `json:"phase1_status"`
	DefensiveGuidance string   `json:"defensive_guidance"`
}

// Summary provides aggregate counts across the 60-class catalog.
type Summary struct {
	Total            int            `json:"total"`
	ByPrimaryMethod  map[string]int `json:"by_primary_method"`
	ByPhase1Status   map[string]int `json:"by_phase1_status"`
}

var classes = []VulnerabilityClass{
	{
		ID: 1, Slug: "sql-injection", Name: "SQL Injection (SQLi)",
		CWE: "CWE-89", OWASP: "A03:2021",
		PrimaryMethod: MethodSAST, SupportedMethods: []string{MethodSAST, MethodDASTPassive},
		Phase1Status: StatusPlannedPhase2SAST,
		DefensiveGuidance: "Evaluated safely via static parameterized-query analysis in source code and passive SQL error-signature inspection on authorized responses without sending injection payloads.",
	},
	{
		ID: 2, Slug: "cross-site-scripting", Name: "Cross-Site Scripting (XSS)",
		CWE: "CWE-79", OWASP: "A03:2021",
		PrimaryMethod: MethodSAST, SupportedMethods: []string{MethodSAST, MethodDASTPassive},
		Phase1Status: StatusImplementedDASTPassive,
		DefensiveGuidance: "Assessed defensively through CSP strength checks, output-encoding SAST rules, and safe header posture inspection without executing script payloads.",
	},
	{
		ID: 3, Slug: "cross-site-request-forgery", Name: "Cross-Site Request Forgery (CSRF)",
		CWE: "CWE-352", OWASP: "A01:2021",
		PrimaryMethod: MethodDASTPassive, SupportedMethods: []string{MethodDASTPassive, MethodSAST},
		Phase1Status: StatusImplementedDASTPassive,
		DefensiveGuidance: "Passively checks cookie SameSite attributes and presence of anti-CSRF token inputs in HTML POST forms.",
	},
	{
		ID: 4, Slug: "broken-authentication", Name: "Broken Authentication",
		CWE: "CWE-287", OWASP: "A07:2021",
		PrimaryMethod: MethodSAST, SupportedMethods: []string{MethodSAST, MethodDASTPassive, MethodManualReview},
		Phase1Status: StatusPlannedPhase2SAST,
		DefensiveGuidance: "Combines static authentication-flow review with passive transport, cookie, and password-form hygiene checks.",
	},
	{
		ID: 5, Slug: "broken-access-control", Name: "Broken Access Control",
		CWE: "CWE-862", OWASP: "A01:2021",
		PrimaryMethod: MethodSAST, SupportedMethods: []string{MethodSAST, MethodManualReview},
		Phase1Status: StatusPlannedPhase2SAST,
		DefensiveGuidance: "Requires static authorization-middleware inspection and architectural review; live exploitation of other tenants is never performed.",
	},
	{
		ID: 6, Slug: "insecure-direct-object-reference", Name: "Insecure Direct Object Reference (IDOR)",
		CWE: "CWE-639", OWASP: "A01:2021",
		PrimaryMethod: MethodSAST, SupportedMethods: []string{MethodSAST, MethodManualReview},
		Phase1Status: StatusPlannedPhase2SAST,
		DefensiveGuidance: "Flagged as potential findings via static ownership-check analysis and tenant-isolation code review.",
	},
	{
		ID: 7, Slug: "server-side-request-forgery", Name: "Server-Side Request Forgery (SSRF)",
		CWE: "CWE-918", OWASP: "A10:2021",
		PrimaryMethod: MethodSAST, SupportedMethods: []string{MethodSAST, MethodIaCConfig},
		Phase1Status: StatusPlannedPhase2SAST,
		DefensiveGuidance: "Assessed via static outbound-HTTP client and allowlist inspection plus network egress controls; live SSRF callbacks are not sent.",
	},
	{
		ID: 8, Slug: "security-misconfiguration", Name: "Security Misconfiguration",
		CWE: "CWE-16", OWASP: "A05:2021",
		PrimaryMethod: MethodDASTPassive, SupportedMethods: []string{MethodDASTPassive, MethodIaCConfig},
		Phase1Status: StatusImplementedDASTPassive,
		DefensiveGuidance: "Passively checks security headers, dangerous OPTIONS methods (TRACE/TRACK), directory listings, and verbose server banners.",
	},
	{
		ID: 9, Slug: "cryptographic-failures", Name: "Cryptographic Failures",
		CWE: "CWE-327", OWASP: "A02:2021",
		PrimaryMethod: MethodDASTPassive, SupportedMethods: []string{MethodDASTPassive, MethodSAST},
		Phase1Status: StatusImplementedDASTPassive,
		DefensiveGuidance: "Checks live TLS protocol version, certificate expiration window, HSTS enforcement, and mixed-content references; cipher/KDF usage is audited statically.",
	},
	{
		ID: 10, Slug: "sensitive-data-exposure", Name: "Sensitive Data Exposure",
		CWE: "CWE-200", OWASP: "A02:2021",
		PrimaryMethod: MethodSecrets, SupportedMethods: []string{MethodSecrets, MethodDASTPassive},
		Phase1Status: StatusImplementedSecrets,
		DefensiveGuidance: "Detects exposed credentials in repositories and served HTML/JS responses using zero-prefix [REDACTED] masking so raw values are never stored.",
	},
	{
		ID: 11, Slug: "file-upload-vulnerabilities", Name: "File Upload Vulnerabilities",
		CWE: "CWE-434", OWASP: "A04:2021",
		PrimaryMethod: MethodSAST, SupportedMethods: []string{MethodSAST, MethodManualReview},
		Phase1Status: StatusPlannedPhase2SAST,
		DefensiveGuidance: "Audited statically for content-type validation, size limits, storage isolation, and extension allowlists; malicious files are never uploaded.",
	},
	{
		ID: 12, Slug: "denial-of-service", Name: "Denial of Service (DoS)",
		CWE: "CWE-400", OWASP: "A04:2021",
		PrimaryMethod: MethodDefensiveResilience, SupportedMethods: []string{MethodDefensiveResilience, MethodSAST, MethodIaCConfig},
		Phase1Status: StatusDefensivePostureCheck,
		DefensiveGuidance: "Assessed defensively via rate-limit header posture, HTTP timeout/body-size configuration, and safe regex/parser bounds—never by sending flood traffic.",
	},
	{
		ID: 13, Slug: "distributed-denial-of-service", Name: "Distributed Denial of Service (DDoS)",
		CWE: "CWE-400", OWASP: "A05:2021",
		PrimaryMethod: MethodDefensiveResilience, SupportedMethods: []string{MethodDefensiveResilience, MethodIaCConfig},
		Phase1Status: StatusDefensivePostureCheck,
		DefensiveGuidance: "Reviewed via CDN/WAF edge posture, rate-limiting headers, and architectural resilience guidance—DDoS attacks are never executed.",
	},
	{
		ID: 14, Slug: "path-traversal", Name: "Path Traversal",
		CWE: "CWE-22", OWASP: "A01:2021",
		PrimaryMethod: MethodSAST, SupportedMethods: []string{MethodSAST, MethodManualReview},
		Phase1Status: StatusPlannedPhase2SAST,
		DefensiveGuidance: "Evaluated in source code by verifying path canonicalization and directory-containment guards without probing live filesystem paths.",
	},
	{
		ID: 15, Slug: "remote-code-execution", Name: "Remote Code Execution (RCE)",
		CWE: "CWE-94", OWASP: "A03:2021",
		PrimaryMethod: MethodSAST, SupportedMethods: []string{MethodSAST, MethodSCA},
		Phase1Status: StatusPlannedPhase2SAST,
		DefensiveGuidance: "Detected through static sink analysis (eval, exec, dynamic loaders) and known-vulnerable dependency advisories.",
	},
	{
		ID: 16, Slug: "insecure-deserialization", Name: "Insecure Deserialization",
		CWE: "CWE-502", OWASP: "A08:2021",
		PrimaryMethod: MethodSAST, SupportedMethods: []string{MethodSAST, MethodSCA},
		Phase1Status: StatusPlannedPhase2SAST,
		DefensiveGuidance: "Identified via static detection of unsafe deserialization APIs and affected library versions in SCA.",
	},
	{
		ID: 17, Slug: "mass-assignment", Name: "Mass Assignment",
		CWE: "CWE-915", OWASP: "A04:2021",
		PrimaryMethod: MethodSAST, SupportedMethods: []string{MethodSAST, MethodManualReview},
		Phase1Status: StatusPlannedPhase2SAST,
		DefensiveGuidance: "Reviewed statically for explicit DTO field allowlists when binding request JSON or form payloads to models.",
	},
	{
		ID: 18, Slug: "race-conditions", Name: "Race Conditions",
		CWE: "CWE-362", OWASP: "A04:2021",
		PrimaryMethod: MethodSAST, SupportedMethods: []string{MethodSAST, MethodManualReview},
		Phase1Status: StatusPlannedPhase2SAST,
		DefensiveGuidance: "Assessed via code review for atomic DB transactions, locking, and idempotency keys rather than high-concurrency live exploitation.",
	},
	{
		ID: 19, Slug: "dependency-vulnerabilities", Name: "Dependency Vulnerabilities",
		CWE: "CWE-1104", OWASP: "A06:2021",
		PrimaryMethod: MethodSCA, SupportedMethods: []string{MethodSCA},
		Phase1Status: StatusImplementedSCA,
		DefensiveGuidance: "Continuously matched against OSV advisories across Go, npm, and PyPI lockfiles.",
	},
	{
		ID: 20, Slug: "api-security-vulnerabilities", Name: "API Security Vulnerabilities",
		CWE: "CWE-284", OWASP: "API1:2023",
		PrimaryMethod: MethodDASTPassive, SupportedMethods: []string{MethodDASTPassive, MethodSAST},
		Phase1Status: StatusImplementedDASTPassive,
		DefensiveGuidance: "Passively checks CORS policy, cache directives, rate-limit headers, and technology banners on discovered same-origin endpoints.",
	},
	{
		ID: 21, Slug: "business-logic-vulnerabilities", Name: "Business Logic Vulnerabilities",
		CWE: "CWE-840", OWASP: "A04:2021",
		PrimaryMethod: MethodManualReview, SupportedMethods: []string{MethodManualReview, MethodSAST},
		Phase1Status: StatusDefensivePostureCheck,
		DefensiveGuidance: "Evaluated using structured threat modeling and workflow review checklists; automated probing cannot determine domain invariants.",
	},
	{
		ID: 22, Slug: "information-disclosure", Name: "Information Disclosure",
		CWE: "CWE-200", OWASP: "A05:2021",
		PrimaryMethod: MethodDASTPassive, SupportedMethods: []string{MethodDASTPassive, MethodSAST},
		Phase1Status: StatusImplementedDASTPassive,
		DefensiveGuidance: "Passively detects versioned Server/X-Powered-By headers, directory listings, stack traces, and sensitive robots.txt path hints.",
	},
	{
		ID: 23, Slug: "insufficient-logging-and-monitoring", Name: "Insufficient Logging and Monitoring",
		CWE: "CWE-778", OWASP: "A09:2021",
		PrimaryMethod: MethodSAST, SupportedMethods: []string{MethodSAST, MethodManualReview},
		Phase1Status: StatusDefensivePostureCheck,
		DefensiveGuidance: "Reviewed through code audit-trail checks and operational readiness checklists.",
	},
	{
		ID: 24, Slug: "software-supply-chain-vulnerabilities", Name: "Software Supply Chain Vulnerabilities",
		CWE: "CWE-1357", OWASP: "A08:2021",
		PrimaryMethod: MethodSCA, SupportedMethods: []string{MethodSCA, MethodIaCConfig},
		Phase1Status: StatusImplementedSCA,
		DefensiveGuidance: "Evaluated via lockfile dependency scanning, SRI checks on external scripts, and planned SBOM/integrity verification.",
	},
	{
		ID: 25, Slug: "insecure-design", Name: "Insecure Design",
		CWE: "CWE-209", OWASP: "A04:2021",
		PrimaryMethod: MethodManualReview, SupportedMethods: []string{MethodManualReview, MethodIaCConfig},
		Phase1Status: StatusDefensivePostureCheck,
		DefensiveGuidance: "Assessed through architecture review, defense-in-depth configuration checklists, and threat modeling.",
	},
	{
		ID: 26, Slug: "authentication-failures", Name: "Authentication Failures",
		CWE: "CWE-287", OWASP: "A07:2021",
		PrimaryMethod: MethodSAST, SupportedMethods: []string{MethodSAST, MethodDASTPassive},
		Phase1Status: StatusPlannedPhase2SAST,
		DefensiveGuidance: "Combines static verification of session/JWT handling with passive cookie and HTTPS posture checks.",
	},
	{
		ID: 27, Slug: "software-or-data-integrity-failures", Name: "Software or Data Integrity Failures",
		CWE: "CWE-353", OWASP: "A08:2021",
		PrimaryMethod: MethodDASTPassive, SupportedMethods: []string{MethodDASTPassive, MethodSCA},
		Phase1Status: StatusImplementedDASTPassive,
		DefensiveGuidance: "Passively verifies Subresource Integrity (SRI) attributes on external cross-origin scripts and stylesheets.",
	},
	{
		ID: 28, Slug: "mishandling-of-exceptional-conditions", Name: "Mishandling of Exceptional Conditions",
		CWE: "CWE-755", OWASP: "A05:2021",
		PrimaryMethod: MethodDASTPassive, SupportedMethods: []string{MethodDASTPassive, MethodSAST},
		Phase1Status: StatusImplementedDASTPassive,
		DefensiveGuidance: "Detects exposed stack traces, panic dumps, and verbose runtime error signatures in authorized HTTP responses.",
	},
	{
		ID: 29, Slug: "session-management-vulnerabilities", Name: "Session Management Vulnerabilities",
		CWE: "CWE-384", OWASP: "A07:2021",
		PrimaryMethod: MethodDASTPassive, SupportedMethods: []string{MethodDASTPassive, MethodSAST},
		Phase1Status: StatusImplementedDASTPassive,
		DefensiveGuidance: "Passively inspects Set-Cookie headers for missing Secure, HttpOnly, and SameSite attributes.",
	},
	{
		ID: 30, Slug: "privilege-escalation", Name: "Privilege Escalation",
		CWE: "CWE-269", OWASP: "A01:2021",
		PrimaryMethod: MethodSAST, SupportedMethods: []string{MethodSAST, MethodManualReview},
		Phase1Status: StatusPlannedPhase2SAST,
		DefensiveGuidance: "Assessed via static RBAC policy checks and least-privilege configuration review.",
	},
	{
		ID: 31, Slug: "clickjacking", Name: "Clickjacking",
		CWE: "CWE-1021", OWASP: "A05:2021",
		PrimaryMethod: MethodDASTPassive, SupportedMethods: []string{MethodDASTPassive},
		Phase1Status: StatusImplementedDASTPassive,
		DefensiveGuidance: "Passively verifies X-Frame-Options (DENY/SAMEORIGIN) or CSP frame-ancestors directives on HTML responses.",
	},
	{
		ID: 32, Slug: "open-redirect-vulnerabilities", Name: "Open Redirect Vulnerabilities",
		CWE: "CWE-601", OWASP: "A01:2021",
		PrimaryMethod: MethodSAST, SupportedMethods: []string{MethodSAST, MethodDASTPassive},
		Phase1Status: StatusPlannedPhase2SAST,
		DefensiveGuidance: "Evaluated safely via static redirect allowlist inspection without redirecting users off-origin.",
	},
	{
		ID: 33, Slug: "xml-external-entity-injection", Name: "XML External Entity (XXE) Injection",
		CWE: "CWE-611", OWASP: "A05:2021",
		PrimaryMethod: MethodSAST, SupportedMethods: []string{MethodSAST, MethodSCA},
		Phase1Status: StatusPlannedPhase2SAST,
		DefensiveGuidance: "Identified by checking XML parser configuration for disabled DTD/external entity resolution in source code.",
	},
	{
		ID: 34, Slug: "command-injection", Name: "Command Injection",
		CWE: "CWE-78", OWASP: "A03:2021",
		PrimaryMethod: MethodSAST, SupportedMethods: []string{MethodSAST},
		Phase1Status: StatusPlannedPhase2SAST,
		DefensiveGuidance: "Assessed statically by flagging shell invocations and unsanitized arguments passed to OS command runners.",
	},
	{
		ID: 35, Slug: "ldap-injection", Name: "LDAP Injection",
		CWE: "CWE-90", OWASP: "A03:2021",
		PrimaryMethod: MethodSAST, SupportedMethods: []string{MethodSAST},
		Phase1Status: StatusPlannedPhase2SAST,
		DefensiveGuidance: "Audited statically to ensure LDAP filter inputs use proper escaping APIs.",
	},
	{
		ID: 36, Slug: "server-side-template-injection", Name: "Server-Side Template Injection (SSTI)",
		CWE: "CWE-1336", OWASP: "A03:2021",
		PrimaryMethod: MethodSAST, SupportedMethods: []string{MethodSAST},
		Phase1Status: StatusPlannedPhase2SAST,
		DefensiveGuidance: "Evaluated in source code by identifying dynamic template string compilation from untrusted input.",
	},
	{
		ID: 37, Slug: "http-request-smuggling", Name: "HTTP Request Smuggling",
		CWE: "CWE-444", OWASP: "A05:2021",
		PrimaryMethod: MethodIaCConfig, SupportedMethods: []string{MethodIaCConfig, MethodManualReview},
		Phase1Status: StatusDefensivePostureCheck,
		DefensiveGuidance: "Assessed via reverse-proxy and server configuration review for strict HTTP/1.1 framing normalization rather than sending malformed packets.",
	},
	{
		ID: 38, Slug: "host-header-injection", Name: "Host Header Injection",
		CWE: "CWE-644", OWASP: "A05:2021",
		PrimaryMethod: MethodIaCConfig, SupportedMethods: []string{MethodIaCConfig, MethodSAST},
		Phase1Status: StatusDefensivePostureCheck,
		DefensiveGuidance: "Reviewed via server virtual-host allowlist config and static code checks avoiding trust in raw Host headers.",
	},
	{
		ID: 39, Slug: "dns-rebinding", Name: "DNS Rebinding",
		CWE: "CWE-350", OWASP: "A05:2021",
		PrimaryMethod: MethodIaCConfig, SupportedMethods: []string{MethodIaCConfig, MethodSAST},
		Phase1Status: StatusDefensivePostureCheck,
		DefensiveGuidance: "Defended via strict Host validation and IP-pinned outbound dialers (as implemented in SecureStack netguard).",
	},
	{
		ID: 40, Slug: "subdomain-takeover", Name: "Subdomain Takeover",
		CWE: "CWE-284", OWASP: "A05:2021",
		PrimaryMethod: MethodDASTPassive, SupportedMethods: []string{MethodDASTPassive},
		Phase1Status: StatusImplementedDASTPassive,
		DefensiveGuidance: "Performs a read-only DNS CNAME check on the verified target hostname to detect dangling aliases that fail IP resolution.",
	},
	{
		ID: 41, Slug: "cors-misconfiguration", Name: "CORS Misconfiguration",
		CWE: "CWE-942", OWASP: "A05:2021",
		PrimaryMethod: MethodDASTPassive, SupportedMethods: []string{MethodDASTPassive, MethodIaCConfig},
		Phase1Status: StatusImplementedDASTPassive,
		DefensiveGuidance: "Sends a single benign read-only GET with an untrusted Origin header to detect reflected origins or wildcard credentials.",
	},
	{
		ID: 42, Slug: "weak-password-policies", Name: "Weak Password Policies",
		CWE: "CWE-521", OWASP: "A07:2021",
		PrimaryMethod: MethodDASTPassive, SupportedMethods: []string{MethodDASTPassive, MethodSAST},
		Phase1Status: StatusImplementedDASTPassive,
		DefensiveGuidance: "Checks password input forms for transport security and autocomplete/validation hygiene; server-side policy is reviewed in code.",
	},
	{
		ID: 43, Slug: "brute-force-attacks", Name: "Brute-Force Attacks",
		CWE: "CWE-307", OWASP: "A07:2021",
		PrimaryMethod: MethodDefensiveResilience, SupportedMethods: []string{MethodDefensiveResilience, MethodSAST},
		Phase1Status: StatusDefensivePostureCheck,
		DefensiveGuidance: "Assessed via rate-limiting headers, lockout configuration, and MFA code checks—brute-force login attempts are never sent.",
	},
	{
		ID: 44, Slug: "credential-stuffing", Name: "Credential Stuffing",
		CWE: "CWE-307", OWASP: "A07:2021",
		PrimaryMethod: MethodDefensiveResilience, SupportedMethods: []string{MethodDefensiveResilience, MethodSAST},
		Phase1Status: StatusDefensivePostureCheck,
		DefensiveGuidance: "Evaluated via MFA, rate-limit, and bot-defense posture review—credential stuffing is never performed.",
	},
	{
		ID: 45, Slug: "account-enumeration", Name: "Account Enumeration",
		CWE: "CWE-204", OWASP: "A07:2021",
		PrimaryMethod: MethodSAST, SupportedMethods: []string{MethodSAST, MethodManualReview},
		Phase1Status: StatusDefensivePostureCheck,
		DefensiveGuidance: "Reviewed in authentication and password-reset handlers to ensure uniform responses and timing.",
	},
	{
		ID: 46, Slug: "insecure-password-reset-mechanisms", Name: "Insecure Password Reset Mechanisms",
		CWE: "CWE-640", OWASP: "A07:2021",
		PrimaryMethod: MethodSAST, SupportedMethods: []string{MethodSAST, MethodManualReview},
		Phase1Status: StatusPlannedPhase2SAST,
		DefensiveGuidance: "Audited statically for CSPRNG single-use reset tokens, short expiry windows, and session invalidation.",
	},
	{
		ID: 47, Slug: "unrestricted-resource-consumption", Name: "Unrestricted Resource Consumption",
		CWE: "CWE-770", OWASP: "API4:2023",
		PrimaryMethod: MethodDefensiveResilience, SupportedMethods: []string{MethodDefensiveResilience, MethodDASTPassive, MethodSAST},
		Phase1Status: StatusDefensivePostureCheck,
		DefensiveGuidance: "Assessed via API rate-limit header posture, bounded pagination/upload limits, and worker resource quotas.",
	},
	{
		ID: 48, Slug: "cache-poisoning", Name: "Cache Poisoning",
		CWE: "CWE-444", OWASP: "A05:2021",
		PrimaryMethod: MethodDASTPassive, SupportedMethods: []string{MethodDASTPassive, MethodIaCConfig},
		Phase1Status: StatusImplementedDASTPassive,
		DefensiveGuidance: "Passively inspects Cache-Control and Vary headers for unsafe caching of sensitive or cookie-setting responses.",
	},
	{
		ID: 49, Slug: "cache-deception", Name: "Cache Deception",
		CWE: "CWE-525", OWASP: "A01:2021",
		PrimaryMethod: MethodDASTPassive, SupportedMethods: []string{MethodDASTPassive, MethodIaCConfig},
		Phase1Status: StatusImplementedDASTPassive,
		DefensiveGuidance: "Passively verifies private/no-store caching directives on pages with authentication forms or session cookies.",
	},
	{
		ID: 50, Slug: "prototype-pollution", Name: "Prototype Pollution",
		CWE: "CWE-1321", OWASP: "A03:2021",
		PrimaryMethod: MethodSAST, SupportedMethods: []string{MethodSAST, MethodSCA},
		Phase1Status: StatusPlannedPhase2SAST,
		DefensiveGuidance: "Evaluated via JavaScript/TypeScript static analysis of unsafe object merge patterns and npm advisory scanning.",
	},
	{
		ID: 51, Slug: "nosql-injection", Name: "NoSQL Injection",
		CWE: "CWE-943", OWASP: "A03:2021",
		PrimaryMethod: MethodSAST, SupportedMethods: []string{MethodSAST},
		Phase1Status: StatusPlannedPhase2SAST,
		DefensiveGuidance: "Evaluated via static analysis ensuring typed query builders and rejection of raw operator objects.",
	},
	{
		ID: 52, Slug: "graphql-security-vulnerabilities", Name: "GraphQL Security Vulnerabilities",
		CWE: "CWE-200", OWASP: "API8:2023",
		PrimaryMethod: MethodDASTPassive, SupportedMethods: []string{MethodDASTPassive, MethodSAST},
		Phase1Status: StatusImplementedDASTPassive,
		DefensiveGuidance: "Passively flags explicitly linked GraphQL endpoints for review of introspection, depth limits, and query cost controls without brute-forcing paths.",
	},
	{
		ID: 53, Slug: "websocket-security-vulnerabilities", Name: "WebSocket Security Vulnerabilities",
		CWE: "CWE-319", OWASP: "A02:2021",
		PrimaryMethod: MethodDASTPassive, SupportedMethods: []string{MethodDASTPassive, MethodSAST},
		Phase1Status: StatusImplementedDASTPassive,
		DefensiveGuidance: "Passively detects unencrypted ws:// WebSocket references on HTTPS pages; origin/auth checks are audited statically.",
	},
	{
		ID: 54, Slug: "insecure-direct-file-access", Name: "Insecure Direct File Access",
		CWE: "CWE-552", OWASP: "A01:2021",
		PrimaryMethod: MethodDASTPassive, SupportedMethods: []string{MethodDASTPassive, MethodIaCConfig},
		Phase1Status: StatusImplementedDASTPassive,
		DefensiveGuidance: "Passively detects directory listing responses and sensitive path hints disclosed in robots.txt.",
	},
	{
		ID: 55, Slug: "sensitive-information-in-logs", Name: "Sensitive Information in Logs",
		CWE: "CWE-532", OWASP: "A09:2021",
		PrimaryMethod: MethodSAST, SupportedMethods: []string{MethodSAST, MethodSecrets},
		Phase1Status: StatusPlannedPhase2SAST,
		DefensiveGuidance: "Evaluated in source code by flagging credential, token, and PII variables passed directly to logging sinks.",
	},
	{
		ID: 56, Slug: "exposed-administrative-interfaces", Name: "Exposed Administrative Interfaces",
		CWE: "CWE-425", OWASP: "A05:2021",
		PrimaryMethod: MethodDASTPassive, SupportedMethods: []string{MethodDASTPassive, MethodIaCConfig},
		Phase1Status: StatusImplementedDASTPassive,
		DefensiveGuidance: "Passively flags sensitive administrative path hints disclosed in robots.txt without probing or authenticating to them.",
	},
	{
		ID: 57, Slug: "missing-security-headers", Name: "Missing Security Headers",
		CWE: "CWE-693", OWASP: "A05:2021",
		PrimaryMethod: MethodDASTPassive, SupportedMethods: []string{MethodDASTPassive, MethodIaCConfig},
		Phase1Status: StatusImplementedDASTPassive,
		DefensiveGuidance: "Passively verifies presence and quality of HSTS, CSP, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, and framing headers.",
	},
	{
		ID: 58, Slug: "insufficient-input-validation", Name: "Insufficient Input Validation",
		CWE: "CWE-20", OWASP: "A03:2021",
		PrimaryMethod: MethodDASTPassive, SupportedMethods: []string{MethodDASTPassive, MethodSAST},
		Phase1Status: StatusImplementedDASTPassive,
		DefensiveGuidance: "Passively checks client form novalidate usage and pairs with server-side schema validation analysis in SAST.",
	},
	{
		ID: 59, Slug: "insufficient-output-encoding", Name: "Insufficient Output Encoding",
		CWE: "CWE-116", OWASP: "A03:2021",
		PrimaryMethod: MethodSAST, SupportedMethods: []string{MethodSAST, MethodDASTPassive},
		Phase1Status: StatusPlannedPhase2SAST,
		DefensiveGuidance: "Assessed via static template/DOM auto-escaping checks reinforced by CSP header posture checks.",
	},
	{
		ID: 60, Slug: "insecure-api-rate-limiting", Name: "Insecure API Rate Limiting",
		CWE: "CWE-770", OWASP: "API4:2023",
		PrimaryMethod: MethodDASTPassive, SupportedMethods: []string{MethodDASTPassive, MethodDefensiveResilience, MethodSAST},
		Phase1Status: StatusImplementedDASTPassive,
		DefensiveGuidance: "Passively checks JSON API responses for standard rate-limiting headers (RateLimit-Limit, X-RateLimit-Limit, Retry-After) without generating load.",
	},
}

// All returns a defensive copy of all 60 vulnerability classes.
func All() []VulnerabilityClass {
	out := make([]VulnerabilityClass, len(classes))
	for i, c := range classes {
		cp := c
		cp.SupportedMethods = append([]string(nil), c.SupportedMethods...)
		out[i] = cp
	}
	return out
}

// ByID returns the vulnerability class matching ID (1–60).
func ByID(id int) (VulnerabilityClass, bool) {
	if id < 1 || id > len(classes) {
		return VulnerabilityClass{}, false
	}
	c := classes[id-1]
	c.SupportedMethods = append([]string(nil), c.SupportedMethods...)
	return c, true
}

// GetSummary returns aggregate counts grouped by primary method and Phase 1 status.
func GetSummary() Summary {
	s := Summary{
		Total:           len(classes),
		ByPrimaryMethod: make(map[string]int),
		ByPhase1Status:  make(map[string]int),
	}
	for _, c := range classes {
		s.ByPrimaryMethod[c.PrimaryMethod]++
		s.ByPhase1Status[c.Phase1Status]++
	}
	return s
}
