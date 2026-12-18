# SecureStack — Comprehensive Security Scanning Requirements

**Document Status:** Specification & Architecture Baseline (Pre-Phase A)  
**Target Platform:** SecureStack Multi-Tenant Application Security SaaS  
**Repository Baseline Verified:** Go `1.25` ([go.mod](file:///home/valentine/projects/SecureStack/go.mod)), React `18.3.1` / Vite `6.0.0` / TypeScript `5.6.3` ([web/package.json](file:///home/valentine/projects/SecureStack/web/package.json)), PostgreSQL 16 ([migrations/000001_init.up.sql](file:///home/valentine/projects/SecureStack/migrations/000001_init.up.sql), [migrations/000002_rls_and_roles.up.sql](file:///home/valentine/projects/SecureStack/migrations/000002_rls_and_roles.up.sql))

---

## 1. Product Objective & Core Principles

SecureStack is a multi-tenant security scanning SaaS platform designed to help engineering organizations identify, understand, prioritize, and remediate security weaknesses across source code, third-party dependencies, secrets, infrastructure configurations, containers, and authorized web applications before attackers exploit them.

All scanning and reporting capabilities must uphold ten non-negotiable priorities:

1. **Detection Accuracy:** Prioritize deterministic static/dynamic evidence over noisy heuristics; suppress known benign constructs without creating evasion bypasses.
2. **Reproducible Results:** Pin advisory dataset generations (`advisory_dataset_version`), scanner/rule versions, and commit SHAs (`scans.commit_sha`) so repeated scans of identical inputs yield identical findings.
3. **Evidence-Based Findings:** Every finding must carry concrete location, affected symbol/component, redacted proof/evidence, CWE classification, and—where applicable—CVE/OSV identifiers and CVSS scores.
4. **Low False-Positive Rates:** Separate **Confidence** (`high`, `medium`, `low`) from **Severity** (`critical`, `high`, `medium`, `low`, `info`), use context-aware severity adjustments, and classify static auth/logic gaps without runtime proof as `potential`.
5. **Secure Scanning of Untrusted Repositories:** Treat every Git repository, uploaded archive, lockfile, IaC manifest, container image, and DAST target as potentially adversarial (see [SCANNER_SECURITY_REQUIREMENTS.md](file:///home/valentine/projects/SecureStack/SCANNER_SECURITY_REQUIREMENTS.md)).
6. **Multi-Tenant Isolation:** Preserve strict organization-scoped authorization ([internal/tenant/rbac.go](file:///home/valentine/projects/SecureStack/internal/tenant/rbac.go)), PostgreSQL Row-Level Security (`FORCE ROW LEVEL SECURITY` + `WithTenantTx` in [internal/db/db.go](file:///home/valentine/projects/SecureStack/internal/db/db.go)), and tenant-scoped HMAC secret fingerprinting.
7. **Extensibility:** Support adding new scanner categories, language analyzers, and external tool adapters behind a shared Go `Scanner` contract without rewriting acquisition, queueing, reconciliation, or UI pipelines.
8. **Performance and Resource Control:** Enforce strict file size, archive size, nesting depth, entry count, CPU, memory, concurrency, and wall-clock deadline bounds on every scan.
9. **Actionable Remediation Guidance:** Provide concrete upgrade targets (`fixed_versions`), secure code/config patterns, and authoritative references (`CWE`, `OSV`, `OWASP`).
10. **Auditability:** Record immutable security audit events (`audit_logs`) and finding lifecycle transitions (`finding_events`) for scans, triage changes, suppressions, accepted risks, and DAST target authorizations.

### Optional AI Policy

AI assistance **must remain strictly optional and non-authoritative**:

- AI/LLM integrations **must never** serve as the primary or authoritative vulnerability detector, severity scorer, or false-positive gate.
- AI may only be added as an opt-in, tenant-controlled post-processing aid to generate plain-language vulnerability explanations or suggested remediation diffs from already-verified, redacted finding records.
- Secret values are strictly zero-prefix `[REDACTED]` before persistence and must never be transmitted to any AI provider; source snippets sent to optional AI features must require explicit organization opt-in.
- All core platform workflows must operate 100% offline/air-gapped without external AI APIs.

---

## 2. Verified Current Repository Baseline

Inspection of the current repository establishes the following actual implementation state:

| Subsystem | Implemented & Verified / Observed | Known Gaps & Limitations |
| :--- | :--- | :--- |
| **Backend Runtime** | Go `1.25` ([go.mod](file:///home/valentine/projects/SecureStack/go.mod)), REST API under `/api/v1` ([internal/httpapi/server.go](file:///home/valentine/projects/SecureStack/internal/httpapi/server.go)), in-memory JWT access tokens + HttpOnly refresh cookie rotation ([internal/httpapi/handlers_auth.go](file:///home/valentine/projects/SecureStack/internal/httpapi/handlers_auth.go)). | Dockerfiles (`docker/*.Dockerfile`) still declare `golang:1.22-alpine` (`GAP-D04`); `http.Server` lacks explicit Read/Write/Idle timeouts (`GAP-D11`). |
| **Database & Tenancy** | PostgreSQL 16 with 15 tables ([000001_init.up.sql](file:///home/valentine/projects/SecureStack/migrations/000001_init.up.sql)), least-privilege roles and `FORCE ROW LEVEL SECURITY` on 6 tenant tables ([000002_rls_and_roles.up.sql](file:///home/valentine/projects/SecureStack/migrations/000002_rls_and_roles.up.sql)). | `organization_memberships` and `organization_invitations` lack RLS (`GAP-D14`); `audit_logs` lacks an immutability trigger (`GAP-M08`). |
| **Acquisition** | Hardened shallow `git clone` via pinned-IP `ConnectProxy` (`100 MiB` pack cap) and zero-wiped base64 `GIT_CONFIG_GLOBAL` ([gitfetch.go](file:///home/valentine/projects/SecureStack/internal/scanner/gitfetch.go)); hardened `.zip`/`.tar.gz` extraction (`50 MiB` compressed, `250 MiB` uncompressed, `10,000` entries, depth `32`, Zip-Slip & symlink/hardlink rejection) ([archive.go](file:///home/valentine/projects/SecureStack/internal/scanner/archive.go)). | `ConnectProxy` lacks per-scan `Proxy-Authorization` (`GAP-M05`); `worker.go` records raw `git` stderr (`GAP-D12`); `.git/` is deleted before scanning, preventing Git-history secret scans. |
| **Worker Pipeline** | Poll loop, lease renewal (`30s`), `ScanDeadline` (`5m`), `PerScannerTimeout` (`2m`), `depScanner` + `secScanner`, transactional `ReconcileScanResults` ([worker.go](file:///home/valentine/projects/SecureStack/internal/worker/worker.go), [pgstore.go](file:///home/valentine/projects/SecureStack/internal/store/pgstore.go)). | `cmd/worker/main.go` does not schedule `advisory.Service.FetchOnlineManifest` (`GAP-M01`); `ReconcileScanResults` auto-resolves across all findings in a project regardless of which scanner ran. |
| **SCA (`dependency`)** | Static parsers for `go.mod`, `go.sum`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `requirements.txt`, `poetry.lock`, `Pipfile.lock`; OSV lookup & CVSS severity mapping ([dependency.go](file:///home/valentine/projects/SecureStack/internal/scanner/dependency/dependency.go)). | Only `go.mod`, `package-lock.json`, and `requirements.txt` are covered by tests; `IsVersionAffected` mishandles multi-interval ranges and PEP 440 pre-releases (`GAP-D06`); `parseManifestFile` lacks size/YAML alias-bomb caps (`GAP-M04`); no Ruby/Maven/NuGet/Cargo, no SBOM, no license/outdated/malicious checks. |
| **Secrets (`secrets`)** | 9 RE2 rules, Shannon entropy (`>= 3.5`), zero-prefix `[REDACTED]`, HMAC-SHA256 tenant-scoped fingerprint, `1 MiB` file cap, `200`-rune snippet truncation ([secrets.go](file:///home/valentine/projects/SecureStack/internal/scanner/secrets/secrets.go)). | `isBenignLine` short-circuits all rules (`GAP-D07`); missing JWT/GCP/Azure/OAuth/generic bearer rules, allowlist config, and opt-in Git history scanning. |
| **Other Categories (1, 4–12)** | None implemented in `internal/scanner/`. | SAST, IaC, DAST, Container, Auth/Authz, Crypto, Supply Chain, Network/Cloud, Web Config, and Security Monitoring scanners are **NOT IMPLEMENTED**. |
| **Frontend UI** | React 18 SPA (`OverviewPage`, `ProjectsPage`, `ProjectDetailPage`, `ScansPage`, `ScanDetailPage`, `FindingsPage`, `FindingDetailPage`, `TeamSettingsPage`) using live `/api/v1` client ([client.ts](file:///home/valentine/projects/SecureStack/web/src/api/client.ts)). | `FindingsPage` filters only `search`, `projectId`, `findingType` (`dependency`/`secret`), `severity`, `status`; no category, confidence, CWE, CVE, SBOM download, scan diff, or report export UI. |

---

## 3. Requirements for the 12 Security Scanning Categories

### Category 1: Static Application Security Testing (SAST)

**Goal:** Detect security vulnerabilities in application source code statically without executing target code.

#### 3.1.1 Required Detection Areas
All 15 required vulnerability classes must have explicit rule metadata, CWE mapping, evidence extraction (file, line/column, sink/source trace where available), and remediation guidance:

1. **SQL injection** (`CWE-89`) — string concatenation, `fmt.Sprintf`, template literals, f-strings, or raw query builders flowing into SQL execution APIs.
2. **Cross-site scripting (XSS)** (`CWE-79`) — unescaped HTML rendering (`dangerouslySetInnerHTML`, `innerHTML`, `document.write`, `html/template` `template.HTML`, Jinja2 `|safe`, Twig `|raw`, ERB `raw`/`html_safe`).
3. **Command injection** (`CWE-78`) — `exec.Command("sh", "-c", ...)`, `child_process.exec`, `subprocess.run(..., shell=True)`, `os.system`, `Kernel.system`/backticks, `Runtime.exec`, PHP `shell_exec`/`exec`/`passthru`.
4. **Path traversal** (`CWE-22`) — unsanitized user input joined into file open/read/write/archive extraction APIs without canonical containment checks.
5. **Insecure deserialization** (`CWE-502`) — `pickle.loads`, `yaml.load` (unsafe loader), `Marshal.load`, Java `ObjectInputStream`, PHP `unserialize`, `node-serialize`.
6. **Server-side request forgery (SSRF)** (`CWE-918`) — user-controlled URLs passed to outbound HTTP clients without scheme/host/IP pinning.
7. **Hardcoded credentials** (`CWE-798`) — static passwords, signing keys, and API tokens embedded in code literals (cross-linked with Secret Detection / Category 3).
8. **Insecure cryptographic functions** (`CWE-327`, `CWE-328`) — weak ciphers/hashes in security contexts (cross-linked with Category 8).
9. **Unsafe file handling** (`CWE-732`, `CWE-59`) — world-writable permissions (`0777`, `0666`), unrestricted archive extraction, unvalidated upload paths, symlink following.
10. **Insecure temporary file creation** (`CWE-377`) — predictable temp paths (`/tmp/fixed-name`, `os.TempDir() + "/name"` instead of `os.CreateTemp`, `tempfile.NamedTemporaryFile`, `mkstemp`).
11. **Weak input validation** (`CWE-20`, `CWE-602`) — missing size/length bounds on request/multipart bodies, unbounded regexes (ReDoS `CWE-1333`), missing schema/allowlist validation at trust boundaries.
12. **Unsafe redirects** (`CWE-601`) — open redirect patterns where query/path parameters flow directly into `http.Redirect`, `res.redirect`, `redirect()`, `header("Location: ...")`.
13. **Sensitive information exposure** (`CWE-200`, `CWE-209`, `CWE-532`) — stack traces, debug pages, SQL errors, or secret/PII variables returned in HTTP responses or written to logs.
14. **Insecure randomness** (`CWE-338`) — non-CSPRNG (`math/rand`, `Math.random`, Python `random`, PHP `rand`/`mt_rand`, Ruby `Random`) used for tokens, keys, session IDs, or nonces.
15. **Improper error handling** (`CWE-390`, `CWE-755`) — silently ignored security-critical errors (auth, signature verification, TLS, file permission checks) or fail-open `catch`/`recover` blocks.

#### 3.1.2 Language Support Matrix (Implemented vs. Planned)

| Language | Existing Implementation | Planned Phase A–B Detection | Recommended Engine Strategy |
| :--- | :--- | :--- | :--- |
| **Go** | **NOT IMPLEMENTED** (secrets regex only) | Native Go AST/SSA (`go/ast`, `go/types`, `golang.org/x/tools/go/analysis`) + Semgrep OSS rules for all 15 areas. | **Native Go AST/type-checked rules** (fast, zero subprocess, deep framework awareness for `net/http`, `database/sql`, `os/exec`) + Semgrep CE fallback. |
| **JavaScript** | **NOT IMPLEMENTED** | Semgrep CE isolated runner with curated OSS rulepacks (DOM XSS, `eval`/`Function`, `child_process`, SSRF, Express/Fastify redirects, `Math.random`, prototype pollution). | **Semgrep CE (OSS)** inside sandboxed worker (`--no-git-ignore`, offline rules). |
| **TypeScript** | **NOT IMPLEMENTED** | Semgrep CE isolated runner covering TS/React/Next/Node rules (`dangerouslySetInnerHTML`, `innerHTML`, Express/NestJS sinks, JWT/crypto). | **Semgrep CE (OSS)**. |
| **Python** | **NOT IMPLEMENTED** | Semgrep CE isolated runner (`pickle`, `yaml.load`, `subprocess(..., shell=True)`, Django/Flask SQLi/SSTI/open redirect, `random`, `tempfile.mktemp`). | **Semgrep CE (OSS)**. |
| **Ruby** | **NOT IMPLEMENTED** | Semgrep CE isolated runner (Rails SQLi, `Marshal.load`, `YAML.load`, ERB `html_safe`/`raw`, `send`/mass assignment, `system`). | **Semgrep CE (OSS)** (Phase B). |
| **Java** | **NOT IMPLEMENTED** | Semgrep CE isolated runner (Spring/JDBC SQLi, `ObjectInputStream`, `Runtime.exec`, XXE, `Random`, path traversal). | **Semgrep CE (OSS)** (Phase B). |
| **PHP** | **NOT IMPLEMENTED** | Semgrep CE isolated runner (PDO/mysqli SQLi, `unserialize`, `shell_exec`/`eval`, LFI/RFI, `mt_rand`, XSS). | **Semgrep CE (OSS)** (Phase B). |

#### 3.1.3 Semgrep vs. Custom SAST Engine Decision
- **Decision:** Use a **hybrid approach** — build **native Go AST analyzers** for Go (because SecureStack's worker is already Go, eliminating subprocess overhead and enabling type-resolved taint/call-graph checks) and integrate **Semgrep CE (LGPL-2.1, offline rule bundles, no telemetry, `--metrics=off`)** in an isolated subprocess for JS, TS, Python, Ruby, Java, and PHP. See [SCANNER_INTEGRATIONS.md](file:///home/valentine/projects/SecureStack/SCANNER_INTEGRATIONS.md) for licensing, isolation, and operational tradeoffs.

---

### Category 2: Software Composition Analysis (SCA)

**Goal:** Identify known vulnerabilities, risky packages, and license issues across direct and transitive dependencies without executing untrusted package managers.

#### 3.2.1 Functional Requirements
1. **Direct & Transitive Vulnerabilities:** Distinguish `dependency_scope` (`direct`, `transitive`, `dev`, `unknown`) when lockfiles provide graph metadata (e.g., `go.mod` `// indirect`, `package-lock.json` `packages`, `pnpm-lock.yaml` `importers`/`packages`, `poetry.lock`).
2. **Known CVEs & OSV Matching:** Match packages against `vulnerability_advisories` synced from OSV (which aggregates Go vuln DB, GHSA, PySec, RustSec, RubySec, NuGet, Maven). Populate both `rule_id` (e.g., `GO-2026-3412`, `GHSA-...`) and `cve_id` / `aliases`.
3. **Accurate Vulnerable Version Ranges:** Fix `GAP-D06` in `internal/scanner/dependency/dependency.go` so multi-interval OSV ranges (`[{"introduced":...},{"fixed":...},{"introduced":...},{"fixed":...}]`) evaluate each interval independently, and implement ecosystem-accurate comparators (Go/npm semver, PEP 440 pre-releases/epochs/post-releases for PyPI, Maven version order, RubyGems, Cargo, NuGet).
4. **Lockfile Analysis:** Prefer pinned lockfiles (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `Pipfile.lock`, `Gemfile.lock`, `Cargo.lock`, `packages.lock.json`, `pom.xml`/Gradle lockfiles) over unpinned manifests; only treat `go.mod` `require` as active Go dependencies while using `go.sum` strictly for checksum/integrity validation (preventing historical `go.sum` false positives).
5. **Outdated & Unmaintained Package Indicators:** Flag packages significantly behind latest known version or marked deprecated/yanked/archived in curated metadata, emitted as `low`/`info` hygiene findings when no CVE exists.
6. **Malicious or Suspicious Dependency Intelligence:** Flag packages **only** when matched against an authoritative malicious-package advisory feed (e.g., OSV `MAL-*` advisories) or concrete static install-script/typosquatting indicators backed by verifiable evidence. **Never label a package malicious without reliable supporting evidence.**
7. **License Identification & Policy Violations:** Parse SPDX license fields where present in lockfiles (`package-lock.json` `"license"`, `poetry.lock`, `Cargo.lock`, `CycloneDX` metadata) and evaluate against org-configurable allowed/restricted license policies (e.g., GPL-3.0/AGPL-3.0 warnings).
8. **Zero Fabrication:** Never invent vulnerability records, CVSS scores, or fix versions. If an advisory lacks a CVSS score or fixed version, record `null` / empty and preserve `severity_source` (`cvss`, `label`, `fallback`).

#### 3.2.2 Ecosystem Support Matrix

| Ecosystem | Manifest / Lockfile Formats | Current Status | Version Semantics |
| :--- | :--- | :--- | :--- |
| **Go Modules** | `go.mod`, `go.sum` | **PARTIALLY IMPLEMENTED** (`go.mod` tested; `go.sum` causes FPs on non-active modules) | `golang.org/x/mod/semver` (`v`-prefixed) + pseudo-versions |
| **npm** | `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `package.json` | **PARTIALLY IMPLEMENTED** (`package-lock.json` tested; `yarn.lock`/`pnpm-lock.yaml` untested; `pnpm-lock.yaml` lacks YAML bomb guard `GAP-M04`) | Semver 2.0.0 |
| **Python / PyPI** | `requirements.txt`, `poetry.lock`, `Pipfile.lock`, `uv.lock`, `pyproject.toml` | **PARTIALLY IMPLEMENTED** (`requirements.txt` tested; `poetry.lock`/`Pipfile.lock` untested; PEP 440 pre-release broken `GAP-D06`) | PEP 440 |
| **RubyGems** | `Gemfile.lock` | **NOT IMPLEMENTED** (Phase B/C) | RubyGems `Gem::Version` |
| **Maven** | `pom.xml`, `gradle.lockfile` | **NOT IMPLEMENTED** (Phase B/C) | Maven `ComparableVersion` |
| **NuGet** | `packages.lock.json`, `*.csproj` | **NOT IMPLEMENTED** (Phase B/C) | NuGet SemVer 2.0 + 4-part |
| **Cargo** | `Cargo.lock` | **NOT IMPLEMENTED** (Phase B/C) | Cargo SemVer |

---

### Category 3: Secret Detection

**Goal:** Detect leaked credentials and sensitive material committed to repositories or archives while guaranteeing zero raw secret exposure.

#### 3.3.1 Required Credential Types
1. Generic & provider API keys (Stripe, Slack, SendGrid, Twilio, OpenAI, Anthropic, etc.).
2. AWS credentials (`AKIA*`, `ASIA*`, `aws_secret_access_key` contextual assignment).
3. Cloud provider credentials (GCP service account JSON `"private_key"`/`"private_key_id"`, Azure client secrets/SAS tokens/storage connection strings).
4. GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`).
5. GitLab tokens (`glpat-`, runner registration tokens).
6. Database credentials (password assignments in code/env/config).
7. Private SSH keys (`BEGIN OPENSSH PRIVATE KEY`, `RSA`, `EC`, `DSA`).
8. TLS / asymmetric private keys (`BEGIN PRIVATE KEY`, `BEGIN ENCRYPTED PRIVATE KEY`, `PKCS8`).
9. JWT signing secrets (hardcoded HMAC signing keys / `jwt.sign(..., "literal")`, `HS256` secret assignments).
10. OAuth client secrets (`client_secret` assignments).
11. Database connection strings with embedded passwords (`postgres://`, `mysql://`, `mongodb+srv://`, `redis://`, `amqp://`).
12. Generic high-entropy secrets assigned to sensitive variable names.

#### 3.3.2 Security & Accuracy Requirements
- **Entropy & Context:** Combine linear-time RE2 patterns (`FastHint` pre-filter) with Shannon entropy thresholds and sensitive key-name context. Fix `GAP-D07` so `isBenignLine` only suppresses `generic-high-entropy-secret` (never suppressing explicit prefixes like `AKIA...` or `ghp_`), and `db-dsn-password` checks placeholders strictly in the password segment.
- **Test Fixture & Benign Suppression:** Suppress UUIDs, hex hashes (when lacking secret prefix), SRI hashes, `data:*;base64,`, env lookups (`os.Getenv`, `process.env`, `os.environ`), and explicit placeholder tokens; downgrade non-critical findings in `test/`/`fixtures/`/`examples/` paths with explicit `path_context` evidence rather than hiding critical real keys.
- **Fingerprinting:** Compute tenant-isolated `HMAC-SHA256(pepper, orgID + ":" + projectID + ":" + ruleID + ":" + filePath + ":" + rawSecret)`.
- **Zero-Prefix Redaction:** `redacted_preview` **must** be strictly `"[REDACTED]"`, and `redacted_snippet` must replace every secret span on the line (including multi-line PEM blocks on the same line as other secrets) with `"[REDACTED]"` before `200`-rune truncation. **No raw secret values or prefix characters may ever appear in logs, DB rows, or API responses.**
- **Configurable Allowlists:** Support per-project and per-organization path globs, rule IDs, and fingerprint/SHA-256 allowlists managed via RBAC (`owner`/`admin`).
- **Historical Git Secret Scanning (Opt-In):** Currently `gitfetch.go` performs `--depth=1` and deletes `.git/` immediately before scanning. `HEAD`-only scanning remains the default. Historical commit secret scanning is an **explicitly opt-in** mode subject to strict server-side limits: maximum **500 commits**, maximum **250 MiB** of inspected Git objects, server-side memory, execution time, and concurrency bounds, isolated read without hooks/symlinks/filters, `.git/` removal prior to Phase 2 SAST/SCA, and zero exposure of recovered secret values.

---

### Category 4: Infrastructure as Code (IaC) Security

**Goal:** Detect misconfigurations and insecure defaults in infrastructure and container orchestration definitions.

#### 3.4.1 Supported Formats
- **Phase B:** Terraform (`.tf`, `.tfvars`, `.tf.json`), Kubernetes manifests (YAML `Deployment`, `Pod`, `DaemonSet`, `StatefulSet`, `Job`, `Role`/`ClusterRole`, `RoleBinding`/`ClusterRoleBinding`, `Ingress`, `NetworkPolicy`), `Dockerfile` (and `*.Dockerfile`), Docker Compose (`docker-compose*.yml`, `compose*.yaml`).
- **Phase B/C:** AWS CloudFormation (`JSON`/`YAML` with `AWSTemplateFormatVersion`/`Resources`), Helm charts (static template/values inspection without executing untrusted Helm plugins), Kustomize overlays.

#### 3.4.2 Required Detections
1. **Publicly exposed storage:** S3 buckets (`acl = "public-read"`, missing `public_access_block`), GCS `allUsers`/`allAuthenticatedUsers`, Azure Blob public container access.
2. **Overly permissive IAM policies:** Wildcard `"Action": "*"` + `"Resource": "*"`, `Principal: "*"` without conditions, overly broad `AssumeRolePolicyDocument`.
3. **Privileged containers:** `securityContext.privileged: true`, Docker Compose `privileged: true`.
4. **Missing resource limits:** Missing `resources.limits.cpu`/`memory` in K8s Pod specs or Docker Compose `deploy.resources.limits`.
5. **Unencrypted storage:** EBS, RDS, S3, GCS, Azure Storage, or K8s `PersistentVolume` missing encryption-at-rest configuration.
6. **Insecure network rules:** Security groups / firewall rules allowing `0.0.0.0/0` or `::/0` on sensitive ports, permissive `NetworkPolicy` or missing egress/ingress policies.
7. **Public database exposure:** `publicly_accessible = true` (RDS), authorized networks `0.0.0.0/0` (Cloud SQL), Docker Compose publishing DB ports (`5432`, `3306`, `27017`, `6379`) on `0.0.0.0` instead of `127.0.0.1` or internal networks.
8. **Missing security contexts:** Missing `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `USER` instruction in `Dockerfile`.
9. **Insecure Kubernetes RBAC:** `ClusterRole`/`Role` granting `verbs: ["*"]`, `resources: ["*"]`, `secrets` read across cluster, or `escalate`/`bind`/`impersonate` permissions; default `automountServiceAccountToken` not disabled where unneeded.
10. **Dangerous container capabilities:** `SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`, `DAC_OVERRIDE`, `ALL` in `capabilities.add` or `cap_add`; failing to `drop: ["ALL"]`.
11. **Insecure image references:** Mutable `:latest` tag, untagged images, unverified `http://` registries, missing image digest pinning (`@sha256:...`).
12. **Hardcoded credentials:** Plaintext secrets in `env` blocks, `ENV`/`ARG`, Terraform variable defaults, or CloudFormation `NoEcho: false` parameters.

---

### Category 5: Dynamic Application Security Testing (DAST)

**Goal:** Perform controlled, non-destructive security testing of **explicitly authorized** running web applications.

#### 3.5.1 Required Detections
1. **Reflected XSS indicators** (`CWE-79`) — safe canary marker reflection in HTML/attribute/JS contexts without proper encoding.
2. **Stored XSS indicators** (`CWE-79`) — canary persistence detection across authenticated crawl pairs (strictly in authorized non-production/staging mode).
3. **SQL injection indicators** (`CWE-89`) — safe syntax-probe/error-signature and differential boolean response checks (never destructive `DROP`/`INSERT`/`UPDATE` or heavy `SLEEP` payloads).
4. **Authentication weaknesses** (`CWE-287`, `CWE-384`) — missing brute-force/rate-limit headers (observation), session ID in URL, session fixation indicators, missing logout invalidation.
5. **Insecure HTTP headers** (`CWE-693`) — missing/weak `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`/`frame-ancestors`, `Referrer-Policy`.
6. **Directory listing** (`CWE-548`) — exposed auto-index directory responses on common asset/backup paths.
7. **Information disclosure** (`CWE-200`, `CWE-215`) — exposed `.git/HEAD`, `.env`, `phpinfo`, actuator/metrics/pprof/swagger endpoints, verbose stack traces.
8. **Insecure cookies** (`CWE-614`, `CWE-1004`, `CWE-1275`) — missing `HttpOnly`, `Secure`, or `SameSite` on session/auth cookies.
9. **Common server misconfigurations** (`CWE-16`) — permissive CORS (`Access-Control-Allow-Origin: *` with `Allow-Credentials: true` or arbitrary `Origin` reflection), dangerous HTTP methods (`TRACE`, `PUT`), TLS downgrade/weak cipher indicators.
10. **Unsafe redirects** (`CWE-601`) — external host `Location` reflection from redirect query parameters.

#### 3.5.2 Mandatory DAST Safety & Authorization Restrictions
DAST is a **separately enabled capability** (disabled by default per organization and per project, requiring explicit `owner`/`admin` opt-in):

1. **Mandatory Target Ownership Verification:** Before any DAST scan can be queued, the target domain/origin must be verified via either:
   - DNS TXT challenge record (`_securestack-verify.<domain> = <org-scoped-token>`), OR
   - HTTPS well-known challenge file (`https://<host>/.well-known/securestack-verify.txt`), OR
   - Explicit operator-approved allowlist entry for internal staging environments.
2. **Never Scan Arbitrary Third-Party Websites:** Reject unverified targets with `403`/`422`; tie verification tokens to `organization_id` with expiration/re-verification.
3. **Strict Scope Restrictions:** Pin crawl and probe requests strictly to the verified `scheme + host + port` and optional path prefix; ignore cross-origin links and redirects.
4. **SSRF & Metadata Protection (Public Origins Only Initially):** Private-network DAST is **deferred**; Phase D initially supports **verified public origins only**. All outbound DAST connections must pass through `netguard.PinnedDialer` blocking RFC 1918 private networks, loopback (`127.0.0.0/8`, `::1`), link-local, and cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`). Customer-deployed private runners will be considered in a later phase.
5. **Rate, Concurrency & Timeout Caps:** Default maximum `10 req/sec` per target, max `4` concurrent connections, max `500` crawled URLs, max `30s` per request, and max `15m` total scan duration.
6. **Non-Destructive Payloads & Safe Verification Modes:** Support `passive` (headers, cookies, TLS, static discovery only) and `safe_active` (read-only/canary probes on `GET`/`HEAD` and explicitly allowlisted forms; never `DELETE`/state-mutating/DoS payloads).

---

### Category 6: Container Security

**Goal:** Analyze container images and container runtime configurations for OS/package CVEs and hardening weaknesses.

#### 3.6.1 Required Detections
1. **Vulnerable OS packages:** Alpine (`apk`), Debian/Ubuntu (`dpkg`), RHEL/Rocky (`rpm`), Distroless/Chainguard package metadata matched against OS vulnerability feeds.
2. **Vulnerable application dependencies:** Language packages inside image layers (`Go` binaries via buildinfo, `node_modules`, Python `site-packages`, JARs).
3. **Running containers as root:** Missing `USER` in `Dockerfile` or image config `Config.User` empty / `0` / `root`.
4. **Privileged containers:** Compose/K8s/runtime config setting `privileged: true`.
5. **Dangerous Linux capabilities:** Capabilities beyond minimal defaults (`SYS_ADMIN`, `NET_RAW`, `SYS_PTRACE`, `NET_ADMIN`, `ALL`).
6. **Docker socket exposure:** Mounting `/var/run/docker.sock` or containerd/CRI sockets into containers.
7. **Insecure base images:** End-of-life OS releases, unmaintained base images, bloated full-OS images containing shells/compilers where minimal bases apply.
8. **Unpinned image versions:** `FROM image:latest` or tag without `@sha256:` digest.
9. **Missing health checks:** Absent `HEALTHCHECK` in `Dockerfile` / image config or missing K8s probes where applicable.
10. **Missing resource limits:** Unbounded container CPU/memory/PIDs in Compose/K8s.
11. **Insecure filesystem permissions:** Setuid/setgid binaries, world-writable directories/files (`0777`) detected in image layers or `Dockerfile` `chmod`/`COPY`.
12. **Unnecessary exposed ports:** SSH (`22`), database ports, or debug ports (`EXPOSE 22`, `2375`) exposed unnecessarily.

#### 3.6.2 Trivy Integration Decision
- **Evaluation:** **Recommend integrating Trivy (Apache-2.0)** as an isolated Phase B worker adapter (`trivy image` / `trivy fs` / `trivy config` with `--format json`, `--offline-scan` against a locally synced Trivy DB, zero container daemon socket access—using OCI tarball/registry pull via pinned proxy) paired with native Go Dockerfile/Compose checks for fast offline Phase B coverage. See [SCANNER_INTEGRATIONS.md](file:///home/valentine/projects/SecureStack/SCANNER_INTEGRATIONS.md).

---

### Category 7: Authentication and Authorization Security

**Goal:** Identify identity, session, JWT, and access-control weaknesses in application code and configuration.

#### 3.7.1 Required Detections
1. **Broken access control** (`CWE-284`, `CWE-862`) — routes/controllers performing mutations or returning sensitive resources without auth/role middleware.
2. **Broken authentication** (`CWE-287`) — bypassed login checks, hardcoded backdoor users, weak constant-time comparison gaps (`==` on secrets/tokens).
3. **Insecure password storage** (`CWE-916`) — plaintext, unsalted hashes, MD5/SHA-1/SHA-256 without KDF, or weak `bcrypt` cost / missing Argon2id/scrypt.
4. **Weak password policies** (`CWE-521`) — minimum length `< 8` (or `< 12` recommendation), missing max-length DoS bound on Argon2id/bcrypt.
5. **Missing MFA indicators** (`CWE-308`) — informational/config-level observation when privileged admin authentication code/config lacks MFA support indicators.
6. **Insecure session handling** (`CWE-384`, `CWE-614`, `CWE-1004`) — non-HttpOnly/non-Secure/missing SameSite session cookies, long-lived non-rotating sessions, sessions in URLs or `localStorage`.
7. **Privilege escalation** (`CWE-269`) — client-supplied `role`/`isAdmin` bound directly to model structs (mass assignment) or role checks omitted on owner/admin transitions.
8. **Insecure JWT verification** (`CWE-347`) — `alg: "none"` acceptance, `jwt.Decode`/`ParseUnverified` used for authorization, missing `exp`/`iss`/`aud` validation, weak symmetric secret literal, key confusion (`RS256` vs `HS256`).
9. **IDOR (Insecure Direct Object Reference)** (`CWE-639`) — resource IDs taken from URL/query/body and queried without scoping to `organization_id`/`user_id` ownership.
10. **Missing authorization checks** (`CWE-862`) — state-changing endpoints protected only by authentication without role/ownership checks.
11. **Insecure password reset implementations** (`CWE-640`) — predictable reset tokens, non-expiring tokens, tokens logged in plaintext, missing session revocation on reset, host-header poisoning in reset URLs.
12. **Weak account recovery mechanisms** (`CWE-640`) — security questions, non-constant-time OTP checks, unlimited OTP verification attempts without rate limiting.

#### 3.7.2 Static Certainty Rule
- Where static analysis cannot prove runtime reachability or middleware protection (e.g., potential IDOR or missing route-level authorization), SecureStack **must** emit the finding with `classification = "potential"` and `confidence = "low"` or `"medium"` (never `"confirmed"`/`"high"`).

---

### Category 8: Cryptography and Data Protection

**Goal:** Detect weak cryptographic primitives, key management errors, TLS misconfigurations, and data-in-transit/at-rest exposures.

#### 3.8.1 Required Detections & Contextual Severity Rules
1. **MD5 and SHA-1 in security-sensitive contexts** (`CWE-328`) — password hashing, token hashing, digital signatures, HMAC-MD5. **Contextual rule:** If MD5/SHA-1 is used for non-security checksums, cache keys, ETag generation, or Git SHA validation, downgrade to `info`/`low` (`confidence: low`) or suppress via explicit rule context rather than flagging Critical.
2. **Weak encryption algorithms** (`CWE-327`) — DES, 3DES, RC4, Blowfish, AES-ECB mode (`cipher.NewECBEncrypter` or equivalent).
3. **Hardcoded encryption keys / IVs** (`CWE-321`, `CWE-329`) — static byte slices or string literals passed to AES/HMAC/ChaCha20 key or IV/nonce parameters.
4. **Insecure random number generation** (`CWE-338`) — `math/rand`, `Math.random`, Python `random` used to generate keys, tokens, salts, or nonces.
5. **Missing encryption at rest indicators** (`CWE-311`) — unencrypted database/bucket/volume IaC configs, or plaintext storage of API tokens/PII columns without cipher wrapper indicators.
6. **Improper TLS configuration** (`CWE-326`, `CWE-327`) — `tls.VersionTLS10`, `tls.VersionTLS11`, `SSLv3`, weak cipher suites (`RC4`, `CBC` RSA key exchange).
7. **Disabled certificate verification** (`CWE-295`) — `InsecureSkipVerify: true`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `verify=False` (`requests`), `CURLOPT_SSL_VERIFYPEER => false`, `rejectUnauthorized: false`.
8. **Improper key management** (`CWE-320`) — missing key rotation versioning, reusing one key across unrelated purposes/tenants without domain separation or AAD.
9. **Weak password hashing** (`CWE-916`) — fast hash (`SHA-256`/`SHA-512` without KDF) or low-work-factor KDF for user passwords.
10. **Sensitive information in logs** (`CWE-532`) — logging `Authorization`, `Cookie`, passwords, tokens, raw request headers, or unredacted URLs containing tokens.
11. **Improper cryptographic nonce handling** (`CWE-323`) — static/zero nonces or reused nonces in AES-GCM / ChaCha20-Poly1305.

---

### Category 9: Software Supply Chain Security

**Goal:** Assess software provenance, build integrity, SBOM availability, and dependency supply-chain risks.

#### 3.9.1 Required Detections & Outputs
1. **Unpinned dependencies:** Ranges (`^`, `~`, `*`, `>=`, `latest`) in manifests without accompanying lockfiles (`CWE-1104`).
2. **Missing lockfiles:** Presence of `package.json`, `pyproject.toml`/`requirements.in`, `Gemfile`, or `Cargo.toml` without `package-lock.json`/`yarn.lock`/`pnpm-lock.yaml`, `poetry.lock`/`uv.lock`, `Gemfile.lock`, or `Cargo.lock`.
3. **Suspicious install scripts:** `package.json` `preinstall`/`install`/`postinstall` scripts invoking `curl`/`wget`/base64 decode/`eval`/network shells; `setup.py` custom `cmdclass` network/exec calls.
4. **Dependency confusion indicators:** Scoped/internal-looking package names paired with missing `.npmrc` registry pinning or mixed public/private index URLs (`--extra-index-url` in `requirements.txt` / `pip.conf`).
5. **Unverified build artifacts:** `curl | sh`, `wget ... | bash` in Dockerfiles/CI workflows without SHA-256 checksum or GPG/Sigstore verification (`CWE-494`).
6. **Unverified container images:** Base images or manifests using mutable tags without `@sha256:` digest or signature verification indicators.
7. **Missing provenance:** Absence of SLSA provenance, Sigstore cosign verification, or reproducible build lockfiles/checksums (`go.sum`, integrity hashes in `package-lock.json`).
8. **Missing SBOM:** Reporting whether a valid CycloneDX or SPDX SBOM exists or was generated by SecureStack during the scan.
9. **Insecure package sources:** `http://` (non-TLS) registry URLs or `git+http://` / unpinned `git+https://` dependencies.
10. **Suspicious dependency changes:** Scan-over-scan diff highlighting newly introduced dependencies, sudden major version jumps, maintainer/source URL changes (from lockfile integrity/resolved URL shifts), or new install scripts.

#### 3.9.2 SBOM & Reproducibility Requirements
- **SBOM Formats:** Generate downloadable **CycloneDX 1.5 JSON** and **SPDX 2.3 JSON** SBOMs per completed scan directly from parsed dependency inventories (zero package-manager execution).
- **Attribution & Integrity:** Every SBOM component and SCA finding must carry `advisory_dataset_version` and advisory source attribution (`osv`, `ghsa`).
- **Evidence Rule:** Never classify a package as malicious solely from heuristic signals (like having a `postinstall` script); emit heuristic signals as `suspicious` (`confidence: low/medium`), reserving `malicious` strictly for verified threat-intel records (e.g., OSV `MAL-*`).

---

### Category 10: Network and Cloud Security

**Goal:** Detect exposed network surfaces and insecure cloud/network configurations while strictly distinguishing repository configuration evidence from live infrastructure evidence.

#### 3.10.1 Required Detections
1. **Publicly exposed databases** (`CWE-284`) — RDS/Cloud SQL/MongoDB/Redis exposed to `0.0.0.0/0` or `publicly_accessible = true`.
2. **Open administrative ports** (`CWE-284`) — SSH (`22`), RDP (`3389`), WinRM (`5985`/`5986`), Docker daemon (`2375`), Kubernetes API (`6443`), etcd (`2379`) exposed to `0.0.0.0/0` or `::/0`.
3. **Insecure firewall rules** (`CWE-284`) — unrestricted `ingress` CIDR `0.0.0.0/0` across `all` protocols/ports (`-1`).
4. **Public cloud storage** (`CWE-732`) — public S3/GCS/Azure containers/buckets or public snapshots.
5. **Unrestricted inbound traffic** (`CWE-284`) — LoadBalancer/Ingress/Security Group configs without source IP restrictions or WAF/TLS policies.
6. **Missing network segmentation** (`CWE-1008`) — database/cache services placed in public subnets or shared default flat networks without `NetworkPolicy` or private subnets.
7. **Overly permissive IAM policies** (`CWE-732`) — wildcard cloud/service permissions in IaC or policy documents.
8. **Exposed management interfaces** (`CWE-284`) — admin panels, Kubernetes dashboards, Prometheus/Grafana/Traefik dashboards, or Docker APIs bound externally without auth/TLS.
9. **Insecure service configurations** (`CWE-16`) — plaintext internal/external listeners, missing mTLS/TLS enforcement, unauthenticated Redis/Memcached configs.

#### 3.10.2 Evidence Boundary Requirement
- Every finding in Category 10 **must** carry an `evidence_source` discriminator:
  - `repository_config` — derived statically from IaC/Compose/K8s/app config files in the scanned repo.
  - `live_authorized_probe` — derived from an explicitly authorized DAST/network probe (Phase D).
- SecureStack **must never assume cloud provider credentials or live AWS/GCP/Azure account access** exists. Live cloud API posture scanning is explicitly out of scope unless a future opt-in read-only connector is designed separately.

---

### Category 11: Web Security Configuration

**Goal:** Inspect web application and server configurations (both static config files such as Nginx/headers middleware and authorized live HTTP responses) for HTTP security posture weaknesses.

#### 3.11.1 Required Detections
1. **Missing `Content-Security-Policy`** (`CWE-693`) or unsafe directives (`'unsafe-inline'` in `script-src`, `'unsafe-eval'`, `*` sources).
2. **Missing HSTS (`Strict-Transport-Security`)** (`CWE-319`) or short `max-age` / missing `includeSubDomains` on HTTPS origins.
3. **Missing `X-Content-Type-Options: nosniff`** (`CWE-16`).
4. **Missing or weak `Referrer-Policy`** (`CWE-200`) (e.g., `unsafe-url`).
5. **Insecure CORS policies** (`CWE-942`) — wildcard `*` combined with credentials, or arbitrary `Origin` header reflection.
6. **Insecure cookie flags** (`CWE-614`, `CWE-1004`, `CWE-1275`) — missing `HttpOnly`, `Secure`, or `SameSite` on session/auth cookies.
7. **HTTP instead of HTTPS** (`CWE-319`) — plaintext HTTP endpoints without HTTPS redirect.
8. **Exposed debug endpoints** (`CWE-215`) — `/debug/pprof`, `/actuator`, `/_profiler`, `/graphql` introspection in prod, `/swagger` exposed unauthenticated.
9. **Insecure cache headers** (`CWE-525`) — auth/API responses lacking `Cache-Control: no-store`.
10. **Server information disclosure** (`CWE-200`) — `Server`, `X-Powered-By`, `X-AspNet-Version` exposing exact software/framework versions.

#### 3.11.2 Contextual Severity Rule
- Severity **must** reflect actual exposure and context: e.g., missing `Cache-Control: no-store` on an authenticated `/api/v1/auth` endpoint is `medium`/`high`, whereas on a static public marketing CSS asset it is `info` or not reported; missing HSTS on an internal HTTP-only dev target is `low`/`info` vs `medium` on a public HTTPS production target.

---

### Category 12: Security Monitoring and Audit Readiness

**Goal:** Identify missing security observability, audit logging, and operational readiness controls.

#### 3.12.1 Required Inspection Areas
1. **Authentication event logging** — login success/failure, registration, token refresh reuse, password change/reset logging indicators.
2. **Administrative audit trails** — org/member/role/project/policy change logging (`audit_logs` or framework audit hooks).
3. **Failed-login monitoring** — rate limiting / lockout / anomalous failure alerting indicators.
4. **Suspicious activity detection** — refresh-token reuse detection, unauthorized access attempt logging.
5. **Security alerting** — alert routing / SIEM sink configuration indicators (observational).
6. **Sensitive information in logs** (`CWE-532`) — raw tokens, passwords, session cookies, or invitation tokens in structured logs (e.g., SecureStack's own `GAP-D09` on `/invitations/{token}/accept`).
7. **Backup and recovery controls** — backup/WAL/PITR configuration indicators in IaC/DB manifests (observational).
8. **Incident response readiness** — `SECURITY.md`, contact/escalation config, retention/forensic log availability (informational).
9. **Audit event integrity** — append-only / immutable audit log enforcement (e.g., `UPDATE`/`DELETE` triggers on `audit_logs`, `GAP-M08`).
10. **Retention configuration** — explicit log/scan/token retention policies and automated purge configuration.

#### 3.12.2 Code vs. Operational Evidence Boundary
- Category 12 findings **must** distinguish:
  - `code_observation` (verifiable directly from source/IaC/SQL migrations — e.g., logging raw auth tokens or missing `DELETE` guard on audit table), vs.
  - `operational_control` (requires live infrastructure or organizational verification — always classified as `informational` with `confidence: low` and explicit verification checklist rather than confirmed vulnerabilities).

---

## 4. Product Reporting, UX, and Filtering Requirements

Preserve the existing React 18 / Tailwind CSS / forest-green `AppShell` architecture ([web/src/components/AppShell.tsx](file:///home/valentine/projects/SecureStack/web/src/components/AppShell.tsx)) without redesigning the application shell.

### 4.1 Required Product Capabilities
1. **Security Overview Dashboard** ([OverviewPage.tsx](file:///home/valentine/projects/SecureStack/web/src/pages/OverviewPage.tsx)) — extend existing KPIs, severity trend chart, advisory intelligence card, and projects-at-risk table to include **Findings by Category** breakdown and project posture summary.
2. **Findings by Severity & Category** — aggregate counts and drill-down links from Overview into `FindingsPage`.
3. **Project Security Posture** ([ProjectDetailPage.tsx](file:///home/valentine/projects/SecureStack/web/src/pages/ProjectDetailPage.tsx)) — per-project open severity/category breakdown, active scan capabilities (static, container, DAST verification status), and latest SBOM download.
4. **Scan History & Scan Comparison** ([ScansPage.tsx](file:///home/valentine/projects/SecureStack/web/src/pages/ScansPage.tsx), [ScanDetailPage.tsx](file:///home/valentine/projects/SecureStack/web/src/pages/ScanDetailPage.tsx)) — preserve `new` / `existing` / `reopened` / `auto-resolved` disposition metrics and add scan-to-scan comparison (`GET /api/v1/orgs/{orgId}/scans/{scanId}/diff?base_scan_id=...`) plus dependency changes.
5. **Finding Details, Source Evidence & Remediation** ([FindingDetailPage.tsx](file:///home/valentine/projects/SecureStack/web/src/pages/FindingDetailPage.tsx)) — display CWE badge, CVE/aliases, confidence badge, classification (`confirmed` / `potential` / `informational`), zero-prefix `[REDACTED]` snippet, structured evidence metadata, and actionable remediation guidance + references.
6. **Finding Status Management, Suppression & Accepted Risk** — preserve existing triage (`open`, `in_progress`, `resolved`, `false_positive`, `ignored`) and add `accepted_risk`. **Only organization `owner` and `admin` can approve risk acceptance; `member` may propose acceptance.** Accepted risk must preserve evidence and finding history, record approver, justification (`status_reason`), approval timestamp, and review/expiration date (`suppression_expires_at`), and **must never be treated as remediation**.
7. **Dependency Vulnerability Details** — package name, ecosystem, direct/transitive scope, installed version, fixed versions, CVSS v3.1/v4.0 score & vector, and advisory links (validated safe `https://` URLs via `isSafeHttpUrl`).
8. **SBOM Downloads** — per-scan CycloneDX 1.5 JSON and SPDX 2.3 JSON download endpoints (`GET /api/v1/orgs/{orgId}/scans/{scanId}/sbom?format=cyclonedx|spdx`).
9. **Exportable Security Reports** — filtered findings / scan summary exports in JSON, CSV (formula-injection sanitized), and SARIF 2.1.0 (for CI/IDE interoperability).

### 4.2 Required Finding Filters
Extend `GET /api/v1/orgs/{orgId}/findings` and [FindingsPage.tsx](file:///home/valentine/projects/SecureStack/web/src/pages/FindingsPage.tsx) to support all 8 required filter dimensions alongside existing `search` and `assigned_to`:

| Filter | Parameter | Values / Format | Current Status |
| :--- | :--- | :--- | :--- |
| **Severity** | `severity` | `critical`, `high`, `medium`, `low`, `info` | **Implemented** |
| **Category** | `category` (alias/mapped with `finding_type`) | `sast`, `sca`, `secrets`, `iac`, `dast`, `container`, `auth`, `crypto`, `supply_chain`, `network_cloud`, `web_config`, `monitoring` | **Partial** (`finding_type` supports `dependency`/`secret` only) |
| **Project** | `project_id` | UUID | **Implemented** |
| **Scan** | `scan_id` | UUID (via `/scans/{scanId}/findings` or `scan_id` query param) | **Partial** (`GET /scans/{scanId}/findings` exists on API; UI `ScanDetailPage` currently calls `listFindings` by `projectId`) |
| **Status** | `status` | `open`, `in_progress`, `resolved`, `false_positive`, `accepted_risk`, `ignored` | **Partial** (missing `accepted_risk`) |
| **CWE** | `cwe_id` | e.g., `CWE-89`, `CWE-798` | **Not Implemented** |
| **CVE** | `cve_id` | e.g., `CVE-2024-1234` (matches `cve_id` or `aliases`) | **Not Implemented** |
| **Confidence** | `confidence` | `high`, `medium`, `low` | **Not Implemented** |
