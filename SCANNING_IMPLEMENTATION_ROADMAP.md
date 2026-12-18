# SecureStack — Phased Security Scanning Implementation Roadmap

**Document Status:** Implementation Roadmap (Pre-Phase A — **Do Not Assign Calendar Dates**)  
**Prerequisite Reference:** [SECURITY_GAPS.md](file:///home/valentine/projects/SecureStack/SECURITY_GAPS.md), [SCANNER_ARCHITECTURE.md](file:///home/valentine/projects/SecureStack/SCANNER_ARCHITECTURE.md), [FINDING_SCHEMA.md](file:///home/valentine/projects/SecureStack/FINDING_SCHEMA.md)

---

## Phase 0 — Security Baseline & Existing Scanner Hardening (Prerequisite)

Before expanding scanning surface area, close the critical security and correctness gaps already documented in [SECURITY_GAPS.md](file:///home/valentine/projects/SecureStack/SECURITY_GAPS.md) so the platform is safe to ingest untrusted inputs in production.

- **Scope:** Close open Wave 1–3 gaps affecting scanner security, OSV availability, PostgreSQL RLS/retention, and container hygiene.
- **Dependencies:** Existing Go `1.25`, PostgreSQL 16, Docker Compose stack.
- **Technical Changes:**
  - `GAP-M01`: Schedule periodic online OSV sync in `cmd/worker` (and add `osv-sync` subcommand in `cmd/admin`) so `advisory_dataset_state` populates automatically in `online` mode.
  - `GAP-M04`: Enforce `MaxManifestBytes = 10 MiB` and bounded YAML `yaml.Node` alias-bomb guard in `internal/scanner/dependency`.
  - `GAP-M05` & `GAP-D12`: Add per-scan `Proxy-Authorization` to `ConnectProxy`, enforce hop-0 `allowedHosts` in `SafeHTTPClient`, and sanitize `scans.error_message`.
  - `GAP-D06` & `GAP-D07`: Fix `IsVersionAffected` multi-interval range evaluation and PEP 440 pre-release comparison; scope `secrets.isBenignLine` to generic entropy only; merge PEM+secret spans on same line; restrict DSN placeholders to password field.
  - `GAP-M07`, `GAP-M08`, `GAP-D14`: Add `pg_advisory_xact_lock` to `CreateScan`; add `audit_logs` immutability trigger + `SECURITY DEFINER` retention functions; enable RLS on `organization_memberships`/`organization_invitations`.
  - `GAP-D04` & `GAP-M09`: Align `docker/*.Dockerfile` to `golang:1.25-alpine`, configure `TMPDIR=/tmp/scans` cleanly, segment Docker networks.
- **Database Changes:** Additive security migration for RLS on `organization_memberships`/`invitations`, `audit_logs` trigger, and `SECURITY DEFINER` retention routines.
- **Tests & Acceptance Criteria:** Live PostgreSQL 16 RLS tests, hostile archive/Git/YAML-bomb tests, `GAP-D06`/`GAP-D07` regression suites passing (`go test ./...`).
- **Explicit Non-Goals:** New scanner categories (SAST, IaC, DAST, Container, SBOM).

---

## Phase A — Strengthen Existing Scanners & Core Engine Foundation

- **Scope:**
  - Central `FileInventory` & `ScannerRegistry` + `RuleRegistry` + `Normalizer`.
  - **SAST foundation:** Native Go AST rules (`go/ast`, `go/types`) + isolated Semgrep CE OSS adapter for JavaScript, TypeScript, and Python covering the 15 SAST detection areas.
  - **Dependency scanning improvements:** Scope `go.sum` strictly to integrity (no historical FP alerts), add test suites for `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `Pipfile.lock`, populate `dependency_scope` (`direct`/`transitive`), import CWE/CVE/CVSS v4.0 metadata from OSV.
  - **Secret detection improvements:** Add JWT signing secret, GCP service-account, Azure client secret/SAS, and OAuth secret rules; add configurable per-org/project allowlists; enforce redaction gate in `Normalizer`.
  - **Unified finding schema & category-scoped reconciliation:** Implement `000003_unified_findings.up.sql`, `accepted_risk` status, and category-scoped `ReconcileScanResults`.
  - **UI & API filter parity:** Expose `category`, `confidence`, `cwe_id`, `cve_id`, `scan_id`, `accepted_risk`, and sync-run history (`GAP-M10`) in `/api/v1` and React pages.
- **Dependencies:** Phase 0 complete.
- **Technical Changes:**
  - Build `internal/scanner/inventory`, `internal/scanner/engine`, `internal/scanner/sast`, `internal/scanner/adapters/exec.go`, and `internal/scanner/adapters/semgrep`.
  - Extend `worker.Runner` to build `FileInventory` once, invoke `Registry` scanners, track `executed_categories`, and pass them to `ReconcileScanResults`.
- **Expected Files & Packages:**
  - `internal/scanner/types.go`, `internal/scanner/registry.go`
  - `internal/scanner/inventory/inventory.go`
  - `internal/scanner/engine/{rule.go,normalize.go}`
  - `internal/scanner/sast/...`, `internal/scanner/adapters/semgrep/...`
  - `internal/scanner/dependency/...`, `internal/scanner/secrets/...`
  - `internal/httpapi/handlers_finding.go`, `internal/httpapi/handlers_advisory.go`
  - `web/src/pages/{FindingsPage.tsx,FindingDetailPage.tsx,ScanDetailPage.tsx,OverviewPage.tsx}`
- **Database Changes:** `migrations/000003_unified_findings.up.sql` (additive `category`, `confidence`, `classification`, `cwe_id`, `cve_id`, `suppression_expires_at` on `findings`; `accepted_risk` status; `executed_categories`, `scanner_versions` on `scans`; `suppression_rules` table with RLS).
- **API Changes:** Non-breaking extensions to `GET /api/v1/orgs/{orgId}/findings`, `PATCH /findings/{findingId}`, `GET /api/v1/orgs/{orgId}/dashboard/summary`, plus `GET/POST/DELETE /api/v1/orgs/{orgId}/suppressions` and `GET /api/v1/advisories/sync-runs`.
- **Security Implications:** Semgrep CE subprocess introduces Python/OCaml parser surface—must run strictly offline (`--metrics=off`), inside `noexec` `/tmp/scans` workspace (binary installed in read-only `/usr/local/bin`), capped at `1.5 GiB` RAM, `2m` timeout, `Setpgid` `SIGKILL`.
- **Tests:** 10-dimension fixture matrix for SAST (Go/JS/TS/Py), SCA, and Secrets; Semgrep golden JSON & timeout kill tests; category-scoped reconciliation DB tests.
- **Acceptance Criteria:**
  - All Phase A unit, adapter, live PG RLS, and UI filter tests pass.
  - Partial SAST timeout never auto-resolves SCA or Secrets findings.
  - Zero raw secret substrings (`>= 6` chars) leak in any finding, log, or error.
- **Explicit Non-Goals:** Ruby/Java/PHP SAST (Phase B), IaC/Container (Phase B), SBOM (Phase C), DAST (Phase D).

---

## Phase B — Expand Repository Scanning (IaC, Container, Auth, Crypto & Additional SAST Languages)

- **Scope:**
  - **IaC Security (Category 4):** Native Go checks for `Dockerfile`, `docker-compose`, Kubernetes YAML (bounded YAML parser), plus Trivy `config` offline checks for Terraform (`.tf`/`.tf.json`) and CloudFormation.
  - **Container Security (Category 6):** Isolated Trivy `image` adapter against locally synced `trivy-db` + pinned-proxy OCI image fetch (`container_image` project/scan target mode).
  - **Auth & Authz Security (Category 7):** Native Go AST + Semgrep rules for broken access control, JWT `alg:none`/unverified decode, weak password storage/policies, insecure cookies/sessions, potential IDOR (`classification: potential`, `confidence: low/medium`).
  - **Cryptography & Data Protection (Category 8):** Native Go + Semgrep rules for weak ciphers (DES/3DES/RC4/ECB), hardcoded keys/IVs, `InsecureSkipVerify`, TLS < 1.2, static/reused GCM nonces, and context-aware MD5/SHA-1 severity downgrading.
  - **Expanded SAST Languages:** Enable Semgrep CE OSS rules for Ruby, Java, and PHP.
  - **Expanded SCA Ecosystems:** Add `Gemfile.lock` (RubyGems) and `Cargo.lock` (Cargo) parsers + OSV feeds.
- **Dependencies:** Phase A (`Inventory`, `Registry`, `Normalizer`, `adapters/exec.go`, unified finding schema).
- **Technical Changes:**
  - Add `internal/scanner/iac`, `internal/scanner/adapters/trivy`, and auth/crypto rulepacks in `internal/scanner/sast` + Semgrep rules.
  - Extend `advisory` / DB sync worker to cache `trivy-db` offline and expand OSV feeds to `RubyGems` and `crates.io`.
  - Add `container_image` `source_type` to projects/scans (with registry credential encryption reusing `CredentialCipher`).
- **Expected Files & Packages:**
  - `internal/scanner/iac/...`
  - `internal/scanner/adapters/trivy/...`
  - `internal/scanner/sast/{auth_rules.go,crypto_rules.go}`
  - `internal/scanner/dependency/{rubygems.go,cargo.go}`
  - `docker/worker.Dockerfile` (install pinned `trivy` binary)
- **Database Changes:** Allow `source_type = 'container_image'` + `image_ref` on `projects` / `scans` in `migrations/000004_container_scans.up.sql`.
- **API Changes:** Extend `POST /api/v1/orgs/{orgId}/projects` and `POST .../scans` for `container_image`; add `POST/GET` container scan triggers.
- **Security Implications:** OCI registry pulls must pass `netguard.ValidateRepositoryURL` + `PinnedDialer` (preventing SSRF against internal registries or metadata endpoints); OCI image unpacking must enforce `250 MiB` layer extraction caps; Trivy runs strictly with `--offline-scan` and zero Docker socket access.
- **Tests:** 10-dimension fixture coverage for IaC, Container, Auth, Crypto, Ruby/Java/PHP SAST; Trivy golden JSON + corrupt OCI tarball + SSRF registry rejection tests.
- **Acceptance Criteria:**
  - Static auth/IDOR detections without runtime proof emit `classification = "potential"`, never `critical`.
  - Non-security SHA-1 checksum fixtures do not trigger `critical`/`high`.
  - Trivy runs cleanly with `--offline-scan` and zero Docker socket mount.
- **Explicit Non-Goals:** Live cloud account IAM/VPC API scanning, SBOM generation (Phase C), DAST (Phase D).

---

## Phase C — Software Supply Chain Security & SBOMs

- **Scope:**
  - **Supply Chain Scanner (Category 9):** Detect unpinned dependencies, missing lockfiles, suspicious `package.json`/`setup.py` install scripts, dependency confusion indicators (`--extra-index-url`/missing `.npmrc`), unverified `curl | sh` build steps, unverified container image digests, insecure `http://` registries, and scan-over-scan dependency diffs.
  - **SBOM Generation:** Native Go **CycloneDX 1.5 JSON** and **SPDX 2.3 JSON** generation per scan stored in `LocalBlobStore`.
  - **Expanded SCA Ecosystems & Metadata:** Add Maven (`pom.xml`/`gradle.lockfile`) and NuGet (`packages.lock.json`), license extraction + org license policy checks, outdated/unmaintained indicators, and OSV `MAL-*` malicious-package matching.
  - **Scan Comparison & Dependency Diff:** API + UI showing added/removed/upgraded dependencies and new/resolved findings between two scans.
- **Dependencies:** Phase A & B (`dependency` inventory, `Normalizer`, `LocalBlobStore`).
- **Technical Changes:**
  - Implement `internal/scanner/supplychain` (SBOM builder + supply-chain rules + scan diff calculator).
  - Persist generated SBOM blob keys on `scans` (or `scan_artifacts` table) scoped by `organization_id`.
- **Expected Files & Packages:**
  - `internal/scanner/supplychain/{sbom_cyclonedx.go,sbom_spdx.go,rules.go,diff.go}`
  - `internal/scanner/dependency/{maven.go,nuget.go,license.go}`
  - `internal/httpapi/handlers_sbom.go`
  - `web/src/pages/{ScanDetailPage.tsx,ProjectDetailPage.tsx}`
- **Database Changes:** Additive `scan_artifacts` table (with `FORCE ROW LEVEL SECURITY`) + `org_license_policies` table in `migrations/000005_supply_chain.up.sql`.
- **API Changes:** `GET /api/v1/orgs/{orgId}/scans/{scanId}/sbom?format=cyclonedx|spdx`, `GET /api/v1/orgs/{orgId}/scans/{scanId}/diff?base_scan_id=...`.
- **Security Implications:** SBOM blob retrieval must enforce tenant RLS + `LocalBlobStore.resolveSafePath`; install-script heuristics must never falsely label a package `malicious` without `MAL-*` advisory evidence.
- **Tests:** CycloneDX 1.5 & SPDX 2.3 schema validation tests, dependency cycle/graph OOM tests, scan diff accuracy tests, license policy tests.
- **Acceptance Criteria:**
  - Valid CycloneDX 1.5 and SPDX 2.3 JSON downloads generated offline from lockfiles.
  - Heuristic install scripts classified strictly as `suspicious` (`low`/`medium`), never `malicious`.
- **Explicit Non-Goals:** Live runtime SLSA attestation signing or dynamic CI runner execution.

---

## Phase D — External Application Testing (DAST, Web Config & Controlled Network Checks)

- **Scope:**
  - **DAST Scanner (Category 5) & Web Security Configuration (Category 11):** Separately enabled native Go passive + safe-active HTTP scanner built directly on `netguard.PinnedDialer` + `SafeHTTPClient` (CSP, HSTS, `X-Content-Type-Options`, `Referrer-Policy`, CORS, cookie flags, `Cache-Control`, debug endpoints, directory listing, safe XSS/SQLi/open-redirect indicators) plus static Nginx/app config checks (`repository_config`).
  - **Controlled Network Checks (Category 10):** Live HTTP/TLS endpoint exposure checks strictly distinguished from `repository_config` IaC findings via `evidence_source`.
  - **Target Ownership Verification & Public Origins Only:** Mandatory DNS TXT (`_securestack-verify`) or `.well-known/securestack-verify.txt` ownership verification for verified public origins only; private-network DAST is deferred to a future customer-deployed private runner phase.
- **Dependencies:** Phase A (`Registry`, `Normalizer`), `internal/netguard`, separate DAST worker deployment profile.
- **Technical Changes:**
  - Implement `internal/scanner/dast` (`crawler.go`, `passive.go`, `safe_active.go`, `verify.go`) + static web-config analyzer.
  - Add dedicated `dast` worker mode (`SECURESTACK_WORKER_MODE=dast`) isolated from static source-scanning workers.
- **Expected Files & Packages:**
  - `internal/scanner/dast/...`
  - `internal/scanner/webconfig/...`
  - `internal/httpapi/handlers_dast.go`
  - `web/src/pages/ProjectDetailPage.tsx` (domain verification UI + explicit DAST opt-in)
- **Database Changes:** `dast_targets` table (verified `origin`, `verification_method`, `verification_token`, `verified_at`, `expires_at`, `enabled`, `FORCE ROW LEVEL SECURITY`) in `migrations/000006_dast_targets.up.sql`.
- **API Changes:** `POST /api/v1/orgs/{orgId}/projects/{projectId}/dast-targets`, `POST .../verify`, `POST .../scans` (`scan_mode = "dast"`).
- **Security Implications:** Highest egress risk—must enforce ownership proof, `scheme+host+port` scope lock, `PinnedDialer` blocking RFC 1918/loopback/link-local/`169.254.169.254`, rate limit (`10 req/s`), `4` concurrent connections, max `500` URLs, zero destructive payloads, and audit logging on every DAST target registration/scan.
- **Tests:** `httptest` server suite covering all 10 DAST + 10 Web Config checks, unverified target rejection (`403`), cross-origin redirect block, SSRF/metadata/DNS-rebinding block, rate/concurrency enforcement.
- **Acceptance Criteria:**
  - DAST is impossible to trigger on unverified targets or private/metadata IPs.
  - `evidence_source` clearly separates live probes from `repository_config` findings.
- **Explicit Non-Goals:** Heavy JVM OWASP ZAP daemon (deferred unless deep headless SPA DOM crawling is explicitly required later), intrusive exploitation/fuzzing, or scanning unverified third-party domains.

---

## Phase E — Security Monitoring, Advanced Reporting & Organization Policies

- **Scope:**
  - **Security Monitoring & Audit Readiness (Category 12):** Code-level analyzers (sensitive tokens in logs, auth audit coverage, SQL audit immutability checks) paired with `informational` operational readiness checklists (`evidence_source: operational_control`).
  - **Exportable Security Reports:** JSON, formula-safe CSV, and SARIF 2.1.0 exports for scans and filtered findings.
  - **Organization Security Policies & Posture:** Org-level policies (severity fail thresholds, suppression rules, license policies, accepted-risk expiry notifications/reopening) and enhanced `OverviewPage` posture views.
- **Dependencies:** Phases A–D.
- **Technical Changes:**
  - Implement `internal/scanner/monitoring`, `internal/reporting/{sarif.go,csv.go,json.go}`, and accepted-risk expiry check in `retention.Runner` / `worker`.
- **Expected Files & Packages:**
  - `internal/scanner/monitoring/...`
  - `internal/reporting/...`
  - `internal/httpapi/handlers_report.go`
  - `web/src/pages/{OverviewPage.tsx,FindingsPage.tsx,TeamSettingsPage.tsx}`
- **Database Changes:** `organization_policies` table (`FORCE ROW LEVEL SECURITY`) in `migrations/000007_policies.up.sql`.
- **API Changes:** `GET /api/v1/orgs/{orgId}/reports/export?format=sarif|csv|json`, `GET/PUT /api/v1/orgs/{orgId}/policies`.
- **Security Implications:** CSV export must neutralize spreadsheet formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`); SARIF export must never leak `[REDACTED]` secrets or internal worker paths.
- **Tests:** SARIF 2.1.0 schema validation, CSV formula injection regression tests, accepted-risk expiry reopening tests, policy enforcement tests.
- **Acceptance Criteria:**
  - All 12 categories produce unified findings, support all 8 filters, and export clean SARIF/CSV/JSON reports.
  - Operational Category 12 controls remain strictly `informational` with `low` confidence.
- **Explicit Non-Goals:** Mandatory external AI APIs, SIEM SaaS connectors requiring third-party credentials, or automated PR auto-merging.

---

## Adopted Architecture Decisions (Approved Baseline)

1. **Worker Packaging:** Separate lightweight native Go scanner workers from heavy external-tool workers (`Semgrep CE`/Python, `Trivy`), with separate queues and resource limits; do not require every worker to package Semgrep, Python, and Trivy.
2. **Advisory & Scanner DB Synchronization:** Use dedicated scheduled synchronization jobs implementing versioned, validated, atomic database updates that preserve the last known good database on failed updates and keep scanning independent of live synchronization availability.
3. **Git History Secret Scanning:** `HEAD`-only scanning remains the default. History scanning is explicitly opt-in with initial server-side limits of **500 commits** and **250 MiB** of inspected Git objects, bounded memory/execution time/concurrency, and strict zero-exposure of recovered secret values.
4. **Private-Network DAST:** Deferred; initially support verified public origins only while preserving strict SSRF, DNS rebinding, redirect, and egress protections. Customer-deployed private runners will be considered in a later phase.
5. **Accepted Risk Governance:** Only organization `owner` and `admin` can approve risk acceptance; `member` may propose acceptance. Evidence and finding history must be preserved, recording approver, justification, timestamp, and review/expiration date; accepted risk is never treated as remediation.
