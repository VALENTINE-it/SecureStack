# SecureStack — Product Requirements Document (PRD)

**Version:** 1.0 (MVP — Phase 0 Draft)  
**Status:** Finalized Architecture Specification  
**Target Stack:** Go 1.22+, React 18 + Vite (TypeScript), PostgreSQL 16, REST (`/api/v1`), Docker

---

## 1. Product Overview & Target Audience

### 1.0 Vision
**SecureStack** is a developer-first application security (AppSec) SaaS platform built for small development teams (2–50 engineers) and early-stage startups. It gives engineering teams immediate visibility into vulnerable third-party dependencies and accidentally committed secrets without requiring dedicated security engineers, complex CI/CD integrations, or heavyweight enterprise tooling.

### 1.2 Core Value Proposition
- **Zero-friction onboarding:** Connect a Git repository URL or upload a source archive (`.zip` / `.tar.gz`) and receive prioritized findings within minutes.
- **Unified, actionable triage:** Manage dependency vulnerabilities and leaked secrets in one deduplicated workflow with clear remediation guidance, assignment, and audit history.
- **Strict tenant isolation & zero raw secret exposure:** Customer source code is discarded immediately after scanning, detected secrets are replaced with zero-prefix `[REDACTED]` placeholders before persistence, uploaded archives sit in local persistent storage behind a `BlobStore` abstraction, and OSV vulnerability intelligence works both online and offline.

### 1.3 Target Personas
| Persona | Description | Primary Needs |
| :--- | :--- | :--- |
| **Founder / Engineering Lead (`owner` / `admin`)** | Manages team access, repositories, and security posture. | Org-wide risk overview, team RBAC, quick setup, auditability. |
| **Software Engineer (`member`)** | Builds features, triggers scans, fixes dependencies, rotates leaked secrets. | Clear file paths, affected versions, fixed versions, fast re-scan verification. |
| **Stakeholder / Auditor (`viewer`)** | External advisor, PM, or compliance reviewer needing read-only visibility. | View dashboards, scan reports, and finding status without mutation access. |

---

## 2. MVP Scope Definition

The MVP delivers **six core capabilities** via a web application (`React 18 + Vite`) backed by a Go REST API (`cmd/api`), Go background workers (`cmd/worker`), and PostgreSQL 16.

### 2.1 Core MVP Features

#### Feature 1: User Authentication
- **FR-1.0 Registration:** Users can register with `email`, `password` (12–128 characters), and `full_name`. Passwords are hashed using Argon2id.
- **FR-1.2 Login & Token Lifecycle:** Users authenticate with email and password to receive a short-lived JWT access token (15 minutes, kept in memory by the SPA and sent via `Authorization: Bearer <token>`) and an opaque refresh token (7 days, stored in an `HttpOnly; Secure; SameSite=Strict` cookie scoped to `/api/v1/auth`).
- **FR-1.3 Token Rotation & Logout:** Refresh tokens rotate on every use with family-based reuse detection. Logout revokes the active refresh token family and clears the cookie.
- **FR-1.4 Profile & Context:** Authenticated users can fetch their profile and list of organization memberships (`GET /api/v1/auth/me`).
- **FR-1.5 Password Change & Out-of-Band Password Reset (No SMTP):** Authenticated users can change their password (`POST /api/v1/auth/password/change`) by verifying their current password, which revokes all other active refresh token families. Because MVP excludes SMTP, unauthenticated self-service reset emails are not sent; operator-initiated resets use `cmd/admin` to mint a single-use, `SHA-256`-hashed, expiring (`1 hour` default, max `24 hours`), revocable token in `password_reset_tokens` (automatically revoking prior active reset tokens for that user) for out-of-band delivery and redemption via `POST /api/v1/auth/password-reset/confirm`, which revokes all active refresh tokens. Organization admins cannot reset user passwords, preventing cross-tenant account takeover.

#### Feature 2: Organization & Project Management
- **FR-2.1 Multi-Organization Support:** A user may belong to multiple organizations with an independent role (`owner`, `admin`, `member`, `viewer`) per organization. Creating an organization automatically assigns the creator as `owner`.
- **FR-2.2 Member Invitations & Role Management:** No SMTP integration is used. `owner` and `admin` users can invite new members by email with an assigned role (`admin`, `member`, or `viewer`; only `owner` may assign/promote `owner`), list pending/active invitations (`GET`), revoke pending invitations (`DELETE`), change member roles, and remove members. Invitation tokens are `SHA-256` hashed at rest, expire after `7 days`, and the raw token is returned once upon creation for out-of-band link sharing.
- **FR-2.3 Last-Owner Invariant:** An organization must always retain at least one `owner`. Requests that would demote or remove the last remaining `owner` must be rejected.
- **FR-2.4 Project Management:** Each organization manages projects representing a codebase. A project has:
  - `name` and unique-per-org `slug`
  - `source_type`: `git_url` or `archive_upload`
  - For `git_url`: `https://` (port `443`, non-IP-literal) `repository_url`, validated `default_branch` (default `main`), and optional write-only private repository Personal Access Token (PAT) encrypted at rest (AES-256-GCM).
  - For `archive_upload`: projects accept `.zip` or `.tar.gz` archives uploaded at scan time and staged temporarily in local persistent storage behind a `BlobStore` interface until worker extraction completes.
- **FR-2.5 Hard Tenant Isolation:** Every project, scan, finding, comment, and audit record belongs strictly to one `organization_id`. No cross-organization data access or reference is possible.
- **FR-2.6 Soft Deletion & Retention:** Deleting an organization or project performs a logical soft delete (`deleted_at = NOW()`), immediately zeroes/clears encrypted Git PATs, cancels queued/running scans, deletes staged archive blobs, revokes pending invitations (on org delete), and returns `404 Not Found` on all API routes while retaining records for a `30-day` grace window before background hard purge.

#### Feature 3: Dependency Vulnerability Scanning
- **FR-3.1 Supported Ecosystems & Lockfiles (MVP):** Static parsing (no package manager execution) of:
  - **Go:** `go.mod`, `go.sum`
  - **npm:** `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`
  - **PyPI:** `requirements.txt`, `poetry.lock`, `Pipfile.lock`
- **FR-3.2 Advisory Matching & OSV Intelligence (Online & Offline):** Parsed `(ecosystem, package_name, installed_version)` tuples are matched against a locally synced OSV (Open Source Vulnerabilities) dataset (`vulnerability_advisories`) stored in PostgreSQL. Both **online** HTTPS sync (`SECURESTACK_OSV_MODE=online`) and **offline** local bundle import (`SECURESTACK_OSV_MODE=offline` via `SECURESTACK_OSV_BUNDLE_PATH` with SHA-256 verification and zero outbound network calls) are supported. Dataset updates perform an atomic generation-keyed swap (`dataset_version` pointer update in `advisory_dataset_state`) with zero table locks and track dataset freshness (`fresh`, `stale`, `missing`).
- **FR-3.3 Dependency Finding Metadata:** Each dependency finding records the advisory ID (CVE/GHSA/OSV ID), package name, ecosystem, installed version, fixed version (if available), manifest file path, CVSS score/vector (if available), severity, and advisory summary/references.
- **FR-3.4 Static Execution Constraint:** Scanners must never invoke `go`, `npm`, `yarn`, `pnpm`, `pip`, or `poetry` binaries or execute arbitrary build scripts (`postinstall`, `setup.py`). Git clones strictly disable submodules (`submodule.recurse=false`), hooks, symlinks, and external protocols.

#### Feature 4: Secrets Detection
- **FR-4.1 Curated Detection Ruleset:** Scans source files using linear-time Go regular expressions (`regexp` / RE2), Shannon entropy heuristics, and surrounding context keywords to identify hardcoded credentials (e.g., AWS Access Keys, GitHub/GitLab tokens, Stripe keys, Slack tokens, generic high-entropy API keys/passwords, and PEM private key headers).
- **FR-4.2 Immediate Zero-Prefix Redaction & Zero Raw Secret Storage:** Secrets are replaced completely with `[REDACTED]` (zero prefix characters and zero suffix characters) and fingerprinted **inside the worker scanner** before emitting results. Raw secret values must **never** be persisted to PostgreSQL, disk caches, worker logs, API responses, or error messages. Go runtime memory-zeroization limitations are explicitly documented and mitigated via `[]byte` buffer clearing, volatile `tmpfs` workspaces, disabled swap/core dumps, and `GOTRACEBACK=none`.
- **FR-4.3 Secret Finding Metadata:** Each secret finding records the detection `rule_id`, descriptive title, file path, line/column range, `redacted_preview` (always `"[REDACTED]"`), single-line `redacted_snippet` (all secret occurrences replaced with `[REDACTED]` prior to `200`-char truncation; multi-line PEM blocks emit `"[REDACTED]"`), and an HMAC-SHA256 fingerprint for deduplication.
- **FR-4.4 Scan Filtering:** Skips binary files, `.git/` metadata, oversized files (> 1 MiB per file), and standard vendored/lockfile noise where configured by rules.

#### Feature 5: Security Findings Management
- **FR-5.1 Unified Findings Inbox:** Organizations and projects expose a filterable, sortable, paginated list of all findings (`dependency` and `secret`) across severity, status, type, project, assignee, and search query.
- **FR-5.2 Cross-Scan Deduplication:** Re-scanning a project updates `last_seen_at` on existing matching findings rather than creating duplicate rows.
- **FR-5.3 Triage Workflow:** Findings support statuses `open`, `in_progress`, `resolved`, `false_positive`, and `ignored`. Transitioning to `false_positive` or `ignored` requires a non-empty `status_reason`.
- **FR-5.4 Collaboration & Audit Trail:** `member`+ users can assign findings to organization members and post triage comments. All status changes, assignments, comments, creations, reopenings, and auto-resolutions are recorded in an append-only `finding_events` history.

#### Feature 6: Security Dashboard
- **FR-6.1 Organization & Project Summary:** Displays total open (`open` + `in_progress`) findings broken down by `severity` (`critical`, `high`, `medium`, `low`, `info`) and by `finding_type` (`dependency`, `secret`).
- **FR-6.2 Operational Views:** Displays recent scans (with status and new/resolved counts), top affected projects ranked by critical/high open findings, and a 30-day daily trend of newly opened vs. resolved findings.
- **FR-6.3 Scoping:** Dashboard supports org-wide aggregation with optional `project_id` filter.
- **FR-6.4 Advisory Intelligence Freshness:** Dashboard summary reports the active OSV dataset `freshness_status` (`fresh`, `stale`, `missing`), `active_version`, `source_mode`, `last_synced_at`, and `advisory_count`.

### 2.2 Explicit Out-of-Scope (Non-Goals for MVP)
The following capabilities are **explicitly excluded** from the MVP and must not be built in Phase 1:

| Excluded Category | Examples Not in MVP |
| :--- | :--- |
| **AI / LLM Features** | AI remediation suggestions, natural-language triage, LLM code review, auto-PR generation. |
| **Runtime Monitoring** | RASP, APM, agent-based host/container runtime telemetry, cloud posture (CSPM), live traffic inspection. |
| **Additional Scanners** | SAST (code AST/dataflow), DAST (live URL scanning), IaC (Terraform/K8s), container image layer scanning. |
| **Enterprise Auth & Billing** | SSO/SAML/OIDC, OAuth social login (GitHub/Google), SCIM, Stripe/subscription billing, usage quotas/metering. |
| **External Integrations & SMTP** | No SMTP / outbound email server integration (invitations and operator password resets use hashed, expiring, revocable out-of-band tokens); no GitHub/GitLab App webhooks, PR/MR inline comments, Slack/PagerDuty/Jira integrations, or scheduled cron scans. |
| **External Object Storage** | S3 / GCS / MinIO cloud object stores (MVP uses local persistent storage behind the `BlobStore` interface). |
| **Extensibility & CLI** | User-defined custom regex/Semgrep rules, downloadable scanning CLI binary, long-lived API keys/PATs for SecureStack API (only operator `cmd/admin` for password-reset/OSV management exists). |

---

## 3. User Roles & Permissions

Permissions are strictly scoped per organization via `organization_memberships.role`.

| Capability | `owner` | `admin` | `member` | `viewer` |
| :--- | :---: | :---: | :---: | :---: |
| View org details & security dashboard | Yes | Yes | Yes | Yes |
| View projects, scan history, & findings | Yes | Yes | Yes | Yes |
| Add comments to findings | Yes | Yes | Yes | No |
| Triage findings (change status, assign) | Yes | Yes | Yes | No |
| Trigger scans (Git or archive upload) & cancel scans | Yes | Yes | Yes | No |
| Create, update, & delete projects (incl. Git PATs) | Yes | Yes | No | No |
| Invite, list, & revoke invitations (`admin`, `member`, `viewer`) | Yes | Yes | No | No |
| Invite or promote/demote `owner` role | Yes | No | No | No |
| Remove `admin` / `member` / `viewer` | Yes | Yes | No | No |
| Remove an `owner` (subject to >= 1 owner rule) | Yes | No | No | No |
| Update organization settings (`name`, `slug`) | Yes | Yes | No | No |
| Soft-delete organization | Yes | No | No | No |

**Authorization Rules:**
1. A user with no membership in `orgId` (or targeting a soft-deleted organization/project) receives `404 Not Found` for all organization-scoped endpoints to prevent organization ID enumeration.
2. An `admin` cannot modify or remove an `owner`, nor assign the `owner` role (`403 Forbidden`).
3. No role may remove or demote the sole remaining `owner` of an organization (`409 Conflict`).

---

## 4. Vulnerability Severity Classifications

All findings use a single canonical 5-tier severity scale: `critical`, `high`, `medium`, `low`, `info`.

### 4.1 Dependency Vulnerabilities (CVSS v3.1 Mapping)
When an OSV advisory provides a CVSS v3.0/v3.1 base score, severity is mapped deterministically:

| Severity | CVSS v3.1 Base Score | Expected Team SLA Guidance (Advisory) |
| :--- | :---: | :--- |
| `critical` | `9.0 – 10.0` | Remediate immediately (24–72h); active exploitation or trivial RCE/auth bypass. |
| `high` | `7.0 – 8.9` | Prioritize in current sprint (7 days); significant confidentiality/integrity/availability impact. |
| `medium` | `4.0 – 6.9` | Schedule remediation (30 days); moderate impact or requires specific conditions. |
| `low` | `0.1 – 3.9` | Backlog / routine dependency upgrade; minimal impact or hard to exploit. |
| `info` | `0.0` | Informational advisory, hardening notice, or unexploitable metadata. |

**Fallback when CVSS score is absent:** Map OSV `database_specific.severity` labels (`CRITICAL` -> `critical`, `HIGH` -> `high`, `MODERATE`/`MEDIUM` -> `medium`, `LOW` -> `low`). If both are missing, default to `medium` and flag in `metadata.severity_source = "fallback"`.

### 4.2 Secrets Detection Severity Rubric
Secrets do not have CVSS scores; each built-in rule assigns a fixed severity based on blast radius and exploitability:

| Severity | Secret Class Examples |
| :--- | :--- |
| `critical` | Cloud provider root/IAM credentials (AWS Access Key + Secret, GCP Service Account JSON), asymmetric private keys (`RSA`/`EC`/`OPENSSH PRIVATE KEY`), production payment secret keys (`sk_live_...`). |
| `high` | Source-control & CI/CD tokens (GitHub PAT/OAuth, GitLab PAT), database connection strings with embedded non-placeholder passwords, SaaS API tokens with write scope (Stripe restricted, SendGrid, Slack bot/user tokens). |
| `medium` | Generic high-entropy `api_key` / `secret` / `token` assignments with credential context keywords, test/sandbox keys (`sk_test_...`), webhook signing secrets. |
| `low` | Low-confidence heuristic matches in non-production paths (e.g., `test/`, `fixtures/`, `examples/`) or weak/short generic credential assignments. |

---


<!-- Phase 0.1 acceptance and edge-case sections pending final sign-off -->
