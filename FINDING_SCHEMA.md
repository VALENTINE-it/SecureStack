# SecureStack — Unified Finding Schema, Severity, Confidence & Lifecycle

**Document Status:** Data Model & Lifecycle Specification (Pre-Phase A)  
**Baseline Compatibility:** [migrations/000001_init.up.sql](file:///home/valentine/projects/SecureStack/migrations/000001_init.up.sql), [internal/store/types.go](file:///home/valentine/projects/SecureStack/internal/store/types.go), [web/src/types/api.ts](file:///home/valentine/projects/SecureStack/web/src/types/api.ts)

---

## 1. Unified Finding Model

Every scanner module (across all 12 categories) normalizes findings into a single canonical schema. The table below defines every required field, its type, nullability, and mapping onto the existing `findings` table.

| Logical Field | Type | Required | Existing `findings` Column / JSON Path | Notes & Phase A Compatibility |
| :--- | :--- | :--- | :--- | :--- |
| **Finding ID** | `UUID` | Yes | `findings.id` (`json:"id"`) | Immutable primary key. |
| **Organization ID** | `UUID` | Yes | `findings.organization_id` | Tenant isolation & RLS partition key. |
| **Project ID** | `UUID` | Yes | `findings.project_id` | Owning project. |
| **Scan ID** | `UUID` | Yes | `first_seen_scan_id`, `last_seen_scan_id`, `scan_findings.scan_id` | Tracks first/last observation and per-scan `disposition`. |
| **Rule ID** | `TEXT` | Yes | `findings.rule_id` | Canonical rule or advisory ID (e.g., `GO-2026-3412`, `aws-access-key-id`, `go.sql.concat-query`). |
| **Title** | `TEXT` | Yes | `findings.title` | Concise human-readable summary; never contains raw secrets. |
| **Description** | `TEXT` | Yes | `findings.description` | Technical explanation of the weakness and risk. |
| **Category** | `ENUM/TEXT` | Yes | `findings.finding_type` (existing: `'dependency' \| 'secret'`) → **Phase A additive column `category`** | Existing `finding_type` retained for v1 API compatibility; `category` holds canonical 12-category enum. |
| **Severity** | `ENUM` | Yes | `findings.severity` (`critical`, `high`, `medium`, `low`, `info`) | CVSS/contextual severity. |
| **Confidence** | `ENUM` | Yes | **Phase A additive column `confidence`** (`high`, `medium`, `low`) | Strictly separate from `severity`. |
| **Classification** | `ENUM` | Yes | `metadata.classification` (or additive column) (`confirmed`, `potential`, `informational`) | Distinguishes proven issues from heuristic/static potentials. |
| **CWE Identifier** | `TEXT` | Recommended | **Phase A additive column `cwe_id`** (e.g., `CWE-89`) | Nullable for advisories lacking CWE; mandatory for all native SAST/IaC/Auth/Crypto/Web rules. |
| **CVE Identifier** | `TEXT` | Optional | **Phase A additive column `cve_id`** + `metadata.aliases` | Primary `CVE-YYYY-NNNNN` where applicable (e.g., `CVE-2024-...` mapped from OSV aliases). |
| **Affected File** | `TEXT` | Yes (empty/URL for DAST/image) | `findings.file_path` | POSIX relative path inside repo/archive, container layer/package path, or target path/URL for DAST. |
| **Start Line** | `INT` | Optional | `findings.line_start` | 1-based start line (`null` if file/image-wide or DAST). |
| **End Line** | `INT` | Optional | `findings.line_end` | 1-based end line. |
| **Affected Component** | `TEXT` | Optional | `metadata.package_name` / `metadata.component` | Package, OS package, base image, Terraform resource, or HTTP endpoint. |
| **Affected Version** | `TEXT` | Optional | `metadata.installed_version` / `metadata.affected_version` | Installed version or image tag/digest. |
| **Fixed Version** | `TEXT` | Optional | `metadata.fixed_versions` (`[]string`) | Empty array if no upstream patch exists (never fabricated). |
| **Evidence** | `JSONB` | Yes | `findings.metadata.evidence` | Structured proof (sink/source location, HTTP header/status observed, IAM policy statement, matched dependency path). |
| **Redacted Code Snippet** | `TEXT` | Optional | `findings.metadata.redacted_snippet` | Strictly zero-prefix `[REDACTED]` for all secret material; bounded `<= 200` runes per line. |
| **Remediation Guidance** | `TEXT` | Yes | `findings.metadata.remediation` | Actionable fix instructions (upgrade command, secure API replacement, config patch). |
| **References** | `[]TEXT` | Optional | `findings.metadata.references` + `advisory_url` | Validated `https://` URLs (`CWE`, `OSV`, `OWASP`, vendor advisories). |
| **First Detected** | `TIMESTAMPTZ` | Yes | `findings.first_seen_at` | Preserved across scans. |
| **Last Detected** | `TIMESTAMPTZ` | Yes | `findings.last_seen_at` | Updated on every scan confirming presence. |
| **Finding Status** | `ENUM` | Yes | `findings.status` (`open`, `in_progress`, `resolved`, `false_positive`, `accepted_risk`, `ignored`) | Phase A adds `accepted_risk` to existing CHECK constraint. |
| **Suppression Reason** | `TEXT` | Conditional | `findings.status_reason` (+ optional `suppression_expires_at`) | Mandatory when status is `false_positive`, `accepted_risk`, or `ignored`. |
| **Fingerprint** | `TEXT` | Yes | `findings.fingerprint` (`json:"-"`) | Internal deduplication key; never leaked raw in API responses if sensitive (`HMAC` for secrets). |

### Canonical Category Values
1. `sast` — Static Application Security Testing
2. `sca` — Software Composition Analysis (maps legacy `finding_type = "dependency"`)
3. `secrets` — Secret Detection (maps legacy `finding_type = "secret"`)
4. `iac` — Infrastructure as Code Security
5. `dast` — Dynamic Application Security Testing
6. `container` — Container Security
7. `auth` — Authentication & Authorization Security
8. `crypto` — Cryptography & Data Protection
9. `supply_chain` — Software Supply Chain Security
10. `network_cloud` — Network & Cloud Security
11. `web_config` — Web Security Configuration
12. `monitoring` — Security Monitoring & Audit Readiness

---

## 2. Severity and Confidence Model

### 2.1 Severity Levels (Impact × Exploitability)
Preserves the existing 5-level `Severity` enum ([internal/scanner/types.go](file:///home/valentine/projects/SecureStack/internal/scanner/types.go#L16-L24)):

| Severity | CVSS v3.1 / v4.0 Base Score | Criteria |
| :--- | :--- | :--- |
| **`critical`** | `9.0 – 10.0` | Direct RCE, authentication bypass, active production credential exposure (`AKIA*`, `sk_live_*`, asymmetric private key), unauthenticated SQLi/command injection, or CVSS >= 9.0 dependency vulnerability. |
| **`high`** | `7.0 – 8.9` | Stored/reflected XSS in authenticated app, SSRF to internal networks, broken access control/IDOR on sensitive data, privileged container + host mount, or CVSS `7.0–8.9` CVE. |
| **`medium`** | `4.0 – 6.9` | Missing security headers on auth/API routes, weak TLS 1.0/1.1, non-CSPRNG in semi-sensitive flow, overly broad IAM non-wildcard, or CVSS `4.0–6.9` CVE. |
| **`low`** | `0.1 – 3.9` | Test-fixture medium secrets (`adjustPathSeverity`), minor defense-in-depth hardening (missing container `HEALTHCHECK`, `:latest` image tag in non-prod), or CVSS `0.1–3.9` CVE. |
| **`info`** | `0.0` / N/A | Informational observations, operational monitoring checklist items, SBOM/outdated package notices without CVEs, non-security MD5/SHA-1 checksums. |

When CVSS v4.0 and CVSS v3.1 scores are both supplied by OSV/GHSA, prefer CVSS v4.0 if explicitly marked primary, or store both `cvss_score`, `cvss_version` (`"3.1"` | `"4.0"`), and `cvss_vector` alongside `severity_source` (`cvss`, `label`, `contextual_rule`, `fallback`).

### 2.2 Confidence Levels (Evidence Certainty — Strictly Independent of Severity)

| Confidence | Definition | Typical Examples |
| :--- | :--- | :--- |
| **`high`** | Unambiguous static or verified dynamic proof with minimal false-positive risk. | Exact OSV version match on pinned lockfile; matched `AKIA`/`ghp_`/PEM secret; `InsecureSkipVerify: true`; DAST safe-canary reflection verified in unescaped HTML context. |
| **`medium`** | Strong pattern/AST evidence where runtime mitigation or reachability could exist elsewhere. | SQL string formatting in a helper function whose callers aren't all traced; generic high-entropy assignment (`>= 3.5`); `requirements.txt` indirect package without full constraint solver; Terraform variable-driven public flag. |
| **`low`** | Heuristic indicator requiring human review; cannot prove exploitability statically. | Potential missing auth middleware on an unfamiliar router pattern; possible IDOR where object ownership check may occur in downstream service; suspicious `postinstall` script without `MAL-*` advisory; operational monitoring observation. |

**Mandatory Separation Rule:**
- **A potentially exploitable issue with uncertain evidence must not automatically become `critical`.**
- Rules producing `confidence: low` (e.g., heuristic auth/IDOR or unconfirmed static taint without sink/source proof) **must** cap initial severity at `medium` or `high` (never `critical`) and set `classification: potential`.

---

## 3. Classification & Finding Lifecycle

### 3.1 Classification Taxonomy
1. **Confirmed (`confirmed`):** Deterministic evidence (known CVE in pinned version, validated provider token format, explicit `privileged: true`, verified HTTP header absence on live target).
2. **Potential (`potential`):** Static indicator where runtime context/framework guards could mitigate risk (static IDOR suspicion, unverified auth gap, complex multi-file taint).
3. **Informational (`informational`):** Non-vulnerability posture notes, outdated/unmaintained package hints, operational/audit-readiness observations (`Category 12`).

### 3.2 Status Lifecycle & Transitions

```mermaid
stateDiagram-v2
    [*] --> open : Detected in scan (disposition=new)
    open --> in_progress : Triage started
    open --> resolved : Absent in subsequent full category scan (auto_resolved) / manual fix
    in_progress --> resolved : Absent in subsequent full category scan / manual fix
    open --> false_positive : Reason required
    open --> accepted_risk : Reason required (+ optional expiry)
    open --> ignored : Reason required
    in_progress --> false_positive : Reason required
    in_progress --> accepted_risk : Reason required (+ optional expiry)
    in_progress --> ignored : Reason required
    resolved --> open : Re-detected in later scan (disposition=reopened)
    accepted_risk --> open : Acceptance expired & still detected
```

- **False Positives (`false_positive`):** Require non-empty `status_reason`; remain suppressed on future scans matching the same `fingerprint` (never auto-resolved to `resolved` while suppressed, preserving triage intent).
- **Accepted Risks (`accepted_risk`):** Only organization `owner` and `admin` can approve `accepted_risk`; `member` may propose acceptance (`proposed_accepted_risk` / pending review state or proposal event). Approval preserves all evidence and `finding_events` history and records the approver user ID, mandatory justification (`status_reason`), approval timestamp, and review/expiration timestamp (`suppression_expires_at`). **Accepted risk is never treated as remediation** (separate from `resolved` metrics). When `suppression_expires_at <= NOW()` and the finding is still present on the next scan, automatically transition back to `open` with a `reopened` event.
- **Suppressed Findings (`ignored` / Allowlist):** Require `status_reason` (or org/project suppression rule ID). Suppressed findings stay queryable via `status=ignored` for compliance audits.
- **Fixed Findings (`resolved`):** Transitioned automatically (`auto_resolved` event) **only** when a full, error-free scan covering that finding's `category` no longer emits its `fingerprint`—or manually when verified by an authorized `member`/`admin`/`owner`.

---

## 4. Evidence & Redaction Invariants

1. **Zero-Prefix `[REDACTED]` Rule:** For `secrets` (and any credential pattern found inside `iac` env vars or `sast` hardcoded credentials), `redacted_preview` is always `"[REDACTED]"`, `redacted_snippet` replaces every secret span with `"[REDACTED]"` before `200`-rune truncation, and raw secret bytes are wiped from memory (`clear(...)`).
2. **Non-Secret Evidence Object (`metadata.evidence`):**
   - **SAST / Auth / Crypto:** `{ "snippet": "...", "source_line": 42, "sink_symbol": "db.Query", "dataflow_steps": [...] }` (capped at `4 KiB` per finding).
   - **SCA / Supply Chain:** `{ "ecosystem": "npm", "package_name": "axios", "installed_version": "1.6.2", "fixed_versions": ["1.7.4"], "dependency_scope": "transitive", "dependency_path": ["app", "pkg-a", "axios"] }`.
   - **IaC / Container:** `{ "resource_type": "aws_s3_bucket", "resource_name": "uploads", "attribute": "acl", "observed_value": "public-read" }` or `{ "image_ref": "...", "os_distro": "alpine:3.18", "pkg_name": "openssl" }`.
   - **DAST / Web Config:** `{ "target_url": "https://app.example.com/login", "method": "GET", "status_code": 200, "header_name": "Set-Cookie", "observed_header": "session=...; Path=/" }` (scrubbing any auth headers/cookies in stored proof).

---

## 5. Deterministic Deduplication & Fingerprinting

All fingerprints are deterministic, organization-scoped (`orgID` + `projectID`), and capped to hex SHA-256 / HMAC-SHA256 strings:

| Category Group | Fingerprint Formula | Stability Guarantee |
| :--- | :--- | :--- |
| **Secrets** | `HMAC-SHA256(pepper, orgID + ":" + projectID + ":" + ruleID + ":" + filePath + ":" + rawSecret)` | Moving lines within the same file does not duplicate the finding; raw secret is never stored or reversible. |
| **SCA (`dependency`)** | `SHA256("dep:" + eco + ":" + pkg + ":" + filePath + ":" + advisoryID)` | Preserves existing formula in `dependency.go:180-183`; stable across version bumps until fixed. |
| **SAST / Auth / Crypto / Monitoring (code)** | `SHA256("code:" + category + ":" + ruleID + ":" + filePath + ":" + symbolOrNormalizedASTAnchor)` | Line-number shifts from unrelated edits above the function do not create duplicate findings. |
| **IaC / Supply Chain** | `SHA256("iac:" + ruleID + ":" + filePath + ":" + resourceAddressOrAttribute)` | Stable across formatting/comment edits in Terraform/YAML/Dockerfile. |
| **Container** | `SHA256("container:" + ruleID + ":" + imageName + ":" + pkgOrTarget + ":" + advisoryOrAttr)` | Deduplicates across repeated scans of the same image repository even as digest updates. |
| **DAST / Web Config (live)** | `SHA256("dast:" + ruleID + ":" + origin + ":" + normalizedPath + ":" + paramOrHeaderName)` | Stable across query-value variations and dynamic CSRF tokens. |

---

## 6. Compatibility with Existing Database Schema & Migration Strategy

**Rule:** Do **not** modify [migrations/000001_init.up.sql](file:///home/valentine/projects/SecureStack/migrations/000001_init.up.sql) or [migrations/000002_rls_and_roles.up.sql](file:///home/valentine/projects/SecureStack/migrations/000002_rls_and_roles.up.sql) during this specification phase.

### 6.1 Evaluating Compatibility Against Existing `findings` Table
The existing `findings` table ([000001_init.up.sql:249-290](file:///home/valentine/projects/SecureStack/migrations/000001_init.up.sql#L249-L290)) already provides:
- `id`, `organization_id`, `project_id`, `first_seen_scan_id`, `last_seen_scan_id`, `fingerprint` (`UNIQUE (organization_id, project_id, fingerprint)`), `severity` (`critical..info`), `status`, `status_reason`, `rule_id`, `title`, `description`, `file_path`, `line_start`, `line_end`, `metadata` (`JSONB`), `assigned_to`, `first_seen_at`, `last_seen_at`, `resolved_at`.
- However, `finding_type` currently has `CHECK (finding_type IN ('dependency', 'secret'))` and `status` has `CHECK (status IN ('open', 'in_progress', 'resolved', 'false_positive', 'ignored'))`, while `confidence`, `cwe_id`, `cve_id`, and `category` do not exist as indexed top-level columns.

### 6.2 Deferred Phase A Additive Migration Strategy (Zero Downtime / Backward-Compatible)
When Phase A begins, introduce a forward-only migration `migrations/000003_unified_findings.up.sql` with strictly additive, backward-compatible changes:

1. **Additive Columns on `findings`:**
   - `category TEXT NOT NULL DEFAULT 'sca'` (plus `CHECK` covering all 12 categories).
   - `confidence TEXT NOT NULL DEFAULT 'high' CHECK (confidence IN ('high', 'medium', 'low'))`.
   - `classification TEXT NOT NULL DEFAULT 'confirmed' CHECK (classification IN ('confirmed', 'potential', 'informational'))`.
   - `cwe_id TEXT` (indexed for filtering).
   - `cve_id TEXT` (indexed for filtering).
   - `suppression_expires_at TIMESTAMPTZ`.
2. **Existing Data Backfill (Safe & Deterministic):**
   - `UPDATE findings SET category = 'secrets' WHERE finding_type = 'secret';`
   - `UPDATE findings SET category = 'sca' WHERE finding_type = 'dependency';`
   - Backfill `cve_id` from `metadata->'aliases'` where an alias matches `^CVE-`.
3. **Constraint Expansion:**
   - Relax `findings.finding_type` `CHECK` (or keep `finding_type` synced for v1 API consumers, mapping `sca` → `dependency`, `secrets` → `secret`, and new categories → their category slug or `sast`/`iac`/`dast` etc.).
   - Expand `findings.status` `CHECK` to include `'accepted_risk'` alongside `'open'`, `'in_progress'`, `'resolved'`, `'false_positive'`, `'ignored'`, and update `chk_finding_suppression_reason` to require non-empty `status_reason` for `'accepted_risk'` as well.
4. **Scans Table Extension:**
   - Add `executed_categories TEXT[] NOT NULL DEFAULT '{}'` and `scanner_versions JSONB NOT NULL DEFAULT '{}'::jsonb` on `scans` so category-scoped reconciliation and reproducibility work cleanly without breaking existing rows.
5. **API v1 Backward Compatibility:**
   - Continue returning `finding_type` on `/api/v1/orgs/{orgId}/findings` alongside the new `category`, `confidence`, `classification`, `cwe_id`, and `cve_id` JSON fields so existing clients never break.
