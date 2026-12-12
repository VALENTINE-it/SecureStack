# SecureStack — System Architecture

**Version:** 1.1 (MVP — Phase 0.1 Finalized)  
**Target Stack:** Go 1.22+, React 18 + Vite (TypeScript), PostgreSQL 16, REST (`/api/v1`), Docker

---

## 1. Architectural Principles & Technology Decisions

1. **Modular Go Monolith (`cmd/api` + `cmd/worker` + `cmd/admin`):** One Go module containing separate deployable binaries for synchronous HTTP serving (`cmd/api`), asynchronous scan execution and maintenance (`cmd/worker`), and operator administration (`cmd/admin` for offline OSV bundle imports and out-of-band password-reset issuance). Domain logic lives in clean `internal/` packages without microservice network hops or distributed transaction overhead.
2. **PostgreSQL 16 as Single Datastore & Job Queue:** Uses transactional tables with `FOR UPDATE SKIP LOCKED` for background scan dispatch, split least-privilege DB roles (`securestack_api`, `securestack_worker`, `securestack_advisory_sync`), and Row-Level Security (`FORCE ROW LEVEL SECURITY`) for multi-tenant isolation. **Redis, RabbitMQ, and Kafka are intentionally omitted** in MVP to minimize operational surface area while preserving atomic state transitions between `scans`, `findings`, and `finding_events`.
3. **Zero-Execution Static Scanners:** Dependency scanners parse lockfiles purely in Go without invoking `npm`, `go`, or `pip`. Secrets detection uses Go's RE2-backed `regexp` package (guaranteed linear time, immune to ReDoS) and emits strictly zero-prefix `[REDACTED]` placeholders.
4. **Local Persistent `BlobStore` & Ephemeral Scan Workspaces:** Uploaded `.zip`/`.tar.gz` archives are persisted on a local persistent volume (`SECURESTACK_BLOB_DIR`, default `/var/lib/securestack/blobs`) behind the `storage.BlobStore` abstraction and deleted immediately after extraction. Cloned repositories and extracted source trees exist only inside per-scan `0700` temporary `tmpfs` directories (`/tmp/scans/<scan_id>`) inside the worker container and are wiped immediately after scan completion or failure.
5. **Strict MVP Restraint:** No AI/LLM services, no runtime monitoring agents, no SMTP/email server integration, no external message brokers, and no external object-storage dependency (S3/MinIO) required for single-node Docker deployment. Supports both online HTTPS OSV sync and offline air-gapped OSV bundle import with atomic generation-keyed swapping.

---

## 2. System Context & Component Diagram

```mermaid
flowchart LR
    Browser["Browser (React 18 + Vite SPA)"]
    Proxy["Nginx / Reverse Proxy"]
    API["Go API Server (cmd/api)"]
    DB["PostgreSQL 16 (Data, RLS, Queue, OSV)"]
    BlobStore["Local Persistent BlobStore (/var/lib/securestack/blobs)"]
    Worker["Go Worker Pool (cmd/worker)"]
    AdminCLI["Operator CLI (cmd/admin)"]
    Workspace["Ephemeral tmpfs Scan Dir (/tmp/scans/scan_id)"]
    NetGuard["In-Process SSRF CONNECT Proxy (127.0.0.1)"]
    GitRemote["External Git Host (HTTPS :443 only)"]
    OSV["OSV Online HTTPS Feed"]
    OSVBundle["Offline OSV Bundle (Local Volume)"]

    Browser -->|"HTTPS JSON / Multipart"| Proxy
    Proxy -->|"Static Assets"| Browser
    Proxy -->|"/api/v1/*"| API
    API -->|"securestack_api + SET LOCAL app.current_org_id"| DB
    API -->|"BlobStore.Put"| BlobStore
    Worker -->|"securestack_worker + claim_next_scan"| DB
    Worker -->|"BlobStore.Open / Delete"| BlobStore
    Worker -->|"Isolated git clone"| NetGuard
    NetGuard -->|"Pinned IP HTTPS :443"| GitRemote
    Worker -->|"Extract / Scan offline"| Workspace
    Worker -->|"Online sync (securestack_advisory_sync)"| OSV
    AdminCLI -->|"Offline import / Reset tokens"| DB
    AdminCLI -->|"Read verified bundle"| OSVBundle
```

---

## 3. Repository & Package Layout

```text
SecureStack/
├── cmd/
│   ├── api/                 # HTTP server entrypoint, middleware wiring, graceful shutdown
│   ├── worker/              # Background job runner, lease heartbeat, OSV sync & retention loops
│   └── admin/               # Operator CLI (offline OSV bundle import, out-of-band password reset)
├── internal/
│   ├── config/              # Env-based typed configuration & secret validation
│   ├── db/                  # pgxpool setup, WithTenantTx helper, queue role helper
│   ├── auth/                # Argon2id hashing, JWT kid keyring rotation, refresh/reset/invite tokens
│   ├── tenant/              # TenantContext, RBAC role matrix, HTTP middleware
│   ├── org/                 # Organizations, memberships, invitations, soft deletion
│   ├── project/             # Project CRUD, AES-256-GCM PAT encryption/decryption, soft deletion
│   ├── scan/                # Scan creation, validation, queue claimer, lifecycle & diffing
│   ├── netguard/            # Pinned-IP DNS dialer, SSRF CIDR guard, in-process CONNECT proxy, redirects
│   ├── scanner/             # Scanner interface, dependency parsers, secrets engine & zero-prefix redactor
│   │   ├── dependency/      # Go, npm, PyPI static lockfile parsers + semver/PEP440 matcher
│   │   └── secrets/         # RE2 ruleset, Shannon entropy, [REDACTED] sanitizer, HMAC-SHA256 fingerprinter
│   ├── finding/             # Findings query, triage transitions, comments, finding_events
│   ├── dashboard/           # Aggregated counts, top affected projects, 30-day trends, OSV freshness
│   ├── advisory/            # Online/offline OSV loader, atomic generation swap, CVSS scorer, freshness
│   ├── storage/             # BlobStore interface + LocalBlobStore persistent directory implementation
│   ├── retention/           # Soft-delete hard purge, scan pruning, token cleanup, orphan blob reaper
│   └── httpapi/             # Router, JSON envelope, error mapping, request validation, rate limits
├── migrations/              # Forward-only numbered PostgreSQL SQL migrations
├── web/                     # React 18 + Vite + TypeScript SPA
│   ├── src/
│   │   ├── api/             # Typed REST client & single-flight token refresh mutex
│   │   ├── auth/            # In-memory access token context & route guards
│   │   ├── pages/           # Login, Register, ResetPassword, Invitations, Dashboard, Projects, Scans, Findings, Settings
│   │   └── components/      # Reusable UI components
│   └── vite.config.ts
├── docker/
│   ├── api.Dockerfile
│   ├── worker.Dockerfile
│   ├── admin.Dockerfile
│   └── web.Dockerfile
├── .gitignore
└── docker-compose.yml
```

---

## 4. Multi-Tenant Data Isolation Architecture

SecureStack uses a **shared database, shared schema** model with **defense-in-depth** across three independent layers:

### 4.1 Layer 1: HTTP Authentication & Tenant RBAC Middleware
- Requests to `/api/v1/orgs/{orgId}/...` pass through:
  1. `Authenticate`: Validates JWT `Authorization: Bearer` signature (`kid` keyring lookup), expiry, `iss`, and `aud`; verifies user is active and `deleted_at IS NULL`; populates `UserID`.
  2. `RequireOrgMembership`: Queries `organizations` (`deleted_at IS NULL`) joined with `organization_memberships` for `(organization_id = orgId, user_id = UserID)`. If absent or soft-deleted, immediately returns **`404 Not Found`** (never `403`, preventing org ID enumeration).
  3. `RequireRole(minOrAllowedRoles)`: Enforces the RBAC matrix defined in [PRODUCT_REQUIREMENTS.md](file:///home/valentine/projects/SecureStack/PRODUCT_REQUIREMENTS.md).
- Handlers never trust `organization_id` from request bodies; they read exclusively from the verified `TenantContext`.

### 4.2 Layer 2: PostgreSQL Row-Level Security (RLS) & Split Roles
- Runtime binaries connect using dedicated least-privilege PostgreSQL roles — `securestack_api` (`cmd/api`), `securestack_worker` (`cmd/worker`), and `securestack_advisory_sync` (OSV syncer / `cmd/admin`) — all created with **`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`**.
- Every tenant-scoped table (`projects`, `scans`, `findings`, `scan_findings`, `finding_events`, `audit_logs`) has `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`.
- All tenant queries execute inside `db.WithTenantTx(ctx, orgID, fn)`:
  ```go
  tx, err := pool.BeginTx(ctx, pgx.TxOptions{})
  // Transaction-local (`is_local = true`); automatically cleared on commit/rollback so
  // pgxpool connections can never leak app.current_org_id across pooled requests or jobs.
  _, err = tx.Exec(ctx, "SELECT set_config('app.current_org_id', $1, true)", orgID.String())
  ```
- If a developer forgets a `WHERE organization_id = $1` clause, PostgreSQL RLS rejects or filters out foreign rows at the storage engine level.

### 4.3 Layer 3: Composite Foreign Keys
- Tenant-scoped parent tables declare `UNIQUE (organization_id, id)`.
- Child tables reference `(organization_id, parent_id)` via composite foreign keys (e.g., `FOREIGN KEY (organization_id, project_id) REFERENCES projects(organization_id, id)`). This makes cross-tenant foreign-key linking physically impossible in PostgreSQL.

### 4.4 Worker Tenant Isolation
- Because workers dequeue across all organizations, claiming uses a hardened `SECURITY DEFINER` function (`public.claim_next_scan`, owned by `NOLOGIN` role `securestack_queue_definer`, `SET search_path = pg_catalog, pg_temp`, `EXECUTE` granted solely to `securestack_worker`) that filters out soft-deleted organizations/projects (`deleted_at IS NULL`) and returns only `(scan_id, organization_id, project_id)` for the claimed job.
- Immediately after claiming, all project fetching, PAT decryption (bound to AAD `orgID + ":" + projectID`), scan updates, and finding persistence run inside `db.WithTenantTx(ctx, job.OrganizationID, ...)`, restoring full RLS enforcement.
- On the worker filesystem, each job uses an isolated `tmpfs` directory `/tmp/scans/<scan_id>` (`0700`) and never shares caches, `HOME`, Git config, or workspaces across scans or organizations.

---

## 5. Scanner Interfaces & Execution Boundaries

### 5.1 Core Go Interfaces (`internal/scanner` & `internal/storage`)

```go
package scanner

type FindingType string

const (
	FindingTypeDependency FindingType = "dependency"
	FindingTypeSecret     FindingType = "secret"
)

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// ScanTarget points exclusively to an already-fetched, sanitized local workspace.
type ScanTarget struct {
	OrganizationID          uuid.UUID
	ProjectID               uuid.UUID
	ScanID                  uuid.UUID
	RootDir                 string // Isolated 0700 tmpfs workspace directory (.git already removed)
	CommitSHA               string // Optional; populated for git_url scans
	AdvisoryDatasetVersion  int64  // Pinned OSV dataset_version captured at scan start
}

// RawFinding is emitted by a scanner. Secret values MUST already be redacted
// and fingerprinted before constructing RawFinding.
type RawFinding struct {
	Fingerprint string
	FindingType FindingType
	Severity    Severity
	RuleID      string
	Title       string
	Description string
	FilePath    string // Relative to RootDir, POSIX-normalized
	LineStart   *int
	LineEnd     *int
	Metadata    map[string]any // Ecosystem/package/version/CVE or redacted_preview/snippet
}

type Scanner interface {
	Name() string
	Scan(ctx context.Context, target ScanTarget) ([]RawFinding, error)
}
```

```go
package scan

// SourceFetcher retrieves untrusted code into a restricted local workspace.
type SourceFetcher interface {
	Fetch(ctx context.Context, job ClaimedScan, destDir string) (FetchMetadata, error)
}
```

```go
package storage

// BlobStore abstracts uploaded archive persistence between API and worker.
// MVP implementation: LocalBlobStore backed by a persistent local volume (SECURESTACK_BLOB_DIR).
type BlobStore interface {
	Put(ctx context.Context, orgID, scanID uuid.UUID, r io.Reader, maxBytes int64) (BlobObject, error)
	Open(ctx context.Context, key string, expectedSHA256 string) (io.ReadCloser, error)
	Delete(ctx context.Context, key string) error
	ListExpiredKeys(ctx context.Context, olderThan time.Duration) ([]string, error)
}
```
- **`LocalBlobStore` Guarantees:** Generates opaque server-controlled keys (`orgs/<org_id>/scans/<scan_id>/<uuid>.blob`), enforces canonical path containment inside `SECURESTACK_BLOB_DIR` (rejecting `..`, null bytes, and symlinks), enforces `0700`/`0600` permissions under UID `65532`, streams uploads through a `maxBytes + 1` cap and SHA-256 hasher to a temporary file followed by `fsync` + atomic `os.Rename`, and verifies `expectedSHA256` on `Open`.

### 5.2 Dependency Scanner (`internal/scanner/dependency`)
1. **File Discovery:** Walks `target.RootDir` (skipping `.git`, `node_modules`, `vendor`, `.venv`, symlinks) looking for supported manifests:
   - Go: `go.mod`, `go.sum`
   - npm: `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`
   - PyPI: `requirements.txt`, `poetry.lock`, `Pipfile.lock`
2. **Static Parsing:** Uses pure-Go parsers (`golang.org/x/mod/modfile`, JSON/YAML/TOML/line parsers). **Never executes package managers.**
3. **Version-Pinned Advisory Lookup:** Pins `target.AdvisoryDatasetVersion` from `advisory_dataset_state.active_version` at scan start (failing closed with `ADVISORY_DATASET_MISSING` if `active_version == 0`), batches parsed `(ecosystem, package_name)` pairs against `vulnerability_advisories WHERE dataset_version = $1`, evaluates affected version ranges per ecosystem semantics (SemVer for Go/npm, PEP 440 for PyPI), and maps CVSS v3.1 scores to canonical `Severity`.
4. **Fingerprinting:** `SHA-256("dep:" + ecosystem + ":" + package_name + ":" + file_path + ":" + advisory_id)`.

#### 5.2.1 OSV Vulnerability Intelligence (Online, Offline, Atomic Replacement & Freshness)
- **Dual Modes (`SECURESTACK_OSV_MODE`):**
  - `online`: Worker periodically syncs ecosystem bulk feeds (`Go`, `npm`, `PyPI`) over HTTPS using `netguard` (pinned-IP dialer, TLS verification, ETag/checksum tracking).
  - `offline`: `cmd/admin osv import --bundle <path>` (or worker startup/watch path `SECURESTACK_OSV_BUNDLE_PATH`) imports air-gapped OSV archives with mandatory SHA-256 manifest verification and **zero** outbound HTTP/DNS calls.
- **Atomic Generation-Keyed Replacement:** `securestack_advisory_sync` loads validated advisories into `dataset_version = active_version + 1`, runs non-zero per-ecosystem and regression-drop sanity gates (aborting and cleaning up staged rows on failure), and executes a single atomic `UPDATE advisory_dataset_state SET active_version = next_version, last_synced_at = NOW(), ... WHERE id = 1`. Active dependency scans finish against their pinned `dataset_version`; superseded rows are deleted only after a `15-minute` grace window (`3x` max scan deadline).
- **Freshness States:** Computed from `advisory_dataset_state`: `missing` (`active_version == 0`, fails `/api/v1/ready` with `503` and fails dependency scans closed), `fresh` (`NOW() - last_synced_at <= stale_after_hours`, default `48h`), or `stale` (warns in logs, `/api/v1/ready`, and dashboard `advisory_intelligence`).

### 5.3 Secrets Scanner (`internal/scanner/secrets`)
1. **File Filtering:** Walks `target.RootDir`, skipping `.git/`, binary files (null-byte sniff in first 8 KiB), files `> 1 MiB`, and non-secret lockfile noise rules.
2. **Detection Pipeline:**
   - **Rule Pass:** Compiles built-in rules once at startup using Go `regexp` (RE2 linear time, preventing ReDoS).
   - **Entropy & Context Pass:** For generic secret rules, checks Shannon entropy threshold (e.g., `>= 3.5` bits/char for base64/hex tokens) and nearby keyword context (`api_key`, `secret`, `token`, `password`, `bearer`) while filtering known placeholders (`example`, `changeme`, `dummy`, `xxxx`, lockfile integrity hashes, UUIDs, data URIs).
3. **In-Scanner Zero-Prefix Redaction & Fingerprinting:**
   - Computes `Fingerprint = HMAC-SHA256(pepper, orgID + ":" + projectID + ":" + ruleID + ":" + filePath + ":" + rawMatch)` inside a byte-slice helper and clears temporary secret slices (`defer clear(buf)`).
   - **Zero-Prefix `[REDACTED]` Rule:** Never preserves any prefix or suffix characters of a matched secret. `redacted_preview` is always `"[REDACTED]"`.
   - For `redacted_snippet`, extracts only the single matched line, merges overlapping spans from **all** secret rules on that line, replaces every match completely with `[REDACTED]`, and truncates to `200` characters **after** redaction (multi-line PEM blocks emit `"[REDACTED]"`).
   - `RawFinding` contains **only** `"[REDACTED]"` strings and the HMAC fingerprint.
4. **Go Memory-Zeroization Limitations:** Go `string` values are immutable and garbage-collected non-deterministically; stack growth, regex submatch slicing, and OS/stdlib buffers can leave transient copies in process RAM until overwritten. SecureStack documents this runtime boundary explicitly and mitigates residual exposure via `[]byte` + `clear()` where practical, volatile `tmpfs` scan storage, disabled swap, `ulimit -c 0` (no core dumps), `GOTRACEBACK=none`, `cap_drop: ALL`, and `no-new-privileges`.

### 5.4 Strict Execution Boundaries, SSRF & Git Isolation Controls

| Boundary | Control Enforced |
| :--- | :--- |
| **Worker Container Privileges** | Non-root UID/GID (`65532`), `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, `read_only: true` root filesystem, `ulimit -c 0`, `GOTRACEBACK=none`, bounded `tmpfs` `/tmp/scans` (`noexec,nosuid,nodev`). |
| **Phase Separation** | Phase 1 (**Fetch**) validates URL/archive and writes to `/tmp/scans/<scan_id>`, then deletes `.git/` after reading `HEAD` SHA. Phase 2 (**Scan**) reads only from `/tmp/scans/<scan_id>` and queries PostgreSQL (`vulnerability_advisories`); scanners make **zero** outbound HTTP/DNS calls. |
| **SSRF, DNS Rebinding & Redirect Guard** | `repository_url` requires `https://`, port `443` only, and non-IP-literal hostnames (blocking decimal/octal/hex IP forms and `user:pass@`). External `git` HTTPS traffic routes through an **in-process Go `CONNECT` proxy** (`127.0.0.1:<ephemeral>`) whose `DialContext` resolves DNS once, unmaps IPv4-mapped IPv6 (`netip.Addr.Unmap()`), blocks all private/loopback/link-local/CGNAT/NAT64/ULA/multicast/documentation CIDRs, and dials the **exact validated IP literal** (preventing DNS rebinding). Git redirects are disabled (`-c http.followRedirects=false`); Go HTTP clients (OSV sync) enforce `CheckRedirect` (`<= 3` hops, `https://`, allowlisted host, auth stripping, pinned-IP dialer per hop). |
| **Git Repo, Submodule & Config Isolation** | Clean allowlisted `cmd.Env` (no DB/JWT/PAT/pepper secrets); `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, empty `0700` `HOME`, `GIT_TERMINAL_PROMPT=0`, `GIT_ALLOW_PROTOCOL=https`; explicit `-c` flags (`protocol.allow=never`, `protocol.https.allow=always`, `protocol.file.allow=never`, `protocol.ext.allow=never`, `core.hooksPath=/dev/null`, `core.symlinks=false`, `core.fsmonitor=false`, `core.sshCommand=/bin/false`, `credential.helper=`, `filter.lfs.process=`, `filter.lfs.smudge=`, `filter.lfs.clean=`, `submodule.recurse=false`, `http.followRedirects=false`, `transfer.fsckObjects=true`, `fetch.fsckObjects=true`). Strict branch ref validation + `--` arg delimiter; process-group `Setpgid: true` `SIGKILL` on timeout/cancel; immediate `.git/` removal pre-scan. |
| **Credential Injection** | Decrypted PAT (AAD `orgID + ":" + projectID`) is passed via ephemeral `0700` `GIT_ASKPASS` inside `/tmp/scans/<scan_id>`, never embedded in remote URLs, CLI args, or error logs; stderr is scrubbed pre-persistence. |
| **Archive Extraction Guardrails** | Enforces max `50 MB` compressed size, `250 MB` total uncompressed size (streaming byte counter against zip bombs), max `10,000` entries, max directory depth `32`, canonical path check rejecting `..` (Zip-Slip), and hard rejection of symlinks, hardlinks, FIFOs, and device nodes. |
| **Timeouts & Concurrency** | Per-scan deadline `5 minutes`; per-scanner timeout `2 minutes`; bounded worker goroutine pool; max `3` concurrent active scans per organization. |
| **Cleanup Guarantee** | `defer os.RemoveAll(workspaceDir)` runs unconditionally on success, failure, panic recovery, or cancellation. Staged `BlobStore` archives are deleted immediately after successful extraction (or on terminal failure), with a `24h` orphan reaper fallback. |

---

## 6. Scan Lifecycle & Background Job Processing

### 6.1 Scan State Machine

```mermaid
stateDiagram-v2
    [*] --> queued : "POST scans or scans/upload"
    queued --> running : "Worker claims via FOR UPDATE SKIP LOCKED"
    queued --> canceled : "User requests cancel"
    running --> completed : "Scanners succeed and findings reconciled"
    running --> failed : "Terminal error or max_attempts reached"
    running --> queued : "Transient error or expired lease (attempts < 3)"
    running --> canceled : "Worker observes cancel_requested_at"
    completed --> [*]
    failed --> [*]
    canceled --> [*]
```

### 6.2 Job Queue Claiming & Concurrency Control
Workers poll PostgreSQL every `2 seconds` (with jitter) when idle, using hardened `SECURITY DEFINER` functions owned by `securestack_queue_definer` (`public.claim_next_scan` and `public.fail_exhausted_scans`):
1. `claim_next_scan` selects the oldest scan on an active (`deleted_at IS NULL`) organization and project where `status = 'queued' AND next_run_at <= NOW()` (or `status = 'running' AND lease_expires_at < NOW() AND attempt_count < max_attempts`), `cancel_requested_at IS NULL`, **AND** the organization currently has fewer than `3` scans in `status = 'running'`.
2. Uses `FOR UPDATE OF s SKIP LOCKED` so multiple worker instances never contend on or double-claim the same scan.
3. Updates `status = 'running'`, increments `attempt_count`, sets `worker_id`, `started_at = COALESCE(started_at, NOW())`, and `lease_expires_at = NOW() + INTERVAL '2 minutes'`.
4. `fail_exhausted_scans` periodically marks expired `running` scans with `attempt_count >= max_attempts` as `failed` (`WORKER_LEASE_EXHAUSTED`).

### 6.3 Heartbeats, Retries, & Cooperative Cancellation
- **Heartbeat:** While a scan is executing, a background goroutine renews `lease_expires_at = NOW() + INTERVAL '2 minutes'` every `30 seconds` and checks `cancel_requested_at`.
- **Cooperative Cancellation:** When `POST /scans/{scanId}/cancel` is called:
  - If `status = 'queued'`, the API transitions it directly to `canceled`.
  - If `status = 'running'`, the API sets `cancel_requested_at = NOW()`. Within 30 seconds (heartbeat interval), the worker cancels the scan's `context.Context` (sending `SIGKILL` to the isolated `git` process group via `-pgid`), cleans up `/tmp/scans/<scan_id>`, and marks the scan `canceled`.
- **Retries:** Transient failures (e.g., network timeout during Git clone, DB connection reset) reschedule the job to `queued` with exponential backoff (`30s`, `2m`) up to `max_attempts = 3`. Permanent validation/extraction errors (invalid archive, repo 404/401, SSRF rejection, zip bomb, `ADVISORY_DATASET_MISSING`) fail immediately without retry.

### 6.4 Finding Persistence & Reconcile Transaction
Upon scanner completion, the worker runs one `WithTenantTx(ctx, orgID)` transaction:
1. Upserts each emitted `RawFinding` into `findings` keyed by `(organization_id, project_id, fingerprint)`:
   - New -> `status = 'open'`, `scan_findings.disposition = 'new'`, `finding_events.event_type = 'created'`.
   - Existing `open` / `in_progress` / `false_positive` / `ignored` -> updates `last_seen_at` & `last_seen_scan_id`, `scan_findings.disposition = 'existing'`.
   - Existing `resolved` -> transitions to `open`, clears `resolved_at`, `scan_findings.disposition = 'reopened'`, `finding_events.event_type = 'reopened'`.
2. Finds all `findings` for `project_id` with `status IN ('open', 'in_progress')` whose IDs were not seen in this scan -> transitions to `resolved`, sets `resolved_at = NOW()`, inserts `finding_events.event_type = 'auto_resolved'`.
3. Updates `scans` summary counts (`findings_new_count`, `findings_total_count`, `findings_resolved_count`, `status = 'completed'`, `completed_at = NOW()`).

### 6.5 Background Maintenance & Retention Loops (`internal/retention`)
1. **Orphan Blob Reaper (hourly):** Deletes `BlobStore` objects older than `24 hours` whose `scan_id` is absent or in a terminal state.
2. **Soft-Delete Hard Purge (daily):** Hard-deletes `organizations` and `projects` where `deleted_at < NOW() - INTERVAL '30 days'`, cascading child rows while setting `audit_logs.organization_id = NULL`.
3. **Token & Scan Retention Cleanup (daily):** Prunes expired/revoked `refresh_tokens`, `organization_invitations`, and `password_reset_tokens` older than `30 days`; prunes terminal `scans` older than `180 days` (preserving open/triaged `findings` via column-specific `ON DELETE SET NULL`); prunes `audit_logs` older than `365 days`.
4. **OSV Advisory Sync & Generation GC:** Runs periodic online sync (when `SECURESTACK_OSV_MODE=online`) and cleans superseded `vulnerability_advisories` generations after the `15-minute` grace window and `advisory_sync_runs` older than `90 days`.

---

## 7. Frontend Architecture (React 18 + Vite)

- **Tech Stack:** React 18, TypeScript, Vite, React Router, minimal fetch-based API client (avoiding heavy state libraries; React Context + custom hooks or TanStack Query if needed).
- **Token Security:**
  - Access JWT is stored **exclusively in JavaScript memory** (React state/closure) — never in `localStorage` or `sessionStorage` to protect against XSS token exfiltration.
  - On initial page load or `401 TOKEN_EXPIRED`, the API client triggers a **single-flight mutex-guarded** `POST /api/v1/auth/refresh` (deduplicating concurrent in-flight 401 retries to a single refresh `Promise`) using the `HttpOnly` refresh cookie before retrying failed requests.
- **Route Structure:**
  - `/login`, `/register`, `/reset-password/:token`, `/invitations/:token`
  - `/orgs/:orgId/dashboard`
  - `/orgs/:orgId/projects`, `/orgs/:orgId/projects/:projectId`
  - `/orgs/:orgId/scans`, `/orgs/:orgId/scans/:scanId`
  - `/orgs/:orgId/findings`, `/orgs/:orgId/findings/:findingId`
  - `/orgs/:orgId/settings/members` (includes copying out-of-band invite URLs once on creation and listing/revoking active invitations)
- **Role-Aware UI:** Hides/disables mutation actions (e.g., project delete, member invite, triage controls for `viewer`) based on the active organization's role, while relying on the backend as the authoritative enforcement boundary.

---

## 8. Docker Deployment Topology

| Service | Image / Binary | Network Exposure | Key Volumes & Hardening |
| :--- | :--- | :--- | :--- |
| `web` | Nginx serving Vite `dist/` + reverse proxy `/api/v1` -> `api` | Public `80`/`443` | Read-only static bundle, security headers applied at edge. |
| `api` | `cmd/api` (distroless/alpine non-root) | Internal `8080` | Persistent `blob_data` volume (`/var/lib/securestack/blobs`, RW); `securestack_api` DB creds; `GOTRACEBACK=none`; env secrets for JWT keyring, PAT master key, HMAC pepper. |
| `worker` | `cmd/worker` (non-root `65532`, `git` + CA certs only) | Egress HTTPS `:443` (online OSV / Git via proxy) + internal DB | Persistent `blob_data` volume (RW); optional `osv_bundles` volume (RO); `tmpfs` `/tmp/scans` (`noexec,nosuid,nodev`); `cap_drop: ALL`; `read_only: true`; `ulimit -c 0`; `GOTRACEBACK=none`; `securestack_worker` + `securestack_advisory_sync` DB creds. |
| `postgres` | `postgres:16-alpine` | Internal `5432` | Persistent `pg_data` volume; split least-privilege DB roles (`NOSUPERUSER NOBYPASSRLS`). |

---

## 9. Testing Architecture

1. **Unit & False-Positive Corpus Tests (`go test`):**
   - Lockfile parsers (Go/npm/PyPI), SemVer/PEP 440 range evaluators (including patched-version boundary and Go pseudo-version FP checks), CVSS-to-severity mapping, RE2 secret rules, Shannon entropy filter, AES-256-GCM AAD helper, Argon2id & JWT utilities.
   - Curated benign secret corpus (`0` false positives on mandatory exclusions: placeholders, env lookups, UUIDs, SHA-256/git/SRI/`go.sum`/lockfile integrity hashes, data URIs; `< 2%` overall FP rate).
2. **Adversarial Secret-Detection & Zero-Leak Fixture Tests:**
   - Multi-secret same-line redaction, overlapping/adjacent rule spans, `200`-char truncation boundary, UTF-8/CRLF/JSON/URL edge cases, `1 MiB` single-line ReDoS latency/memory bounds, and global `>= 6`-char raw secret substring verification asserting zero leakage into DB tables, captured worker logs, or API responses.
3. **Hostile Input, SSRF & `BlobStore` Isolation Tests:**
   - Malicious archive fixtures (zip-slip `../`, symlink/hardlink escape, oversized uncompressed stream `> 250 MB`), `LocalBlobStore` path traversal/SHA-256 mismatch tests, SSRF/DNS-rebinding `CONNECT` proxy tests (`127.0.0.1`, `169.254.169.254`, IPv4-mapped IPv6, NAT64, redirect loops), and Git submodule/hook/config isolation tests.
4. **PostgreSQL Integration, RLS & `SECURITY DEFINER` Tests:**
   - Ephemeral PostgreSQL 16 test DB executing migrations, verifying RLS isolation under `securestack_api` and `securestack_worker`, `pgxpool` `MaxConns=1` sequential/concurrent `app.current_org_id` isolation, `claim_next_scan`/`fail_exhausted_scans` bounds/soft-delete exclusion/caller restrictions, atomic OSV generation swap (`online`/`offline`) + grace cleanup, and `180d` scan pruning preserving findings via `ON DELETE SET NULL (col)`.
5. **API, JWT Rotation & Concurrent Refresh Tests:**
   - End-to-end HTTP tests covering RBAC across all 4 roles, cross-tenant & soft-deleted `404` responses, `kid` keyring rotation lifecycle, `N = 10` concurrent refresh race (`<= 1` success, family revocation + `401` on replay), out-of-band invitation & password-reset flows, and triage validation.
6. **Frontend Tests:** Vitest + React Testing Library for single-flight auth refresh behavior, route guards, findings filter/triage forms, and dashboard + OSV freshness rendering.
