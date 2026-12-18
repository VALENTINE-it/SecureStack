# SecureStack — GitHub App Integration Implementation Plan

**Document Type:** Stage 1 Repository Inspection & Implementation Plan
**Status:** Proposed — Pending Review & Approval (No Source, Migration, Dependency, or Deployment Changes Applied)
**Baseline Inspected:** Go `1.25` modular monolith (`cmd/api`, `cmd/worker`, `cmd/admin`), React `18.3.1` + Vite `6` + TypeScript `5.6.3` SPA (`web/`), PostgreSQL `16` (`migrations/000001_init.up.sql` through `000003_phase0_security_hardening.up.sql`)

---

## 1. Executive Summary & Ground-Truth Classification

SecureStack currently scans remote Git repositories only through manually entered `https://` repository URLs and long-lived Personal Access Tokens (PATs) stored per project (`projects.encrypted_credential`). While this transport pipeline is already heavily hardened against SSRF, DNS rebinding, Git hook/symlink execution, and credential leakage, customer onboarding requires a first-class **GitHub App** integration so organizations can:

1. Connect a GitHub user or organization account through a least-privilege GitHub App installation flow.
2. Selectively install and grant access to repositories inside GitHub.
3. Discover and sync accessible repositories inside SecureStack.
4. Link a discovered GitHub repository to an existing SecureStack project (without breaking existing `git_url` PAT or `archive_upload` projects).
5. Trigger manual scans from the web UI or API against a branch or exact commit SHA.
6. Automatically enqueue scans on GitHub `push` webhook deliveries with raw-body HMAC-SHA256 verification and replay deduplication.
7. Clone repositories safely at an exact `HEAD` branch ref or exact 40-hex commit SHA using short-lived, unpersisted installation access tokens.
8. View scan progress, commit SHAs, failure messages, and findings inside the existing workspace UI.

Throughout this specification, statements are explicitly classified into three categories:

- **Verified Repository Fact:** Directly observed in source files, SQL migrations, tests, Dockerfiles, or configuration in this repository.
- **Assumption:** Environmental or external GitHub platform behavior assumed for design (e.g., GitHub.com REST API v3 & OAuth during installation availability).
- **Proposal:** New tables, Go packages, API endpoints, worker behaviors, or React components to be implemented in Stages A–F.

---

## 2. Existing Architecture Findings (Verified Repository Facts)

### 2.1 Go Module, Packages, and Dependencies (`go.mod`)

- Module path: `github.com/securestack/securestack`, `go 1.25` ([go.mod](file:///home/valentine/projects/SecureStack/go.mod#L1-L3)).
- Direct dependencies (5 only): `github.com/google/uuid v1.6.0`, `github.com/jackc/pgx/v5 v5.7.2`, `golang.org/x/crypto v0.31.0`, `golang.org/x/mod v0.22.0`, `gopkg.in/yaml.v3 v3.0.1` ([go.mod](file:///home/valentine/projects/SecureStack/go.mod#L5-L11)).
- Binaries: `cmd/api/main.go`, `cmd/worker/main.go`, `cmd/admin/main.go`.
- **Key Implication:** Go's standard library (`crypto/rsa`, `crypto/x509`, `encoding/pem`, `crypto`, `crypto/hmac`, `crypto/sha256`, `crypto/subtle`, `net/http`) provides everything required to mint RS256 GitHub App JWTs, verify `X-Hub-Signature-256` webhooks, and call GitHub REST APIs. **Zero new third-party Go dependencies are required.**

### 2.2 React 18 / Vite Frontend (`web/`)

- Dependencies (`web/package.json`): `react ^18.3.1`, `react-dom ^18.3.1`, `react-router-dom ^6.28.0`; Vite `^6.0.0`, TypeScript `^5.6.3`, Tailwind CSS `^4.0.0`, Vitest `^2.1.8` ([web/package.json](file:///home/valentine/projects/SecureStack/web/package.json)).
- Routing (`web/src/App.tsx`):
  - Public routes: `/`, `/login`, `/register`, `/reset-password/:token`, `/invitations/:token`.
  - Authenticated org-scoped routes under `/orgs/:orgId`: `dashboard` (`OverviewPage`), `projects` (`ProjectsPage`), `projects/:projectId` (`ProjectDetailPage`), `scans` (`ScansPage`), `scans/:scanId` (`ScanDetailPage`), `findings` (`FindingsPage`), `findings/:findingId` (`FindingDetailPage`), `settings/members` (`TeamSettingsPage`) ([App.tsx](file:///home/valentine/projects/SecureStack/web/src/App.tsx#L202-L225)).
- Auth & API client (`web/src/api/client.ts`, `web/src/auth/AuthContext.tsx`):
  - JWT access token stored strictly in JS memory (`inMemoryAccessToken`), refreshed via single-flight mutex (`refreshTokenSingleFlight`) against `POST /api/v1/auth/refresh` using `credentials: 'include'` ([client.ts](file:///home/valentine/projects/SecureStack/web/src/api/client.ts#L38-L92)).
  - RBAC helper `can(action, orgId)` maps `RbacAction` (`view`, `triage`, `comment`, `scan:trigger`, `project:manage`, `invite:manage`, `owner:assign`, `org:update`, `org:delete`) ([AuthContext.tsx](file:///home/valentine/projects/SecureStack/web/src/auth/AuthContext.tsx#L16-L37)).
- Relevant project & scan pages:
  - `ProjectsPage.tsx` creates `git_url` (with optional write-only PAT) or `archive_upload` projects.
  - `ProjectDetailPage.tsx` displays `source_type`, `repository_url`, `default_branch`, `has_repository_token` badge, `Run scan` button (`StartScanModal`), recent scans (`scans`), and findings. Note: it does not currently display `commit_sha`, `error_message`, or a last-scanned commit timestamp cleanly at the project header.
  - `StartScanModal.tsx` submits `api.triggerGitScan(orgId, projectId, branch)` for `git_url` or uploads `.zip`/`.tar.gz` for `archive_upload`.
  - `ScanDetailPage.tsx` loads scan once on mount (`api.getScan`), does **not** poll while `queued`/`running`, and does **not** render `scan.commit_sha` or `scan.error_code` / `scan.error_message` on failure ([ScanDetailPage.tsx](file:///home/valentine/projects/SecureStack/web/src/pages/ScanDetailPage.tsx#L24-L118)).

### 2.3 Authentication, Session Handling, and RBAC

- Backend access JWTs: 15-minute HS256 signed by `auth.Keyring` (`internal/auth/jwt.go`), validated on every protected request by `Server.requireAuth` ([middleware.go](file:///home/valentine/projects/SecureStack/internal/httpapi/middleware.go#L132-L161)).
- Refresh sessions: opaque `32`-byte tokens (`internal/auth/tokens.go`) stored hashed via SHA-256 in `refresh_tokens`, delivered as HttpOnly cookies (`ss_refresh_token`), protected by `requireCSRF` (Origin/Referer check against `frontendOrigin`) on `/auth/refresh` and `/auth/logout`.
- Organization RBAC (`internal/tenant/rbac.go`): 4 canonical roles (`owner`, `admin`, `member`, `viewer`).
- Tenant middleware (`Server.requireOrgRole` in `internal/httpapi/middleware.go`): parses `{orgId}` path parameter, calls `s.store.GetOrganizationForUser`, returns **`404 NOT_FOUND`** for both non-existent orgs and non-members (preventing org ID enumeration), and **`403 FORBIDDEN`** if the member's role is not allowed ([middleware.go](file:///home/valentine/projects/SecureStack/internal/httpapi/middleware.go#L163-L191)).

### 2.4 Credential Encryption (`internal/auth/credential.go`)

- `auth.CredentialCipher` (`internal/auth/credential.go`) uses AES-256-GCM with a 32-byte key (`SECURESTACK_CREDENTIAL_KEY`), random 12-byte nonces, key version tracking (`credential_key_version`), and authenticated additional data (`buildAAD(orgID, projectID)` = `orgID.String() + ":" + projectID.String()`).
- Used for `projects.encrypted_credential`, `credential_nonce`, `credential_key_version`. Plaintext buffers are cleared after encryption/decryption using Go's `clear()` builtin ([handlers_project.go](file:///home/valentine/projects/SecureStack/internal/httpapi/handlers_project.go#L66-L77), [worker.go](file:///home/valentine/projects/SecureStack/internal/worker/worker.go#L157-L171)).

### 2.5 Database Schema, Roles, and PostgreSQL Row-Level Security

Verified across `migrations/000001_init.up.sql`, `000002_rls_and_roles.up.sql`, and `000003_phase0_security_hardening.up.sql`:

- **15 core tables** exist in `000001`: `users`, `refresh_tokens`, `password_reset_tokens`, `organizations`, `organization_memberships`, `organization_invitations`, `advisory_dataset_state`, `advisory_sync_runs`, `vulnerability_advisories`, `projects`, `scans`, `findings`, `scan_findings`, `finding_events`, `audit_logs`.
- **`projects` table constraints (`000001` lines 175–203):**
  - Composite unique `(organization_id, id)` enables cross-table tenant-integrity FKs (`FOREIGN KEY (organization_id, project_id) REFERENCES projects(organization_id, id) ON DELETE CASCADE`).
  - `source_type IN ('git_url', 'archive_upload')`.
  - `chk_project_source_fields` requires `(source_type = 'git_url' AND repository_url IS NOT NULL) OR (source_type = 'archive_upload' AND repository_url IS NULL AND encrypted_credential IS NULL)`.
- **`scans` table constraints (`000001` lines 210–247):**
  - `trigger_type IN ('manual', 'archive_upload')`.
  - `status IN ('queued', 'running', 'completed', 'failed', 'canceled')`.
  - `commit_sha TEXT` already exists and is populated by `ReconcileScanResults` after clone (`scans.commit_sha = $4`)!
  - Partial indexes already exist for `idx_scans_queue`, `idx_scans_running_lease`, `idx_scans_org_active`.
- **PostgreSQL roles (`000002` + `000003`):**
  - `securestack_owner`: schema owner/migration runner (`superuser`/`createdb` in local dev, no runtime use by `api`/`worker`).
  - `securestack_api`: `NOBYPASSRLS`, used by `cmd/api`.
  - `securestack_worker`: `NOBYPASSRLS`, used by `cmd/worker`. Direct `DELETE` on tenant/auth tables was revoked in `000003`.
  - `securestack_advisory_sync`: strictly advisory tables (`vulnerability_advisories`, `advisory_dataset_state`, `advisory_sync_runs`).
  - `securestack_queue_definer` (`000002`): owns `SECURITY DEFINER` `claim_next_scan` and `fail_exhausted_scans`.
  - `securestack_retention_definer` (`000003`): owns `SECURITY DEFINER` `purge_retention_data`.
- **Row-Level Security (`FORCE ROW LEVEL SECURITY`):**
  - Enforced on `projects`, `scans`, `findings`, `scan_findings`, `finding_events`, `audit_logs` (`000002`), plus `organization_memberships` and `organization_invitations` (`000003`).
  - Session GUCs: `app.current_org_id`, `app.current_user_id`, `app.current_invite_token_hash`, applied transaction-locally via `db.WithTenantTx` and `db.WithUserTx` (`internal/db/db.go`).
  - `audit_logs` is protected by `BEFORE UPDATE OR DELETE` trigger `trg_audit_logs_immutable` (`000003`) making audit rows append-only outside the retention window.

### 2.6 Existing Git Repository Acquisition (`internal/scanner/gitfetch.go`, `internal/netguard/netguard.go`)

- `scanner.CloneGitRepository(ctx, repoURL, branch, token, destDir)` (`internal/scanner/gitfetch.go`):
  1. Validates URL via `netguard.ValidateRepositoryURL` (HTTPS-only, port 443, no `userinfo`, rejects IP literals/decimal/hex/octal IPs, `.local`, `.internal`, `localhost`) and branch via `netguard.ValidateBranchRef` (rejects leading `-`, `/`, trailing `/`, `..`, `@{`, non-`[a-zA-Z0-9._/-]{1,255}`).
  2. Starts an in-process loopback `ConnectProxy` (`internal/netguard/netguard.go`) backed by `PinnedDialer` (single DNS resolution, CIDR/IPv6 SSRF deny-list check including unmapped IPv4-in-IPv6, direct dial to validated IP on port 443 only), random 24-byte hex `Proxy-Authorization`, and `MaxGitPackBytes` (`100 MiB`) cap on upstream bytes.
  3. Creates isolated `0700` `auxDir` and `homeDir` outside `destDir`; runs `git` with sanitized `env` (`PATH=/usr/bin:/bin`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_TERMINAL_PROMPT=0`, `GIT_ALLOW_PROTOCOL=https`).
  4. When `token` is provided, writes `0600` `cred.cfg` (`GIT_CONFIG_GLOBAL`) containing `[http "<origin>"] extraHeader = Authorization: Basic <base64("x-access-token:" + token)>` so **no token appears in CLI arguments or process environment**. Uses `wipeAndRemoveFile` (zero-overwrite then `os.Remove`) immediately after clone.
  5. Hardens `git` flags: `protocol.allow=never`, `protocol.https.allow=always`, `core.hooksPath=/dev/null`, `core.symlinks=false`, `core.fsmonitor=false`, `core.sshCommand=/bin/false`, `credential.helper=`, empty `filter.lfs.*`, `submodule.recurse=false`, `http.followRedirects=false`, `transfer.fsckObjects=true`, `fetch.fsckObjects=true`, `--depth=1 --single-branch --no-tags`.
  6. Uses `Setpgid: true` and `syscall.Kill(-pid, SIGKILL)` on context cancellation; scrubs raw token, base64 variants, URL-escaped variants, `proxyAuthToken`, and `proxyURL` from stderr via `scrubSecretFromBytes`.
  7. Extracts `HEAD` SHA (`git rev-parse HEAD`), deletes `destDir/.git`, and walks `destDir` rejecting symlinks and enforcing `MaxArchiveEntries` and `MaxArchiveUncompressedBytes`.

### 2.7 Worker Process, Queue, and Scan Lifecycle (`cmd/worker/main.go`, `internal/worker/worker.go`)

- `worker.Runner` polls every `2s` via `store.ClaimNextScan` (`claim_next_scan`, max per-org concurrent running scans = `3`, 2-minute lease).
- Per scan (`processScan`):
  - Enforces `ScanDeadline = 5m`, `PerScannerTimeout = 2m`, and `HeartbeatInterval = 30s` (`RenewScanLease` checking `cancel_requested_at`).
  - Creates `0700` temp workspace `ss-scan-<scanID>-*` under `$TMPDIR` (`/tmp/scans` in Docker).
  - Phase 1: clones Git repo or extracts uploaded archive, yielding `commitSHA` and sanitized tree.
  - Phase 2: executes offline scanners (`dependency.Scanner`, `secrets.Scanner`). **Zero network egress during Phase 2.**
  - Phase 3: `ReconcileScanResults` updates `scans.commit_sha`, `scans.status = 'completed'`, reconciles finding lifecycle (`new`, `existing`, `reopened`, `auto_resolved`), and records `finding_events`.
- Failures call `MarkScanFailed` with sanitized messages (`sanitizeCloneError` / `sanitizeArchiveError`) so raw proxy URLs, credentials, or internal errors never reach the DB/API response.

### 2.8 API Conventions, Docker, and Existing Security Tests

- API conventions (`internal/httpapi/server.go`):
  - `decodeJSON` uses `http.MaxBytesReader(nil, r.Body, 1<<20)` (1 MiB) and `dec.DisallowUnknownFields()`.
  - Standard error envelope `{ "error": { "code", "message", "request_id", "details"? } }`.
  - Per-bucket rate limiter (`s.limit(...)`) emits `X-RateLimit-*` and `Retry-After` headers.
- Docker (`docker-compose.yml`, `docker/api.Dockerfile`, `docker/worker.Dockerfile`, `docker/nginx.conf`):
  - Multi-stage Alpine builds (`golang:1.25-alpine` -> `alpine:3.20`, UID `65532:65532`), `read_only: true`, `cap_drop: ["ALL"]`, `no-new-privileges:true`, `GOTRACEBACK: none`.
  - `worker.Dockerfile` installs `ca-certificates` and `git`; `worker` container runs on `internal` network (`internal: false`, so outbound HTTPS to `github.com` / `api.github.com` is permitted).
  - `nginx.conf` proxies `/api/v1/` to `http://api:8080`, and sets CSP including `form-action 'self'` and `connect-src 'self'` (important: browser redirect to `https://github.com/apps/...` via `window.location.assign()` from an API-returned URL avoids CSP `form-action` blocking).
- Existing security tests (`37`+ Go tests across `internal/` and `cmd/api` + `6` Vitest suites in `web/src/__tests__/`): verify SSRF/DNS rebinding, ConnectProxy auth/byte cap, adversarial PAT shell/INI injection & scrubbing, ZipSlip/symlink archive defenses, linear-time secret redaction, OSV multi-interval/PEP 440 parsing, YAML bomb bounds, live PG 16 RLS isolation, concurrent `CreateScan` advisory locking, and immutable `audit_logs`.

---

## 3. Reusable Functionality vs. Missing Functionality

| Area | Reusable As-Is (Verified) | Needs Targeted Extension | Missing (To Be Built) |
| :--- | :--- | :--- | :--- |
| **Auth & Tenant Isolation** | `requireAuth`, `requireOrgRole`, 4-role RBAC, `db.WithTenantTx`, `PGStore` pattern, `404` non-member masking | Add `role: 'github:manage'` / reuse `owner,admin` RBAC in `AuthContext.tsx` & `server.go` | GitHub install `state` nonce table & callback CSRF binding |
| **Crypto & Secrets** | `auth.CredentialCipher`, `auth.GenerateOpaqueToken`, `auth.HashToken`, `clear()`, Go stdlib `crypto/rsa` + `crypto/hmac` | Load/validate GitHub App RS256 private key & webhook secret(s) in `internal/config` | `internal/githubapp` RS256 JWT minter & HMAC-SHA256 raw-body verifier |
| **HTTP / SSRF Protection** | `netguard.SafeHTTPClient` (hop-0 & redirect allowlists + `PinnedDialer`), `netguard.ValidateBranchRef`, `ConnectProxy` | Add `netguard.ValidateCommitSHA` (strict 40-hex lowercase); extend `Config` with test base URL override gate | Allowlisted `api.github.com` / `github.com` client wrapper for app JWT, OAuth, and installation tokens |
| **Git Acquisition** | `scanner.CloneGitRepository`, `writeBasicAuthGitConfig` (`x-access-token:<tok>`), `wipeAndRemoveFile`, `scrubSecretFromBytes`, `Setpgid`, `.git/` strip | Add exact commit-SHA fetch mode (`git init` + `fetch --depth=1 origin <sha>` + `checkout --detach FETCH_HEAD` + `rev-parse` verify) | Worker resolver to mint short-lived installation token JIT right before clone (and `clear()` immediately after) |
| **Database & Store** | `projects`, `scans` (`commit_sha`), `findings`, `scan_findings`, `audit_logs`, `claim_next_scan`, `purge_retention_data` | `scans.trigger_type` + `'github_push'`, optional `target_commit_sha`, `github_connection_id`, `webhook_delivery_id`; `scans` query/projection helpers; `PurgeRetention` webhook cleanup | `github_installations`, `github_install_states`, `github_repositories`, `project_repository_connections`, `webhook_deliveries` + RLS policies |
| **API & Webhooks** | `Server.Handler()`, `handleCreateGitScan`, `handleGetScan`, `mapStoreError`, `limit()` | Allow `handleCreateGitScan` to accept optional `commit_sha` & handle GitHub-linked projects | GitHub install/callback/sync/repo/connect endpoints + `POST /api/v1/webhooks/github` |
| **Frontend UI** | `AppShell`, `ProjectsPage`, `ProjectDetailPage`, `StartScanModal`, `ScansPage`, `ScanDetailPage`, `TeamSettingsPage` | `ProjectDetailPage` (link/unlink repo, last scanned commit/time, push trigger indicator); `ScanDetailPage` (polling, `commit_sha`, `error_message`); `AppShell` nav item | `GitHubIntegrationsPage` (`/settings/integrations`) & `/integrations/github/callback` route |

---

## 4. Proposed Architecture & GitHub App Lifecycle

### 4.1 New `internal/githubapp` Package

Create a focused package `internal/githubapp` with zero external dependencies (Go stdlib only):

- **RS256 App JWT Signer (`jwt.go`)**: Parses PKCS#1 or PKCS#8 PEM private key at startup (`x509.ParsePKCS1PrivateKey` / `x509.ParsePKCS8PrivateKey`), caches `*rsa.PrivateKey`, and mints short-lived JWTs (`iat = now - 60s`, `exp = now + 9m`, `iss = appID`) signed with `crypto.SHA256` (`rsa.SignPKCS1v15`). Never logs private key bytes or minted JWTs.
- **GitHub API Client (`client.go`)**: Wraps `netguard.SafeHTTPClient(nil, []string{"api.github.com"})` (and `[]string{"github.com"}` for OAuth code exchange; test-only override permitted strictly when `allowDevDefaults` or mock transport injection is configured in unit tests).
  - Enforces bounded response reading (`io.LimitReader`, e.g., 10 MiB max JSON response).
  - Sets `Accept: application/vnd.github+json`, `X-GitHub-Api-Version: 2022-11-28`, and `User-Agent: SecureStack-GitHubApp/1.1`.
  - Methods:
    - `ExchangeOAuthCode(ctx, code)` (`POST https://github.com/login/oauth/access_token`) -> temporary GitHub user OAuth token (held in memory only during callback, never stored).
    - `ListUserInstallations(ctx, userAccessToken)` (`GET /user/installations`) -> verifies the installing GitHub user actually owns/administers `installation_id`.
    - `GetInstallation(ctx, installationID)` (`GET /app/installations/{installation_id}`) -> fetches `account.login`, `account.type`, `account.id`, `repository_selection`, `permissions`, `suspended_at`.
    - `ListInstallationRepositories(ctx, installationToken)` (`GET /installation/repositories` paginated, hard safety cap e.g. 2,000 repos/sync).
    - `CreateInstallationToken(ctx, installationID, repoID int64)` (`POST /app/installations/{installation_id}/access_tokens`) with body `{"repository_ids": [repoID], "permissions": {"contents": "read", "metadata": "read"}}` -> returns ephemeral 1-hour token scoped to a **single repository** with **read-only** contents/metadata!
- **Webhook Verifier & Parser (`webhook.go`)**:
  - Reads bounded raw body, verifies `X-Hub-Signature-256` (`sha256=<64-hex>`) using `hmac.Equal` against `SECURESTACK_GITHUB_WEBHOOK_SECRET` (and optional `SECURESTACK_GITHUB_WEBHOOK_SECRET_PREVIOUS` for zero-downtime secret rotation).
  - Parses `push`, `installation`, `installation_repositories`, and `repository` payloads into typed structs while discarding unneeded fields.

### 4.2 End-to-End Lifecycle Flows

#### Flow A: Installation Initiation & Callback (Anti-Hijacking Protected)

1. An `owner` or `admin` opens **Settings -> Integrations** (or clicks "Connect GitHub") and triggers `POST /api/v1/orgs/{orgId}/integrations/github/installations/start`.
2. Backend validates org membership (`requireOrgRole(RoleOwner, RoleAdmin)`), generates a 32-byte CSPRNG `state` via `auth.GenerateOpaqueToken("ss_ghs_")`, stores its SHA-256 hash in `github_install_states (organization_id, user_id, expires_at = NOW() + 10m)`, records audit event `github.installation_started`, and returns:
   `https://github.com/apps/<SECURESTACK_GITHUB_APP_SLUG>/installations/new?state=<raw_state>`.
3. Frontend redirects the top-level window via `window.location.assign(authorize_url)`.
4. **Assumption (GitHub platform setting):** "Request user authorization (OAuth) during installation" is enabled on the GitHub App so GitHub redirects back to `<FRONTEND_ORIGIN>/integrations/github/callback?installation_id=...&setup_action=...&code=...&state=...`.
5. Frontend callback page checks user authentication (with single-flight refresh if needed) and calls `POST /api/v1/orgs/{orgId}/integrations/github/callback` passing `{ state, installation_id, code, setup_action }`.
   *(Fallback note: If a user starts installation directly from GitHub Marketplace/UI without `code` or `state`, `setup_action=request` enters a pending/unsupported notice or requires re-initiating from SecureStack so tenant binding cannot be forged.)*
6. Backend atomically consumes `github_install_states` matching `hash(state)` + `organization_id` + `user_id == caller` + `expires_at > NOW()` + `consumed_at IS NULL` (`DELETE ... RETURNING` or `UPDATE SET consumed_at = NOW()`). Replayed/mismatched/expired states fail with `403 FORBIDDEN`.
7. Backend calls `ExchangeOAuthCode(code)` -> `ListUserInstallations(userToken)` -> verifies `installation_id` appears in the caller's authorized installations (`403 FORBIDDEN` if not — preventing **Installation ID Guessing / Hijacking**). Plaintext `userToken` is immediately `clear()`ed in memory.
8. Backend calls `GetInstallation(installationID)` as the GitHub App to confirm verified `account_id`, `account_login`, `account_type`, `permissions`, and `suspended_at == nil`.
9. Backend checks whether `installation_id` is already bound to *another* active SecureStack organization: if so, rejects with `409 CONFLICT` (one GitHub App installation maps to at most one active SecureStack organization).
10. Backend inserts/updates `github_installations`, performs initial repository discovery (`ListInstallationRepositories`) into `github_repositories`, records `github.installation_connected`, and returns the installation + synced repository count.

#### Flow B: Repository Discovery & Project Linking

- **Discovery sync:** `POST /api/v1/orgs/{orgId}/integrations/github/installations/{installationId}/sync` (or automatic webhook updates on `installation_repositories` / `repository`) reconciles `github_repositories` for the org using upsert + mark-inaccessible (`removed_at = NOW()` / delete non-linked stale rows) so revoked repos cannot be newly scanned.
- **Linking to existing project:** An `owner` or `admin` links a discovered repository in `github_repositories` to an existing SecureStack `Project` via `PUT /api/v1/orgs/{orgId}/projects/{projectId}/github-connection`.
  - If the project was `archive_upload` or `git_url`: `project_repository_connections` records the binding (`organization_id`, `project_id`, `github_repository_id`, branch/auto-scan settings).
  - For `projects` compatibility (`chk_project_source_fields` in `000001`): when linking a GitHub repository to a project, the backend either:
    - Keeps `projects.source_type = 'git_url'`, updates `projects.repository_url` to canonical `https://github.com/<full_name>.git` and `default_branch` to the selected branch, and clears any legacy encrypted PAT (`clearToken = true`) so credentials never mix silently; OR
    - Supports `archive_upload` projects switching cleanly to `git_url` + clearing archive artifacts. Requiring or transitioning the project to `source_type = 'git_url'` with `repository_url = https://github.com/<full_name>.git` preserves `chk_project_source_fields` and 100% of existing project/scan queries!

#### Flow C: Installation Token Minting (Zero Persistence Policy)

- **Installation access tokens are NEVER stored in PostgreSQL, Redis, cookies, or disk blobs.**
- When `worker.Runner.processScan` claims a scan whose project has an active row in `project_repository_connections`:
  1. Worker resolves the active `github_installation_id` and `github_repository_id` (checking `suspended_at IS NULL`, `uninstalled_at IS NULL`, and repo `accessible = true`).
  2. Worker mints an RS256 App JWT in memory -> calls `CreateInstallationToken(installationID, repo.GitHubRepoID)` scoped strictly to that single `repository_id` and `contents:read, metadata:read`.
  3. Token bytes (`[]byte`) remain in worker RAM only for the `CloneGitRepository` call (~seconds), are passed exclusively via `0600` ephemeral `cred.cfg`, wiped via `wipeAndRemoveFile`, and `clear(token)`ed immediately after `CloneGitRepository` returns.

#### Flow D: Installation Removal & Access Revocation

- **GitHub -> SecureStack webhooks:**
  - `installation` (`action: deleted`): marks `github_installations.uninstalled_at = NOW()`, marks child `github_repositories.accessible = false`, deactivates `project_repository_connections` (`is_active = false`), and audits `github.installation_uninstalled`. Queued/future scans on disconnected repos fail fast with `GITHUB_ACCESS_REVOKED`.
  - `installation` (`action: suspend` / `unsuspend`): sets/clears `suspended_at`, blocks scans while suspended.
  - `installation_repositories` (`action: added` / `removed`): upserts added repos and sets `accessible = false` (plus deactivates or blocks connection scans) on removed repos.
  - `repository` (`action: deleted`, `archived`, `renamed`, `transferred`): updates `full_name`, `default_branch`, `archived`, or `accessible = false` and updates canonical `repository_url` for active connections.
- **SecureStack-initiated disconnect:** `DELETE /api/v1/orgs/{orgId}/integrations/github/installations/{installationId}` calls GitHub `DELETE /app/installations/{installation_id}` (best-effort if already deleted on GitHub; ignores 404) and marks the SecureStack installation deleted/uninstalled + deactivates linked connections inside `WithTenantTx`.

#### Flow E: Push Webhook Processing

1. GitHub sends `POST /api/v1/webhooks/github` with `X-GitHub-Event`, `X-GitHub-Delivery`, and `X-Hub-Signature-256`.
2. Handler reads raw body (capped at `5 MiB`), validates `X-Hub-Signature-256` against active/previous webhook secret in constant time **before** parsing JSON. Invalid signatures return `401 UNAUTHORIZED` without revealing tenant state.
3. Handler checks required headers (`X-GitHub-Delivery` as valid UUID/string, `X-GitHub-Event`).
4. Handler deduplicates via `INSERT INTO webhook_deliveries (delivery_id, event_type, ... ) ON CONFLICT (delivery_id) DO NOTHING`: duplicate deliveries immediately return `200 OK` (`{"status":"duplicate_ignored"}`).
5. For `push`:
   - Ignores tag pushes (`!strings.HasPrefix(ref, "refs/heads/")`) and branch deletions (`deleted == true` or `after == "0000000000000000000000000000000000000000"`).
   - Validates `branch = strings.TrimPrefix(ref, "refs/heads/")` via `netguard.ValidateBranchRef(branch)` and `after` via `netguard.ValidateCommitSHA(after)`.
   - Verifies `repository.id` and `installation.id` belong to an active, non-deleted, non-suspended installation in a non-deleted organization where at least one `project_repository_connections` row is active with `auto_scan_on_push = true` and matching watched branch policy.
   - Enqueues `store.Scan` (`trigger_type = 'github_push'`, `branch = &branch`, `target_commit_sha = &after`, `webhook_delivery_id = &deliveryUUID`) respecting `maxOrgActive` advisory lock (`CreateScan`). If org queue limit is hit, records delivery status `rate_limited` / returns `202` or logs clearly rather than bypassing org quota.

---

## 5. Secure Repository Acquisition (Extending `internal/scanner/gitfetch.go`)

### 5.1 Why Existing `gitfetch.go` Should Be Extended Instead of Replaced

`internal/scanner/gitfetch.go` already implements defense-in-depth protections verified by tests (`gitfetch_test.go`, `netguard_test.go`):
- In-process `ConnectProxy` with per-scan auth token, `PinnedDialer` SSRF/DNS-rebinding mitigation, and `100 MiB` pack cap.
- `git` option hardening (`protocol.allow=never`, `core.hooksPath=/dev/null`, `core.symlinks=false`, `http.followRedirects=false`, `filter.lfs.*=`, `submodule.recurse=false`, `transfer.fsckObjects=true`, `fetch.fsckObjects=true`).
- Origin-scoped `0600` `cred.cfg` (`x-access-token:<token>`) with zero shell invocation and `wipeAndRemoveFile` zeroization.
- Process-group kill (`Setpgid: true`) + multi-encoding `scrubSecretFromBytes` + immediate `.git/` deletion + post-checkout symlink/entry/size audit walk.

Introducing a second clone library (such as `go-git`) would re-implement or bypass `PinnedDialer`, HTTP `ConnectProxy` pack caps, `fsckObjects`, and OS-level subprocess memory isolation. **Therefore, extending `internal/scanner/gitfetch.go` is strictly superior.**

### 5.2 Extending `gitfetch.go` for Exact Commit SHA Checkout

Current `CloneGitRepository(ctx, repoURL, branch, token, destDir)` runs `git clone --depth=1 --single-branch --branch <branch>`. For GitHub push events (and commit-pinned manual scans), `HEAD` of the branch may have moved since the webhook arrived, or a branch may have been force-pushed; scanning the exact pushed `after` commit SHA is required.

**Proposed Extension (`CloneOptions` / `FetchGitRepository`):**

1. Validate `commitSHA` (when non-empty) with new `netguard.ValidateCommitSHA(sha)` enforcing strictly 40 lowercase hex chars (`^[0-9a-f]{40}$`, rejecting `-`, non-hex, all-zero SHA).
2. Always construct `repoURL` server-side from verified DB metadata: `fmt.Sprintf("https://github.com/%s.git", repo.FullName)` (where `FullName` matches `^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`), never accepting arbitrary webhook URLs (`repository.clone_url` in webhook payload is cross-checked or ignored in favor of canonical URL + `netguard.ValidateRepositoryURL`).
3. If `commitSHA == ""` (branch scan): retain current single `git clone --depth=1 --single-branch --no-tags --branch <branch> -- <repoURL> <destDir>`.
4. If `commitSHA != ""` (exact commit SHA checkout):
   - Initialize clean repo directory outside `auxDir`: `git -c init.defaultBranch=main init <destDir>` (env has `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_NOSYSTEM=1`).
   - Run `git -C <destDir> <hardened -c flags including http.proxy & GIT_CONFIG_GLOBAL=cred.cfg> fetch --depth=1 --no-tags -- <repoURL> <commitSHA>`
     - **Important Assumption to Test:** GitHub.com supports fetching reachable commit SHAs by full 40-hex OID over smart HTTPS when `uploadpack.allowReachableSHA1InWant` / protocol v2 is enabled (GitHub enables fetching commits by SHA on repos where the App has read permission). Fallback if an older test git server rejects SHA-want: `fetch --depth=1 --no-tags -- <repoURL> refs/heads/<branch>` followed by checking out `<commitSHA>` if it matches `FETCH_HEAD` (only when `shallow` depth hits exact commit; do not `--unshallow`).
   - Immediately `wipeAndRemoveFile(credCfgPath)` as soon as `fetch` exits.
   - Checkout offline (`GIT_CONFIG_GLOBAL=/dev/null`, `protocol.allow=never`, `core.symlinks=false`, `core.hooksPath=/dev/null`, `filter.lfs.*=`):
     `git -C <destDir> -c core.hooksPath=/dev/null -c core.symlinks=false checkout --detach --force FETCH_HEAD`.
   - Verify checked-out `HEAD` via `git -C <destDir> rev-parse HEAD` **strictly equals** requested `commitSHA`; fail scan (`GIT_COMMIT_MISMATCH`) if not equal!
   - Delete `filepath.Join(destDir, ".git")` before Phase 2 scanners run.
   - Run the existing `filepath.WalkDir` symlink, `MaxArchiveEntries`, and `MaxArchiveUncompressedBytes` verification.

### 5.3 Evaluation of Repository Acquisition Security Controls

| Control | Mechanism | Verification / Notes |
| :--- | :--- | :--- |
| **Private & Public Repos** | App installation token (`x-access-token:<inst_tok>`) sent via `0600` `cred.cfg` `extraHeader` | Works uniformly for both private and public repos accessible to the installation; never falls back to unauthenticated clone if token minting fails. |
| **Redirect Handling** | Existing `http.followRedirects=false` in `gitfetch.go` + `PinnedDialer` + `SafeHTTPClient` allowlist | Prevents open-redirect SSRF or cross-host Authorization header leakage if a GitHub repository was renamed/moved. On 301/302 redirect, fail cleanly and trigger/suggest metadata sync rather than following `Location` with Basic auth! |
| **Credential Exposure** | No token in `cmd.Args`, `cmd.Env`, DB, or logs; `wipeAndRemoveFile`; `scrubSecretFromBytes`; `sanitizeCloneError` | Exact reuse of `Phase 0` scrubbing (`token`, base64, query/path-escaped, `proxyAuthToken`, `proxyURL`). |
| **Clone Timeouts & Resource Limits** | `ScanDeadline = 5m`, `MaxGitPackBytes = 100 MiB`, `MaxArchiveEntries`, `MaxArchiveUncompressedBytes`, `Setpgid` `SIGKILL` | Enforced in `worker.Runner`, `ConnectProxy`, and `gitfetch.go`. |
| **SSRF & Network Restrictions** | `ValidateRepositoryURL` (HTTPS/443), `PinnedDialer` (SSRF CIDR blocklist + DNS rebinding prevention), optional GitHub-only host restriction for App clones (`github.com`) | Additional check: for `github_connection` scans, assert resolved host is `github.com`. |
| **Worker Isolation** | Dedicated `securestack_worker` DB role (`NOBYPASSRLS`), `0700` per-scan `workDir` and `auxDir` under `$TMPDIR` (`noexec,nosuid,nodev` tmpfs in Docker), immediate `.git` + `workDir` cleanup | Preserves read-only rootfs and `cap_drop: ALL` worker model. |

---

## 6. Database Design (Minimum Schema Changes — Proposal Only)

> **Constraint:** No migrations are created during Stage 1. Below is the proposed migration (`000004_github_app_integration.up.sql`) reusing `projects`, `scans`, `findings`, `scan_findings`, `finding_events`, and `audit_logs`.

### 6.1 Proposed New Tables & Extensions

#### Table 1: `github_installations`
Stores active/suspended/uninstalled GitHub App installations bound to at most one active SecureStack organization.

- **Columns:**
  - `id UUID PRIMARY KEY DEFAULT gen_random_uuid()`
  - `organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE`
  - `github_installation_id BIGINT NOT NULL`
  - `account_id BIGINT NOT NULL`
  - `account_login TEXT NOT NULL`
  - `account_type TEXT NOT NULL CHECK (account_type IN ('User', 'Organization'))`
  - `repository_selection TEXT NOT NULL CHECK (repository_selection IN ('all', 'selected'))`
  - `permissions_json JSONB NOT NULL DEFAULT '{}'::jsonb`
  - `connected_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL`
  - `last_synced_at TIMESTAMPTZ`
  - `suspended_at TIMESTAMPTZ`
  - `uninstalled_at TIMESTAMPTZ`
  - `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
  - `updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- **Composite Unique & Constraints:**
  - `UNIQUE (organization_id, id)` (for composite tenant FKs)
  - `UNIQUE (organization_id, github_installation_id)` (or partial unique index below for active binding)
  - `CREATE UNIQUE INDEX uq_github_installations_active_ext_id ON github_installations (github_installation_id) WHERE uninstalled_at IS NULL;` — guarantees one live GitHub installation cannot simultaneously belong to two SecureStack organizations!
- **Indexes:** `idx_github_installations_org (organization_id, created_at DESC) WHERE uninstalled_at IS NULL`.
- **Deletion Behavior:** Cascade on organization purge; soft/revocation state via `uninstalled_at` (preserves project/scan history and audit context until retention purge or org delete).
- **RLS Policies (`ENABLE` + `FORCE`):**
  - `tenant_isolation_github_installations`: `FOR ALL TO securestack_api, securestack_worker USING (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid) WITH CHECK (...)`.
  - Retention policy for `securestack_retention_definer`: delete rows where `uninstalled_at IS NOT NULL` during purge.
- **Audit Events:** `github.installation_connected`, `github.installation_suspended`, `github.installation_unsuspended`, `github.installation_uninstalled`, `github.installation_synced`.

#### Table 2: `github_install_states` (Single-Use Anti-CSRF Install State)
Tracks short-lived `state` tokens binding initiation user + organization to callback completion.

- **Columns:**
  - `id UUID PRIMARY KEY DEFAULT gen_random_uuid()`
  - `organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE`
  - `user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE`
  - `state_hash BYTEA NOT NULL UNIQUE` (SHA-256 of opaque `ss_ghs_...` token)
  - `expires_at TIMESTAMPTZ NOT NULL`
  - `consumed_at TIMESTAMPTZ`
  - `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
  - `CONSTRAINT chk_gh_install_state_window CHECK (expires_at > created_at)`
- **Indexes:** `idx_github_install_states_expires ON github_install_states (expires_at) WHERE consumed_at IS NULL`.
- **Deletion Behavior:** Cascade on org/user delete; expired/consumed states pruned by `purge_retention_data` alongside expired tokens.
- **RLS Policies (`ENABLE` + `FORCE`):** `tenant_isolation_github_install_states FOR ALL TO securestack_api` scoped by `app.current_org_id`, plus `retention_github_install_states_delete` for `securestack_retention_definer`.

#### Table 3: `github_repositories`
Caches accessible repositories discovered for an installation so users can browse/filter and link without hammering GitHub API rate limits.

- **Columns:**
  - `id UUID PRIMARY KEY DEFAULT gen_random_uuid()`
  - `organization_id UUID NOT NULL`
  - `installation_id UUID NOT NULL`
  - `github_repo_id BIGINT NOT NULL`
  - `node_id TEXT NOT NULL DEFAULT ''`
  - `owner_login TEXT NOT NULL`
  - `name TEXT NOT NULL`
  - `full_name TEXT NOT NULL` (verified `owner/name`)
  - `private BOOLEAN NOT NULL`
  - `default_branch TEXT NOT NULL DEFAULT 'main'`
  - `html_url TEXT NOT NULL`
  - `archived BOOLEAN NOT NULL DEFAULT FALSE`
  - `disabled BOOLEAN NOT NULL DEFAULT FALSE`
  - `accessible BOOLEAN NOT NULL DEFAULT TRUE`
  - `removed_at TIMESTAMPTZ`
  - `last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
  - `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
  - `updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- **Composite Unique & Foreign Keys:**
  - `UNIQUE (organization_id, id)`
  - `UNIQUE (organization_id, github_repo_id)`
  - `FOREIGN KEY (organization_id, installation_id) REFERENCES github_installations(organization_id, id) ON DELETE CASCADE`
- **Indexes:**
  - `idx_github_repositories_org_inst ON github_repositories (organization_id, installation_id, full_name) WHERE accessible = TRUE`
  - `idx_github_repositories_org_search ON github_repositories (organization_id, LOWER(full_name))`
- **Deletion Behavior:** Cascades when parent `github_installations` row is deleted; when access is removed on GitHub, sets `accessible = FALSE, removed_at = NOW()`.
- **RLS Policies (`ENABLE` + `FORCE`):**
  - `tenant_isolation_github_repositories` `FOR ALL TO securestack_api, securestack_worker` using `app.current_org_id`.

#### Table 4: `project_repository_connections`
Associates an existing SecureStack `Project` with a discovered `github_repositories` record (1 active GitHub connection per project; enforces tenant consistency via composite FKs).

- **Columns:**
  - `id UUID PRIMARY KEY DEFAULT gen_random_uuid()`
  - `organization_id UUID NOT NULL`
  - `project_id UUID NOT NULL`
  - `installation_id UUID NOT NULL`
  - `github_repository_id UUID NOT NULL`
  - `tracked_branch TEXT NOT NULL` (defaults to repo `default_branch`)
  - `auto_scan_on_push BOOLEAN NOT NULL DEFAULT TRUE`
  - `scan_non_default_branches BOOLEAN NOT NULL DEFAULT FALSE`
  - `is_active BOOLEAN NOT NULL DEFAULT TRUE`
  - `connected_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL`
  - `disconnected_at TIMESTAMPTZ`
  - `last_webhook_scan_at TIMESTAMPTZ`
  - `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
  - `updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- **Unique Constraints & Foreign Keys:**
  - `UNIQUE (organization_id, id)`
  - `FOREIGN KEY (organization_id, project_id) REFERENCES projects(organization_id, id) ON DELETE CASCADE`
  - `FOREIGN KEY (organization_id, installation_id) REFERENCES github_installations(organization_id, id) ON DELETE CASCADE`
  - `FOREIGN KEY (organization_id, github_repository_id) REFERENCES github_repositories(organization_id, id) ON DELETE CASCADE`
  - `CREATE UNIQUE INDEX uq_project_repo_conn_active_project ON project_repository_connections (organization_id, project_id) WHERE is_active = TRUE;`
  - (Optional non-unique index on `(organization_id, github_repository_id) WHERE is_active = TRUE` — allows multiple projects in the *same* org to intentionally track different branches/paths, OR enforce unique `(organization_id, github_repository_id)` if 1:1 is preferred; see Section 12 Outstanding Decisions).
- **Deletion Behavior:** Cascade on `projects`, `github_installations`, or `github_repositories` hard purge; soft disconnect sets `is_active = FALSE, disconnected_at = NOW()`.
- **RLS Policies (`ENABLE` + `FORCE`):**
  - `tenant_isolation_project_repo_connections` `FOR ALL TO securestack_api, securestack_worker` using `app.current_org_id`.
- **Audit Events:** `project.github_connected`, `project.github_connection_updated`, `project.github_disconnected`, `project.github_access_revoked`.

#### Table 5: `webhook_deliveries`
Records verified GitHub webhook delivery IDs for idempotency, replay protection, and operational observability.

- **Columns:**
  - `id UUID PRIMARY KEY DEFAULT gen_random_uuid()`
  - `delivery_id TEXT NOT NULL UNIQUE` (`X-GitHub-Delivery` UUID)
  - `event_type TEXT NOT NULL` (`push`, `installation`, `installation_repositories`, `repository`, etc.)
  - `action TEXT` (e.g. `deleted`, `created`, `added`, `removed`, `suspend`)
  - `github_installation_id BIGINT`
  - `github_repo_id BIGINT`
  - `organization_id UUID REFERENCES organizations(id) ON DELETE SET NULL` (nullable for ignored/unmatched events or after org deletion)
  - `payload_sha256 BYTEA NOT NULL`
  - `processing_status TEXT NOT NULL CHECK (processing_status IN ('accepted', 'processed', 'ignored', 'rate_limited', 'failed'))`
  - `error_code TEXT`
  - `received_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`
  - `processed_at TIMESTAMPTZ`
- **Indexes:**
  - `idx_webhook_deliveries_received_at ON webhook_deliveries (received_at)` (for retention pruning)
  - `idx_webhook_deliveries_org ON webhook_deliveries (organization_id, received_at DESC) WHERE organization_id IS NOT NULL`
- **RLS & Security Design:**
  - Webhook ingress arrives **without** a user JWT or tenant path param (`POST /api/v1/webhooks/github`), so `securestack_api` needs a clean way to resolve `(github_installation_id) -> organization_id` *without* relaxing `FORCE RLS` across tenant tables!
  - **Recommended Pattern (Matches existing `000002` `claim_next_scan` pattern):**
    - Create a dedicated least-privilege definer role `securestack_webhook_definer` (`NOLOGIN NOBYPASSRLS`) owning a tightly scoped `SECURITY DEFINER` function `resolve_github_installation_org(p_github_installation_id BIGINT)` returning `organization_id` (checking `organizations.deleted_at IS NULL AND github_installations.uninstalled_at IS NULL`), and `record_webhook_delivery(...)`.
    - Once `organization_id` is resolved, all subsequent mutations (`github_installations`, `github_repositories`, `project_repository_connections`, `scans`, `audit_logs`) run inside `db.WithTenantTx(ctx, s.pool, orgID, ...)` under full `FORCE RLS`!
  - On `webhook_deliveries` itself: `ENABLE` + `FORCE` RLS allowing `securestack_api` to `SELECT` only when `organization_id = app.current_org_id`, while `webhook_deliveries` inserts/updates execute through `securestack_webhook_definer` (or org-scoped after resolution). Retention definer prunes rows older than 30 days.

#### Minimal Changes to Existing `scans` Table (Preserving Full Backward Compatibility)

Alter `scans` (`000004`):
- Relax and extend `trigger_type` CHECK constraint: `CHECK (trigger_type IN ('manual', 'archive_upload', 'github_push'))`.
- Add nullable columns:
  - `target_commit_sha TEXT` (40-hex target SHA pinned at enqueue time for `github_push` or commit-pinned manual scan; `NULL` means scan resolves branch HEAD at clone time and stores resolved `commit_sha` as today).
  - `github_connection_id UUID` (optional FK `(organization_id, github_connection_id) REFERENCES project_repository_connections(organization_id, id) ON DELETE SET NULL (github_connection_id)`).
  - `webhook_delivery_id UUID REFERENCES webhook_deliveries(id) ON DELETE SET NULL`.
- All existing rows and queries continue working identically. `findings`, `scan_findings`, `finding_events`, and `audit_logs` require **zero schema modifications**.

---

## 7. API Contracts (`/api/v1`)

All authenticated org endpoints obey existing conventions: `requireAuth` -> `requireOrgRole(...)` -> `404 NOT_FOUND` on non-members/soft-deleted orgs, `403 FORBIDDEN` on insufficient role, `writeError` envelope with `request_id`, `writePaginated` for collections, `limit()` rate limits, and `decodeJSON` (`1 MiB` limit, `DisallowUnknownFields`).

| Method & Path | Auth & RBAC | Purpose & Validation | Success / Error Codes |
| :--- | :--- | :--- | :--- |
| `POST /api/v1/orgs/{orgId}/integrations/github/installations/start` | `owner`, `admin`; rate limit `10/min` | Issues single-use state nonce (`10m` TTL) & returns `install_url` (`https://github.com/apps/<slug>/installations/new?state=...`). Checks `github_app_enabled`. | `200 OK`, `403`, `404`, `429`, `503` (disabled) |
| `POST /api/v1/orgs/{orgId}/integrations/github/callback` | `owner`, `admin`; rate limit `10/min` | Body `{ state, installation_id, code?, setup_action }`. Verifies state nonce, exchanges OAuth `code` -> verifies user owns `installation_id`, fetches installation from GitHub App API, persists `github_installations`, syncs repos. | `200 OK`, `400`, `403` (invalid state / user doesn't control installation), `404`, `409` (already connected to another org), `422`, `502` |
| `GET /api/v1/orgs/{orgId}/integrations/github/installations` | `owner`, `admin`, `member`, `viewer` | Lists org's active GitHub App installations (`id`, `github_installation_id`, `account_login`, `account_type`, `repository_selection`, `suspended_at`, `last_synced_at`, `repository_count`). Never returns secrets/tokens. | `200 OK` (paginated), `404` |
| `POST /api/v1/orgs/{orgId}/integrations/github/installations/{installationId}/sync` | `owner`, `admin`; rate limit `10/min` | Re-queries GitHub App installation metadata & `GET /installation/repositories`; updates `github_repositories` & marks removed repos `accessible=false`. | `200 OK`, `403`, `404`, `429`, `502` |
| `DELETE /api/v1/orgs/{orgId}/integrations/github/installations/{installationId}` | `owner`, `admin` | Uninstalls/disconnects installation on GitHub (best-effort API `DELETE`) and marks `uninstalled_at = NOW()`, deactivates linked project connections, emits audit event. | `204 No Content`, `403`, `404` |
| `GET /api/v1/orgs/{orgId}/integrations/github/repositories` | `owner`, `admin`, `member`, `viewer` | Lists accessible synced repos for org (`search`, `installation_id`, `accessible_only=true`, paginated). | `200 OK` (paginated), `404` |
| `PUT /api/v1/orgs/{orgId}/projects/{projectId}/github-connection` | `owner`, `admin` | Body `{ github_repository_id, tracked_branch?, auto_scan_on_push?, scan_non_default_branches? }`. Validates repo belongs to org & is `accessible=true`, validates branch via `ValidateBranchRef`. Updates `projects.source_type='git_url'`, `repository_url`, `default_branch`, clears legacy PAT. | `200 OK`, `400`, `403`, `404`, `422` |
| `DELETE /api/v1/orgs/{orgId}/projects/{projectId}/github-connection` | `owner`, `admin` | Deactivates `project_repository_connections` (`is_active=false`) while preserving historical scans and findings; audits `project.github_disconnected`. | `204 No Content`, `403`, `404` |
| `POST /api/v1/orgs/{orgId}/projects/{projectId}/scans` *(existing)* | `owner`, `admin`, `member`; rate limit `20/min` | Body `{ branch?, commit_sha? }`. Existing manual scan endpoint extended: validates `branch` (`ValidateBranchRef`) and optional `commit_sha` (`ValidateCommitSHA`). Rejects if GitHub connection is revoked/suspended (`422` / `409`). Queues `trigger_type='manual'`. | `202 Accepted` (`Scan`), `403`, `404`, `409`, `422`, `429` |
| `GET /api/v1/orgs/{orgId}/scans/{scanId}` *(existing)* | `owner`, `admin`, `member`, `viewer` | Returns `Scan` including `trigger_type`, `status`, `branch`, `commit_sha`, `target_commit_sha` (or populated `commit_sha`), `error_code`, `error_message`, `started_at`, `completed_at`. | `200 OK`, `404` |
| `POST /api/v1/webhooks/github` *(new public webhook)* | **No JWT**; `X-Hub-Signature-256` HMAC-SHA256 over raw bytes; rate limit `120/min` per IP; `5 MiB` body cap | Handles `ping`, `push`, `installation`, `installation_repositories`, `repository`. Deduplicates `X-GitHub-Delivery`. Enqueues `github_push` scans for matching active auto-scan connections. | `200 OK` / `202 Accepted`, `400`, `401` (bad sig), `413`, `429` |

### Selected Request / Response Shapes

- **`POST .../installations/start` -> `200 OK`:**
  `{ "install_url": "https://github.com/apps/<slug>/installations/new?state=ss_ghs_...", "expires_at": "..." }`
- **`PUT .../projects/{projectId}/github-connection` -> `200 OK`:**
  Returns `{ "id", "project_id", "installation_id", "github_repository_id", "repository_full_name", "tracked_branch", "auto_scan_on_push", "scan_non_default_branches", "is_active", "access_status": "active" | "suspended" | "revoked", "created_at", "updated_at" }` plus `GET /projects/{projectId}` can expose an optional `github_connection` summary field (`has_repository_token` stays accurate for PATs).

---

## 8. Frontend Integration Plan (Minimal Additions)

Preserve the existing React 18 / Tailwind / theme design tokens, sidebar structure, and component patterns — **no dashboard redesign**:

1. **Navigation & RBAC (`web/src/components/AppShell.tsx`, `web/src/auth/AuthContext.tsx`):**
   - Add `'integration:manage': ['owner', 'admin']` to `ROLE_ALLOW` in `AuthContext.tsx`.
   - Add one sidebar link `"Integrations"` (icon `git` or `plug`) -> `/orgs/${orgId}/settings/integrations` right beside `Team` under Workspace.
2. **Routes (`web/src/App.tsx`):**
   - Add authenticated non-org callback route `<Route path="/integrations/github/callback" element={<RequireAuth><GitHubCallbackPage /></RequireAuth>} />` (uses `activeOrg` stored in `AuthContext` or org returned/selected to call `POST /api/v1/orgs/${activeOrg.id}/integrations/github/callback`, then navigates to `/orgs/${activeOrg.id}/settings/integrations`).
   - Add `<Route path="settings/integrations" element={<GitHubIntegrationsPage />} />` inside `/orgs/:orgId`.
3. **New `GitHubIntegrationsPage.tsx` (Reusing `TeamSettingsPage.tsx` card layout):**
   - Displays **"Connect GitHub"** primary button (`owner`/`admin` only) -> calls `api.startGitHubInstall(orgId)` and redirects browser via `window.location.assign(install_url)`.
   - Lists connected GitHub installations (`account_login`, status pill `Active` / `Suspended`, `repository_selection`, `last_synced_at`, **Sync repositories** and **Disconnect** actions).
   - Displays searchable table of discovered accessible repositories (`full_name`, visibility `Private`/`Public`, `default_branch`, and whether linked to a project).
4. **Project Connection UI (`web/src/pages/ProjectDetailPage.tsx` & optional selector in `ProjectsPage.tsx`):**
   - Inside `ProjectDetailPage.tsx` header card, add a compact **Repository Source / GitHub Connection** panel:
     - Shows connection status (`Connected via GitHub App: owner/repo`, installation status, or `Not linked to GitHub App`).
     - For `owner`/`admin`: "Link GitHub Repository" selector (populated from `listGitHubRepositories`, tracked branch input, `Auto-scan on push` checkbox) + "Disconnect" button.
     - Displays **Last scanned commit** (`scans[0]?.commit_sha?.slice(0, 7)`) and timestamp (`formatRelativeTime(scans[0]?.completed_at ?? scans[0]?.created_at)`).
     - Keeps existing **Run scan** button (`owner`/`admin`/`member`), opening `StartScanModal` (extended with optional commit SHA field when project has a GitHub connection or manual `git_url`).
5. **Scan Progress & Failure Visibility (`web/src/pages/ScanDetailPage.tsx` & `ScansPage.tsx`):**
   - Add `trigger_type: 'manual' | 'archive_upload' | 'github_push'` to `web/src/types/api.ts`.
   - In `ScanDetailPage.tsx`:
     - Poll `api.getScan(orgId, scanId)` every `3s` only while `scan.status === 'queued' || scan.status === 'running'` (stop immediately on terminal state or unmount).
     - Render `scan.commit_sha` (`@ <7-char sha>` or full monospace tooltip) in the metadata line.
     - Render a clear error alert banner showing `scan.error_code` and `scan.error_message` when `scan.status === 'failed'`.

---

## 9. GitHub App Permissions & Runtime Configuration

### 9.1 Least-Privilege GitHub App Manifest

| GitHub Permission / Setting | Level / Value | Justification |
| :--- | :--- | :--- |
| **Repository -> Contents** | `Read-only` | Required strictly to fetch shallow source tree / archive over HTTPS for SAST/SCA/secret scanning. |
| **Repository -> Metadata** | `Read-only` | Required by GitHub Apps to list installation repositories and verify repository metadata/default branch. |
| **All other Repository perms** (Actions, Administration, Secrets, Pull Requests, Issues, Checks, Commit Statuses, Security Events, Webhooks) | **No access** (`none`) | Prevents lateral movement, workflow tampering, secret exfiltration, or repo modification even if the worker host were compromised. |
| **Organization / Account perms** | **No access** (`none`) | User email/org membership are managed internally by SecureStack; App only reads user installations during OAuth callback (`GET /user/installations`). |
| **Webhook Events Subscribed** | `push`, `installation`, `installation_repositories`, `repository` | Minimum event set required for automatic push scans and access revocation sync. |
| **User Auth (OAuth) During Install** | Enabled | Supplies short-lived `code` in callback so SecureStack verifies the caller actually controls the `installation_id`. |

### 9.2 Proposed Environment Variables (`internal/config/config.go`)

- `SECURESTACK_GITHUB_APP_ENABLED` (`bool`, default `false` so deployments without GitHub App credentials stay unaffected and fail closed if endpoints are called).
- `SECURESTACK_GITHUB_APP_ID` (`int64`, required when enabled).
- `SECURESTACK_GITHUB_APP_SLUG` (`string`, URL-safe slug matching `^[a-z0-9-]+$`, required when enabled).
- `SECURESTACK_GITHUB_APP_CLIENT_ID` (`string`, required for OAuth verification during callback).
- `SECURESTACK_GITHUB_APP_CLIENT_SECRET` (`string`, validated by `isInsecureSecret` in non-dev mode).
- `SECURESTACK_GITHUB_APP_PRIVATE_KEY_PEM` or `SECURESTACK_GITHUB_APP_PRIVATE_KEY_FILE` (`RS256` PEM; supports `base64:` prefix matching existing `decodeSecret` convention; must parse cleanly as RSA private key >= 2048 bits at boot).
- `SECURESTACK_GITHUB_WEBHOOK_SECRET` (required >= 32 bytes when enabled; rejected if `isInsecureSecret`).
- `SECURESTACK_GITHUB_WEBHOOK_SECRET_PREVIOUS` (optional, enables zero-downtime secret rotation).
- `SECURESTACK_GITHUB_API_BASE_URL` (optional; non-production / test override only — strictly locked to `https://api.github.com` in non-dev mode).

---

## 10. Security Threat Analysis (13 Required Controls)

1. **GitHub App Private Key Storage:** Stored strictly in runtime secret env/mounted read-only secret file (KMS/Vault/Docker secrets in production), never in PostgreSQL, frontend bundles, Git, or logs. Parsed into memory at process boot; worker & API verify >= 2048-bit RSA.
2. **Short-Lived Installation Token Handling:** Minted just-in-time on the worker scoped to a **single `repository_id`** and **`contents:read` + `metadata:read`**, never written to DB or `blobs`, written solely to `0600` `auxDir/cred.cfg`, zero-wiped immediately on `cmd.Run()` exit, and `clear(token)`ed in memory.
3. **Webhook HMAC Verification Using Raw Request Body:** Middleware/handler reads raw bytes up to `5 MiB` via `http.MaxBytesReader`, computes HMAC-SHA256 over the exact unparsed byte slice (`sha256=<hex>`), compares via `hmac.Equal` before any JSON decoding, supports primary + previous rotation secret, and returns generic `401` on failure.
4. **Webhook Replay & Duplicate Delivery Protection:** `X-GitHub-Delivery` UUID is inserted into `webhook_deliveries` (`UNIQUE (delivery_id)`) inside the transaction before triggering side effects; duplicate deliveries return `200` no-op. Note: GitHub push payloads do not include a per-request timestamp header in the signature header itself, so `webhook_deliveries` uniqueness + retention (`>= 30 days`) is the authoritative replay defense.
5. **Cross-Tenant Installation Isolation & Hijacking:**
   - Installation state nonce binds `organization_id` + `user_id` + `10m` expiry + single use.
   - OAuth callback confirms caller's GitHub account owns/manages the `installation_id` (`GET /user/installations`), stopping attacker-supplied `?installation_id=VICTIM_ID` hijacking.
   - Partial unique index `uq_github_installations_active_ext_id` stops a second org from binding an already-connected installation.
   - Composite FKs + PostgreSQL `FORCE RLS` isolate all installation/repo/connection tables by `app.current_org_id`.
6. **Repository Access Revocation:** Handled synchronously on `DELETE .../installations/{id}`, synchronously via `installation` / `installation_repositories` / `repository` webhooks, and proactively on worker clone errors (403/404 from token minting marks repo/installation state and surfaces `GITHUB_ACCESS_REVOKED`).
7. **Git Credential Leakage:** Tokens never passed on CLI (`--password`, URL `userinfo`) or env (`GIT_ASKPASS` not holding raw secrets in env). `scrubSecretFromBytes` scrubs raw, base64, Basic-combined base64, and URL-encoded forms from `git` stderr; `sanitizeCloneError` prevents raw stderr from reaching DB/UI.
8. **Malicious Repository Contents:** Existing `gitfetch.go` safeguards (`core.hooksPath=/dev/null`, `core.symlinks=false`, `core.fsmonitor=false`, `core.sshCommand=/bin/false`, `filter.lfs.*=`, `submodule.recurse=false`, `transfer.fsckObjects=true`, immediate `.git/` removal, post-checkout symlink/count/size walk) plus Phase 0 scanner bounds (YAML bomb protection, 10 MiB manifest cap, O(n) secret regex) remain intact.
9. **Git Clone Resource Exhaustion:** `--depth=1 --single-branch --no-tags`, `MaxGitPackBytes = 100 MiB` enforced inside `ConnectProxy`, `ScanDeadline = 5m`, `Setpgid` `SIGKILL` cleanup, `MaxArchiveUncompressedBytes` & `MaxArchiveEntries` walk, and `$TMPDIR` tmpfs size limit.
10. **SSRF & DNS Rebinding:** GitHub API calls use `netguard.SafeHTTPClient` pinning DNS lookups through `PinnedDialer` and strictly allowlisting `api.github.com` / `github.com` on hop 0 and redirects (`CheckRedirect`). Git clones force `http.followRedirects=false`, validate `https://` port 443, build canonical `https://github.com/<full_name>.git` URLs from stored `owner/name` rather than raw webhook `clone_url` strings, and route `git` through `ConnectProxy` -> `PinnedDialer`.
11. **Branch & Commit SHA Validation:** Branch names validated by `netguard.ValidateBranchRef` (option-injection safe, no `..` or `@{`). Commit SHAs validated by `netguard.ValidateCommitSHA` (strict 40 lowercase hex chars, rejects null-byte/all-zero OIDs). Post-checkout `git rev-parse HEAD` asserts exact equality with requested `target_commit_sha`.
12. **Unauthorized Scan Initiation:** Manual trigger requires org membership + `owner|admin|member` (`requireOrgRole`). Webhook triggers run strictly for active `project_repository_connections` where `auto_scan_on_push = true` and branch policy matches, after valid HMAC-SHA256 verification and `resolve_github_installation_org` verification, and enforce the org concurrency cap (`maxOrgActive=3`) inside `CreateScan`.
13. **Audit Trail Completeness:** Append-only `audit_logs` records `github.installation_started`, `github.installation_connected`, `github.installation_synced`, `github.installation_suspended`, `github.installation_uninstalled`, `project.github_connected`, `project.github_connection_updated`, `project.github_disconnected`, and `scan.github_push_triggered`.

---

## 11. Phased Implementation Plan (Stages A–F)

### Stage A — GitHub App Configuration, Crypto & Installation Lifecycle
- **Packages & Files:** `internal/config/config.go` (`config_test.go`), new `internal/githubapp/{jwt.go,client.go,webhook.go,githubapp_test.go}`, `migrations/000004_github_app_integration.up.sql`, `internal/store/{store.go,types.go,pgstore.go,memstore.go}`, `internal/httpapi/{server.go,handlers_github.go}`.
- **Changes:** Add GitHub App config loading & fail-closed checks; RS256 App JWT signer & `SafeHTTPClient`-backed GitHub client; `github_installations` & `github_install_states` tables + RLS; `/installations/start`, `/callback`, `/installations`, `DELETE /installations/{id}`.
- **Security Risks:** Installation ID hijacking if OAuth user-installation check is skipped; state token replay.
- **Tests:** JWT signing vector tests, PEM key validation, state single-use & TTL tests, OAuth cross-user hijack rejection test (`httptest` mock GitHub), PG 16 RLS tests.
- **Acceptance Criteria:** Org `owner`/`admin` can initiate & complete installation against mock GitHub API; `member`/`viewer` receives 403; cross-org binding returns 409; private key never logged.

### Stage B — Repository Discovery & Organization/Project Association
- **Packages & Files:** `internal/githubapp/client.go`, `internal/store/{pgstore.go,memstore.go,pg_github_integration_test.go}`, `internal/httpapi/handlers_github.go`.
- **Changes:** Paginated repo sync into `github_repositories`; `POST .../sync`, `GET .../repositories`, `PUT/DELETE .../projects/{projectId}/github-connection`; canonical URL (`https://github.com/<full_name>.git`) & legacy PAT clearing on connect.
- **Security Risks:** Tenant mismatch linking org A's repo to org B's project; stale access allowing scans of removed repos.
- **Tests:** Composite FK + RLS cross-tenant link rejection test, pagination sync tests marking removed repos `accessible=false`, `MemStore` + `PGStore` parity tests.
- **Acceptance Criteria:** Synced repos appear per org; `owner`/`admin` can link/unlink existing project cleanly without losing past scans/findings; PAT cleared atomically on link.

### Stage C — Secure Repository Acquisition Using Existing Git Infrastructure
- **Packages & Files:** `internal/netguard/{netguard.go,netguard_test.go}`, `internal/scanner/{gitfetch.go,gitfetch_test.go}`, `internal/worker/{worker.go,worker_pat_test.go}`.
- **Changes:** Add `netguard.ValidateCommitSHA`; extend `gitfetch.go` with `CloneGitRepositoryAtRef` (or options struct) supporting exact 40-hex commit SHA shallow fetch & detached `HEAD` verification; update `worker.Runner.processScan` to mint short-lived repository-scoped installation token JIT when project has active `github_connection`, falling back to existing encrypted PAT flow otherwise.
- **Security Risks:** Token leakage in stderr/logs/`cred.cfg`; commit mismatch or shallow ref spoofing; redirect following leaking token.
- **Tests:** Local temporary Git server / file-bundle integration test (with explicit `allowUnsafeTestTransport` in unit test only) verifying exact commit SHA checkout when branch moved ahead, commit mismatch rejection, zero raw installation token in `git` stderr/`Scan.ErrorMessage`, `cred.cfg` wiped on error/cancel.
- **Acceptance Criteria:** Worker scans both private mock/test repos and public repos by branch or pinned 40-hex commit SHA via `ConnectProxy` with zero persisted GitHub credentials.

### Stage D — Manual Scan Initiation & Status Reporting
- **Packages & Files:** `internal/httpapi/{handlers_scan.go,server_test.go}`, `internal/store/{pgstore.go,memstore.go}`.
- **Changes:** Extend `handleCreateGitScan` (`POST .../scans`) to accept optional `commit_sha`, enforce active connection checks (`suspended_at == nil`, `accessible == true`), propagate `target_commit_sha` to `scans`, and expose `target_commit_sha` / `error_code` / `error_message` cleanly in `Scan` JSON.
- **Security Risks:** Scanning a revoked/suspended repo before next webhook sync; member bypassing repo branch rules if restricted.
- **Tests:** HTTP API tests for valid/invalid `commit_sha`, revoked connection `422`/`409`, viewer `403`, member `202`.
- **Acceptance Criteria:** Members+ can manually scan connected repos with branch or commit SHA; failed/revoked scans surface sanitized status and error messages.

### Stage E — Webhook Processing & Automatic Push-Triggered Scans
- **Packages & Files:** `internal/githubapp/webhook.go`, `migrations/000004_github_app_integration.up.sql` (`securestack_webhook_definer`, `resolve_github_installation_org`), `internal/store/{pgstore.go,memstore.go}`, `internal/httpapi/{server.go,handlers_github_webhook.go}`, `internal/retention/retention.go`.
- **Changes:** `POST /api/v1/webhooks/github` with `5 MiB` cap, raw-body HMAC-SHA256 verification (active + previous secret), `webhook_deliveries` deduplication, `installation` / `installation_repositories` / `repository` state updates, `push` branch/commit filtering & rate-limited `github_push` scan enqueueing, plus 30-day `webhook_deliveries` retention cleanup.
- **Security Risks:** Unauthenticated spoofing if signature verified on parsed/re-serialized JSON; replay storms exhausting scan queue; DoS via large webhook payloads.
- **Tests:** Tampered signature (`401`), rotated previous secret (`200`), duplicate `X-GitHub-Delivery` no-op, branch deletion/tag push ignored, `push` enqueues scan pinned to `after` SHA, `installation.deleted` revokes access immediately, PG RLS webhook resolver test.
- **Acceptance Criteria:** Verified push webhooks automatically enqueue a single commit-pinned scan per matching connection; uninstall/removal webhooks immediately revoke access.

### Stage F — Frontend Integration & End-to-End Verification
- **Packages & Files:** `web/src/types/api.ts`, `web/src/api/client.ts`, `web/src/auth/AuthContext.tsx`, `web/src/App.tsx`, `web/src/components/{AppShell.tsx,StartScanModal.tsx}`, `web/src/pages/{GitHubIntegrationsPage.tsx,GitHubCallbackPage.tsx,ProjectDetailPage.tsx,ScanDetailPage.tsx,ScansPage.tsx}`, `web/src/__tests__/githubIntegration.test.tsx`.
- **Changes:** Add API client methods/types, Integrations page & callback handler, ProjectDetail connection panel + last scanned commit display, ScanDetail live polling + `commit_sha` + failure banner.
- **Security Risks:** Open redirect on callback return path; XSS via attacker-controlled repository names/commit messages (React auto-escaping preserved; validate redirect URL origin).
- **Tests:** Vitest component/integration tests (Connect button RBAC, repo link modal/form, polling lifecycle on `ScanDetailPage`, failure error display), `npm run build`, full `go test -race ./...` + live PG 16 test suite.
- **Acceptance Criteria:** All Go, PostgreSQL 16 RLS, and Vitest suites pass with `tsc -b && vite build` clean.

---

## 12. Testing Strategy, Acceptance Criteria & Outstanding Decisions

### 12.1 Test Matrix Summary

- **Go Unit Tests (`MemStore` + Mock GitHub `httptest.Server`):** JWT signing, webhook HMAC active/previous/bad/oversized, `ValidateCommitSHA`, `gitfetch` SHA checkout & token scrubbing, `ConnectProxy` SSRF/redirect blocking, RBAC enforcement across all endpoints.
- **PostgreSQL 16 Integration Tests:** Live RLS isolation verification on `github_installations`, `github_install_states`, `github_repositories`, `project_repository_connections`, `webhook_deliveries`; uniqueness of `uq_github_installations_active_ext_id`; `securestack_webhook_definer` org resolution without weakening `FORCE RLS`; `CreateScan` advisory lock behavior under webhook bursts; `purge_retention_data` cleanup of old `webhook_deliveries` and expired `github_install_states`.
- **Frontend Vitest + Production Build:** RBAC gating (`viewer`/`member` vs `owner`/`admin`), callback flow error handling, `ProjectDetailPage` connect/disconnect & manual scan, `ScanDetailPage` polling/SHA/error states.

### 12.2 Outstanding Decisions Requiring Review Before Stage A

1. **OAuth Verification During Install (Recommended: Required):** Should callbacks lacking a valid GitHub OAuth `code` (e.g., installs started outside SecureStack) be rejected with instructions to initiate from SecureStack Settings? *Recommendation: Yes — strictly require OAuth `code` + `GET /user/installations` + CSRF `state` so no tenant can claim another customer's `installation_id`.*
2. **Cardinality of Project-to-Repository Connections:** Can multiple SecureStack projects within the **same** organization link to the same GitHub repository (e.g., monorepo tracking different branches), or should `(organization_id, github_repository_id)` be 1:1? *Design above supports multiple projects per org with distinct `tracked_branch`; confirm preferred UX.*
3. **Default Push-Scan Branch Scope:** Should `auto_scan_on_push` default to `tracked_branch` / repository `default_branch` only (`scan_non_default_branches = false`) to avoid exhausting `maxOrgActive = 3` concurrent scan slots on feature-branch pushes? *Recommendation: Default `false`.*
4. **Migration Policy for Existing PAT Projects:** When linking an existing `git_url` project that has an encrypted PAT, confirm whether the backend should automatically purge `encrypted_credential` / `credential_nonce` immediately (recommended, zero stale secret retention) vs retaining fallback.
5. **Webhook Delivery Retention TTL:** Confirm `30 days` for `webhook_deliveries` retention purge in `purge_retention_data` vs aligning with `auditRetentionDays` (`365 days`).
6. **GitHub.com Only vs GitHub Enterprise Server (GHES):** Confirm Stage 1–F targets `github.com` / `api.github.com` strictly (allowing hard host allowlisting in `SafeHTTPClient`), deferring custom enterprise host support and its SSRF validation requirements to a later phase.
