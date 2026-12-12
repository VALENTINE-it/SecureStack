# SecureStack — Security Gaps Register

**Audit Date:** 2026-12-12  
**Target Version:** SecureStack MVP v1.1  
**Audit Method:** Read-only code, config, migration, and test coverage audit ([SECURITY_AUDIT.md](file:///home/valentine/projects/SecureStack/SECURITY_AUDIT.md), [SECURITY_TEST_MATRIX.md](file:///home/valentine/projects/SecureStack/SECURITY_TEST_MATRIX.md))

---

## 1. Missing Controls (Documented in Architecture, Absent in Code)

| Gap ID | Missing Control | Architecture Spec Reference | Current Implementation State | Risk / Impact |
| :--- | :--- | :--- | :--- | :--- |
| **GAP-M01** | **Scheduled Online OSV Advisory Sync** | [ARCHITECTURE.md](file:///home/valentine/projects/SecureStack/ARCHITECTURE.md#L220), [SECURITY_REQUIREMENTS.md](file:///home/valentine/projects/SecureStack/SECURITY_REQUIREMENTS.md#L186) | `advisory.Service.FetchOnlineManifest` exists ([service.go](file:///home/valentine/projects/SecureStack/internal/advisory/service.go#L167)) but is never invoked in [cmd/worker/main.go](file:///home/valentine/projects/SecureStack/cmd/worker/main.go) or [cmd/admin/main.go](file:///home/valentine/projects/SecureStack/cmd/admin/main.go). | Dependency scanning remains permanently `missing` (`active_version = 0`) in default `online` mode (`SS-007`). |
| **GAP-M02** | **General Authenticated API Rate Limit (`300 req/min`) & Bucket Eviction** | [SECURITY_REQUIREMENTS.md](file:///home/valentine/projects/SecureStack/SECURITY_REQUIREMENTS.md#L85) | Only auth & scan-trigger routes have limiters ([server.go](file:///home/valentine/projects/SecureStack/internal/httpapi/server.go#L65-L115)); `rateLimiter.buckets` ([server.go](file:///home/valentine/projects/SecureStack/internal/httpapi/server.go#L253-L278)) never evicts expired entries. | Unconstrained scraping/abuse on org/project/finding APIs and gradual API OOM (`SS-006`). |
| **GAP-M03** | **Trusted-Proxy Client IP Extraction** | [API_SPECIFICATION.md](file:///home/valentine/projects/SecureStack/API_SPECIFICATION.md#L62-L67), [docker/nginx.conf](file:///home/valentine/projects/SecureStack/docker/nginx.conf#L18-L19) | `clientIP(r)` ([middleware.go](file:///home/valentine/projects/SecureStack/internal/httpapi/middleware.go#L193-L203)) ignores forwarded headers completely and has no trusted proxy CIDR setting. | All users behind Nginx share one IP rate-limit bucket, enabling trivial global login DoS (`SS-006`). |
| **GAP-M04** | **Dependency Manifest Size Limit & YAML Alias-Bomb Guard** | [SECURITY_REQUIREMENTS.md](file:///home/valentine/projects/SecureStack/SECURITY_REQUIREMENTS.md#L180) | `parseManifestFile` ([dependency.go](file:///home/valentine/projects/SecureStack/internal/scanner/dependency/dependency.go#L185-L190)) uses unbounded `os.ReadFile` and raw `yaml.Unmarshal` on `pnpm-lock.yaml`. | Crafted manifests or YAML anchor bombs can crash the worker via OOM (`SS-008`). |
| **GAP-M05** | **Per-Scan `ConnectProxy` Authentication** | [SECURITY_REQUIREMENTS.md](file:///home/valentine/projects/SecureStack/SECURITY_REQUIREMENTS.md#L13) | `ConnectProxy` ([netguard.go](file:///home/valentine/projects/SecureStack/internal/netguard/netguard.go#L228-L309)) listens on `127.0.0.1:0` with no `Proxy-Authorization` check. | Any local process in the worker network namespace can tunnel `:443` traffic (`SS-013`). |
| **GAP-M06** | **Multi-Version `CredentialCipher` Key Rotation Support** | [SECURITY_REQUIREMENTS.md](file:///home/valentine/projects/SecureStack/SECURITY_REQUIREMENTS.md#L158) | `CredentialCipher` ([credential.go](file:///home/valentine/projects/SecureStack/internal/auth/credential.go#L14-L27)) stores only a single key and integer version. | Cannot rotate `SECURESTACK_CREDENTIAL_KEY` cleanly without breaking decryption of existing project PATs (`SS-016`). |
| **GAP-M07** | **Per-Org Transactional Lock on Active Scan Concurrency** | [PRODUCT_REQUIREMENTS.md](file:///home/valentine/projects/SecureStack/PRODUCT_REQUIREMENTS.md#L174) | `PGStore.CreateScan` ([pgstore.go](file:///home/valentine/projects/SecureStack/internal/store/pgstore.go#L883-L888)) counts active rows without `pg_advisory_xact_lock`. | Concurrent scan POSTs can exceed the `max_org_active = 3` limit (`SS-016`). |
| **GAP-M08** | **`audit_logs` Immutability Trigger & RLS-Compatible Retention Purger** | [SECURITY_REQUIREMENTS.md](file:///home/valentine/projects/SecureStack/SECURITY_REQUIREMENTS.md#L97), [DATABASE_SCHEMA.md](file:///home/valentine/projects/SecureStack/DATABASE_SCHEMA.md#L673-L684) | `000002` has no `UPDATE`/`DELETE` immutability trigger on `audit_logs`, grants `DELETE` directly to `securestack_worker`, and has no `SECURITY DEFINER` retention functions. | `PurgeRetention` silently fails under `FORCE ROW LEVEL SECURITY` (`SS-003`), while `audit_logs` remains deletable by `securestack_worker` (`SS-W01`). |
| **GAP-M09** | **Production TLS/HSTS Termination & Segmented Docker Networks** | [SECURITY_REQUIREMENTS.md](file:///home/valentine/projects/SecureStack/SECURITY_REQUIREMENTS.md#L196), [SECURITY_REQUIREMENTS.md](file:///home/valentine/projects/SecureStack/SECURITY_REQUIREMENTS.md#L210) | [nginx.conf](file:///home/valentine/projects/SecureStack/docker/nginx.conf) serves plaintext HTTP :80 without HSTS; [docker-compose.yml](file:///home/valentine/projects/SecureStack/docker-compose.yml#L84-L86) puts all 4 containers on one `internal: false` network. | Refresh tokens risk plaintext transport without upstream TLS; `web` has direct TCP access to `postgres` (`SS-014`). |
| **GAP-M10** | **Live API Endpoint for OSV Sync Run History** | [DATABASE_SCHEMA.md](file:///home/valentine/projects/SecureStack/DATABASE_SCHEMA.md#L191-L209) | `api.listSyncRuns()` ([client.ts](file:///home/valentine/projects/SecureStack/web/src/api/client.ts#L319-L321)) returns static `mockState.syncRuns` even in `VITE_API_MODE=live`. | UI sync history modal shows fake data in live mode (`SS-016`). |

---

## 2. Incomplete or Defective Controls (Implemented, but Broken or Bypassable)

| Gap ID | Defect Summary | Location(s) | Audit Finding | Impact |
| :--- | :--- | :--- | :--- | :--- |
| **GAP-D01** | `GIT_ASKPASS` script interpolates PAT with Go `%q` (double quotes) inside `/bin/sh` | [gitfetch.go](file:///home/valentine/projects/SecureStack/internal/scanner/gitfetch.go) | `SS-001` | **Closed (Wave 1A)** — Replaced with shell-free base64 `GIT_CONFIG_GLOBAL` extraHeader & tested (`gitfetch_test.go`) |
| **GAP-D02** | `docker-compose.yml` sets `SECURESTACK_DEV_MODE=true`; `cmd/api` falls back to seeded in-memory owner if `DATABASE_URL` is empty; `LoginPage` pre-fills credentials | [docker-compose.yml](file:///home/valentine/projects/SecureStack/docker-compose.yml), [cmd/api/main.go](file:///home/valentine/projects/SecureStack/cmd/api/main.go), [LoginPage.tsx](file:///home/valentine/projects/SecureStack/web/src/pages/LoginPage.tsx) | `SS-002` | **Closed (Wave 1A)** — Fail-closed config/startup, static passwords removed, tests passing |
| **GAP-D03** | `claim_next_scan` omits `SELECT (organization_id)` grant on `public.projects`; `PurgeRetention` runs outside tenant context under `FORCE RLS`; `POSTGRES_USER=securestack_owner` becomes superuser | [000002_rls_and_roles.up.sql](file:///home/valentine/projects/SecureStack/migrations/000002_rls_and_roles.up.sql#L52-L64), [pgstore.go](file:///home/valentine/projects/SecureStack/internal/store/pgstore.go#L1502-L1524), [docker-compose.yml](file:///home/valentine/projects/SecureStack/docker-compose.yml#L6) | `SS-003` | Broken worker polling in PG; silent 0-row retention; superuser role |
| **GAP-D04** | `go.mod` `1.25` vs `golang:1.22-alpine` Dockerfiles; `api` `read_only` breaks `>4MiB` multipart spills; `worker` uses `/tmp` instead of `/tmp/scans`; `noexec` blocks `askpass.sh`; `blobs` volume owned by `root` | [go.mod](file:///home/valentine/projects/SecureStack/go.mod#L3), `docker/*.Dockerfile`, [docker-compose.yml](file:///home/valentine/projects/SecureStack/docker-compose.yml#L34-L61) | `SS-004` | Container build/upload/scan failure |
| **GAP-D05** | `CreateProject` discards caller UUID used for PAT AES-256-GCM AAD | [handlers_project.go](file:///home/valentine/projects/SecureStack/internal/httpapi/handlers_project.go), [pgstore.go](file:///home/valentine/projects/SecureStack/internal/store/pgstore.go), [memstore.go](file:///home/valentine/projects/SecureStack/internal/store/memstore.go) | `SS-005` | **Unit-Closed (Wave 1A; Live PG Integration Pending)** — Preserved IDs verified in MemStore/HTTP/worker/PG SQL bind tests |
| **GAP-D06** | `IsVersionAffected` overwrites multi-interval OSV ranges; `compareNumericParts` mishandles PEP 440 pre-releases | [dependency.go](file:///home/valentine/projects/SecureStack/internal/scanner/dependency/dependency.go#L425-L518) | `SS-007` | Vulnerable dependency false negatives & patched boundary FPs |
| **GAP-D07** | `isBenignLine` short-circuits all secret rules on `os.getenv`/etc.; same-line PEM+AWS leaks raw PEM in `redacted_snippet`; DSN placeholder matches hostname/user | [secrets.go](file:///home/valentine/projects/SecureStack/internal/scanner/secrets/secrets.go#L268-L299), [secrets.go](file:///home/valentine/projects/SecureStack/internal/scanner/secrets/secrets.go#L421-L460) | `SS-007` | Secret evasion & raw PEM leak risk |
| **GAP-D08** | `PGStore.GetDashboardSummary` omits `RecentScans`/`Trend` (`null` crashes `OverviewPage`); `AddFindingComment` doesn't unmarshal payload; `ListInvitations` filters after `LIMIT` | [pgstore.go](file:///home/valentine/projects/SecureStack/internal/store/pgstore.go#L657-L695), [pgstore.go](file:///home/valentine/projects/SecureStack/internal/store/pgstore.go#L1377-L1482), [OverviewPage.tsx](file:///home/valentine/projects/SecureStack/web/src/pages/OverviewPage.tsx#L73-L126) | `SS-009` | UI crash in PG mode, broken comments & invitation pagination |
| **GAP-D09** | `requestLog` logs raw `/api/v1/invitations/{token}/accept` path (`ss_inv_...`) & omits `user_id`/`organization_id` | [middleware.go](file:///home/valentine/projects/SecureStack/internal/httpapi/middleware.go#L80-L86) | `SS-010` | Invite token exposure in application logs |
| **GAP-D10** | Member role update/delete checks `curRole` outside transaction on 500-row slice | [handlers_org.go](file:///home/valentine/projects/SecureStack/internal/httpapi/handlers_org.go#L133-L192), [pgstore.go](file:///home/valentine/projects/SecureStack/internal/store/pgstore.go#L540-L624) | `SS-011` | `admin` vs `owner` TOCTOU & >500 member truncation |
| **GAP-D11** | Login & password change pass unbounded passwords to Argon2id; `http.Server` lacks Read/Write/Idle timeouts | [handlers_auth.go](file:///home/valentine/projects/SecureStack/internal/httpapi/handlers_auth.go#L112-L241), [cmd/api/main.go](file:///home/valentine/projects/SecureStack/cmd/api/main.go#L70-L74) | `SS-012` | CPU/connection DoS vectors |
| **GAP-D12** | `SafeHTTPClient` skips `allowedHosts` on hop 0; `worker` writes raw `git` stderr into `scans.error_message` | [netguard.go](file:///home/valentine/projects/SecureStack/internal/netguard/netguard.go#L198-L212), [worker.go](file:///home/valentine/projects/SecureStack/internal/worker/worker.go#L175) | `SS-013` | Hop-0 allowlist gap & internal proxy/path disclosure |
| **GAP-D13** | `CookieSecure` defaults to `false`; Nginx runs as `root` with duplicate `/api/v1/` CSP; `react-router-dom@6.28.0` has High CVEs | [config.go](file:///home/valentine/projects/SecureStack/internal/config/config.go#L43), [web.Dockerfile](file:///home/valentine/projects/SecureStack/docker/web.Dockerfile#L10), [nginx.conf](file:///home/valentine/projects/SecureStack/docker/nginx.conf#L8), [web/package.json](file:///home/valentine/projects/SecureStack/web/package.json#L15) | `SS-014`, `SS-015` | Transport, privilege, and SPA dependency exposures |
| **GAP-D14** | `organization_memberships` and `organization_invitations` have no PostgreSQL RLS enabled | [000002_rls_and_roles.up.sql](file:///home/valentine/projects/SecureStack/migrations/000002_rls_and_roles.up.sql#L66-L84) | `SS-W01` | Defense-in-depth gap if future query omits `organization_id` predicate |
| **GAP-D15** | Validation gaps (`handleCreateGitScan` ignores `decodeJSON`, `handleUpdateFinding` allows suppressed empty reason via `map[string]any`, `handleUpdateOrg` allows blank name, `PGStore` unescaped `LIKE`, `base64:` fallback, stale existing finding severity) | Multiple (see `SS-016`) | `SS-016` | Validation/API correctness edge cases |

---

## 3. Unverified Controls (No Tests or Blocked Without Live PG 16 / Docker)

The following required verification suites from [SECURITY_REQUIREMENTS.md](file:///home/valentine/projects/SecureStack/SECURITY_REQUIREMENTS.md#L218-L241) and [ARCHITECTURE.md](file:///home/valentine/projects/SecureStack/ARCHITECTURE.md#L329-L342) **do not exist or could not be executed**:

1. **PostgreSQL 16 Live Schema, RLS & Role Isolation (`internal/db`, `internal/store/pgstore.go`):**
   - No tests apply `000001_init.up.sql` and `000002_rls_and_roles.up.sql` to a real PostgreSQL 16 instance.
   - `WithTenantTx` with `pgxpool` `MaxConns=1` under concurrent multi-org workloads is untested.
   - Negative RLS verification (`securestack_api` / `securestack_worker` attempting cross-tenant reads/writes without `app.current_org_id`) is absent.
   - `claim_next_scan` / `fail_exhausted_scans` parameter bounds, `SKIP LOCKED`, `max_org_running`, soft-delete filtering, and `securestack_api` privilege denial are untested.
   - `180d` scan pruning (`ON DELETE SET NULL (col)`) preserving open findings is untested.
2. **Background Worker Pipeline (`internal/worker`, `internal/scanner/gitfetch.go`):**
   - `ProcessScan`, lease heartbeat renewal, cooperative cancellation (`SIGKILL -pgid`), crash recovery / retry backoff, `.git/` deletion before scanning, and clean-env child cloning have **zero** tests.
   - Hostile `.gitmodules` / `.git/hooks/*` / `core.symlinks` / `http.followRedirects=false` isolation has **zero** end-to-end tests against a local bare Git repo / test HTTP server.
3. **OSV Advisory Sync & Generation Replacement (`internal/advisory`, `cmd/admin`):**
   - Offline bundle SHA-256 verification/rejection, >50% drop sanity gate rollback, zero-lock generation swap during active scans, and `15m` old-generation GC have **zero** tests.
   - Online OSV feed sync and `cmd/admin` CLI commands (`reset-password`, `revoke-reset`, `osv-import`) have **zero** tests.
4. **Retention & Orphan Blob Sweeper (`internal/retention`):**
   - Hourly orphan blob cleanup and database retention purge have **zero** tests.
5. **Containerized Runtime Security (`docker/`, `docker-compose.yml`):**
   - Running `api`, `worker`, `web`, and `postgres` under `read_only: true`, `noexec`, `cap_drop: [ALL]`, `no-new-privileges`, and `ulimit core 0` has never been verified against the Docker daemon here (`/var/run/docker.sock` permission denied).
6. **Additional Uncovered Parser Formats:**
   - `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `Pipfile.lock`, `go.sum`, Go pseudo-versions, and `go.mod` `replace` directives in `internal/scanner/dependency` have **zero** automated tests (only `go.mod`, `package-lock.json`, and `requirements.txt` are tested).
   - Default `npm test` (`5000ms` Vitest timeout) fails deterministically on `findingsTriage.test.tsx` in slow jsdom runs unless `testTimeout` is raised or typing delay is removed.

---

## 4. Prioritized Closure Checklist

### Wave 1 — Immediate Security Remediation (Must Complete Before Any Untrusted Input)
- [x] Replace `/bin/sh` `askpass.sh` interpolation with a shell-free credential helper (`SS-001`, `GAP-D01`).
- [x] Fail closed in `cmd/api` without `DATABASE_URL` unless dev-mode flags are explicitly enabled; strip dev mode & static passwords from prod compose/migrations; clear default creds in `LoginPage.tsx` (`SS-002`, `GAP-D02`).
- [x] Fix `PGStore.CreateProject` & `MemStore.CreateProject` to preserve caller-supplied `proj.ID` for PAT AAD (`SS-005`, `GAP-D05` — unit-verified; run `TestPGStoreCreateProjectIntegration` once PostgreSQL 16 is available).
- [ ] Fix `clientIP` trusted-proxy extraction, add `rateLimiter` TTL eviction/bounds, and enable `300 req/min` authenticated API rate limiting (`SS-006`, `GAP-M02`, `GAP-M03`).
- [ ] Scrub raw `ss_inv_` tokens from `requestLog` (`SS-010`, `GAP-D09`).
- [ ] Enforce RBAC `CanManageRole` inside `UpdateMemberRole` / `RemoveMemberRole` row-locked transactions (`SS-011`, `GAP-D10`).
- [ ] Enforce `<= 128` byte password limit before `argon2.IDKey` and configure `http.Server` timeouts (`SS-012`, `GAP-D11`).
- [ ] Add `Proxy-Authorization` to `ConnectProxy`, enforce hop-0 allowlist in `SafeHTTPClient`, and sanitize `scans.error_message` (`SS-013`, `GAP-M05`, `GAP-D12`).

### Wave 2 — Scanner Accuracy, DoS & PostgreSQL/UI Correctness
- [ ] Fix `IsVersionAffected` multi-interval range state machine and PEP 440 pre-release semantics; restrict `secrets.isBenignLine` to generic entropy only; merge PEM spans on same-line redaction; scope DSN placeholders to password field (`SS-007`, `GAP-D06`, `GAP-D07`).
- [ ] Implement scheduled online OSV sync in `cmd/worker` & `cmd/admin` (`SS-007`, `GAP-M01`).
- [ ] Cap manifest file sizes and block YAML alias expansion in `dependency.go` (`SS-008`, `GAP-M04`).
- [ ] Fix `000002` `projects.organization_id` grant, add `SECURITY DEFINER` retention functions + `audit_logs` immutability trigger, enable RLS on `organization_memberships`/`invitations`, and make `securestack_owner` `NOSUPERUSER` (`SS-003`, `SS-W01`, `GAP-M08`, `GAP-D03`, `GAP-D14`).
- [ ] Fix `PGStore.GetDashboardSummary` (`RecentScans`, `Trend`, non-nil slices), `AddFindingComment`, `ListInvitations`, scan concurrency lock, finding update validation, `LIKE` escaping, multi-key `CredentialCipher`, and sync-run history endpoint (`SS-009`, `SS-016`, `GAP-M06`, `GAP-M07`, `GAP-M10`, `GAP-D08`, `GAP-D15`).

### Wave 3 — Container Hardening, Frontend Upgrades & Automated Verification
- [ ] Align `go.mod` & Dockerfile Go versions; pre-create `/var/lib/securestack/blobs` (`65532:65532`); stream multipart uploads; use `/tmp/scans` cleanly (`SS-004`, `GAP-D04`).
- [ ] Default `CookieSecure=true` in non-dev mode; run unprivileged `web` container; terminate TLS/HSTS; deduplicate `/api/v1/` CSP; segment Docker networks (`SS-014`, `GAP-M09`, `GAP-D13`).
- [ ] Upgrade `react-router-dom` and Vitest/Vite packages to clear `npm audit` findings; stabilize `findingsTriage.test.tsx` execution speed (`SS-015`).
- [ ] Add full integration & security regression test suites covering live PostgreSQL 16 RLS/`SECURITY DEFINER`, `internal/worker` + hostile Git fixtures, `internal/advisory`, `internal/retention`, `cmd/admin`, and Docker Compose smoke tests.
