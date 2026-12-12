# SecureStack — Independent Security Audit Report (Read-Only)

**Audit Date:** 2026-12-12  
**Target Version:** SecureStack MVP v1.1  
**Audit Scope:** Full-stack read-only security & production-readiness assessment (Go backend, PostgreSQL 16 schema/RLS/roles, React 18 + Vite SPA, Docker & Nginx deployment, and existing test suites)  
**Production Readiness Verdict:** **NOT READY FOR PRODUCTION**

---

## 1. Executive Summary

An independent, read-only security audit was conducted across the complete SecureStack repository against its architecture and security specifications ([PRODUCT_REQUIREMENTS.md](file:///home/valentine/projects/SecureStack/PRODUCT_REQUIREMENTS.md), [ARCHITECTURE.md](file:///home/valentine/projects/SecureStack/ARCHITECTURE.md), [DATABASE_SCHEMA.md](file:///home/valentine/projects/SecureStack/DATABASE_SCHEMA.md), [SECURITY_REQUIREMENTS.md](file:///home/valentine/projects/SecureStack/SECURITY_REQUIREMENTS.md), and [API_SPECIFICATION.md](file:///home/valentine/projects/SecureStack/API_SPECIFICATION.md)).

**Conclusion:** While SecureStack implements solid core building blocks — Argon2id password hashing, HS256 JWT keyrings, refresh-token family reuse revocation, in-memory frontend access tokens with single-flight refresh, Zip-Slip/symlink archive guards, `LocalBlobStore` path containment, `PinnedDialer` IP allow/block filtering, and zero raw React DOM sinks — the current codebase **cannot safely handle untrusted repositories, sensitive credentials, or multi-tenant production workloads**.

We confirmed **16 security vulnerabilities and production-blocking defects** (**2 Critical**, **7 High**, **6 Medium**, **1 Low**) plus **2 defense-in-depth weaknesses**. Critically, **no automated runtime tests exist** for PostgreSQL 16 (`pgstore.go` / RLS / `SECURITY DEFINER`), the background worker pipeline (`internal/worker`), OSV advisory sync (`internal/advisory`), retention (`internal/retention`), `cmd/admin`, or Docker Compose runtime.

### Top Production Blockers
1. **OS Command Injection (`SS-001`, Critical):** `CloneGitRepository` interpolates the decrypted PAT into a `/bin/sh` `askpass.sh` script using Go `%q` (double quotes), allowing arbitrary shell command execution via `$(...)` or backticks.
2. **Hardcoded Secrets & Fail-Open Seeded Admin Fallback (`SS-002`, Critical):** `docker-compose.yml` sets `SECURESTACK_DEV_MODE=true` with hardcoded JWT/AES/HMAC keys; `cmd/api` falls back silently to a seeded in-memory owner account (`alex@acmelabs.dev`) whenever `SECURESTACK_DATABASE_URL` is empty; `LoginPage.tsx` ships pre-filled admin credentials.
3. **Broken PostgreSQL Queue Permissions & Silent Retention Failure (`SS-003`, High):** `claim_next_scan` fails with `permission denied for table projects` because `organization_id` is omitted from column grants; `PurgeRetention` runs outside `WithTenantTx` under `FORCE ROW LEVEL SECURITY` and deletes 0 rows on `projects`/`scans`/`audit_logs`.
4. **Broken Docker Builds & Read-Only/`noexec` Runtime Conflicts (`SS-004`, High):** `go.mod` specifies `go 1.25` against `golang:1.22-alpine` Dockerfiles; `read_only: true` and `noexec` break multipart upload spills, `os.MkdirTemp`, `askpass.sh`, and `blobs` volume ownership.
5. **Broken Private Git PAT Decryption (`SS-005`, High):** `PGStore.CreateProject` and `MemStore.CreateProject` replace the pre-generated `proj.ID` used as AES-GCM AAD, breaking worker PAT decryption for all newly created projects.
6. **Global Auth Rate-Limit DoS & Memory Leak (`SS-006`, High):** `clientIP` uses only `r.RemoteAddr` (the Nginx proxy IP inside Docker), allowing 10 requests to lock out login globally; `rateLimiter.buckets` leaks memory without eviction; general authenticated routes lack rate limits.
7. **Scanner Evasion, Online OSV Gap, & Manifest OOM (`SS-007`, `SS-008`, High):** Multi-interval OSV range overwrite bugs, PEP 440 pre-release inversion, `isBenignLine` full-line suppression bypassing real secrets (`os.getenv` fallbacks), same-line PEM snippet leakage, missing online OSV sync loop, and unbounded `os.ReadFile`/`yaml.Unmarshal` in dependency parsing.
8. **PostgreSQL Overview Crash & Data Bugs (`SS-009`, High):** `PGStore.GetDashboardSummary` returns JSON `null` for `recent_scans`/`trend`, crashing `OverviewPage.tsx`.

---

## 2. Recorded Test & Tooling Execution Results

All checks were executed strictly read-only on `2026-12-12`:

| Check | Command | Result | Scope & Notes |
| :--- | :--- | :--- | :--- |
| **Go Test Suite (`-race`)** | `go test -v -race ./...` | **7 packages PASS**, **10 packages `[no test files]`** | Passed: `internal/auth` (3), `internal/httpapi` (2), `internal/netguard` (3), `internal/scanner` (1/4), `internal/scanner/dependency` (1), `internal/scanner/secrets` (3), `internal/storage` (1). Untested: `cmd/{admin,api,worker}`, `internal/{advisory,config,db,retention,store,tenant,worker}`. |
| **Frontend Production Build** | `cd web && npm run build` | **PASS** (`tsc -b && vite build`) | 60 modules bundled cleanly (`dist/assets/index-*.js` `287.60 kB`, CSS `36.27 kB`). |
| **Frontend Vitest Suite (15s timeout)** | `cd web && npx vitest run --testTimeout=15000` | **PASS** (`4` files / `5` tests) | Passed: `authClient.test.ts`, `overview.test.tsx`, `themeSwitch.test.tsx`, `findingsTriage.test.tsx` (2 tests). |
| **Frontend Vitest Default (`5s` timeout)** | `cd web && npm test` | **1 FAIL / 3 PASS** (`findingsTriage.test.tsx` timed out) | `displays zero-prefix [REDACTED] snippet...` timed out at `5648ms`–`6064ms` during 38-char `userEvent.type` in jsdom under concurrent runs. |
| **Frontend `npm audit --omit=dev`** | `cd web && npm audit --omit=dev` | **2 vulnerabilities** (`1 moderate, 1 high`) | `react-router` / `react-router-dom@6.28.0`: `GHSA-wrjc-x8rr-h8h6`, `GHSA-337j-9hxr-rhxg`, `GHSA-7m2v-44vx-v55w`, `GHSA-x8j4-g9rr-8j87`. |
| **Frontend `npm audit` (all)** | `cd web && npm audit` | **8 vulnerabilities** (`4 moderate, 2 high, 2 critical`) | Above `react-router` issues plus dev-only advisories in `tinypool <= 2.1.1` (Critical), `@vitest/mocker`, and `esbuild <= 0.24.2`. |
| **PostgreSQL 16 & Docker Runtime** | `docker ps` / live DB | **UNVERIFIED at runtime** | No local PostgreSQL binary installed; `/var/run/docker.sock` permission denied (`permission denied`). Evaluated statically. |

---

## 3. Coverage Assessment Across All 17 Audit Areas

| Audit Area | Assessment Summary | Key Findings / Status |
| :--- | :--- | :--- |
| **Authentication & authorization** | Argon2id + HS256 JWT + RBAC middleware strong in core path, but member management has TOCTOU/truncation; login skips password length cap; dev fallback is unsafe. | `SS-002`, `SS-011`, `SS-012` |
| **Organization isolation** | API enforces `404` on non-member/soft-deleted orgs and `WithTenantTx` sets transaction-local `app.current_org_id`, but `organization_memberships`/`invitations` lack RLS and live PG RLS is untested. | `SS-003`, `SS-W01`, Unverified PG RLS |
| **Session lifecycle** | In-memory SPA JWT + single-flight refresh + atomic refresh family revocation work in `MemStore`; `PGStore` path is untested at runtime. | Verified in `MemStore`; `SS-014` (`CookieSecure`) |
| **Password reset & invitations** | 256-bit CSPRNG SHA-256-hashed tokens, out-of-band CLI reset, no SMTP — **but** raw `ss_inv_` invite tokens leak into request logs and `PGStore.ListInvitations` pagination breaks under filter. | `SS-009`, `SS-010` |
| **CSRF & CORS** | Strict `Origin`/`Referer` check + `SameSite=Strict` refresh cookie (`/api/v1/auth`); no wildcard CORS headers exposed. | Verified pass (`server_test.go`) |
| **SQL injection** | Parameterized `$1..$N` queries used consistently across `pgstore.go` and zero dynamic SQL in PL/pgSQL (`000002`), though `LIKE` search inputs omit wildcard escaping. | `SS-016` (LIKE wildcards) |
| **XSS** | React JSX auto-escaping, zero `dangerouslySetInnerHTML`/`innerHTML`/`eval`, `isSafeHttpUrl` blocks `javascript:`/`data:` advisory links; duplicate CSP + `react-router` advisories exist. | `SS-014`, `SS-015` |
| **SSRF & DNS rebinding** | Strong `ValidateRepositoryURL` + `PinnedDialer` CIDR deny-list + `ConnectProxy` IP pinning, **but** `ConnectProxy` has no proxy auth and `SafeHTTPClient` skips `allowedHosts` on hop 0. | `SS-013` |
| **Archive extraction** | `ExtractArchive` enforces zip-slip canonical containment, symlink/hardlink/device rejection, 50 MB / 250 MB / 10k-file / 32-depth caps — **but** `api` `read_only: true` breaks uploads `> 4 MiB`. | `SS-004`, Verified unit tests (`archive_test.go`) |
| **Git repository processing** | Strong Git env/config flags (`submodule.recurse=false`, `hooksPath=/dev/null`, etc.) — **but** **Critical OS Command Injection** via `GIT_ASKPASS` `%q` interpolation + broken `noexec`/read-only `/tmp` + raw error leak. | `SS-001`, `SS-004`, `SS-013` |
| **Secrets handling** | Zero-prefix `[REDACTED]` + HMAC-SHA256 fingerprinting work for basic cases — **but** `isBenignLine` bypasses real secrets on env-fallback lines, same-line PEM+AWS leaks raw PEM, and Go `string` conversions increase RAM exposure. | `SS-007`, `SS-W02` |
| **PAT encryption** | AES-256-GCM with `orgID:projectID` AAD and sync purge on soft-delete — **but** AAD UUID mismatch breaks decryption for all newly created projects and single-key cipher blocks rotation. | `SS-005`, `SS-016` |
| **Database security** | Composite FKs & `FORCE ROW LEVEL SECURITY` designed well — **but** `claim_next_scan` lacks `projects.organization_id` grant, `PurgeRetention` silently fails under RLS, `postgres` uses `securestack_owner` superuser, and static passwords are in migrations. | `SS-002`, `SS-003`, `SS-W01` |
| **Background job isolation** | `FOR UPDATE SKIP LOCKED`, bounded `claim_next_scan`, isolated `0700` dirs — **but** worker package has 0 tests, manifest reads lack OOM caps, and online OSV sync never runs. | `SS-007`, `SS-008`, Unverified `worker` |
| **API rate limiting** | Auth routes have limiters, **but** `clientIP` locks out all users globally behind Nginx, buckets leak memory unboundedly, and authenticated API endpoints lack the `300 req/min` limiter. | `SS-006` |
| **Logging & information disclosure** | Auth bodies omitted, `GOTRACEBACK=none` in Compose — **but** request logger logs raw `ss_inv_` URL paths, omits `user_id`/`organization_id`, and `worker` stores raw `git` stderr in `scans.error_message`. | `SS-010`, `SS-013` |
| **Deployment security** | `cap_drop: ALL`, `no-new-privileges`, `ulimit core 0` configured on `api`/`worker` — **but** `SECURESTACK_DEV_MODE=true`, broken Dockerfile Go version, no TLS/HSTS, root `web` container, flat Docker network. | `SS-002`, `SS-004`, `SS-014` |

---

## 4. Confirmed Vulnerabilities & Production-Blocking Defects

---

### SS-001 — OS Command Injection via `GIT_ASKPASS` Shell Script Interpolation
- **Severity:** **Critical**
- **Affected component:** Worker Git fetcher — [gitfetch.go](file:///home/valentine/projects/SecureStack/internal/scanner/gitfetch.go#L67-L73)
- **Technical explanation:** When cloning a private repository with a decrypted PAT, `CloneGitRepository` writes an executable `/bin/sh` helper script (`askpass.sh`) using `fmt.Sprintf` with Go's `%q` format verb. Go `%q` produces a **double-quoted** Go string literal (`"..."`), **not** POSIX single-quoted shell escaping. Inside `/bin/sh` double quotes, `$(...)`, backticks (`` `...` ``), and `$VAR` expansions are evaluated and executed by the shell.
- **Evidence:** [gitfetch.go](file:///home/valentine/projects/SecureStack/internal/scanner/gitfetch.go#L67-L73):
  ```go
  script := fmt.Sprintf("#!/bin/sh\ncase \"$1\" in\n*Username*) printf 'x-access-token\\n' ;;\n*) printf '%%s\\n' %q ;;\nesac\n", tokenStr)
  ```
- **Reproduction procedure (isolated environment):**
  1. Authenticate as an organization `admin` or `owner` and create a `git_url` project pointing to an isolated local HTTPS Git test server that challenges with HTTP Basic Auth.
  2. Supply a `repository_token` payload such as `$(id > /tmp/scans/cmd_exec_poc)`.
  3. Trigger a scan with `cmd/worker` running (with `SS-004`/`SS-005` bypassed).
  4. When `git clone` invokes `GIT_ASKPASS`, `/bin/sh` evaluates `$(id > /tmp/scans/cmd_exec_poc)` and executes `id` inside the worker container.
- **Potential impact:** Arbitrary OS command execution inside `cmd/worker` by any tenant `admin` or `owner`, exposing `SECURESTACK_CREDENTIAL_KEY`, `SECURESTACK_SECRET_PEPPER`, `SECURESTACK_DATABASE_URL`, staged tenant archives in `/var/lib/securestack/blobs`, and outbound network pivot capabilities.
- **Recommended remediation:** Eliminate `/bin/sh` script generation entirely. Implement a self-re-exec helper mode on `cmd/worker` (or a dedicated non-shell binary invoked via `GIT_ASKPASS`) that reads the PAT from a `0600` raw token file / inherited pipe FD and prints it via `os.Stdout` without any shell interpreter — which simultaneously eliminates Go `[]byte -> string` token conversion and resolves the `/tmp/scans` `noexec` conflict in `SS-004`.
- **Verification procedure:** Add automated tests in `internal/scanner` exercising credential delivery with adversarial PAT strings (`$(touch /tmp/pwn)`, `` `id` ``, `$HOME`, `'`, `"`, `\`, `\n`) and asserting exact byte-for-byte credential recovery with zero file/command side effects.
- **Final status:** **Remediated (Wave 1A)** — Fixed in [gitfetch.go](file:///home/valentine/projects/SecureStack/internal/scanner/gitfetch.go) (replaced `/bin/sh` `GIT_ASKPASS` script with shell-free base64-encoded `GIT_CONFIG_GLOBAL` `http.<origin>.extraHeader`, wipe-and-remove cleanup, and expanded stderr scrubbing); verified via real `git clone` Smart-HTTP regression tests in [gitfetch_test.go](file:///home/valentine/projects/SecureStack/internal/scanner/gitfetch_test.go) (`go test -race ./internal/scanner`). See [WAVE_1A_REMEDIATION.md](file:///home/valentine/projects/SecureStack/WAVE_1A_REMEDIATION.md).

---

### SS-002 — Hardcoded Cryptographic Keys, `SECURESTACK_DEV_MODE=true` in Compose, Fail-Open Seeded Admin Fallback, and Pre-Filled Login Credentials
- **Severity:** **Critical**
- **Affected component:** Compose deployment, DB migrations, API bootstrap, config, and frontend login — [docker-compose.yml](file:///home/valentine/projects/SecureStack/docker-compose.yml#L28-L55), [000002_rls_and_roles.up.sql](file:///home/valentine/projects/SecureStack/migrations/000002_rls_and_roles.up.sql#L13-L21), [cmd/api/main.go](file:///home/valentine/projects/SecureStack/cmd/api/main.go#L41-L46), [config.go](file:///home/valentine/projects/SecureStack/internal/config/config.go#L60-L110), [LoginPage.tsx](file:///home/valentine/projects/SecureStack/web/src/pages/LoginPage.tsx#L10-L11)
- **Technical explanation:**
  1. `docker-compose.yml:31,55` sets `SECURESTACK_DEV_MODE: "true"` on both `api` and `worker`, enabling hardcoded fallback keys (`dev-only-jwt-signing-secret-32b!`, `dev-only-aes256-gcm-key-32bytes!`, `dev-only-hmac-secret-pepper-32b!`), static DB credentials (`*_dev_only_change_me`), and `sslmode=disable`.
  2. `cmd/api/main.go:42` checks `if cfg.UseMemStore || cfg.DatabaseURL == ""` without verifying dev mode. Omitting or clearing `SECURESTACK_DATABASE_URL` in production silently boots an in-memory store seeded (`main.go:91-97`) with known hardcoded owner credentials (`alex@acmelabs.dev` / `correct-horse-battery-staple`).
  3. `000002_rls_and_roles.up.sql:14,17,20` hardcodes role passwords in SQL migrations.
  4. `LoginPage.tsx:10-11` pre-populates `alex@acmelabs.dev` / `correct-horse-battery-staple` into browser form inputs even in `VITE_API_MODE=live` builds.
- **Evidence:** [docker-compose.yml](file:///home/valentine/projects/SecureStack/docker-compose.yml#L28-L55), [cmd/api/main.go](file:///home/valentine/projects/SecureStack/cmd/api/main.go#L26-L46), [cmd/api/main.go](file:///home/valentine/projects/SecureStack/cmd/api/main.go#L91-L100), [000002_rls_and_roles.up.sql](file:///home/valentine/projects/SecureStack/migrations/000002_rls_and_roles.up.sql#L13-L21), [LoginPage.tsx](file:///home/valentine/projects/SecureStack/web/src/pages/LoginPage.tsx#L10-L11).
- **Reproduction procedure (isolated environment):**
  1. Launch `cmd/api` with `SECURESTACK_DEV_MODE=false` and random cryptographic env vars, leaving `SECURESTACK_DATABASE_URL=""`. Observe startup log `starting API with seeded dev in-memory store` and login success using `alex@acmelabs.dev` / `correct-horse-battery-staple`.
  2. Under `docker-compose.yml`, sign any HS256 JWT with `kid: "k1"` and `dev-only-jwt-signing-secret-32b!` to impersonate any active user ID.
- **Potential impact:** Complete authentication bypass (arbitrary JWT forgery), PAT ciphertext decryption, HMAC secret fingerprint reversal, and unintended exposure of a pre-seeded privileged owner account.
- **Recommended remediation:** Fail closed in `cmd/api/main.go` (require `SECURESTACK_DATABASE_URL` unless both `SECURESTACK_USE_MEMSTORE=true` and `SECURESTACK_DEV_MODE=true`); remove `SECURESTACK_DEV_MODE: "true"` and static DB passwords from `docker-compose.yml` (move dev settings to `docker-compose.dev.yml`); manage DB role passwords via initialization scripts outside versioned schema migrations; clear pre-filled credentials in `LoginPage.tsx` when `isLiveApiMode()` is true.
- **Verification procedure:** Unit test `config.Load(false)` and `cmd/api` startup failure on missing `SECURESTACK_DATABASE_URL` / secrets; verify built live bundle contains empty login inputs.
- **Final status:** **Remediated (Wave 1A)** — Fixed in [config.go](file:///home/valentine/projects/SecureStack/internal/config/config.go), [cmd/api/main.go](file:///home/valentine/projects/SecureStack/cmd/api/main.go), [cmd/worker/main.go](file:///home/valentine/projects/SecureStack/cmd/worker/main.go), [cmd/admin/main.go](file:///home/valentine/projects/SecureStack/cmd/admin/main.go), [docker-compose.yml](file:///home/valentine/projects/SecureStack/docker-compose.yml), [migrations/000002_rls_and_roles.up.sql](file:///home/valentine/projects/SecureStack/migrations/000002_rls_and_roles.up.sql), [docker/init-role-passwords.sh](file:///home/valentine/projects/SecureStack/docker/init-role-passwords.sh), and [LoginPage.tsx](file:///home/valentine/projects/SecureStack/web/src/pages/LoginPage.tsx); verified by [config_test.go](file:///home/valentine/projects/SecureStack/internal/config/config_test.go), [main_test.go](file:///home/valentine/projects/SecureStack/cmd/api/main_test.go), and [loginPage.test.tsx](file:///home/valentine/projects/SecureStack/web/src/__tests__/loginPage.test.tsx). See [WAVE_1A_REMEDIATION.md](file:///home/valentine/projects/SecureStack/WAVE_1A_REMEDIATION.md).

---

### SS-003 — Broken `claim_next_scan` Grants, Silent Retention Failure Under `FORCE ROW LEVEL SECURITY`, and Over-Privileged DB Roles
- **Severity:** **High**
- **Affected component:** PostgreSQL RBAC/RLS migration & `PGStore` retention — [000002_rls_and_roles.up.sql](file:///home/valentine/projects/SecureStack/migrations/000002_rls_and_roles.up.sql#L51-L65), [000002_rls_and_roles.up.sql](file:///home/valentine/projects/SecureStack/migrations/000002_rls_and_roles.up.sql#L124-L175), [pgstore.go](file:///home/valentine/projects/SecureStack/internal/store/pgstore.go#L1502-L1524), [docker-compose.yml](file:///home/valentine/projects/SecureStack/docker-compose.yml#L6)
- **Technical explanation:**
  1. **Queue failure (`000002:62` vs `000002:171`):** `GRANT SELECT (id, deleted_at) ON public.organizations, public.projects TO securestack_queue_definer;` omits `organization_id` on `public.projects`. `claim_next_scan` joins `JOIN public.projects p ON p.organization_id = s.organization_id AND p.id = s.project_id`, causing PostgreSQL 16 to reject every poll with `permission denied for table projects`.
  2. **Silent retention failure (`pgstore.go:1502-1524`):** `PGStore.PurgeRetention` runs `DELETE FROM projects`, `DELETE FROM scans`, and `DELETE FROM audit_logs` on `s.pool` (`securestack_worker`) without setting `app.current_org_id`. Under `FORCE ROW LEVEL SECURITY` (and with zero `FOR DELETE` policy on `audit_logs`), `NULLIF(current_setting('app.current_org_id', true), '')::uuid` evaluates to `NULL`, silently matching `0` rows.
  3. **Least-privilege violations:** `000002:52` grants `DELETE` directly on `organizations` and `audit_logs` to `securestack_worker`; `docker-compose.yml:6` sets `POSTGRES_USER: securestack_owner`, giving `securestack_owner` **SUPERUSER** status instead of `NOSUPERUSER`.
- **Evidence:** [000002_rls_and_roles.up.sql](file:///home/valentine/projects/SecureStack/migrations/000002_rls_and_roles.up.sql#L51-L65), [000002_rls_and_roles.up.sql](file:///home/valentine/projects/SecureStack/migrations/000002_rls_and_roles.up.sql#L124-L136), [000002_rls_and_roles.up.sql](file:///home/valentine/projects/SecureStack/migrations/000002_rls_and_roles.up.sql#L171), [pgstore.go](file:///home/valentine/projects/SecureStack/internal/store/pgstore.go#L1513-L1523), [docker-compose.yml](file:///home/valentine/projects/SecureStack/docker-compose.yml#L6).
- **Reproduction procedure (isolated environment):** Apply migrations `000001` and `000002` to PostgreSQL 16; connect as `securestack_worker` and execute `SELECT * FROM public.claim_next_scan('w1', 3);` (`permission denied for table projects`). Insert expired soft-deleted projects, scans, and audit logs, then run `PGStore.PurgeRetention` (`0` rows deleted).
- **Potential impact:** Background scan worker is non-functional in PostgreSQL; retention/data-minimization pruning fails silently; superuser/cross-tenant delete privileges expand blast radius if DB credentials leak.
- **Recommended remediation:** Add `organization_id` to `GRANT SELECT` on `public.projects` for `securestack_queue_definer`; move `PurgeRetention` cross-tenant deletes into audited, bounded `SECURITY DEFINER` function(s) owned by a dedicated `NOSUPERUSER` `securestack_retention_definer` role and revoke direct `DELETE` on `organizations`/`audit_logs` from `securestack_worker`; keep `POSTGRES_USER` separate from `securestack_owner` (`NOSUPERUSER`).
- **Verification procedure:** Live PostgreSQL 16 integration tests asserting `claim_next_scan`, `fail_exhausted_scans`, `PurgeRetention` (`30d`/`180d`/`365d` bounds + `ON DELETE SET NULL`), and negative RLS tests under `securestack_api`/`securestack_worker`.
- **Final status:** **Open — Confirmed**

---

### SS-004 — Broken Docker Builds & Read-Only / `noexec` Container Runtime Conflicts
- **Severity:** **High**
- **Affected component:** Container build & runtime configuration — [go.mod](file:///home/valentine/projects/SecureStack/go.mod#L3), [api.Dockerfile](file:///home/valentine/projects/SecureStack/docker/api.Dockerfile#L1), [worker.Dockerfile](file:///home/valentine/projects/SecureStack/docker/worker.Dockerfile#L1), [admin.Dockerfile](file:///home/valentine/projects/SecureStack/docker/admin.Dockerfile#L1), [docker-compose.yml](file:///home/valentine/projects/SecureStack/docker-compose.yml#L35-L61), [worker.go](file:///home/valentine/projects/SecureStack/internal/worker/worker.go#L124), [gitfetch.go](file:///home/valentine/projects/SecureStack/internal/scanner/gitfetch.go#L45-L72), [handlers_scan.go](file:///home/valentine/projects/SecureStack/internal/httpapi/handlers_scan.go#L80)
- **Technical explanation:**
  1. `go.mod:3` specifies `go 1.25`, while `api.Dockerfile`, `worker.Dockerfile`, and `admin.Dockerfile` use `FROM golang:1.22-alpine`.
  2. `api` runs with `read_only: true` and zero writable `/tmp` mount, yet `handleUploadArchiveScan` (`handlers_scan.go:80`) calls `r.ParseMultipartForm(4 << 20)`, which writes uploads `> 4 MiB` to `os.TempDir()` (`/tmp`), failing with `read-only file system`.
  3. `worker` mounts tmpfs only at `/tmp/scans` (`noexec,nosuid,nodev`), while `worker.go:124` and `gitfetch.go:45` call `os.MkdirTemp("", ...)` without `TMPDIR=/tmp/scans`, writing to read-only `/tmp`.
  4. Even with `TMPDIR=/tmp/scans`, `noexec` blocks executing `askpass.sh` (`gitfetch.go:69-72`).
  5. `/var/lib/securestack/blobs` is not pre-created with `chown 65532:65532` in Dockerfiles, causing named volume `blob_data` to be owned by `root:root` and blocking `LocalBlobStore.Put` (`0700` dirs) under UID `65532`.
- **Evidence:** [go.mod](file:///home/valentine/projects/SecureStack/go.mod#L3), [api.Dockerfile](file:///home/valentine/projects/SecureStack/docker/api.Dockerfile#L1-L11), [worker.Dockerfile](file:///home/valentine/projects/SecureStack/docker/worker.Dockerfile#L1-L11), [docker-compose.yml](file:///home/valentine/projects/SecureStack/docker-compose.yml#L34-L61), [worker.go](file:///home/valentine/projects/SecureStack/internal/worker/worker.go#L124), [gitfetch.go](file:///home/valentine/projects/SecureStack/internal/scanner/gitfetch.go#L45-L72), [handlers_scan.go](file:///home/valentine/projects/SecureStack/internal/httpapi/handlers_scan.go#L80).
- **Reproduction procedure (isolated environment):** Run `docker compose build && docker compose up` and attempt a `10 MiB` archive upload or Git scan (`permission denied` / `read-only file system` / `exec user process` failures).
- **Potential impact:** Complete failure of image builds (offline/no-auto-toolchain), archive uploads, blob storage, and scan execution under the hardened container profile.
- **Recommended remediation:** Align `go.mod` / Dockerfile Go version; pre-create `/var/lib/securestack/blobs` (`0700`, `65532:65532`) in Dockerfiles; stream uploads via `r.MultipartReader()` directly to `BlobStore.Put`; configure explicit scan temp directory (`/tmp/scans`); remove shell-script execution in `/tmp/scans` (per `SS-001`).
- **Verification procedure:** Clean `docker compose build` + `up` smoke test uploading a `10 MiB` archive and running a private Git scan with `read_only: true` and `noexec`.
- **Final status:** **Open — Confirmed**

---

### SS-005 — AES-256-GCM PAT AAD Mismatch Breaks Decryption for All Newly Created Private Git Projects
- **Severity:** **High**
- **Affected component:** Project creation & store persistence — [handlers_project.go](file:///home/valentine/projects/SecureStack/internal/httpapi/handlers_project.go#L46-L85), [pgstore.go](file:///home/valentine/projects/SecureStack/internal/store/pgstore.go#L765-L779), [memstore.go](file:///home/valentine/projects/SecureStack/internal/store/memstore.go#L706-L723), [worker.go](file:///home/valentine/projects/SecureStack/internal/worker/worker.go#L156-L163)
- **Technical explanation:** `handleCreateProject` generates `proj.ID = uuid.New()` (`handlers_project.go:47`) and encrypts the PAT with AAD `orgID + ":" + proj.ID` (`handlers_project.go:69`). However, `PGStore.CreateProject` omits `id` from `INSERT INTO projects` (PostgreSQL generates a different UUID) and `MemStore.CreateProject` overwrites `p.ID = uuid.New()` (`memstore.go:716`). When `worker` decrypts using the persisted `proj.ID` (`worker.go:157`), AES-GCM tag authentication always fails.
- **Evidence:** [handlers_project.go](file:///home/valentine/projects/SecureStack/internal/httpapi/handlers_project.go#L47-L77), [pgstore.go](file:///home/valentine/projects/SecureStack/internal/store/pgstore.go#L768-L773), [memstore.go](file:///home/valentine/projects/SecureStack/internal/store/memstore.go#L716), [worker.go](file:///home/valentine/projects/SecureStack/internal/worker/worker.go#L157).
- **Reproduction procedure (isolated environment):** Call `POST /api/v1/orgs/{orgId}/projects` with `repository_token`, fetch the stored `Project`, and call `CredentialCipher.Decrypt(orgID, proj.ID, proj.EncryptedCredential, proj.CredentialNonce)` → fails with `cipher: message authentication failed`.
- **Potential impact:** Every newly created private `git_url` project fails with `CREDENTIAL_ERROR` until the token is re-updated via `PATCH`.
- **Recommended remediation:** Preserve caller-supplied non-nil `p.ID` in both `PGStore.CreateProject` (`INSERT INTO projects (id, ...)`) and `MemStore.CreateProject` (`if p.ID == uuid.Nil { p.ID = uuid.New() }`).
- **Verification procedure:** Regression test in `server_test.go` (and `PGStore` integration suite) creating a project with a PAT and asserting `CredentialCipher.Decrypt` recovers the plaintext PAT.
- **Final status:** **Partially Remediated (Wave 1A — Unit-Verified; Live PostgreSQL Integration Test Pending)** — Fixed in [memstore.go](file:///home/valentine/projects/SecureStack/internal/store/memstore.go), [pgstore.go](file:///home/valentine/projects/SecureStack/internal/store/pgstore.go), and [handlers_project.go](file:///home/valentine/projects/SecureStack/internal/httpapi/handlers_project.go); verified via [store_test.go](file:///home/valentine/projects/SecureStack/internal/store/store_test.go), [server_test.go](file:///home/valentine/projects/SecureStack/internal/httpapi/server_test.go), and [worker_pat_test.go](file:///home/valentine/projects/SecureStack/internal/worker/worker_pat_test.go). Live `TestPGStoreCreateProjectIntegration` skipped without PostgreSQL 16 instance. See [WAVE_1A_REMEDIATION.md](file:///home/valentine/projects/SecureStack/WAVE_1A_REMEDIATION.md).

---

### SS-006 — Global Auth Rate-Limit DoS Behind Nginx Proxy, Unbounded Rate-Limiter Memory Leak, and Missing Authenticated API Limits
- **Severity:** **High**
- **Affected component:** HTTP rate limiter, IP extractor, router, Nginx — [middleware.go](file:///home/valentine/projects/SecureStack/internal/httpapi/middleware.go#L90-L107), [middleware.go](file:///home/valentine/projects/SecureStack/internal/httpapi/middleware.go#L193-L203), [server.go](file:///home/valentine/projects/SecureStack/internal/httpapi/server.go#L65-L116), [server.go](file:///home/valentine/projects/SecureStack/internal/httpapi/server.go#L253-L278), [nginx.conf](file:///home/valentine/projects/SecureStack/docker/nginx.conf#L15-L21)
- **Technical explanation:**
  1. `clientIP(r)` reads only `r.RemoteAddr`. Behind Docker Nginx, every user request arrives from Nginx's container IP, causing all users globally to share a single `10 req/min` bucket for `/auth/login` and `/auth/register`.
  2. `rateLimiter.buckets` (`server.go:255`) inserts keys permanently with zero cleanup/TTL eviction, enabling unbounded memory growth (OOM).
  3. General authenticated endpoints (`server.go:72-115` except password change, invite accept, and scan triggers) have no rate limiter despite `SECURITY_REQUIREMENTS.md` §2.5 specifying `300 req/min` per user.
- **Evidence:** [middleware.go](file:///home/valentine/projects/SecureStack/internal/httpapi/middleware.go#L193-L203), [server.go](file:///home/valentine/projects/SecureStack/internal/httpapi/server.go#L65-L116), [server.go](file:///home/valentine/projects/SecureStack/internal/httpapi/server.go#L253-L278).
- **Reproduction procedure (isolated environment):** Behind Nginx, send 10 requests to `POST /api/v1/auth/login` from Client A; Client B from a different IP immediately receives `429 RATE_LIMITED`.
- **Potential impact:** Unauthenticated global authentication DoS; gradual API memory exhaustion; uncapped authenticated endpoint abuse.
- **Recommended remediation:** Add configurable `SECURESTACK_TRUSTED_PROXIES` CIDR parsing so `clientIP` extracts the real client IP only when `r.RemoteAddr` matches a trusted proxy; add bounded capacity + periodic eviction to `rateLimiter`; enforce the `300 req/min` per-user limiter across authenticated endpoints.
- **Verification procedure:** Unit tests for trusted vs spoofed proxy headers, bucket eviction under churn, and `429` enforcement on general authenticated routes.
- **Final status:** **Open — Confirmed**

---

### SS-007 — Security Scanner Accuracy, Evasion & Sync Defects (Multi-Interval OSV, PEP 440, `isBenignLine` Bypass, Same-Line PEM Leak, Missing Online Sync)
- **Severity:** **High**
- **Affected component:** Dependency scanner, secrets scanner, worker advisory sync — [dependency.go](file:///home/valentine/projects/SecureStack/internal/scanner/dependency/dependency.go#L425-L518), [secrets.go](file:///home/valentine/projects/SecureStack/internal/scanner/secrets/secrets.go#L268-L299), [secrets.go](file:///home/valentine/projects/SecureStack/internal/scanner/secrets/secrets.go#L421-L462), [cmd/worker/main.go](file:///home/valentine/projects/SecureStack/cmd/worker/main.go#L59-L68)
- **Technical explanation:**
  1. **OSV multi-interval overwrite (`dependency.go:425-463`):** `IsVersionAffected` overwrites single `introduced`/`fixed`/`lastAffected` scalars across events in one range array, dropping earlier vulnerable intervals or creating empty inverted intervals.
  2. **PEP 440 & trailing zeros (`dependency.go:484-518`):** `compareNumericParts` treats `"1.0.0rc1" > "1.0.0"` (string order `'0' < "0rc1"`) and `"1.0.0" != "1.0"`.
  3. **Secrets `isBenignLine` full-line suppression (`secrets.go:272-278,421-433`):** Any line containing `os.getenv(`, `process.env.`, `os.environ`, `integrity`, `sha256-`, or `;base64,` short-circuits **all** rules on that line, suppressing real fallback secrets (`os.getenv("KEY", "sk_live_...")`).
  4. **Same-line PEM snippet leak (`secrets.go:268-299`):** Step 2 (`builtInRules[1:]`) does not merge PEM spans from Step 1 when redacting `redacted_snippet`, so a single-line PEM key placed on the same line as an `AKIA` key leaks raw PEM key bytes in the AWS finding's `redacted_snippet`.
  5. **DSN placeholder over-match (`secrets.go:438-442`):** `placeholderWords` (`example`, `dummy`, etc.) runs against the entire DSN (`user:pass@host/db`), silently ignoring real credentials on hosts like `db.example.com`.
  6. **Missing online OSV sync (`cmd/worker/main.go:59-68`):** `advisory.Service.FetchOnlineManifest` is never called anywhere in `cmd/worker` or `cmd/admin`. Under default `SECURESTACK_OSV_MODE=online`, `active_version` stays `0` (`missing`).
- **Evidence:** Exact lines cited above.
- **Reproduction procedure (isolated environment):**
  1. Call `IsVersionAffected("npm", "1.1.0", [][]RangeEvent{{{Introduced: "1.0.0"}, {Fixed: "1.2.3"}, {Introduced: "2.0.0"}, {Fixed: "2.1.4"}}})` → returns `false` instead of `true`.
  2. Scan `const k = process.env.STRIPE_KEY || "sk_live_<SYNTHETIC_24CHAR_KEY>"` → returns `0` findings.
  3. Scan `key="AKIAZ9X8W7V6U5T4S3R2" pem="-----BEGIN RSA PRIVATE KEY-----SECRET-----END RSA PRIVATE KEY-----"` on one line → the AWS finding's `redacted_snippet` retains raw PEM bytes.
- **Potential impact:** Vulnerable packages and hardcoded production secrets evade detection; raw PEM material can be stored in finding snippets; default online mode never loads vulnerability advisories.
- **Recommended remediation:** Evaluate OSV range events sequentially per spec interval; implement PEP 440 pre-release/zero normalization; restrict `isBenignLine` strictly to `generic-high-entropy-secret`; include PEM spans in single-line redaction; check DSN placeholders on the password segment only; schedule `FetchOnlineManifest` in `cmd/worker` (and CLI `osv-sync` in `cmd/admin`).
- **Verification procedure:** Regression tests for multi-interval OSV ranges, PEP 440 pre-releases, `os.getenv` fallback secrets, same-line PEM+AWS redaction, and `example.com` DSNs.
- **Final status:** **Open — Confirmed**

---

### SS-008 — Worker Memory Exhaustion (OOM / YAML Alias-Bomb DoS) via Unbounded Dependency Manifest Reads
- **Severity:** **High**
- **Affected component:** Dependency scanner — [dependency.go](file:///home/valentine/projects/SecureStack/internal/scanner/dependency/dependency.go#L185-L210), [dependency.go](file:///home/valentine/projects/SecureStack/internal/scanner/dependency/dependency.go#L317-L342)
- **Technical explanation:** `parseManifestFile` calls `os.ReadFile(fullPath)` without a file-size cap and passes `pnpm-lock.yaml` directly to `gopkg.in/yaml.v3` (`yaml.Unmarshal`). A small YAML alias-expansion bomb or a multi-dozen-megabyte `package-lock.json` inside a repository or archive can trigger unbounded Go heap allocation and crash `cmd/worker` via OOM.
- **Evidence:** [dependency.go](file:///home/valentine/projects/SecureStack/internal/scanner/dependency/dependency.go#L185-L190), [dependency.go](file:///home/valentine/projects/SecureStack/internal/scanner/dependency/dependency.go#L321).
- **Reproduction procedure (isolated environment):** Scan a workspace containing a 50 KiB `pnpm-lock.yaml` with recursive YAML anchor/alias expansion (`&a` / `*a` chains) → memory spikes exponentially inside `yaml.Unmarshal`.
- **Potential impact:** Worker crash / OOM affecting queued scans across all organizations.
- **Recommended remediation:** Cap manifest file sizes before reading (e.g., `io.LimitReader` up to 10 MiB), parse `pnpm-lock.yaml` via `yaml.Node` rejecting `yaml.AliasNode` (or enforce decoded node limits), and cap parsed package counts per scan.
- **Verification procedure:** Unit test submitting oversized manifest and YAML alias-bomb fixtures, asserting clean rejection/skip within memory and latency bounds.
- **Final status:** **Open — Confirmed**

---

### SS-009 — `PGStore` Response Defects Crash Dashboard Overview & Corrupt Finding Comments / Invitation Pagination
- **Severity:** **High**
- **Affected component:** PostgreSQL store & Overview page — [pgstore.go](file:///home/valentine/projects/SecureStack/internal/store/pgstore.go#L657-L695), [pgstore.go](file:///home/valentine/projects/SecureStack/internal/store/pgstore.go#L1377-L1388), [pgstore.go](file:///home/valentine/projects/SecureStack/internal/store/pgstore.go#L1421-L1482), [OverviewPage.tsx](file:///home/valentine/projects/SecureStack/web/src/pages/OverviewPage.tsx#L72-L126)
- **Technical explanation:**
  1. `PGStore.GetDashboardSummary` never queries/initializes `RecentScans` or `Trend` (and leaves `TopAffectedProjects` nil if empty), serializing JSON `null`. `OverviewPage.tsx:73,126` accesses `summary?.recent_scans.filter(...)` and `summary?.top_affected_projects.length`, throwing an uncaught `TypeError` in PostgreSQL mode.
  2. `PGStore.AddFindingComment` (`pgstore.go:1385`) scans `payload` into `pBytes` without unmarshaling it into `evt.Payload`, and throws a raw FK `500` on missing `finding_id` instead of `404`.
  3. `PGStore.ListInvitations` (`pgstore.go:657-695`) filters `statusFilter` in Go *after* SQL `LIMIT`/`OFFSET` and `COUNT(*) OVER()`, corrupting pagination totals and page sizes.
- **Evidence:** [pgstore.go](file:///home/valentine/projects/SecureStack/internal/store/pgstore.go#L657-L695), [pgstore.go](file:///home/valentine/projects/SecureStack/internal/store/pgstore.go#L1377-L1388), [pgstore.go](file:///home/valentine/projects/SecureStack/internal/store/pgstore.go#L1421-L1482), [OverviewPage.tsx](file:///home/valentine/projects/SecureStack/web/src/pages/OverviewPage.tsx#L72-L126).
- **Reproduction procedure (isolated environment):** Boot `cmd/api` with PostgreSQL and open `/orgs/{orgId}/dashboard` → React throws `TypeError: Cannot read properties of null (reading 'filter')`.
- **Potential impact:** Primary dashboard crashes in production PostgreSQL mode; comment responses omit body; filtered invitation pages return inaccurate counts.
- **Recommended remediation:** Query `RecentScans` and 30/90-day `Trend` and initialize slices to non-nil `[]T{}` in `PGStore.GetDashboardSummary`; add null-safe array fallbacks in `OverviewPage.tsx`; unmarshal `evt.Payload` in `AddFindingComment` and return `404` for missing findings; move `statusFilter` into SQL `WHERE` in `ListInvitations`.
- **Verification procedure:** `PGStore` integration tests for `GetDashboardSummary`, `AddFindingComment`, and `ListInvitations`; Vitest test for `OverviewPage` with empty dashboard arrays.
- **Final status:** **Open — Confirmed**

---

### SS-010 — Raw Invitation Tokens Logged in Plaintext Structured Request Logs
- **Severity:** **Medium**
- **Affected component:** HTTP request logging middleware — [middleware.go](file:///home/valentine/projects/SecureStack/internal/httpapi/middleware.go#L70-L88)
- **Technical explanation:** `requestLog` writes `"path", r.URL.Path` verbatim to structured JSON stdout logs. When a user calls `POST /api/v1/invitations/{token}/accept`, the raw opaque invitation secret (`ss_inv_...`) is included in the URL path (`API_SPECIFICATION.md` §4) and logged in plaintext, directly violating `SECURITY_REQUIREMENTS.md` §7.2 (*"Prohibited in Logs: ... invite/reset raw tokens"*). In addition, `requestLog` omits `user_id` and `organization_id` fields required by §7.2.
- **Evidence:** [middleware.go](file:///home/valentine/projects/SecureStack/internal/httpapi/middleware.go#L80-L86): `"path", r.URL.Path`.
- **Reproduction procedure (isolated environment):** Send `POST /api/v1/invitations/ss_inv_secret123/accept` to `cmd/api`; inspect stdout JSON logs → `"path":"/api/v1/invitations/ss_inv_secret123/accept"` is logged.
- **Potential impact:** Any actor with read access to container/aggregated logs can capture unaccepted or valid invitation tokens for out-of-band org membership hijacking.
- **Recommended remediation:** Log the route template (`r.Pattern` in Go 1.22+) or redact `/api/v1/invitations/<redacted>/accept` before logging `path`, and record `user_id`/`organization_id` from request context after handler execution.
- **Verification procedure:** HTTP middleware unit test capturing `slog` buffer during `/api/v1/invitations/ss_inv_secret/accept` and asserting the raw token substring does not appear in logs.
- **Final status:** **Open — Confirmed**

---

### SS-011 — RBAC Privilege-Escalation TOCTOU & 500-Member Truncation in Member Management
- **Severity:** **Medium**
- **Affected component:** Org member handlers & store — [handlers_org.go](file:///home/valentine/projects/SecureStack/internal/httpapi/handlers_org.go#L133-L155), [handlers_org.go](file:///home/valentine/projects/SecureStack/internal/httpapi/handlers_org.go#L170-L192), [pgstore.go](file:///home/valentine/projects/SecureStack/internal/store/pgstore.go#L540-L624)
- **Technical explanation:** `handleUpdateMemberRole` and `handleRemoveMember` call `ListMembers(..., 1, 500)` outside a transaction to check `CanManageRole(tc.Role, curRole, req.Role)` before calling `UpdateMemberRole` / `RemoveMember` without passing `actorRole` into the locked transaction. Orgs with `> 500` members cause `curRole` lookup failures (`404`), and a concurrent promotion to `owner` creates a TOCTOU race allowing an `admin` to demote/remove an `owner`.
- **Evidence:** [handlers_org.go](file:///home/valentine/projects/SecureStack/internal/httpapi/handlers_org.go#L133-L192), [pgstore.go](file:///home/valentine/projects/SecureStack/internal/store/pgstore.go#L540-L624).
- **Reproduction procedure (isolated environment):** Run concurrent requests where an `owner` promotes member `M` to `owner` while an `admin` calls `DELETE /api/v1/orgs/{orgId}/members/{M}` — the handler pre-check passes while `curRole == member` and `RemoveMember` executes after promotion.
- **Potential impact:** Organization `admin` can remove or demote an `owner` under concurrency.
- **Recommended remediation:** Pass `actorRole` into `UpdateMemberRole` / `RemoveMember`, lock the target row with `FOR UPDATE`, and verify `tenant.CanManageRole` inside the transaction.
- **Verification procedure:** Concurrency test racing `admin` removal/demotion against `owner` promotion, plus `> 500` member pagination test.
- **Final status:** **Open — Confirmed**

---

### SS-012 — Unbounded Password Length Before Argon2id & Missing HTTP Server Timeouts
- **Severity:** **Medium**
- **Affected component:** Auth handlers, password helper, API HTTP server — [handlers_auth.go](file:///home/valentine/projects/SecureStack/internal/httpapi/handlers_auth.go#L112-L123), [handlers_auth.go](file:///home/valentine/projects/SecureStack/internal/httpapi/handlers_auth.go#L241), [password.go](file:///home/valentine/projects/SecureStack/internal/auth/password.go#L53-L94), [cmd/api/main.go](file:///home/valentine/projects/SecureStack/cmd/api/main.go#L70-L74)
- **Technical explanation:** `handleLogin` and `handlePasswordChange` (`CurrentPassword`) invoke `VerifyPassword` / `VerifyDummyPassword` without enforcing the 128-character limit, permitting up to ~1 MiB password inputs into Argon2id. Additionally, `http.Server` sets only `ReadHeaderTimeout: 10s`, leaving `ReadTimeout`, `WriteTimeout`, and `IdleTimeout` unset (`0`), exposing connections to slow-body/idle exhaustion.
- **Evidence:** [handlers_auth.go](file:///home/valentine/projects/SecureStack/internal/httpapi/handlers_auth.go#L112-L123), [handlers_auth.go](file:///home/valentine/projects/SecureStack/internal/httpapi/handlers_auth.go#L241), [password.go](file:///home/valentine/projects/SecureStack/internal/auth/password.go#L90), [cmd/api/main.go](file:///home/valentine/projects/SecureStack/cmd/api/main.go#L70-L74).
- **Reproduction procedure (isolated environment):** Submit a 900 KiB JSON `password` to `/api/v1/auth/login` (accepted and hashed by `argon2.IDKey`) or hold idle HTTP connections open indefinitely against `:8080`.
- **Potential impact:** CPU/goroutine/connection resource exhaustion.
- **Recommended remediation:** Reject `len(password) > 128` inside `VerifyPassword` (running constant-time dummy verification on login when invalid length to equalize latency); set `IdleTimeout: 60s`, `WriteTimeout: 60s`, and per-route `SetReadDeadline` via `http.ResponseController`.
- **Verification procedure:** Unit test confirming `VerifyPassword` rejects `> 128` byte passwords immediately without running `argon2.IDKey`.
- **Final status:** **Open — Confirmed**

---

### SS-013 — Unauthenticated Local `ConnectProxy`, Hop-0 Host Allowlist Gap, and Raw `git` Stderr Leakage
- **Severity:** **Medium**
- **Affected component:** Network guard & worker error persistence — [netguard.go](file:///home/valentine/projects/SecureStack/internal/netguard/netguard.go#L185-L215), [netguard.go](file:///home/valentine/projects/SecureStack/internal/netguard/netguard.go#L228-L309), [worker.go](file:///home/valentine/projects/SecureStack/internal/worker/worker.go#L175)
- **Technical explanation:**
  1. `ConnectProxy` (`netguard.go:258-267`) enforces no per-scan `Proxy-Authorization` header, letting any same-namespace local process use the proxy while active.
  2. `SafeHTTPClient` checks `allowedHosts` only in `CheckRedirect` (`netguard.go:205`), not on the initial request URL.
  3. `worker.go:175` stores raw `git` stderr (`err.Error()`) in `scans.error_message` (leaking `http://127.0.0.1:<port>`, `/tmp/...` paths, and potentially URL-encoded PAT fragments if echoed).
- **Evidence:** [netguard.go](file:///home/valentine/projects/SecureStack/internal/netguard/netguard.go#L198-L212), [netguard.go](file:///home/valentine/projects/SecureStack/internal/netguard/netguard.go#L258-L267), [worker.go](file:///home/valentine/projects/SecureStack/internal/worker/worker.go#L175).
- **Reproduction procedure (isolated environment):** Issue `SafeHTTPClient(nil, []string{"api.osv.dev"}).Get("https://example.com/")` (allowed on hop 0) or send an unauthenticated `CONNECT example.com:443 HTTP/1.1` to `ConnectProxy` (allowed).
- **Potential impact:** Weakened defense-in-depth egress boundaries and internal path/proxy disclosure in API scan responses.
- **Recommended remediation:** Require a per-scan random `Proxy-Authorization` secret on `ConnectProxy`; enforce `allowedHosts` + `https` inside a custom `RoundTripper` wrapper in `SafeHTTPClient`; persist only mapped operator-safe error codes/messages in `scans.error_message`.
- **Verification procedure:** Unit tests asserting `407` on unauthenticated `CONNECT`, hop-0 rejection in `SafeHTTPClient`, and scrubbed `scans.error_message`.
- **Final status:** **Open — Confirmed**

---

### SS-014 — Deployment & Transport Hardening Gaps (`CookieSecure`, Plain HTTP Nginx, Root `web`, Duplicate CSP, Flat Network)
- **Severity:** **Medium**
- **Affected component:** Config, Nginx, `web.Dockerfile`, Compose — [config.go](file:///home/valentine/projects/SecureStack/internal/config/config.go#L43), [nginx.conf](file:///home/valentine/projects/SecureStack/docker/nginx.conf#L1-L26), [web.Dockerfile](file:///home/valentine/projects/SecureStack/docker/web.Dockerfile#L10-L13), [docker-compose.yml](file:///home/valentine/projects/SecureStack/docker-compose.yml#L69-L86), [middleware.go](file:///home/valentine/projects/SecureStack/internal/httpapi/middleware.go#L62)
- **Technical explanation:** `CookieSecure` defaults to `false` even when `allowDevDefaults=false`; Nginx listens only on port 80 without TLS/`HSTS`; `web.Dockerfile` runs Nginx as `root`; both Nginx (`nginx.conf:8`) and Go (`middleware.go:62`) emit conflicting `Content-Security-Policy` headers on `/api/v1/` responses; and `docker-compose.yml` places all containers on a single `internal: false` bridge network (exposing `postgres:5432` to `web`).
- **Evidence:** Exact lines cited above.
- **Reproduction procedure (isolated environment):** Call `config.Load(false)` with `SECURESTACK_COOKIE_SECURE` unset (`cfg.CookieSecure == false`); inspect `curl -i http://localhost:3000/api/v1/health` behind Nginx (two CSP headers, no HSTS).
- **Potential impact:** Plaintext cookie exposure if deployed without explicit env override; unsegmented container lateral movement from edge `web` (running as `root`) to `postgres`.
- **Recommended remediation:** Default `CookieSecure = !allowDevDefaults`; switch `web.Dockerfile` to unprivileged Nginx with `read_only` + `cap_drop`; add TLS/HSTS termination config; avoid duplicate CSP headers on `/api/v1/`; isolate `postgres` on an `internal: true` Docker network.
- **Verification procedure:** Config test asserting `CookieSecure == true` when `allowDevDefaults == false`; inspect container user/network/headers.
- **Final status:** **Open — Confirmed**

---

### SS-015 — Known Vulnerable Frontend Dependencies (`react-router-dom` High Advisories + Dev RCE Advisories)
- **Severity:** **Medium** *(High in `npm audit`; SSR hydration gadget unreachable in SPA-only mode)*
- **Affected component:** Frontend npm dependencies — [web/package.json](file:///home/valentine/projects/SecureStack/web/package.json#L12-L30)
- **Technical explanation:** `npm audit --omit=dev` reports `react-router` / `react-router-dom@6.28.0` affected by 4 published advisories (severity High): Open Redirect via backslash (`GHSA-wrjc-x8rr-h8h6`), Open Redirect via tab (`GHSA-7m2v-44vx-v55w`), ReDoS in `matchPath`/`matchRoutes` (`GHSA-x8j4-g9rr-8j87`), and SSR Hydration Constructor Injection (`GHSA-337j-9hxr-rhxg`, not reachable in CSR SPA). Dev dependencies add Critical `tinypool <= 2.1.1` RCE (`GHSA-5gmw-xhrv-c9v3`, `GHSA-85c8-ppgw-ccpr`) and Moderate `@vitest/mocker` / `esbuild` advisories.
- **Evidence:** `cd web && npm audit --omit=dev` (`2 vulnerabilities (1 moderate, 1 high)`) and `npm audit` (`8 vulnerabilities (4 moderate, 2 high, 2 critical)`).
- **Reproduction procedure (isolated environment):** Run `cd web && npm audit`.
- **Potential impact:** Client-side open redirect/ReDoS vectors in runtime bundle; CI/dev workstation risk via vulnerable test/dev tooling.
- **Recommended remediation:** Upgrade `react-router-dom`, `vitest`, and `vite` to patched versions and re-run build/tests/`npm audit`.
- **Verification procedure:** Confirm `npm audit` reports 0 High/Critical vulnerabilities and `npm run build` + Vitest pass.
- **Final status:** **Open — Confirmed**

---

### SS-016 — Input Validation, Scan-Quota TOCTOU, Soft-Deleted Mutation, `LIKE` Wildcards, Secret Decode Fallback, Key-Rotation & Sync-History Gaps
- **Severity:** **Low**
- **Affected component:** HTTP handlers, `PGStore`, `CredentialCipher`, `config`, UI — [handlers_scan.go](file:///home/valentine/projects/SecureStack/internal/httpapi/handlers_scan.go#L37), [handlers_finding.go](file:///home/valentine/projects/SecureStack/internal/httpapi/handlers_finding.go#L65-L105), [handlers_org.go](file:///home/valentine/projects/SecureStack/internal/httpapi/handlers_org.go#L60-L78), [pgstore.go](file:///home/valentine/projects/SecureStack/internal/store/pgstore.go#L790-L888), [pgstore.go](file:///home/valentine/projects/SecureStack/internal/store/pgstore.go#L1173-L1375), [credential.go](file:///home/valentine/projects/SecureStack/internal/auth/credential.go#L14-L27), [config.go](file:///home/valentine/projects/SecureStack/internal/config/config.go#L119-L127), [client.ts](file:///home/valentine/projects/SecureStack/web/src/api/client.ts#L319-L321)
- **Technical explanation:**
  1. `handleCreateGitScan` (`handlers_scan.go:37`) ignores `decodeJSON` errors (`_ = decodeJSON(r, &req)`).
  2. `handleUpdateFinding` (`handlers_finding.go:65`) decodes into `map[string]any` (bypassing `DisallowUnknownFields`) and doesn't validate clearing `status_reason` on already-suppressed findings (triggering DB constraint `500` instead of `422`); comment/email/full_name lack max length caps.
  3. `handleUpdateOrg` (`handlers_org.go:60`) accepts whitespace-only `name`.
  4. `PGStore.CreateScan` (`pgstore.go:883-888`) checks active scan count without `pg_advisory_xact_lock`, permitting concurrent bursts above `maxOrgActive=3`.
  5. `PGStore.UpdateFinding` (`pgstore.go:1315`) does not check parent `projects.deleted_at IS NULL`.
  6. `PGStore.ListProjects` (`pgstore.go:790`) and `ListFindings` (`pgstore.go:1255`) do not escape `%`/`_`/`\` in `LIKE` search terms.
  7. `CredentialCipher` (`credential.go:14-27`) accepts only one active key (no multi-version decrypt map for rotation); `config.decodeSecret` (`config.go:119-127`) silently treats malformed `base64:` secrets as raw UTF-8 bytes.
  8. `PGStore.ReconcileScanResults` (`pgstore.go:1173-1178`) does not update `severity`/`metadata` on existing open findings when an OSV advisory changes.
  9. `api.listSyncRuns` (`web/src/api/client.ts:319-321`) always returns `mockState.syncRuns` even in `live` mode.
- **Evidence:** Exact lines cited above.
- **Reproduction procedure (isolated environment):** `POST .../scans` with body `{bad` returns `202` instead of `400`; `SECURESTACK_CREDENTIAL_KEY="base64:invalid!!"` (len 32) passes silently as ASCII.
- **Potential impact:** Minor quota/validation bypasses, DB constraint `500`s, key-rotation downtime, and stale UI sync-run history.
- **Recommended remediation:** Fix JSON error handling and input validation; add `pg_advisory_xact_lock` in `CreateScan`; filter `projects.deleted_at IS NULL` in finding mutations; escape `LIKE` wildcards; fail closed on invalid `base64:` secrets; support versioned keys in `CredentialCipher`; add `/advisories/sync-runs` API endpoint or wire live state.
- **Verification procedure:** Targeted unit/PG tests for each edge case and multi-version `CredentialCipher` decryption.
- **Final status:** **Open — Confirmed**

---

## 5. Suspected Weaknesses & Defense-in-Depth Notes

- **SS-W01 (Medium — Missing RLS on Membership/Invitation Tables & Missing `audit_logs` Immutability Trigger):** `organization_memberships` and `organization_invitations` are tenant-scoped (`organization_id`) but lack `ENABLE`/`FORCE ROW LEVEL SECURITY` in [000002_rls_and_roles.up.sql](file:///home/valentine/projects/SecureStack/migrations/000002_rls_and_roles.up.sql#L66-L84), relying solely on SQL `WHERE` clauses. `audit_logs` also lacks a `BEFORE UPDATE OR DELETE` trigger blocking log tampering (compounded by `000002:52` granting `DELETE` to `securestack_worker`).
- **SS-W02 (Low — Go Memory Zeroization Boundary, `go.mod` `replace`, External Fonts, & Hardcoded UI Controls Card):** As documented in [SECURITY_REQUIREMENTS.md](file:///home/valentine/projects/SecureStack/SECURITY_REQUIREMENTS.md#L145-L155), Go immutable `string` allocations in `gitfetch.go:66` (`string(token)`) and `secrets.go:422` (`string(line)`) prevent guaranteed RAM scrubbing; `parseGoMod` (`dependency.go:212-228`) ignores `replace` directives; `web/index.html:11-16` loads external Google Fonts (failing in air-gapped deployments); and `OverviewPage.tsx:14-44` hardcodes `"OSV dataset · fresh"` regardless of actual `advisory_intelligence.freshness_status`.

---

## 6. Verified Positive Security Controls

- **Password & Token Hygiene:** Argon2id (`m=64 MiB, t=3, p=2`) with dummy-hash equalization ([password.go](file:///home/valentine/projects/SecureStack/internal/auth/password.go)); strict `HS256`/`kid`/`iss`/`aud`/`exp` JWT verification ([jwt.go](file:///home/valentine/projects/SecureStack/internal/auth/jwt.go)); SHA-256-only storage for refresh/invite/reset opaque tokens ([tokens.go](file:///home/valentine/projects/SecureStack/internal/auth/tokens.go)).
- **Session & CSRF Protection:** Concurrent `N=10` refresh race revocation verified (`server_test.go`); strict `Origin`/`Referer` CSRF check + `SameSite=Strict` cookie; frontend stores JWTs strictly in JS memory with single-flight refresh mutex (`authClient.test.ts`).
- **Archive & BlobStore Guards:** Zip-slip/tar-slip canonical containment, symlink/hardlink rejection, decompression byte/count/depth limits (`archive_test.go`), and `LocalBlobStore` path traversal/symlink/SHA-256 checks (`blobstore_test.go`).
- **XSS & Secrets Zero-Prefix Baseline:** Zero raw DOM sinks across `web/src/`; external advisory URL validation (`isSafeHttpUrl`); zero-prefix `[REDACTED]` replacement and RE2 linear-time `1 MiB` scanning (`secrets_test.go`: `0.06s`).

---

## 7. Prioritized Remediation Plan

1. **Wave 1 — Critical & Core Security Fixes (Immediate Blockers):**
   - Fix `SS-001` (replace shell-interpolated `askpass.sh` with non-shell credential helper).
   - Fix `SS-002` (fail-closed startup requiring PG unless explicit dev flags, clean production `docker-compose.yml`, remove hardcoded SQL/UI credentials).
   - Fix `SS-005` (preserve caller `proj.ID` on project create so PAT AAD matches).
   - Fix `SS-006` (trusted-proxy `clientIP`, bounded evicting rate limiter, authenticated API limits).
   - Fix `SS-010`, `SS-011`, `SS-012`, `SS-013` (scrub `ss_inv_` from logs, transactional RBAC check, password length cap & server timeouts, proxy auth + hop-0 allowlist + sanitized scan errors).
2. **Wave 2 — Scanner Accuracy, DoS, & PostgreSQL/UI Correctness:**
   - Fix `SS-007` (OSV multi-interval evaluation, PEP 440, restrict `isBenignLine`, merge PEM spans, DSN password-only check, wire online OSV sync).
   - Fix `SS-008` (manifest size limit & YAML alias-bomb rejection).
   - Fix `SS-003` & `SS-W01` (`projects.organization_id` grant, `SECURITY DEFINER` retention functions, least-privilege roles, non-superuser owner, membership/invite RLS + audit trigger).
   - Fix `SS-009` & `SS-016` (`PGStore` `GetDashboardSummary`, `AddFindingComment`, `ListInvitations`, validation, scan quota lock, multi-key `CredentialCipher`).
3. **Wave 3 — Container Hardening, Frontend Upgrades & Complete Test Coverage:**
   - Fix `SS-004` & `SS-014` (Dockerfile Go toolchain, volume permissions, streaming multipart upload, `/tmp/scans` tmpdir, non-root `web`, TLS/HSTS, single CSP, segmented networks, `CookieSecure` default).
   - Fix `SS-015` (upgrade `react-router-dom` & Vitest/Vite tooling).
   - Build live PostgreSQL 16 integration, worker E2E, advisory sync, retention, and `cmd/admin` test suites (closing all gaps documented in [SECURITY_GAPS.md](file:///home/valentine/projects/SecureStack/SECURITY_GAPS.md)).
