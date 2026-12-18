# SecureStack — GitHub Integration Stage A Implementation Report

**Stage:** Stage A — GitHub App Configuration & Installation Lifecycle
**Status:** Complete & Verified — Awaiting Independent Review Before Stage B
**Date:** 2026-12-18

---

## 1. Summary of Scope Implemented

Stage A implements strictly the approved foundation for connecting a GitHub App to a SecureStack organization:

- Fail-closed GitHub App configuration and RSA private-key (`>= 2048` bits, PKCS#1/PKCS#8) startup validation.
- Dependency-free RS256 GitHub App JWT generation (`9`-minute expiry) and validation helpers.
- Production GitHub client strictly locked via `netguard.SafeHTTPClient` to `api.github.com` and `github.com`.
- CSPRNG, single-use, `10`-minute expiring installation CSRF `state` bound to authenticated user and organization.
- OAuth code exchange and `GET /user/installations` + `GET /app/installations/{id}` verification before associating an installation.
- Transactional installation association (`AssociateGitHubInstallation`) and uninstall/deactivation (`DeactivateGitHubInstallation`) with PostgreSQL `FORCE ROW LEVEL SECURITY` and append-only `audit_logs` events.

Zero external Go dependencies were added ([go.mod](file:///home/valentine/projects/SecureStack/go.mod) unchanged), and zero frontend files were modified.

---

## 2. Files Changed & Created

| Path | Kind | Purpose |
| :--- | :--- | :--- |
| [internal/config/config.go](file:///home/valentine/projects/SecureStack/internal/config/config.go) | Modified | Added `GitHubAppConfig`, `loadGitHubAppConfig`, `loadGitHubPrivateKeyPEM` (`base64:` env or 64 KiB file cap), `validateRSAPrivateKeyPEM` (`>= 2048` bits), and prod secret rejection. |
| [internal/config/config_test.go](file:///home/valentine/projects/SecureStack/internal/config/config_test.go) | Modified | Added `TestLoadGitHubAppConfigValidation` covering disabled default, valid PEM/file load, 1024-bit RSA rejection, corrupt PEM rejection, insecure client secret rejection, and invalid ID/slug. |
| [internal/githubapp/jwt.go](file:///home/valentine/projects/SecureStack/internal/githubapp/jwt.go) | Created | Added `ParseRSAPrivateKey`, `AppTokenSigner`, `MintAppJWT` (`RS256`, `-60s` `iat`, `+9m` `exp`), and `VerifyAppJWT`. |
| [internal/githubapp/client.go](file:///home/valentine/projects/SecureStack/internal/githubapp/client.go) | Created | Added `InstallationClient` interface and `*Client` locked to `api.github.com` and `github.com` (`InstallURL`, `ExchangeOAuthCode`, `GetAuthenticatedUser`, `VerifyUserInstallation`, `GetInstallation`, `DeleteInstallation`). |
| [internal/githubapp/githubapp_test.go](file:///home/valentine/projects/SecureStack/internal/githubapp/githubapp_test.go) | Created | Unit & security tests for key parsing, JWT mint/verify/expiry/issuer/key checks, host allowlist enforcement, OAuth failures without secret leakage, paginated user installation verification, and installation metadata validation. |
| [migrations/000004_github_app_stage_a.up.sql](file:///home/valentine/projects/SecureStack/migrations/000004_github_app_stage_a.up.sql) | Created | Created `github_install_states` and `github_installations`, `FORCE ROW LEVEL SECURITY` policies, least-privilege role grants, `uq_github_installations_active_ext_id`, and extended `purge_retention_data`. |
| [internal/store/types.go](file:///home/valentine/projects/SecureStack/internal/store/types.go) | Modified | Added `GitHubInstallation` domain struct (metadata only, zero secrets/tokens). |
| [internal/store/store.go](file:///home/valentine/projects/SecureStack/internal/store/store.go) | Modified | Added 6 Stage A methods to `Store` interface (`CreateGitHubInstallState`, `ConsumeGitHubInstallState`, `AssociateGitHubInstallation`, `ListGitHubInstallations`, `GetGitHubInstallation`, `DeactivateGitHubInstallation`). |
| [internal/store/pgstore.go](file:///home/valentine/projects/SecureStack/internal/store/pgstore.go) | Modified | Implemented Stage A methods with `db.WithTenantTx`, `ErrConflict` mapping on SQLSTATE `23505`, and atomic `audit_logs` inserts. |
| [internal/store/memstore.go](file:///home/valentine/projects/SecureStack/internal/store/memstore.go) | Modified | Implemented matching thread-safe `MemStore` Stage A behavior and retention cleanup. |
| [internal/store/pg_github_stage_a_integration_test.go](file:///home/valentine/projects/SecureStack/internal/store/pg_github_stage_a_integration_test.go) | Created | Live PostgreSQL 16 integration test covering `FORCE RLS`, state replay, cross-org `23505` conflict, atomic audit logs, deactivation/re-association, and `purge_retention_data`. |
| [internal/httpapi/handlers_github.go](file:///home/valentine/projects/SecureStack/internal/httpapi/handlers_github.go) | Created | Implemented HTTP handlers for installation start, OAuth callback, list, and uninstall. |
| [internal/httpapi/server.go](file:///home/valentine/projects/SecureStack/internal/httpapi/server.go) | Modified | Added `githubApp` field, `SetGitHubApp`, and registered 4 Stage A routes with RBAC & rate limits. |
| [internal/httpapi/github_stage_a_test.go](file:///home/valentine/projects/SecureStack/internal/httpapi/github_stage_a_test.go) | Created | HTTP security & RBAC tests covering disabled 503 mode, state replay/concurrency race, installation spoofing, OAuth errors, suspended installs, cross-org hijack `409`, cross-tenant `404`, audit completeness, and zero secret log leakage. |
| [cmd/api/main.go](file:///home/valentine/projects/SecureStack/cmd/api/main.go) | Modified | Wired `*githubapp.Client` when `cfg.GitHubApp.Enabled` is true and cleared raw PEM bytes after construction. |

---

## 3. Database Changes (`migrations/000004_github_app_stage_a.up.sql`)

1. **`public.github_install_states`:**
   - Primary key `id UUID`, tenant FKs `organization_id` (`organizations.id ON DELETE CASCADE`) and `user_id` (`users.id ON DELETE CASCADE`), `state_hash BYTEA UNIQUE`, `expires_at TIMESTAMPTZ`, `consumed_at TIMESTAMPTZ`, `created_at TIMESTAMPTZ`.
   - Check constraint `chk_gh_install_state_window CHECK (expires_at > created_at)`.
   - `ENABLE` + `FORCE ROW LEVEL SECURITY` with `tenant_isolation_github_install_states` (`securestack_api`) and retention policies (`securestack_retention_definer`).
2. **`public.github_installations`:**
   - Primary key `id UUID`, `UNIQUE (organization_id, id)` for Stage B composite FKs, `organization_id` FK (`ON DELETE CASCADE`), `github_installation_id BIGINT CHECK (> 0)`, `account_id BIGINT CHECK (> 0)`, `account_login`, `account_type IN ('User', 'Organization')`, `repository_selection IN ('all', 'selected')`, `permissions_json JSONB`, `connected_by_user_id UUID`, `suspended_at`, `uninstalled_at`.
   - Partial unique index `uq_github_installations_active_ext_id ON (github_installation_id) WHERE uninstalled_at IS NULL` enforces that an active GitHub App installation binds to at most one SecureStack organization simultaneously.
   - `ENABLE` + `FORCE ROW LEVEL SECURITY` for `securestack_api` (select/insert/update), `securestack_worker` (select), and `securestack_retention_definer` (select/delete uninstalled records).
3. **`public.purge_retention_data`:**
   - Updated `SECURITY DEFINER` function (owned by `securestack_retention_definer`) preserving all existing purges while adding cleanup for expired/consumed `github_install_states` (`p_token_cutoff`) and uninstalled `github_installations` (`p_soft_delete_cutoff`).

---

## 4. API Endpoints Added

| Method & Route | RBAC / Rate Limit | Request / Response Behavior |
| :--- | :--- | :--- |
| `POST /api/v1/orgs/{orgId}/integrations/github/installations/start` | `owner`, `admin`; `10/min` | Fails closed (`503`) if disabled. Issues CSPRNG `ss_ghs_...` state (`10m` TTL), audits `github.installation_started`, returns `{ "install_url", "expires_at" }`. |
| `POST /api/v1/orgs/{orgId}/integrations/github/callback` | `owner`, `admin`; `10/min` | Fails closed (`503`) if disabled. Accepts `{ state, installation_id, code, setup_action }`. Atomically consumes single-use state first, exchanges OAuth code, verifies GitHub user controls `installation_id`, fetches installation via App JWT, associates installation atomically with `github.installation_connected` audit log. Returns `200` `GitHubInstallation`. |
| `GET /api/v1/orgs/{orgId}/integrations/github/installations` | `owner`, `admin`, `member`, `viewer` | Lists active (`uninstalled_at IS NULL`) installations for the organization (paginated). |
| `DELETE /api/v1/orgs/{orgId}/integrations/github/installations/{installationId}` | `owner`, `admin`; `10/min` | Fails closed (`503`) if disabled. Fetches org-scoped installation, calls GitHub `DELETE /app/installations/{id}` (`204`/`404`), then transactionally sets `uninstalled_at = NOW()` + records `github.installation_uninstalled`. Returns `204`. |

---

## 5. OAuth & Installation Verification Flow

1. **Start:** Authenticated org `owner`/`admin` calls `.../start`. SecureStack generates 32 random bytes (`ss_ghs_<base64>`), stores only SHA-256(`state`) + `(organization_id, user_id, expires_at = NOW() + 10m)`, and returns `https://github.com/apps/<slug>/installations/new?state=...`.
2. **GitHub Installation & OAuth:** User approves installation on GitHub; GitHub returns `installation_id`, `code`, `state`, and `setup_action`. (`setup_action == "request"` is rejected with `422` because org-owner approval on GitHub has not occurred yet.)
3. **Callback Verification Sequence:**
   - Reject missing `state`, non-positive `installation_id`, or empty `code` (`422`).
   - Atomically update `github_install_states SET consumed_at = NOW() WHERE organization_id = $1 AND user_id = $2 AND state_hash = $3 AND consumed_at IS NULL AND expires_at > NOW()` (`403` on miss/replay/expiry/wrong user; `404` for wrong org via `requireOrgRole`).
   - Exchange `code` at `https://github.com/login/oauth/access_token` (held briefly in `[]byte`, `defer clear(userTok)`).
   - Call `GET https://api.github.com/user` and paginated `GET https://api.github.com/user/installations` with `userTok`, confirming `installation_id` belongs to the installing user and matching `app_id` (audits `github.installation_verification_denied` and returns `403` if spoofed).
   - Call `GET https://api.github.com/app/installations/{id}` with a `9m` RS256 App JWT (`iat = now - 60s`), confirming matching `id`, `app_id`, valid account fields, and non-suspended status (`422` if suspended).
   - Execute `AssociateGitHubInstallation` inside one `WithTenantTx` transaction inserting/updating `github_installations` and writing `github.installation_connected` to `audit_logs`. Cross-org `github_installation_id` collisions return `409 CONFLICT`.

---

## 6. Security Controls Implemented

- **No unverified `installation_id` trust:** User OAuth ownership (`VerifyUserInstallation`) + App-authenticated installation lookup (`GetInstallation`) both execute before persistence.
- **No partial trust on GitHub failures:** State is consumed prior to GitHub calls; any OAuth `401`, API `502`, identity mismatch, or suspended check aborts before touching `github_installations`.
- **No persisted tokens or secrets in logs:** User OAuth tokens exist only in RAM (`clear()`ed immediately); private key PEM bytes are cleared after signer init in `cmd/api/main.go`; tests assert zero occurrences of states, OAuth codes, or OAuth tokens in captured `slog` output.
- **Host allowlisting & SSRF protection:** Production `*githubapp.Client` enforces `netguard.SafeHTTPClient(nil, []string{"api.github.com"})` and `netguard.SafeHTTPClient(nil, []string{"github.com"})` (`PinnedDialer` + hop-0 & redirect host allowlist).
- **Strong startup key hygiene:** Rejects non-RSA keys, `<2048`-bit RSA keys, malformed PEM, and known placeholder client secrets in non-dev mode.
- **Multi-tenant PostgreSQL isolation:** `FORCE RLS` via `app.current_org_id`, role masking (`404` for non-members), and active installation uniqueness (`uq_github_installations_active_ext_id`).

---

## 7. Verification Results

Executed sequentially on 2026-12-18 against Go `1.25` and local PostgreSQL `16.4`:

| Check | Outcome | Observed Scope & Result |
| :--- | :--- | :--- |
| PostgreSQL `16.4` Migrations (`000001`..`000004`) | **PASSED** | Applied cleanly (`ON_ERROR_STOP=1`) to temporary scratch database `securestack_test` as `securestack_owner` (dropped on exit). |
| Live PostgreSQL `16` Integration Tests (`internal/store`) | **PASSED** (`3/3`) | `TestPGGitHubStageAIntegration` (`0.34s`), `TestPGPhase0SecurityHardeningIntegration` (`0.62s`), `TestPGStoreCreateProjectIntegration` (`0.09s`) all passed (`1.924s` total). |
| `go test -count=1 ./...` | **PASSED** (`13/13` packages with tests) | `cmd/api` (`5.179s`), `internal/advisory` (`0.070s`), `internal/auth` (`5.636s`), `internal/config` (`0.990s`), `internal/githubapp` (`3.335s`), `internal/httpapi` (`8.769s`), `internal/netguard` (`0.074s`), `internal/scanner` (`3.244s`), `internal/scanner/dependency` (`0.094s`), `internal/scanner/secrets` (`0.111s`), `internal/storage` (`0.142s`), `internal/store` (`0.855s`, 3 live PG tests skipped without env vars when running package-wide), `internal/worker` (`1.107s`). |
| `go test -race ./...` | **PASSED** (`13/13` packages with tests) | Passed cleanly with zero data races in `1m50s`. |
| `go build ./cmd/...` & `go vet ./...` | **PASSED** | Clean build and static analysis across `cmd/api`, `cmd/worker`, `cmd/admin`, and all internal packages (`59s`). |
| Frontend tests & production build | **NOT RUN** | Zero files modified under `web/` during Stage A (`git status --short`). |
| Live GitHub.com end-to-end handshake | **UNTESTED** | Not tested against live GitHub.com (no real GitHub App credentials created per Stage A restrictions); verified against strict `httptest` GitHub API/OAuth mocks and real RSA-2048 keys. |

---

## 8. Remaining Risks & Deferred Functionality

- **Remaining Risks:**
  1. **Local dev `securestack` DB migration:** Migration `000004_github_app_stage_a.up.sql` was verified on clean `securestack_test`; operators must apply `000004` to live/dev databases before enabling `SECURESTACK_GITHUB_APP_ENABLED=true`.
  2. **Suspended / uninstalled installations between webhooks:** Until Stage E webhook handling (`installation.suspend`, `installation.deleted`) is implemented, local installation state stays `active` until manual disconnect (`DELETE`) or Stage B sync checks `GET /app/installations/{id}`.
  3. **Uninstall rollback edge case:** On `DELETE .../installations/{id}`, if GitHub returns `204`/`404` and PostgreSQL is momentarily unavailable immediately after, the user must retry disconnect (idempotent `404` handling on GitHub ensures retry succeeds safely).
- **Deferred to Later Stages (Not Implemented in Stage A):**
  - **Stage B:** Repository discovery sync (`github_repositories`), repository search endpoints, and single-repository-per-project linking (`project_repository_connections`) + verified legacy PAT purge.
  - **Stage C:** Installation access token minting (`repository_ids` scoped) in `worker` and commit-SHA extension in `internal/scanner/gitfetch.go`.
  - **Stage D:** Manual scan initiation validation against GitHub-connected projects and `commit_sha` / `target_commit_sha` API enhancements.
  - **Stage E:** `POST /api/v1/webhooks/github`, raw-body HMAC-SHA256 verification, `webhook_deliveries` deduplication/retention (`30d`/`90d`), tracked-branch push filtering, and revocation webhooks.
  - **Stage F:** React 18 UI pages/panels (`/settings/integrations`, `/integrations/github/callback`, project linking, scan polling).
