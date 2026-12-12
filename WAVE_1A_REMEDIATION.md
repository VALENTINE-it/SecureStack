# SecureStack — Wave 1A Critical Security Remediation Report

**Remediation Date:** 2026-12-12  
**Scope:** Wave 1A Critical Security Fixes ONLY (`SS-001`, `SS-002`, `SS-005`)  
**Out-of-Scope (Intentionally Unmodified):** `SS-003`, `SS-004`, `SS-006`–`SS-016`, `SS-W01`–`SS-W02`

---

## 1. Executive Summary

Wave 1A addressed the three critical authentication, command-execution, and credential-cryptography blockers identified in [SECURITY_AUDIT.md](file:///home/valentine/projects/SecureStack/SECURITY_AUDIT.md):
- **`SS-001` (Critical):** Eliminated `/bin/sh` `GIT_ASKPASS` shell interpolation in Git credential delivery by switching to an ephemeral, shell-free `0600` `GIT_CONFIG_GLOBAL` `http.<origin>.extraHeader` Basic Auth file carrying base64-encoded credentials (`[A-Za-z0-9+/=]`), plus fail-safe wiping/cleanup and error scrubbing.
- **`SS-002` (Critical):** Hardened `config.Load`, `cmd/{api,worker,admin}`, `docker-compose.yml`, `migrations/000002_rls_and_roles.up.sql`, and `web/src/pages/LoginPage.tsx` so production always fails closed on missing/invalid DB URLs, missing secrets, or legacy dev defaults, never falls back silently to `MemStore` or a seeded owner account, removes static DB passwords and dev flags from Compose/migrations, and initializes frontend login inputs empty.
- **`SS-005` (High):** Fixed `PGStore.CreateProject` and `MemStore.CreateProject` to preserve caller-generated project UUIDs used as AES-256-GCM Additional Authenticated Data (`orgID + ":" + projectID`) for Git PAT encryption, ensuring persisted IDs match worker PAT decryption AAD.

**Git State:** Zero commits or pushes performed (`HEAD` untouched).  
**External Dependencies Added:** None.

---

## 2. Findings Addressed & Final Wave 1A Status

| Finding ID | Severity | Remediation Outcome | Notes |
| :--- | :---: | :--- | :--- |
| **SS-001** | Critical | **Remediated** | Verified with real `git clone` against local Smart-HTTP `git upload-pack` server across 7 adversarial PAT payloads + error/cleanup verification (`internal/scanner/gitfetch_test.go`). Note: worker container `noexec` on `/tmp/scans` is unaffected by shell-less `cred.cfg` data files, though worker workspace path/Dockerfile alignment remains in Wave 3 (`SS-004`). |
| **SS-002** | Critical | **Remediated** | Verified by Go unit tests (`internal/config/config_test.go`, `cmd/api/main_test.go`), React Testing Library (`web/src/__tests__/loginPage.test.tsx`), `tsc -b && vite build`, and repo-wide grep scan (`0` legacy secrets or `GIT_ASKPASS` shell scripts in non-test runtime files). **Important operational note:** If any previously committed legacy dev secrets were ever deployed outside an isolated local sandbox, operators MUST treat them as compromised and rotate them out-of-band (rotation has not been performed by this code-only change). |
| **SS-005** | High | **Partially Remediated (Unit-Verified; Live PG Pending)** | Caller UUID preservation and AES-256-GCM AAD roundtrip verified across `MemStore`, HTTP API `CreateProject -> worker`, `worker.processScan`, and `buildCreateProjectInsert` SQL bind inspection. Live PostgreSQL 16 integration test `TestPGStoreCreateProjectIntegration` was **skipped** because no local PostgreSQL server or Docker daemon is available (`SECURESTACK_TEST_DATABASE_URL` unset). |

---

## 3. Root Causes

1. **`SS-001` Root Cause:** [gitfetch.go](file:///home/valentine/projects/SecureStack/internal/scanner/gitfetch.go) formatted an executable `/bin/sh` `askpass.sh` script using Go `%q` (which emits double-quoted Go strings where `$(...)`, backticks, and `$VAR` expand inside `/bin/sh`).
2. **`SS-002` Root Cause:** [config.go](file:///home/valentine/projects/SecureStack/internal/config/config.go) relied on hardcoded 32-byte development keys when `allowDevDefaults=true` and performed no blocklist validation against legacy defaults; [cmd/api/main.go](file:///home/valentine/projects/SecureStack/cmd/api/main.go) enabled `allowDevDefaults` when `SECURESTACK_USE_MEMSTORE=true` and silently booted a seeded `MemStore` (`alex@acmelabs.dev` / `correct-horse-battery-staple`) whenever `SECURESTACK_DATABASE_URL == ""`; [docker-compose.yml](file:///home/valentine/projects/SecureStack/docker-compose.yml) enabled `SECURESTACK_DEV_MODE=true` with static DB URLs matching [000002_rls_and_roles.up.sql](file:///home/valentine/projects/SecureStack/migrations/000002_rls_and_roles.up.sql); and [LoginPage.tsx](file:///home/valentine/projects/SecureStack/web/src/pages/LoginPage.tsx) initialized email/password React state with dev credentials.
3. **`SS-005` Root Cause:** [handlers_project.go](file:///home/valentine/projects/SecureStack/internal/httpapi/handlers_project.go) pre-generated `proj.ID = uuid.New()` and encrypted the PAT using AAD `orgID + ":" + proj.ID`, but [PGStore.CreateProject](file:///home/valentine/projects/SecureStack/internal/store/pgstore.go) omitted `id` from `INSERT INTO projects` (allowing PostgreSQL `gen_random_uuid()` to pick a different UUID) and [MemStore.CreateProject](file:///home/valentine/projects/SecureStack/internal/store/memstore.go) unconditionally overwrote `p.ID = uuid.New()`.

---

## 4. Files Modified & Created

### Modified Application, Migration, Config & Audit Files
- [internal/scanner/gitfetch.go](file:///home/valentine/projects/SecureStack/internal/scanner/gitfetch.go) — Removed `askpass.sh` / `GIT_ASKPASS`; implemented origin-scoped `GIT_CONFIG_GLOBAL` `http.<origin>.extraHeader` Basic Auth (`writeBasicAuthGitConfig`), `wipeAndRemoveFile`, and expanded `scrubSecretFromBytes` (raw, base64, URL-escaped).
- [internal/config/config.go](file:///home/valentine/projects/SecureStack/internal/config/config.go) — Added `DevMode`, `DevSeed`, `IsDevModeEnv()`, strict `validateDatabaseURL`, precomputed SHA-256 `knownInsecureSecretHashes` + placeholder checks, rejection of `UseMemStore`/`DevSeed` in production, and CSPRNG ephemeral dev secret generation when `allowDevDefaults=true`.
- [cmd/api/main.go](file:///home/valentine/projects/SecureStack/cmd/api/main.go) — Extracted fail-closed `initStore(...)`; gated `config.Load` strictly on `config.IsDevModeEnv()`; removed silent `DatabaseURL == ""` `MemStore` fallback and hardcoded owner password from `seedDevMemStore` (now behind `DevMode && UseMemStore && DevSeed`).
- [cmd/worker/main.go](file:///home/valentine/projects/SecureStack/cmd/worker/main.go) — Updated to `config.Load(config.IsDevModeEnv())` and enforced `DatabaseURL != ""` / `!UseMemStore`.
- [cmd/admin/main.go](file:///home/valentine/projects/SecureStack/cmd/admin/main.go) — Updated to `config.Load(config.IsDevModeEnv())` and enforced `DatabaseURL != ""` / `!UseMemStore`.
- [docker-compose.yml](file:///home/valentine/projects/SecureStack/docker-compose.yml) — Removed `SECURESTACK_DEV_MODE=true` and all hardcoded secrets/passwords; enforced `${VAR:?required}` env inputs and mounted `init-role-passwords.sh`.
- [migrations/000002_rls_and_roles.up.sql](file:///home/valentine/projects/SecureStack/migrations/000002_rls_and_roles.up.sql) — Removed static `PASSWORD '...'` literals from `CREATE ROLE securestack_api`, `securestack_worker`, and `securestack_advisory_sync`.
- [web/src/pages/LoginPage.tsx](file:///home/valentine/projects/SecureStack/web/src/pages/LoginPage.tsx) — Cleared pre-filled email/password state to `''`, added accessible `htmlFor`/`id` bindings and neutral placeholders.
- [internal/store/memstore.go](file:///home/valentine/projects/SecureStack/internal/store/memstore.go) — Preserved non-nil `p.ID` on `CreateProject` (rejecting duplicate IDs with `ErrConflict`) and defensively copied credential byte slices.
- [internal/store/pgstore.go](file:///home/valentine/projects/SecureStack/internal/store/pgstore.go) — Added `buildCreateProjectInsert` and updated `CreateProject` to persist caller `p.ID` explicitly (`INSERT INTO projects (id, ...)`).
- [internal/httpapi/handlers_project.go](file:///home/valentine/projects/SecureStack/internal/httpapi/handlers_project.go) — Verified persisted `created.ID == proj.ID` in `handleCreateProject`.
- [SECURITY_AUDIT.md](file:///home/valentine/projects/SecureStack/SECURITY_AUDIT.md) & [SECURITY_GAPS.md](file:///home/valentine/projects/SecureStack/SECURITY_GAPS.md) — Non-destructive Wave 1A status annotations preserving all original evidence.

### New Supporting Deployment & Regression Test Files
- [docker/init-role-passwords.sh](file:///home/valentine/projects/SecureStack/docker/init-role-passwords.sh) — Injects DB role passwords from required environment variables via `psql -v` on Postgres bootstrap.
- [docker-compose.dev.yml](file:///home/valentine/projects/SecureStack/docker-compose.dev.yml) — Explicit opt-in local development Compose override (`SECURESTACK_DEV_MODE=true`, ephemeral runtime dev keys).
- [.env.example](file:///home/valentine/projects/SecureStack/.env.example) — Documented secret template with empty values.
- [internal/scanner/gitfetch_test.go](file:///home/valentine/projects/SecureStack/internal/scanner/gitfetch_test.go)
- [internal/config/config_test.go](file:///home/valentine/projects/SecureStack/internal/config/config_test.go)
- [cmd/api/main_test.go](file:///home/valentine/projects/SecureStack/cmd/api/main_test.go)
- [internal/store/store_test.go](file:///home/valentine/projects/SecureStack/internal/store/store_test.go)
- [internal/worker/worker_pat_test.go](file:///home/valentine/projects/SecureStack/internal/worker/worker_pat_test.go)
- [internal/httpapi/server_test.go](file:///home/valentine/projects/SecureStack/internal/httpapi/server_test.go) (`TestCreateProjectPreservesIDForWorkerPATDecryption` added)
- [web/src/__tests__/loginPage.test.tsx](file:///home/valentine/projects/SecureStack/web/src/__tests__/loginPage.test.tsx)

---

## 5. Technical Explanation of Each Correction

1. **`SS-001` (Shell-Free Git Credentials):** `CloneGitRepository` now derives an origin prefix (`scheme://host/`), rejects any control/INI metacharacters in `origin`, and encodes `x-access-token:<token>` using standard Base64 directly into a `[]byte` config buffer written with `0600` inside a `0700` temp directory (`GIT_CONFIG_GLOBAL=<auxDir>/cred.cfg`). Because Base64 contains exclusively `[A-Za-z0-9+/=]`, no PAT bytes can inject shell commands (`git` sends the header directly via libcurl without invoking `/bin/sh`), INI sections, or HTTP headers. `cred.cfg` is zero-wiped and unlinked immediately after `cmd.Run()` and in `defer`; `git rev-parse HEAD` uses `GIT_CONFIG_GLOBAL=/dev/null`; and `cmd.Run()` errors scrub raw, base64, Basic-base64, and URL-encoded forms of the token.
2. **`SS-002` (Fail-Closed Config & Zero Static Secrets):** Production (`SECURESTACK_DEV_MODE != "true"`) rejects `SECURESTACK_USE_MEMSTORE=true`, rejects `SECURESTACK_DEV_SEED=true`, validates both DB URLs for scheme/host/non-empty non-placeholder password, requires `JWTKeys`/`CredentialKey`/`SecretPepper` of proper byte length, and blocks SHA-256 hashes of all known legacy dev strings as well as placeholder markers (`dev-only`, `dev_only`, `change_me`, `changeme`, `placeholder`). Explicit dev mode (`SECURESTACK_DEV_MODE=true`) generates ephemeral CSPRNG 32-byte keys at startup when omitted. `cmd/api` only seeds a dev `MemStore` when `DevMode && UseMemStore && DevSeed` are all explicitly true.
3. **`SS-005` (Project ID Preservation):** Both `MemStore.CreateProject` and `PGStore.CreateProject` accept caller-supplied non-nil `p.ID` (defaulting to `uuid.New()` only when `p.ID == uuid.Nil`), preserving the exact `orgID:projID` AAD used by `CredentialCipher.Encrypt` through PostgreSQL `INSERT ... VALUES ($1, ...)` / `WithTenantTx` rollback safety all the way to `worker.processScan`.

---

## 6. Regression Tests Added

- **`SS-001`:**
  - `TestCloneGitRepository_AdversarialPATsNoShellExecution` (7 adversarial subtests: `$(...)`, backticks, double/single quotes, semicolons, `$VAR`, newlines+INI injection, metacharacters against real `git clone` + local Smart-HTTP `git upload-pack` server verifying zero canary files, exact Basic Auth PAT receipt, `.git/` removal, and `auxDir` cleanup).
  - `TestCloneGitRepository_FailureCleanupAndCredentialScrubbing` (401 error response echoing raw + base64 PAT; verifies error scrubbing and `auxDir`/`cred.cfg` removal on failure).
  - `TestCloneGitRepository_RejectsUnsafeURLAndBranch` (verifies `CloneGitRepository` blocks `http://127.0.0.1` and `-u=` branch refs).
- **`SS-002`:**
  - `TestLoadProductionFailsWhenDatabaseURLMissingOrInvalid`
  - `TestLoadProductionFailsWhenSecretsMissing`
  - `TestLoadProductionRejectsKnownDevelopmentSecrets`
  - `TestLoadProductionRejectsMemStoreAndDevSeed`
  - `TestLoadProductionAcceptsStrongConfig`
  - `TestLoadExplicitDevModeGeneratesEphemeralRandomSecrets`
  - `TestInitStoreProductionNeverFallsBackToMemStoreOrSeedsAccount`
  - `TestInitStoreExplicitDevModeControlsSeeding`
  - `LoginPage credential hygiene` (`web/src/__tests__/loginPage.test.tsx`: empty inputs, absence of legacy credentials, normal submit).
- **`SS-005`:**
  - `TestMemStoreCreateProjectPreservesIDAndPATAAD`
  - `TestPGStoreCreateProjectSQLPreservesID`
  - `TestPGStoreCreateProjectIntegration` (live PG test gated on `SECURESTACK_TEST_DATABASE_URL`)
  - `TestCreateProjectPreservesIDForWorkerPATDecryption` (`internal/httpapi/server_test.go`)
  - `TestWorkerProcessScanDecryptsPreservedProjectPAT` (`internal/worker/worker_pat_test.go`, covering preserved AAD success + mismatched AAD `CREDENTIAL_ERROR`)

---

## 7. Exact Verification Commands & Results

1. **Pre-config-hash-cleanup verbose checks (before replacing literal blocklist strings with precomputed SHA-256 digests in `config.go`):**
   - `go test -v -race ./internal/scanner`: **PASS** (`3.556s`, all `ExtractArchive` + 3 `CloneGitRepository` test suites / 7 adversarial subtests passed).
   - `go test -v -race ./internal/httpapi ./internal/worker ./internal/store`: **PASS** (`TestPGStoreCreateProjectIntegration` skipped because `SECURESTACK_TEST_DATABASE_URL` not set).
2. **Post-final-edit Go binary build & full Go test suite (`cmd/` + all packages):**
   - `cd /home/valentine/projects/SecureStack && go build ./cmd/...`: **PASS** (exit `0`).
   - `cd /home/valentine/projects/SecureStack && go test ./...`: **PASS** (exit `0`; all 11 tested packages passed, `cmd/admin`, `cmd/worker`, `internal/{advisory,db,retention,tenant}` have `[no test files]`).
   - `cd /home/valentine/projects/SecureStack && go test -race ./...`: **PASS** (exit `0`; all 11 tested packages passed under race detector).
3. **Frontend verification:**
   - `cd /home/valentine/projects/SecureStack/web && npm test -- --run --testTimeout=15000`: **PASS** (`5` test files / `7` tests passed: `authClient.test.ts`, `loginPage.test.tsx`, `findingsTriage.test.tsx`, `overview.test.tsx`, `themeSwitch.test.tsx`). *(Requires `--testTimeout=15000` on this host due to `findingsTriage.test.tsx` slow jsdom `userEvent.type` taking ~12.9s under parallel load.)*
   - `cd /home/valentine/projects/SecureStack/web && npm run build`: **PASS** (`tsc -b && vite build`, 60 modules).
4. **Secret & shell-artifact scan across runtime files:**
   - `grep -rn "dev-only-jwt-signing-secret\|dev-only-aes256\|dev-only-hmac\|dev_only_change_me\|change_me_owner\|alex@acmelabs\.dev\|correct-horse-battery-staple\|GIT_ASKPASS\|askpass\.sh" cmd/ internal/ migrations/ docker/ docker-compose*.yml web/src/ --exclude="*_test.go" --exclude="*.test.*" --exclude="mockData.ts"`: **CLEAN** (zero matches).

---

## 8. Tests Not Executed and Why

- **`TestPGStoreCreateProjectIntegration` (`SKIPPED`):** Not executed against a live PostgreSQL 16 database because this environment has no local PostgreSQL server installed and no access to `/var/run/docker.sock` (`permission denied`), so `SECURESTACK_TEST_DATABASE_URL` could not be provisioned.
- **Docker Compose end-to-end boot:** Not executed due to Docker daemon socket permission denial (`SS-004` container runtime fixes also remain out-of-scope for Wave 1A).

---

## 9. Remaining Risks & Limitations

1. **Legacy Secret Rotation:** Previously exposed default keys/passwords were removed from code, Compose, and migrations; if those legacy strings were ever deployed in any non-isolated environment, operators must rotate JWT signing keys, AES credential master keys (and re-encrypt stored PATs), HMAC peppers, and PostgreSQL role passwords.
2. **Remaining Audit Findings (Unmodified by Wave 1A Design):** `SS-003` (DB queue/retention permissions), `SS-004` (Dockerfile Go version & read-only `/tmp` mounts), `SS-006`–`SS-016`, and `SS-W01`–`SS-W02` remain open pending Wave 1B / Wave 2 / Wave 3 authorization.
3. **Go Memory Zeroization:** As noted in `SECURITY_REQUIREMENTS.md` §5.4, temporary Go `string` values (e.g., inside `scrubSecretFromBytes` for URL escaping) remain subject to Go GC semantics.
