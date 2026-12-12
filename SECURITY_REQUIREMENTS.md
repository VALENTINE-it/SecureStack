# SecureStack — Security Requirements & Threat Model

**Version:** 1.1 (MVP — Phase 0.1 Finalized)  
**Target Stack:** Go 1.22+, React 18 + Vite (TypeScript), PostgreSQL 16, REST (`/api/v1`), Docker

---

## 1. Core Security Principles

1. **Deny by Default:** Unauthenticated requests, soft-deleted tenant lookups, and unauthorized org/role operations fail closed.
2. **Defense in Depth:** Multi-tenant isolation is enforced independently at HTTP middleware, PostgreSQL Row-Level Security (`NOBYPASSRLS` with split least-privilege DB roles `securestack_api`, `securestack_worker`, `securestack_advisory_sync`), hardened `SECURITY DEFINER` queue functions, and composite foreign keys.
3. **Zero-Prefix `[REDACTED]` & Zero Raw Secret Persistence:** Detected customer secrets are replaced completely with `[REDACTED]` (zero prefix/suffix characters) and HMAC-fingerprinted in worker memory prior to emission and are **never** written to PostgreSQL, disk caches, logs, or API payloads. Go memory-zeroization limitations are explicitly documented and mitigated.
4. **Zero Untrusted Code Execution & Network Isolation:** Dependency scanners never invoke package managers or build hooks; Git clones strictly isolate environment/config/submodules and route HTTPS through an in-process pinned-IP SSRF-filtering `CONNECT` proxy with redirects disabled.
5. **Least Privilege:** Containers run as non-root UID `65532` with dropped capabilities, read-only root filesystems, disabled core dumps/tracebacks, and scoped secrets.

---

## 2. Authentication & Session Security

### 2.1 Password Hashing & Policy
- **Algorithm:** Argon2id (`golang.org/x/crypto/argon2`) with baseline parameters:
  - Time cost (`t`): `3`
  - Memory (`m`): `64 MiB` (`65536 KiB`)
  - Parallelism (`p`): `2`
  - Salt length: `16 bytes` (CSPRNG)
  - Key length: `32 bytes`
- **Password Policy:** Minimum `12` characters, maximum `128` characters (bounded to mitigate DoS during hashing).
- **Timing Attack & Enumeration Mitigation:**
  - Password verification uses constant-time comparison (`crypto/subtle.ConstantTimeCompare`).
  - On login with an unknown email, execute a dummy Argon2id computation so response latency matches valid-user failures; always return generic `401 INVALID_CREDENTIALS`.
  - Registration checks email uniqueness and never leaks whether an account exists during login or invitation flows beyond explicit registration conflict handling (or generic error if configured).

### 2.2 JWT Access Tokens & Keyring Rotation
- **Signing & Keyring (`kid`):** `HS256` with minimum 256-bit (32-byte) server secrets configured via `SECURESTACK_JWT_KEYS` (`kid -> secret` keyring) and `SECURESTACK_JWT_ACTIVE_KID`. Every minted JWT carries a `kid` header.
- **Zero-Downtime Rotation Lifecycle:**
  1. Add new key `k2` to verification keyring while signing with `k1`.
  2. Switch `SECURESTACK_JWT_ACTIVE_KID=k2` so newly minted tokens use `k2` while `k1` remains valid during the `15m` access token overlap window.
  3. Remove `k1` after `>= 15m`; tokens signed with retired `k1` or any unknown `kid` are immediately rejected with `401`.
- **Strict Validation:** Reject `alg: none`, asymmetric algorithm confusion, missing/unknown `kid`, expired `exp`, or mismatched `iss` (`"securestack"`) / `aud` (`"securestack-api"`).
- **Claims:** `sub` (`user_id`), `iss`, `aud`, `iat`, `exp`, `jti`. (Permissions and org roles are **not** cached in JWTs; they are queried per request so role revocations and soft deletions take effect immediately.)
- **Lifetime:** `15 minutes`.
- **Frontend Storage:** Stored **only in JavaScript memory** (never `localStorage` or `sessionStorage`).

### 2.3 Refresh Tokens, Atomic Rotation & Concurrent Reuse Detection
- **Format:** `32 bytes` from `crypto/rand`, base64url-encoded; only its `SHA-256` digest is stored in `refresh_tokens.token_hash`.
- **Cookie Attributes:**
  - `HttpOnly`
  - `Secure` (enabled in all non-local TLS environments)
  - `SameSite=Strict`
  - `Path=/api/v1/auth`
  - `Max-Age=604800` (7 days)
- **Atomic Rotation & Concurrent Race Handling:**
  - `POST /api/v1/auth/refresh` executes a single atomic conditional update:
    ```sql
    UPDATE refresh_tokens
    SET used_at = NOW()
    WHERE token_hash = $1 AND used_at IS NULL AND revoked_at IS NULL AND expires_at > NOW()
    RETURNING id, user_id, family_id;
    ```
  - Under concurrent refresh requests presenting the same token, PostgreSQL row-level locking guarantees **at most one** transaction wins and issues a successor token sharing `family_id`.
  - **Reuse Detection:** Any concurrent loser or replay sees `0` rows updated on a known `token_hash` where `used_at IS NOT NULL` or `revoked_at IS NOT NULL`, immediately revokes **all** tokens in that `family_id` (including the token just issued by a concurrent winner), logs `auth.refresh_token_reuse_detected` in `audit_logs`, clears the cookie, and returns `401`.
- **CSRF Protection:** Cookie-bearing endpoints (`/api/v1/auth/refresh`, `/api/v1/auth/logout`) require `SameSite=Strict` plus strict `Origin` (or `Referer`) validation against configured frontend origin(s), rejecting mismatched cross-origin requests with `403`.

### 2.4 Invitation & Password-Reset Token Security (No SMTP)
SecureStack has **no SMTP / email integration** in MVP. Both invitations and password resets rely on cryptographically random, hashed, expiring, single-use, revocable tokens delivered out-of-band:
- **Organization Invitations (`organization_invitations`):**
  - `32 bytes` CSPRNG (`ss_inv_<base64url>`), stored strictly as `SHA-256` digest (`token_hash BYTEA UNIQUE`), `7-day` TTL (`chk_org_invite_expiry_window`).
  - Raw `invite_token` is returned **once** on `POST /api/v1/orgs/{orgId}/invitations` (`201 Created`) for manual sharing and never re-exposed in `GET /invitations` or logs.
  - Single-use (`accepted_at` set atomically; email must match authenticated user's email or fail `403`) and revocable by `admin`+ via `DELETE /api/v1/orgs/{orgId}/invitations/{invitationId}` (`revoked_at = NOW()`).
- **Password Reset Tokens (`password_reset_tokens`):**
  - **Cross-Tenant Account Takeover Prevention:** Because users are global across organizations, organization `owner`/`admin` users **must never** be able to trigger or receive password-reset tokens for users via tenant APIs, and unauthenticated endpoints must never mint or return reset tokens.
  - **Operator-Initiated Issuance (`cmd/admin`):** Operators mint a `32-byte` CSPRNG token (`ss_rst_<base64url>`), store only its `SHA-256` digest in `password_reset_tokens` with `issued_by_operator`, revoke all prior active reset tokens for that `user_id`, set `expires_at` (`1 hour` default, max `24 hours`), and print the one-time token/URL solely to the operator terminal (never to structured app logs).
  - **Redemption (`POST /api/v1/auth/password-reset/confirm`):** Atomically verifies `used_at IS NULL AND revoked_at IS NULL AND expires_at > NOW()`, updates Argon2id `password_hash`, sets `used_at = NOW()`, revokes all active `refresh_tokens` and any remaining `password_reset_tokens` for `user_id`, and writes `auth.password_reset_completed` to `audit_logs`.
- **Authenticated Password Change (`POST /api/v1/auth/password/change`):** Verifies current password via Argon2id + constant-time compare, updates hash, revokes other active refresh token families, and logs `auth.password_changed`.

### 2.5 Rate Limiting
| Endpoint Group | Limit (Per IP / Key) |
| :--- | :--- |
| `POST /api/v1/auth/login`, `/register` | `10 req / min` (burst `5`) |
| `POST /api/v1/auth/password-reset/confirm` | `5 req / min` per IP |
| `POST /api/v1/auth/password/change` | `5 req / min` per user |
| `POST /api/v1/auth/refresh` | `30 req / min` |
| `POST /api/v1/invitations/{token}/accept` | `10 req / min` |
| `POST .../scans` & `.../scans/upload` | `20 req / min` per user + max `3` concurrent active scans per org |
| General authenticated API | `300 req / min` per user |

---

## 3. Authorization & Multi-Tenant Isolation Controls

1. **Tenant Verification & Soft-Delete Cutoff First:** All `/api/v1/orgs/{orgId}/...` routes verify active `organizations` (`deleted_at IS NULL`) and `organization_memberships` for `(orgId, currentUserID)`. Non-members and soft-deleted organizations/projects always receive `404 Not Found` (preventing org/project UUID enumeration).
2. **Role Enforcement:** Every handler declares allowed roles per the RBAC matrix (`owner`, `admin`, `member`, `viewer`). Privilege escalations (`admin` attempting to grant `owner` or remove an `owner`) fail with `403 Forbidden`.
3. **Last-Owner Protection:** Demoting or removing the sole `owner` of an organization is blocked transactionally (`SELECT ... FOR UPDATE` on `owner` rows) with `409 Conflict`.
4. **PostgreSQL RLS & Split-Role Enforcement:**
   - `cmd/api` (`securestack_api`), `cmd/worker` (`securestack_worker`), and the OSV syncer (`securestack_advisory_sync`) connect with distinct least-privilege roles (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`); `REVOKE CREATE ON SCHEMA public FROM PUBLIC` is enforced.
   - Every tenant query executes inside `WithTenantTx(ctx, orgID, fn)` setting transaction-local `SET LOCAL app.current_org_id = '<org_uuid>'`, preventing pooled `pgxpool` connections from leaking tenant context.
   - `FORCE ROW LEVEL SECURITY` ensures even table-level mismatches fail closed; `audit_logs` and `finding_events` deny `UPDATE`/`DELETE` via `GRANT` restrictions.
   - Composite foreign keys `(organization_id, parent_id)` prevent cross-tenant linking.
5. **Hardened `SECURITY DEFINER` Queue Functions:**
   - `claim_next_scan` and `fail_exhausted_scans` are owned by `NOLOGIN` role `securestack_queue_definer` (zero `BYPASSRLS`), pin `SET search_path = pg_catalog, pg_temp`, schema-qualify all objects (`public.*`), revoke `PUBLIC` execute, grant `EXECUTE` solely to `securestack_worker` (never `securestack_api`), validate/bound inputs (`p_worker_id`, `p_max_org_running` `[1..10]`), exclude soft-deleted orgs/projects (`deleted_at IS NULL`), and return minimal IDs with zero dynamic SQL.

---

## 4. Vulnerability Severity Classification Standard

Canonical values: `critical`, `high`, `medium`, `low`, `info`.

| Severity | Dependency CVSS v3.1 Base Score | Fallback Advisory Label | Secrets Detection Rubric |
| :--- | :---: | :---: | :--- |
| `critical` | `9.0 – 10.0` | `CRITICAL` | Cloud root/IAM keys (AWS, GCP SA), private keys (`PEM`), prod payment keys (`sk_live_`) |
| `high` | `7.0 – 8.9` | `HIGH` | VCS/CI PATs (GitHub/GitLab), DB URIs with credentials, privileged SaaS API tokens |
| `medium` | `4.0 – 6.9` | `MEDIUM` / `MODERATE` | High-entropy generic `api_key`/`secret` with context, test payment keys, webhook secrets |
| `low` | `0.1 – 3.9` | `LOW` | Low-confidence matches in test/fixture paths or weak generic credential patterns |
| `info` | `0.0` | `INFO` / `NONE` | Informational advisories with no direct exploit score |

If an OSV advisory lacks both CVSS score and severity label, default to `medium` and record `metadata.severity_source = "fallback"`.

---

## 5. Secrets Redaction & Storage Specification

### 5.1 Zero Raw Secret Persistence Invariant
Raw detected secrets from scanned code must **never** be persisted in PostgreSQL, written to disk caches, emitted to stdout/stderr logs, included in Prometheus/health payloads, or returned in REST API responses.

### 5.2 HMAC-SHA256 Fingerprinting
To enable cross-scan deduplication without storing raw secrets or allowing offline dictionary reversal of short tokens:
```text
fingerprint = hex(HMAC-SHA256(
    key = SECURESTACK_SECRET_PEPPER, // >= 32-byte server-only env secret
    msg = organization_id + ":" + project_id + ":" + rule_id + ":" + file_path + ":" + raw_secret
))
```
Scoping the HMAC message by `organization_id` and `project_id` prevents cross-tenant correlation of identical credentials across different customers.

### 5.3 Zero-Prefix `[REDACTED]` Deterministic Redaction Rules
Applied inside `internal/scanner/secrets` before constructing `RawFinding`:
1. **Complete Zero-Prefix Redaction:** Every matched secret — regardless of length, vendor prefix, or key type — is replaced completely with `[REDACTED]`. **Zero** prefix characters (e.g., never `AKIA****[REDACTED]` or `ghp_`) and **zero** suffix characters may ever be retained or persisted.
2. **`redacted_preview` Invariant:** `findings.metadata.redacted_preview` is always strictly `"[REDACTED]"`.
3. **Private Keys (`PEM` blocks):** Multi-line PEM matches collapse to `"[REDACTED]"` (both `redacted_preview` and `redacted_snippet` are `"[REDACTED]"`), omitting header/body/footer secret material.
4. **Single-Line Snippet Sanitization (`redacted_snippet`):**
   - Extract only the single matched line (never multi-line context blocks that might contain adjacent unredacted secrets).
   - Run **all** secret redaction patterns across that line, merge overlapping/adjacent spans, and replace every match with `[REDACTED]` **before** truncating to `200` characters (ensuring truncation never leaks an unredacted tail or splits a placeholder).
   - Store in `findings.metadata.redacted_preview` and `findings.metadata.redacted_snippet`.

### 5.4 Memory-Zeroization Limitations & Compensating Controls
Go is a garbage-collected language with immutable `string` values and runtime-managed stacks; absolute cryptographic zeroization of all process RAM is not guaranteed by the Go runtime:
- **Known Runtime Limitations:**
  1. Go `string` values are immutable and cannot be overwritten in place without unsafe aliasing.
  2. Garbage collection timing is non-deterministic, and freed heap blocks are not automatically zeroed.
  3. Goroutine stack growth, `regexp` submatch slices, and standard-library/IO buffers may leave transient raw bytes in memory until overwritten.
- **Mandatory Compensating Controls:**
  1. Handle raw secret matches, decrypted PATs, and HMAC inputs as mutable `[]byte` buffers cleared via `defer clear(buf)` immediately after fingerprinting/signing.
  2. Never convert matched secret slices into Go `string` values except where transiently required, and never copy raw matches into structs, errors, or logs.
  3. Store cloned/extracted customer source strictly inside volatile `tmpfs` `/tmp/scans` (`noexec,nosuid,nodev`), remove `.git/` before scanning, and wipe `/tmp/scans/<scan_id>` via `defer os.RemoveAll`.
  4. Disable host swap, enforce `ulimit -c 0` (zero core dumps), set `GOTRACEBACK=none` (no variable/stack dumps on crash), and run containers with `cap_drop: [ALL]` and `no-new-privileges: true`.

### 5.5 Repository Credentials (Private Git PATs) Encryption
- **Cipher:** AES-256-GCM using a 32-byte master key (`SECURESTACK_CREDENTIAL_KEY`) identified by `credential_key_version` (supporting key rotation).
- **Nonce:** Fresh `12-byte` CSPRNG nonce per encryption (`credential_nonce`).
- **Additional Authenticated Data (AAD):** `organization_id + ":" + project_id` — binds ciphertext cryptographically to a single tenant and project.
- **API Write-Only & Immediate Soft-Delete Purge:** `POST` and `PATCH` project endpoints accept `repository_token` and set `has_repository_token: true` in responses. Decrypted PATs are **never** returned by any API endpoint, and soft-deleting a project or organization synchronously sets `encrypted_credential = NULL`, `credential_nonce = NULL`, and `credential_key_version = NULL` (`chk_project_deleted_no_credential`).
- **Safe Worker Git Injection:** Decrypted PATs are passed to `git clone` via an ephemeral `0700` `GIT_ASKPASS` helper script inside the scan's `0700` `tmpfs` directory (removed on exit), never via CLI flags (`ps` exposure), remote URLs (`https://token@...` in error logs), or inherited environment variables. Git stderr is scrubbed of credentials before storing `scans.error_message`.

### 5.6 `LocalBlobStore` Storage Security
- Persists uploaded scan archives only on local persistent storage (`SECURESTACK_BLOB_DIR`, `0700` dirs / `0600` files, owned by UID `65532`) behind `storage.BlobStore`.
- Keys are opaque, server-generated, and tenant-scoped (`orgs/<org_id>/scans/<scan_id>/<uuid>.blob`) — user-supplied filenames are never used on disk.
- Enforces canonical path containment inside `SECURESTACK_BLOB_DIR` (rejecting `..`, null bytes, and symlinks), atomic temp-file writes (`maxBytes + 1` cap, `fsync`, `os.Rename`), SHA-256 verification on `Open`, immediate deletion after extraction/terminal failure, and `24-hour` orphan reaper cleanup.

---

## 6. Threat Model — Risks & Mitigations

| # | Threat / Risk | Attack Vector | Mitigation Controls |
| :-: | :--- | :--- | :--- |
| 1 | **Cross-Tenant Data Leak (IDOR / SQL Bug)** | Manipulating `orgId`, `projectId`, or `findingId` in API calls; missing `WHERE` clause or pooled `pgxpool` session state. | Auth + membership middleware returning `404` (including soft-deleted tenants); PostgreSQL RLS (`NOBYPASSRLS`) via transaction-local `WithTenantTx` (`set_config(..., true)`); composite FKs `(organization_id, id)`. |
| 2 | **Git Remote Code Execution (RCE) & Submodule/Config Escape** | Malicious repo containing `.git/hooks/*`, `.gitmodules` local/ext URLs, symlinks, `core.fsmonitor`, or malicious system/global gitconfig. | Clean allowlisted `cmd.Env`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, isolated `0700` `HOME`, `GIT_ALLOW_PROTOCOL=https`; explicit `-c` flags (`protocol.allow=never`, `protocol.https.allow=always`, `protocol.file.allow=never`, `protocol.ext.allow=never`, `core.hooksPath=/dev/null`, `core.symlinks=false`, `core.fsmonitor=false`, `core.sshCommand=/bin/false`, `credential.helper=`, `filter.lfs.*=`, `submodule.recurse=false`, `transfer.fsckObjects=true`, `fetch.fsckObjects=true`); validated branch ref + `--`; `Setpgid: true` kill; immediate `.git/` removal pre-scan; non-root read-only container. |
| 3 | **SSRF, DNS Rebinding & Redirect Chains via `repository_url`** | User configures `http://169.254.169.254/...`, octal/decimal/IPv6-mapped IP literals, DNS rebinding TOCTOU between validation and `git`/`libcurl` connect, or 30x redirect to internal service. | Allow `https://` port `443` non-IP-literal hostnames only; route `git` HTTPS via in-process Go `CONNECT` proxy (`127.0.0.1`) that resolves DNS once, unmaps `::ffff:0:0/96`, checks full IPv4/IPv6 private/reserved/CGNAT/NAT64/link-local/ULA/multicast deny-lists, and dials the **exact validated IP literal**; disable Git redirects (`-c http.followRedirects=false`); Go HTTP clients enforce `CheckRedirect` (`<= 3` hops, `https://`, allowlisted host, auth strip, pinned-IP dialer per hop). |
| 4 | **Archive Bomb / Zip-Slip / Symlink Escape** | Uploading a `10 MB` zip expanding to `10 GB`, entries with `../../etc/cron.d`, or symlinks to `/etc/shadow`. | Enforce `50 MB` upload cap (`BlobStore` streaming), `250 MB` cumulative decompressed byte cap, `10,000` entry limit, depth `<= 32`, canonical path prefix check, and hard rejection of symlinks/hardlinks/special files. |
| 5 | **Raw Secret Exposure in DB, Logs, RAM, or UI** | Secrets scanner logs match, exposes 4-char prefix, or leaks raw secret in `findings`, `scans.error_message`, or core dump. | Zero-prefix `[REDACTED]` replacement + HMAC-SHA256 fingerprinting; zero raw secret fields in schema; `[]byte` + `clear()` best-effort clearing; `tmpfs` workspaces, `ulimit -c 0`, `GOTRACEBACK=none`, disabled swap; automated substring leak assertions. |
| 6 | **Worker DoS & ReDoS** | Malicious source file triggers catastrophic regex backtracking or OOMs worker. | Go RE2 (`regexp`) guarantees linear `O(n)` matching; skip files `> 1 MiB` and binary files; per-scanner `2m` and per-scan `5m` timeouts; max `3` active scans per org. |
| 7 | **Stored XSS in Findings UI** | Malicious repo filename, package summary, or finding comment contains `<script>` or `javascript:` URL. | React JSX auto-escaping; strict CSP (`script-src 'self'`); validate external reference URLs (`https://` / `http://` only); no `dangerouslySetInnerHTML`. |
| 8 | **CSRF on Session Refresh/Logout** | Malicious third-party site triggers `POST /api/v1/auth/refresh` or `/logout` using `HttpOnly` cookie. | `SameSite=Strict` cookie + `Path=/api/v1/auth` + strict `Origin`/`Referer` header verification on cookie endpoints. |
| 9 | **Auth Brute Force, JWT Key Compromise & Refresh Races** | Credential stuffing on `/login`, concurrent refresh replay race, or stale JWT key exposure. | Per-IP rate limits; Argon2id hashing; JWT `kid` keyring rotation; atomic single-consumer refresh `UPDATE` revoking entire `family_id` on concurrent/replay detection. |
| 10 | **In-Org Privilege Escalation** | `member` calls admin route or `admin` promotes self to `owner` / removes last `owner`. | Route-level RBAC middleware; role hierarchy check blocking `admin` -> `owner` modifications; transactional last-owner lock. |
| 11 | **Git PAT Leakage** | Decrypted PAT exposed in `ps`, git error output, returned via `GET /projects`, or retained after project deletion. | Write-only PAT API; AES-256-GCM with tenant AAD; ephemeral `GIT_ASKPASS` inside `0700` dir; stderr token scrubbing; immediate PAT purge on soft delete (`chk_project_deleted_no_credential`). |
| 12 | **Advisory Feed Tampering, Stale Data, or Partial Sync** | Corrupting online/offline OSV feeds, race conditions during replacement, or scanning against empty/broken dataset. | Online HTTPS TLS verification + pinned-IP dialer; offline SHA-256 bundle manifest verification; atomic generation-keyed `dataset_version` swap with non-zero ecosystem/regression gates; `securestack_advisory_sync` role separation; `/api/v1/ready` `503` & fail-closed dependency scans when `missing`. |
| 13 | **`SECURITY DEFINER` Privilege Escalation** | Search-path hijacking, unbounded parameters, or `securestack_api` abusing worker queue functions. | Owned by `NOLOGIN` `securestack_queue_definer` (`NOBYPASSRLS`); `SET search_path = pg_catalog, pg_temp`; schema-qualified `public.*` refs; `REVOKE ALL FROM PUBLIC`; `EXECUTE` granted solely to `securestack_worker`; bounded inputs; zero dynamic SQL. |
| 14 | **Non-SMTP Token Abuse & Cross-Tenant Password Reset** | Brute-forcing invite/reset tokens, replaying revoked links, or an org admin resetting a multi-org user's password. | `32-byte` CSPRNG tokens stored solely as `SHA-256`; strict expiry (`7d` invite / `1h` reset), single-use, and revocable; org admins barred from password resets (operator `cmd/admin` CLI only); email-match check on invite accept. |
| 15 | **Worker & `pgxpool` Cross-Tenant Bleed** | Pooled DB connection retains prior `app.current_org_id`, or `git` child process inherits server env secrets. | Transaction-local `set_config(..., true)` inside `WithTenantTx`; explicit allowlisted `cmd.Env` on child processes; per-scan `0700` `tmpfs` directories; tenant-scoped `BlobStore` keys & HMAC/AAD inputs. |

---

## 7. HTTP Security Headers, Logging Hygiene & Container Hardening

### 7.1 Mandatory HTTP Response Headers (Applied by Proxy / API)
- `Strict-Transport-Security: max-age=31536000; includeSubDomains` (when served over HTTPS)
- `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Cache-Control: no-store` on `/api/v1/auth/*` and sensitive `/api/v1/orgs/*` JSON responses.

### 7.2 Structured Logging Hygiene
- JSON logs include `timestamp`, `level`, `request_id`, `method`, `path`, `status`, `duration_ms`, `user_id` (if authenticated), `organization_id`, `scan_id`.
- **Prohibited in Logs:** Passwords, `Authorization` headers, `Cookie` headers, refresh tokens, invite/reset raw tokens, JWTs, decrypted PATs, raw secret matches, and full request bodies on auth/project endpoints.

### 7.3 Docker Container Hardening
- Run `api` and `worker` as non-root UID `65532` with `cap_drop: ["ALL"]` and `no-new-privileges: true`.
- Mount root filesystem read-only (`read_only: true`); mount `/tmp/scans` as `tmpfs` with `noexec,nosuid,nodev` and explicit size cap (`512m`–`1g`); mount persistent `blob_data` at `/var/lib/securestack/blobs` (`0700`).
- Disable core dumps (`ulimit -c 0`), set `GOTRACEBACK=none`, disable host swap, and restrict `postgres` to internal Docker network only (no host port exposure in production compose).

### 7.4 Soft Deletion & Retention Security Controls
- Soft-deleting an organization or project immediately clears encrypted Git PATs (`NULL`), revokes pending invitations (org delete), cancels active scans, removes staged blobs, and returns `404` on all API routes.
- Background retention enforces bounded lifetimes (`30d` soft-deleted orgs/projects, `30d` expired/revoked tokens, `24h` orphan blobs, `180d` historical scans preserving findings via `ON DELETE SET NULL (col)`, `365d` append-only `audit_logs`).

---

## 8. Security Verification & Acceptance Tests

1. **Cross-Tenant API & Background-Worker Isolation Suite:**
   - Dual-tenant + multi-org RBAC matrix proves User A (Org A) receives `404` on Org B's projects, scans, findings, invitations, and comments (and on soft-deleted Org A/Project A resources); mixed-ID parameter tampering fails closed.
   - Direct PostgreSQL tests under `securestack_api` and `securestack_worker` prove RLS blocks reads/writes without matching `app.current_org_id`, and `pgxpool` `MaxConns=1` sequential/concurrent `WithTenantTx` calls never bleed context across transactions.
   - Worker tests verify `claim_next_scan` / `fail_exhausted_scans` reject out-of-bounds parameters, cannot be executed by `securestack_api`, skip soft-deleted orgs/projects, isolate HMAC fingerprints and AES-GCM AAD per tenant, prevent cross-tenant auto-resolution, and scrub child `git` `cmd.Env`.
2. **Adversarial Secret-Detection & Zero-Raw-Secret Suite:**
   - Assert zero-prefix `[REDACTED]` output (`redacted_preview == "[REDACTED]"`), multi-secret same-line redaction, overlapping/adjacent rule spans, `200`-char truncation strictly post-redaction, UTF-8/CRLF/JSON/URL edge cases, and `1 MiB` single-line ReDoS latency/memory bounds.
   - Run secrets scanner against synthetic credential fixtures (AWS, GitHub, Stripe, RSA/OPENSSH PEM, DB URIs), then assert no `>= 6`-character raw secret substring exists anywhere in PostgreSQL tables (`findings`, `finding_events`, `scans`), captured worker/API logs, or HTTP API responses.
3. **False-Positive Verification Suite:**
   - Run secrets scanner against a curated benign corpus (placeholders, `os.Getenv` expressions, UUIDs, SHA-256/git/`go.sum`/npm SRI integrity hashes, data URIs, benign high-entropy non-credentials) asserting `0` false positives on mandatory exclusion classes and `< 2%` overall FP rate.
   - Run dependency scanner against patched/fixed SemVer (Go/npm), PEP 440 (PyPI), Go pseudo-version, and cross-ecosystem package fixtures asserting zero false positives, plus `false_positive` suppression persistence across rescans.
4. **Hostile Input, SSRF, DNS Rebinding & Git Isolation Suite:**
   - Reject Zip-Slip (`../`), symlink/hardlink archive entries, `> 250 MB` zip bombs, `> 10,000` files, and depth `> 32`.
   - Verify `netguard` + in-process `CONNECT` proxy reject non-HTTPS, non-443 ports, decimal/octal/hex/IPv6-mapped IP literals, loopback/RFC1918/link-local/CGNAT/NAT64/ULA destinations, DNS rebinding (TOCTOU TTL-0 flip from public IP to `127.0.0.1`), and Git HTTP redirects (`http.followRedirects=false`).
   - Verify malicious `.gitmodules`, `.git/hooks/*`, `core.symlinks`, `core.fsmonitor`, and branch-flag injection (`-u...`, `..`) fail safely and `.git/` is deleted prior to scanning.
5. **JWT Rotation & Concurrent Refresh Race Suite:**
   - Verify `kid` keyring rotation (`k1` -> `{k1, k2}` active `k2` -> `{k2}` rejecting `k1`), rejection of `alg: none`/unknown `kid`/tampered/expired/wrong `iss`/`aud` JWTs, and an `N = 10` concurrent refresh race proving `<= 1` winner, family revocation (`revoked_at` across all tokens in `family_id`), `audit_logs` alert, and `401` on all replays/losers.
6. **Non-SMTP Token Lifecycle & Soft-Delete/Retention Suite:**
   - Verify `SHA-256`-only storage, expiry, single-use, and revocation for both `organization_invitations` and `password_reset_tokens`; verify org admins cannot mint/trigger password resets; verify `password-reset/confirm` revokes all active `refresh_tokens`; verify soft-deleting a project/org clears `encrypted_credential` synchronously and `180d` scan pruning preserves active `findings`.
7. **OSV Online/Offline & Atomic Replacement Suite:**
   - Verify `online` sync and `offline` bundle import (with SHA-256 mismatch rejection), sanity-gate abort preserving `active_version`, zero-lock atomic pointer swap, `15m` old-generation cleanup, and `fresh`/`stale`/`missing` (`503` readiness + fail-closed dependency scan).
8. **`LocalBlobStore` Security Suite:**
   - Verify opaque tenant-scoped keys, canonical path traversal rejection, symlink rejection, streaming `maxBytes` enforcement, SHA-256 mismatch failure on `Open`, immediate post-extraction delete, and `24h` orphan reaper.
