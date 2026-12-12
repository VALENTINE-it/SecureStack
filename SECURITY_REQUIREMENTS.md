# SecureStack — Security Requirements & Threat Model

**Version:** 1.0 (MVP — Phase 0 Draft)  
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

<!-- Phase 0.1 acceptance and edge-case sections pending final sign-off -->
