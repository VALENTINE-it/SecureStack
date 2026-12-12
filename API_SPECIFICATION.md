# SecureStack — REST API Specification

**Version:** 1.0 (MVP — Phase 0 Draft)  
**Base URL:** `/api/v1`  
**Content Type:** `application/json` (except `multipart/form-data` on archive scan upload)

---

## 1. API Conventions

### 1.0 Authentication & Transport
- **Access Token:** Sent via `Authorization: Bearer <jwt>` on all protected endpoints (`15m` TTL, signed with `kid` keyring).
- **Refresh Cookie:** `ss_refresh_token` (`HttpOnly; Secure; SameSite=Strict; Path=/api/v1/auth`, `7d` TTL) used exclusively by `/api/v1/auth/refresh` and `/api/v1/auth/logout`.
- **Cross-Tenant & Soft-Delete Behavior:** Any `/api/v1/orgs/{orgId}/...` request where the authenticated user is not a member of `orgId` — or where the organization or target project is soft-deleted (`deleted_at IS NOT NULL`) — returns **`404 Not Found`** (`NOT_FOUND`) to prevent ID enumeration.

### 1.2 Pagination Envelope
List endpoints accept `?page=1&per_page=25` (default `page=1`, `per_page=25`, max `per_page=100`) and return:
```json
{
  "data": [ ... ],
  "pagination": {
    "page": 1,
    "per_page": 25,
    "total_items": 142,
    "total_pages": 6
  }
}
```

### 1.3 Standard Error Envelope
All `4xx` / `5xx` responses return:
```json
{
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "status_reason is required when setting status to false_positive or ignored",
    "request_id": "req_01JEV8K2X9M4Z",
    "details": [
      {
        "field": "status_reason",
        "issue": "required"
      }
    ]
  }
}
```

### 1.4 Canonical Error Codes
| HTTP Status | `error.code` | Meaning |
| :---: | :--- | :--- |
| `400` | `BAD_REQUEST` | Malformed JSON, invalid multipart body, or unreadable upload |
| `401` | `UNAUTHORIZED` / `INVALID_CREDENTIALS` / `TOKEN_EXPIRED` | Missing, invalid, expired, or reused auth token |
| `403` | `FORBIDDEN` | Authenticated org member lacks required role or failed CSRF origin check |
| `404` | `NOT_FOUND` | Resource or organization not found (or user lacks org membership) |
| `409` | `CONFLICT` | Duplicate email/slug, last-owner invariant violation, invalid scan state transition |
| `413` | `PAYLOAD_TOO_LARGE` | Archive upload exceeds `50 MB` compressed limit |
| `422` | `VALIDATION_ERROR` | Field-level schema or business rule validation failure |
| `429` | `RATE_LIMITED` | Rate limit or per-org concurrent active scan limit (`3`) exceeded |
| `500` | `INTERNAL_ERROR` | Unhandled server error |
| `503` | `SERVICE_UNAVAILABLE` | Database unreachable or OSV advisory dataset state is `missing` |

### 1.5 Rate-Limiting Headers
Rate-limited endpoints include:
- `X-RateLimit-Limit`: Maximum requests in window
- `X-RateLimit-Remaining`: Remaining requests in window
- `X-RateLimit-Reset`: Unix epoch timestamp when window resets
- `Retry-After`: Seconds to wait (present on `429`)

---

## 2. Health Endpoints

### `GET /api/v1/health`
- **Auth:** Public
- **Responses:** `200 OK`
```json
{ "status": "ok" }
```

### `GET /api/v1/ready`
- **Auth:** Public (internal readiness probe)
- **Checks:** PostgreSQL connectivity (`SELECT 1`) and `advisory_dataset_state` freshness (`fresh` or `stale` returns `200`; `missing` or DB failure returns `503`).
- **Responses:** `200 OK` or `503 Service Unavailable`.
```json
{
  "status": "ready",
  "database": "ok",
  "advisories": {
    "freshness_status": "fresh",
    "active_version": 12,
    "source_mode": "online",
    "last_synced_at": "2026-12-07T06:00:00Z",
    "advisory_count": 19220
  }
}
```

---

## 3. Authentication Endpoints

### `POST /api/v1/auth/register`
- **Auth:** Public
- **Request:**
```json
{
  "email": "alice@acme.dev",
  "password": "correct-horse-battery-staple",
  "full_name": "Alice Rivera"
}
```
- **Responses:** `201 Created` (sets `ss_refresh_token` cookie), `409 CONFLICT` (email already registered), `422 VALIDATION_ERROR`, `429 RATE_LIMITED`.
```json
{
  "access_token": "eyJhbGciOi...",
  "token_type": "Bearer",
  "expires_in": 900,
  "user": {
    "id": "550e8400-e29b-41d4-a716-446655440001",
    "email": "alice@acme.dev",
    "full_name": "Alice Rivera",
    "created_at": "2026-12-07T07:00:00Z"
  }
}
```

### `POST /api/v1/auth/login`
- **Auth:** Public
- **Request:**
```json
{
  "email": "alice@acme.dev",
  "password": "correct-horse-battery-staple"
}
```
- **Responses:** `200 OK` (sets `ss_refresh_token` cookie; returns same shape as `/register`), `401 INVALID_CREDENTIALS`, `422 VALIDATION_ERROR`, `429 RATE_LIMITED`.

### `POST /api/v1/auth/refresh`
- **Auth:** `ss_refresh_token` cookie + valid `Origin`/`Referer`.
- **Behavior:** Executes atomic single-consumer token rotation (`UPDATE ... WHERE used_at IS NULL AND revoked_at IS NULL`). Concurrent replay/race losers trigger full `family_id` revocation, emit `auth.refresh_token_reuse_detected` to `audit_logs`, clear the cookie, and return `401`.
- **Responses:** `200 OK` (rotates cookie, returns new `access_token` + `expires_in`), `401 UNAUTHORIZED` (expired/reused/missing), `403 FORBIDDEN` (CSRF origin mismatch), `429 RATE_LIMITED`.

### `POST /api/v1/auth/logout`
- **Auth:** `ss_refresh_token` cookie + valid `Origin`/`Referer`.
- **Responses:** `204 No Content` (revokes refresh token family and clears cookie), `403 FORBIDDEN`.

### `POST /api/v1/auth/password/change`
- **Auth:** Bearer JWT
- **Request:** `{ "current_password": "...", "new_password": "..." }`
- **Behavior:** Verifies `current_password`, updates Argon2id `password_hash`, revokes all other active refresh token families for the user, and logs `auth.password_changed`.
- **Responses:** `204 No Content`, `401 INVALID_CREDENTIALS`, `422 VALIDATION_ERROR`, `429 RATE_LIMITED`.

### `POST /api/v1/auth/password-reset/confirm`
- **Auth:** Public (single-use operator-issued token via `cmd/admin`; **no SMTP** and **no unauthenticated reset-request endpoint** exist in MVP; org admins cannot initiate user password resets).
- **Request:** `{ "token": "ss_rst_...", "new_password": "..." }`
- **Behavior:** Atomically verifies `SHA-256(token)` is unused, unrevoked, and unexpired in `password_reset_tokens`, updates Argon2id `password_hash`, marks `used_at = NOW()`, revokes all active `refresh_tokens` and remaining reset tokens for the user, and logs `auth.password_reset_completed`.
- **Responses:** `204 No Content`, `404 NOT_FOUND` (invalid, expired, used, or revoked token), `422 VALIDATION_ERROR`, `429 RATE_LIMITED`.

### `GET /api/v1/auth/me`
- **Auth:** Bearer JWT
- **Responses:** `200 OK`, `401 UNAUTHORIZED`.
```json
{
  "user": {
    "id": "550e8400-e29b-41d4-a716-446655440001",
    "email": "alice@acme.dev",
    "full_name": "Alice Rivera",
    "created_at": "2026-12-07T07:00:00Z"
  },
  "organizations": [
    {
      "id": "11111111-1111-1111-1111-111111111111",
      "name": "Acme Engineering",
      "slug": "acme-eng",
      "role": "owner"
    }
  ]
}
```

---

## 4. Organizations & Members Endpoints

### `POST /api/v1/orgs`
- **Auth:** Bearer JWT (any authenticated user; creator becomes `owner`)
- **Request:** `{ "name": "Acme Engineering", "slug": "acme-eng" }`
- **Responses:** `201 Created`, `409 CONFLICT` (slug taken), `422 VALIDATION_ERROR`.

### `GET /api/v1/orgs`
- **Auth:** Bearer JWT (returns only organizations where user is a member)
- **Responses:** `200 OK` with `{ "data": [ { "id", "name", "slug", "role", "created_at" } ], "pagination": { ... } }`.

### `GET /api/v1/orgs/{orgId}`
- **Auth / Role:** `viewer`+
- **Responses:** `200 OK`, `404 NOT_FOUND`.

### `PATCH /api/v1/orgs/{orgId}`
- **Auth / Role:** `admin`+
- **Request:** `{ "name": "Acme Corp", "slug": "acme-corp" }` (partial fields allowed)
- **Responses:** `200 OK`, `403 FORBIDDEN`, `404 NOT_FOUND`, `409 CONFLICT`, `422 VALIDATION_ERROR`.

### `DELETE /api/v1/orgs/{orgId}`
- **Auth / Role:** `owner` only
- **Behavior:** Soft-deletes the organization (`deleted_at = NOW()`), immediately clears all project encrypted PATs, cancels queued/running scans, deletes staged archive blobs, revokes pending invitations, and records `org.soft_deleted` in `audit_logs`. Retained `30 days` before background hard purge; all API routes immediately return `404 NOT_FOUND`.
- **Responses:** `204 No Content`, `403 FORBIDDEN`, `404 NOT_FOUND`.

### `GET /api/v1/orgs/{orgId}/members`
- **Auth / Role:** `viewer`+
- **Responses:** `200 OK`
```json
{
  "data": [
    {
      "user_id": "550e8400-e29b-41d4-a716-446655440001",
      "email": "alice@acme.dev",
      "full_name": "Alice Rivera",
      "role": "owner",
      "joined_at": "2026-12-07T07:00:00Z"
    }
  ],
  "pagination": { "page": 1, "per_page": 25, "total_items": 1, "total_pages": 1 }
}
```

### `POST /api/v1/orgs/{orgId}/invitations`
- **Auth / Role:** `admin`+ (`owner` required if `role == "owner"`)
- **Request:** `{ "email": "bob@acme.dev", "role": "member" }`
- **Behavior:** No SMTP integration. Mints a `32-byte` CSPRNG token, stores only `SHA-256(token)` with a `7-day` expiry, and returns `invite_token` **once** for out-of-band link sharing.
- **Responses:** `201 Created`, `403 FORBIDDEN`, `409 CONFLICT` (already member or active invite exists), `422 VALIDATION_ERROR`.
```json
{
  "id": "22222222-2222-2222-2222-222222222222",
  "organization_id": "11111111-1111-1111-1111-111111111111",
  "email": "bob@acme.dev",
  "role": "member",
  "invite_token": "ss_inv_9f8e7d6c...",
  "expires_at": "2026-12-14T07:00:00Z",
  "created_at": "2026-12-07T07:00:00Z"
}
```

### `GET /api/v1/orgs/{orgId}/invitations`
- **Auth / Role:** `admin`+
- **Query Params:** `page`, `per_page`, `status` (`pending|accepted|revoked|expired`)
- **Behavior:** Lists organization invitations without ever exposing `invite_token` or `token_hash`.
- **Responses:** `200 OK`, `403 FORBIDDEN`, `404 NOT_FOUND`.

### `DELETE /api/v1/orgs/{orgId}/invitations/{invitationId}`
- **Auth / Role:** `admin`+ (`owner` required if invitation role is `owner`)
- **Behavior:** Revokes a pending invitation (`revoked_at = NOW()`).
- **Responses:** `204 No Content`, `403 FORBIDDEN`, `404 NOT_FOUND`, `409 CONFLICT` (already accepted or revoked).

### `POST /api/v1/invitations/{token}/accept`
- **Auth:** Bearer JWT (authenticated user's email must match invitation email)
- **Responses:** `200 OK` (`{ "organization_id", "role" }`), `403 FORBIDDEN` (email mismatch), `404 NOT_FOUND` (invalid/expired/revoked), `409 CONFLICT` (already accepted), `429 RATE_LIMITED`.

### `PATCH /api/v1/orgs/{orgId}/members/{userId}`
- **Auth / Role:** `admin`+ (`owner` required to modify an `owner` or assign `owner`)
- **Request:** `{ "role": "admin" }`
- **Responses:** `200 OK`, `403 FORBIDDEN`, `404 NOT_FOUND`, `409 CONFLICT` (cannot demote last `owner`), `422 VALIDATION_ERROR`.

### `DELETE /api/v1/orgs/{orgId}/members/{userId}`
- **Auth / Role:** `admin`+ (`owner` required to remove an `owner`)
- **Responses:** `204 No Content`, `403 FORBIDDEN`, `404 NOT_FOUND`, `409 CONFLICT` (cannot remove last `owner`).

---

## 5. Projects Endpoints

### `POST /api/v1/orgs/{orgId}/projects`
- **Auth / Role:** `admin`+
- **Request (`git_url` example):**
```json
{
  "name": "Payments API",
  "slug": "payments-api",
  "source_type": "git_url",
  "repository_url": "https://github.com/acme/payments-api.git",
  "default_branch": "main",
  "repository_token": "ghp_optional_write_only_pat"
}
```
- **Responses:** `201 Created` (`repository_token` is **never** echoed; `has_repository_token: true`), `403 FORBIDDEN`, `409 CONFLICT` (slug taken), `422 VALIDATION_ERROR` (non-HTTPS URL, non-443 port, IP literal, embedded `user:pass@`, SSRF host, or invalid `default_branch` ref rejected).
```json
{
  "id": "33333333-3333-3333-3333-333333333333",
  "organization_id": "11111111-1111-1111-1111-111111111111",
  "name": "Payments API",
  "slug": "payments-api",
  "source_type": "git_url",
  "repository_url": "https://github.com/acme/payments-api.git",
  "default_branch": "main",
  "has_repository_token": true,
  "created_at": "2026-12-07T07:05:00Z",
  "updated_at": "2026-12-07T07:05:00Z"
}
```

### `GET /api/v1/orgs/{orgId}/projects`
- **Auth / Role:** `viewer`+
- **Query Params:** `page`, `per_page`, `search` (matches `name` or `slug`)
- **Responses:** `200 OK` (paginated project objects, each including `open_findings_summary: { critical, high, medium, low, info }` and `last_scan_at`).

### `GET /api/v1/orgs/{orgId}/projects/{projectId}`
- **Auth / Role:** `viewer`+
- **Responses:** `200 OK`, `404 NOT_FOUND`.

### `PATCH /api/v1/orgs/{orgId}/projects/{projectId}`
- **Auth / Role:** `admin`+
- **Request:** Partial update of `name`, `default_branch`, `repository_url`, `repository_token` (empty string clears stored PAT; omitted leaves unchanged).
- **Responses:** `200 OK`, `403 FORBIDDEN`, `404 NOT_FOUND`, `422 VALIDATION_ERROR`.

### `DELETE /api/v1/orgs/{orgId}/projects/{projectId}`
- **Auth / Role:** `admin`+
- **Behavior:** Soft-deletes the project (`deleted_at = NOW()`), immediately zeroes encrypted PAT columns, cancels queued/running scans, deletes staged archive blobs, and logs `project.soft_deleted`. Retained `30 days` before background hard purge; subsequent API requests return `404 NOT_FOUND`.
- **Responses:** `204 No Content`, `403 FORBIDDEN`, `404 NOT_FOUND`.

---

## 6. Scans Endpoints

### `POST /api/v1/orgs/{orgId}/projects/{projectId}/scans`
Triggers an asynchronous Git scan (`projects.source_type` must be `git_url`).
- **Auth / Role:** `member`+
- **Request:** `{ "branch": "main" }` (optional; defaults to `project.default_branch`; validated against `^[a-zA-Z0-9._/-]{1,255}$` rejecting `..`, leading `-`, and `@{`)
- **Responses:** `202 Accepted`, `403 FORBIDDEN`, `404 NOT_FOUND`, `422 VALIDATION_ERROR` (project is `archive_upload` or invalid branch ref), `429 RATE_LIMITED` (org active scan limit `3` reached).
```json
{
  "id": "44444444-4444-4444-4444-444444444444",
  "organization_id": "11111111-1111-1111-1111-111111111111",
  "project_id": "33333333-3333-3333-3333-333333333333",
  "trigger_type": "manual",
  "status": "queued",
  "branch": "main",
  "commit_sha": null,
  "advisory_dataset_version": null,
  "findings_total_count": 0,
  "findings_new_count": 0,
  "findings_resolved_count": 0,
  "created_at": "2026-12-07T07:10:00Z",
  "started_at": null,
  "completed_at": null
}
```

### `POST /api/v1/orgs/{orgId}/projects/{projectId}/scans/upload`
Triggers an asynchronous archive scan (`projects.source_type` must be `archive_upload`).
- **Auth / Role:** `member`+
- **Content-Type:** `multipart/form-data` with field `archive` (`.zip` or `.tar.gz`, max `50 MB`, persisted to local persistent storage behind `storage.BlobStore` with server-generated key).
- **Responses:** `202 Accepted` (same scan shape with `trigger_type: "archive_upload"`), `400 BAD_REQUEST`, `403 FORBIDDEN`, `404 NOT_FOUND`, `413 PAYLOAD_TOO_LARGE`, `422 VALIDATION_ERROR`, `429 RATE_LIMITED`.

### `GET /api/v1/orgs/{orgId}/scans`
- **Auth / Role:** `viewer`+
- **Query Params:** `page`, `per_page`, `project_id`, `status` (`queued|running|completed|failed|canceled`)
- **Responses:** `200 OK` (paginated scan objects).

### `GET /api/v1/orgs/{orgId}/scans/{scanId}`
- **Auth / Role:** `viewer`+
- **Responses:** `200 OK` (includes `error_code` and sanitized `error_message` if `failed`), `404 NOT_FOUND`.

### `POST /api/v1/orgs/{orgId}/scans/{scanId}/cancel`
- **Auth / Role:** `member`+
- **Behavior:** Marks `queued` scan directly as `canceled`; sets `cancel_requested_at` on `running` scan for cooperative worker cancellation.
- **Responses:** `200 OK` (updated scan object), `403 FORBIDDEN`, `404 NOT_FOUND`, `409 CONFLICT` (already `completed`, `failed`, or `canceled`).

### `GET /api/v1/orgs/{orgId}/scans/{scanId}/findings`
- **Auth / Role:** `viewer`+
- **Query Params:** `page`, `per_page`, `disposition` (`new|existing|reopened`), `severity`, `finding_type`
- **Responses:** `200 OK` (paginated findings joined with `scan_findings.disposition`).

---

## 7. Findings Endpoints

<!-- Phase 0.1 acceptance and edge-case sections pending final sign-off -->
