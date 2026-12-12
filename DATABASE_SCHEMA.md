# SecureStack — Database Schema Specification

**Version:** 1.1 (MVP — Phase 0.1 Finalized)  
**Database Engine:** PostgreSQL 16  
**Migration Style:** Forward-only numbered SQL migrations (`migrations/000001_init.up.sql`)

---

## 1. Design Conventions

1. **Primary Keys:** `UUID` generated server-side or via `gen_random_uuid()` (PostgreSQL 16 built-in `pgcrypto`/core function).
2. **Timestamps:** All timestamps use `TIMESTAMPTZ` stored in UTC (`DEFAULT NOW()`).
3. **`CHECK` Constraints over PostgreSQL `ENUM` Types:** Domain states (`role`, `status`, `severity`, `finding_type`, etc.) use `TEXT NOT NULL CHECK (...)`. Unlike PostgreSQL `CREATE TYPE ... AS ENUM`, `CHECK` constraints can be altered cleanly in forward migrations without table rewrites or transactional enum limitations.
4. **Structured Extensibility (`JSONB`):** Advisory ranges/references and scanner-specific finding metadata (`metadata JSONB`) use `JSONB` for clean schema evolution across ecosystem parsers and secret rules without adding sparse nullable columns.
5. **Tenant Integrity:** Every tenant-owned table includes `organization_id UUID NOT NULL`, declares `UNIQUE (organization_id, id)` where referenced by child tables, and enforces composite foreign keys `(organization_id, parent_id)`. Nullable scan references use PostgreSQL 16 column-specific `ON DELETE SET NULL (column_name)` so `organization_id` remains `NOT NULL`.
6. **Zero Raw Secret Storage:** No table has a column for raw secret values. Only zero-prefix `[REDACTED]` previews/snippets and HMAC-SHA256 fingerprints are stored.
7. **Soft Deletion & Retention:** `users`, `organizations`, and `projects` use `deleted_at TIMESTAMPTZ` with partial unique indexes (`WHERE deleted_at IS NULL`) and bounded background purge windows.

---

## 2. Entity-Relationship Diagram

```mermaid
erDiagram
    users ||--o{ refresh_tokens : "owns"
    users ||--o{ password_reset_tokens : "resets"
    users ||--o{ organization_memberships : "belongs_to"
    organizations ||--o{ organization_memberships : "has"
    organizations ||--o{ organization_invitations : "issues"
    organizations ||--o{ projects : "owns"
    projects ||--o{ scans : "runs"
    scans ||--o{ scan_findings : "observes"
    findings ||--o{ scan_findings : "tracked_in"
    projects ||--o{ findings : "contains"
    findings ||--o{ finding_events : "records"
    organizations ||--o{ audit_logs : "logs"
    advisory_dataset_state ||--o{ advisory_sync_runs : "tracks"
    advisory_dataset_state ||--o{ vulnerability_advisories : "activates_version"
    vulnerability_advisories }o--o{ findings : "informs"
```

---

## 3. SQL DDL Definitions (15 Core Tables)

### 3.1 Platform & Identity Tables

#### 1. `users`
```sql
CREATE TABLE users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email           TEXT NOT NULL,
    full_name       TEXT NOT NULL,
    password_hash   TEXT NOT NULL, -- Argon2id PHC string
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    deleted_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Case-insensitive email uniqueness among active (non-soft-deleted) users
CREATE UNIQUE INDEX uq_users_email_lower ON users (LOWER(email)) WHERE deleted_at IS NULL;
```

#### 2. `refresh_tokens`
```sql
CREATE TABLE refresh_tokens (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    family_id       UUID NOT NULL, -- Shared across a login session's rotation chain
    token_hash      BYTEA NOT NULL UNIQUE, -- SHA-256 of raw opaque token
    expires_at      TIMESTAMPTZ NOT NULL,
    used_at         TIMESTAMPTZ,
    revoked_at      TIMESTAMPTZ,
    created_ip      INET,
    user_agent      TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_refresh_token_expiry_window CHECK (expires_at > created_at)
);

CREATE INDEX idx_refresh_tokens_user_id ON refresh_tokens (user_id);
CREATE INDEX idx_refresh_tokens_family_id ON refresh_tokens (family_id);
CREATE INDEX idx_refresh_tokens_expires_at ON refresh_tokens (expires_at) WHERE revoked_at IS NULL;
```

#### 3. `password_reset_tokens`
Operator-issued (no SMTP) single-use, expiring, revocable password-reset tokens.
```sql
CREATE TABLE password_reset_tokens (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash          BYTEA NOT NULL UNIQUE, -- SHA-256 of raw reset token
    issued_by_operator  TEXT NOT NULL, -- Operator username / CLI principal (never an org admin)
    expires_at          TIMESTAMPTZ NOT NULL,
    used_at             TIMESTAMPTZ,
    revoked_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_reset_token_expiry_window CHECK (expires_at > created_at),
    CONSTRAINT chk_reset_token_terminal CHECK (NOT (used_at IS NOT NULL AND revoked_at IS NOT NULL))
);

CREATE INDEX idx_password_reset_tokens_user_id ON password_reset_tokens (user_id);
CREATE INDEX idx_password_reset_tokens_active
    ON password_reset_tokens (user_id, expires_at)
    WHERE used_at IS NULL AND revoked_at IS NULL;
```

#### 4. `organizations`
```sql
CREATE TABLE organizations (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name            TEXT NOT NULL,
    slug            TEXT NOT NULL,
    created_by      UUID REFERENCES users(id) ON DELETE SET NULL,
    deleted_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_org_slug_format CHECK (slug ~ '^[a-z0-9]([a-z0-9-]{1,61}[a-z0-9])?$')
);

CREATE UNIQUE INDEX uq_organizations_slug_lower ON organizations (LOWER(slug)) WHERE deleted_at IS NULL;
CREATE INDEX idx_organizations_deleted_at ON organizations (deleted_at) WHERE deleted_at IS NOT NULL;
```

#### 5. `organization_memberships`
```sql
CREATE TABLE organization_memberships (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role            TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member', 'viewer')),
    invited_by      UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (organization_id, user_id)
);

CREATE INDEX idx_org_memberships_user_id ON organization_memberships (user_id);
CREATE INDEX idx_org_memberships_org_role ON organization_memberships (organization_id, role);
```

#### 6. `organization_invitations`
```sql
CREATE TABLE organization_invitations (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    email           TEXT NOT NULL,
    role            TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member', 'viewer')),
    token_hash      BYTEA NOT NULL UNIQUE, -- SHA-256 of raw invite token
    invited_by      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at      TIMESTAMPTZ NOT NULL,
    accepted_at     TIMESTAMPTZ,
    revoked_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_org_invite_expiry_window CHECK (expires_at > created_at),
    CONSTRAINT chk_org_invite_terminal CHECK (NOT (accepted_at IS NOT NULL AND revoked_at IS NOT NULL))
);

CREATE INDEX idx_org_invitations_org_email ON organization_invitations (organization_id, LOWER(email));
CREATE UNIQUE INDEX uq_org_invitations_active
    ON organization_invitations (organization_id, LOWER(email))
    WHERE accepted_at IS NULL AND revoked_at IS NULL;
CREATE INDEX idx_org_invitations_expires_at
    ON organization_invitations (expires_at)
    WHERE accepted_at IS NULL AND revoked_at IS NULL;
```

#### 7. `advisory_dataset_state`
Singleton pointer and freshness ledger for atomic generation-keyed OSV replacement (`id = 1`). Read-only for `securestack_api` and `securestack_worker`; updated exclusively by `securestack_advisory_sync`.
```sql
CREATE TABLE advisory_dataset_state (
    id                  INTEGER PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    active_version      BIGINT NOT NULL DEFAULT 0, -- 0 means no dataset loaded ('missing')
    source_mode         TEXT NOT NULL DEFAULT 'online' CHECK (source_mode IN ('online', 'offline')),
    source_ref          TEXT, -- Online feed base URL or offline bundle filename
    bundle_sha256       TEXT, -- Verified SHA-256 of offline bundle or feed manifest
    source_etag         TEXT, -- HTTP ETag / conditional sync metadata for online mode
    ecosystem_counts    JSONB NOT NULL DEFAULT '{}'::jsonb, -- e.g., {"go": 4120, "npm": 9800, "pypi": 5300}
    advisory_count      INTEGER NOT NULL DEFAULT 0,
    last_synced_at      TIMESTAMPTZ,
    last_attempt_at     TIMESTAMPTZ,
    last_status         TEXT NOT NULL DEFAULT 'missing' CHECK (last_status IN ('missing', 'succeeded', 'failed')),
    last_error          TEXT,
    stale_after_hours   INTEGER NOT NULL DEFAULT 48 CHECK (stale_after_hours > 0),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO advisory_dataset_state (id) VALUES (1);
```

#### 8. `advisory_sync_runs`
Execution history of online OSV syncs and offline bundle imports for observability and auditability.
```sql
CREATE TABLE advisory_sync_runs (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    dataset_version     BIGINT NOT NULL,
    source_mode         TEXT NOT NULL CHECK (source_mode IN ('online', 'offline')),
    source_ref          TEXT,
    bundle_sha256       TEXT,
    status              TEXT NOT NULL CHECK (status IN ('running', 'succeeded', 'failed', 'rolled_back')),
    ecosystem_counts    JSONB NOT NULL DEFAULT '{}'::jsonb,
    advisory_count      INTEGER NOT NULL DEFAULT 0,
    error_message       TEXT,
    started_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at        TIMESTAMPTZ
);

CREATE INDEX idx_advisory_sync_runs_started_at ON advisory_sync_runs (started_at DESC);
```

#### 9. `vulnerability_advisories`
Global reference data synced from online OSV feeds or offline bundles; keyed by `dataset_version` for zero-lock atomic replacement. Read-only for `securestack_api` and `securestack_worker`; written solely by `securestack_advisory_sync`.
```sql
CREATE TABLE vulnerability_advisories (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    dataset_version     BIGINT NOT NULL, -- Matches advisory_dataset_state.active_version when active
    advisory_id         TEXT NOT NULL, -- e.g., GHSA-xxxx-xxxx-xxxx or GO-2026-xxxx
    ecosystem           TEXT NOT NULL CHECK (ecosystem IN ('go', 'npm', 'pypi')),
    package_name        TEXT NOT NULL,
    aliases             TEXT[] NOT NULL DEFAULT '{}', -- e.g., ['CVE-2026-1234']
    severity            TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    cvss_score          NUMERIC(3,1) CHECK (cvss_score >= 0.0 AND cvss_score <= 10.0),
    cvss_vector         TEXT,
    summary             TEXT NOT NULL,
    details             TEXT,
    affected_ranges     JSONB NOT NULL, -- Normalized OSV version range events
    fixed_versions      TEXT[] NOT NULL DEFAULT '{}',
    references_json     JSONB NOT NULL DEFAULT '[]'::jsonb,
    published_at        TIMESTAMPTZ,
    modified_at         TIMESTAMPTZ NOT NULL,
    synced_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (dataset_version, advisory_id, ecosystem, package_name)
);

CREATE INDEX idx_advisories_version_lookup ON vulnerability_advisories (dataset_version, ecosystem, package_name);
CREATE INDEX idx_advisories_aliases ON vulnerability_advisories USING GIN (aliases);
```

---

### 3.2 Tenant-Scoped Tables (RLS-Enforced)

#### 10. `projects`
```sql
CREATE TABLE projects (
    id                          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id             UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name                        TEXT NOT NULL,
    slug                        TEXT NOT NULL,
    source_type                 TEXT NOT NULL CHECK (source_type IN ('git_url', 'archive_upload')),
    repository_url              TEXT,
    default_branch              TEXT NOT NULL DEFAULT 'main',
    encrypted_credential        BYTEA, -- AES-256-GCM ciphertext of Git PAT (write-only)
    credential_nonce            BYTEA, -- 12-byte GCM nonce
    credential_key_version      INTEGER,
    created_by                  UUID REFERENCES users(id) ON DELETE SET NULL,
    deleted_at                  TIMESTAMPTZ,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (organization_id, id),
    CONSTRAINT chk_project_slug_format CHECK (slug ~ '^[a-z0-9]([a-z0-9-]{1,61}[a-z0-9])?$'),
    CONSTRAINT chk_project_source_fields CHECK (
        (source_type = 'git_url' AND repository_url IS NOT NULL)
        OR (source_type = 'archive_upload' AND repository_url IS NULL AND encrypted_credential IS NULL)
    ),
    CONSTRAINT chk_project_credential_tuple CHECK (
        (encrypted_credential IS NULL AND credential_nonce IS NULL AND credential_key_version IS NULL)
        OR (encrypted_credential IS NOT NULL AND credential_nonce IS NOT NULL AND credential_key_version IS NOT NULL)
    ),
    CONSTRAINT chk_project_deleted_no_credential CHECK (
        deleted_at IS NULL OR encrypted_credential IS NULL
    )
);

CREATE UNIQUE INDEX uq_projects_org_slug ON projects (organization_id, LOWER(slug)) WHERE deleted_at IS NULL;
CREATE INDEX idx_projects_org_created ON projects (organization_id, created_at DESC) WHERE deleted_at IS NULL;
CREATE INDEX idx_projects_deleted_at ON projects (deleted_at) WHERE deleted_at IS NOT NULL;
```

#### 11. `scans`
```sql
CREATE TABLE scans (
    id                          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id             UUID NOT NULL,
    project_id                  UUID NOT NULL,
    triggered_by                UUID REFERENCES users(id) ON DELETE SET NULL,
    trigger_type                TEXT NOT NULL CHECK (trigger_type IN ('manual', 'archive_upload')),
    status                      TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed', 'canceled')),
    branch                      TEXT,
    commit_sha                  TEXT,
    advisory_dataset_version    BIGINT, -- Pinned OSV dataset_version used during dependency scan
    archive_storage_key         TEXT, -- BlobStore key for archive_upload; cleared after extraction
    archive_sha256              TEXT,
    archive_size_bytes          BIGINT,
    attempt_count               INTEGER NOT NULL DEFAULT 0,
    max_attempts                INTEGER NOT NULL DEFAULT 3,
    next_run_at                 TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    worker_id                   TEXT,
    lease_expires_at            TIMESTAMPTZ,
    cancel_requested_at         TIMESTAMPTZ,
    error_code                  TEXT,
    error_message               TEXT, -- Sanitized operator-safe error summary
    findings_total_count        INTEGER NOT NULL DEFAULT 0,
    findings_new_count          INTEGER NOT NULL DEFAULT 0,
    findings_resolved_count     INTEGER NOT NULL DEFAULT 0,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    started_at                  TIMESTAMPTZ,
    completed_at                TIMESTAMPTZ,
    UNIQUE (organization_id, id),
    FOREIGN KEY (organization_id, project_id) REFERENCES projects(organization_id, id) ON DELETE CASCADE
);

-- Hot worker queue index (only queued jobs)
CREATE INDEX idx_scans_queue ON scans (next_run_at, created_at) WHERE status = 'queued';
-- Active lease recovery & per-org concurrency index
CREATE INDEX idx_scans_running_lease ON scans (lease_expires_at) WHERE status = 'running';
CREATE INDEX idx_scans_org_active ON scans (organization_id, status) WHERE status IN ('queued', 'running');
-- Project & org listing + retention pruning
CREATE INDEX idx_scans_org_created ON scans (organization_id, created_at DESC);
CREATE INDEX idx_scans_project_created ON scans (organization_id, project_id, created_at DESC);
CREATE INDEX idx_scans_completed_retention ON scans (completed_at) WHERE status IN ('completed', 'failed', 'canceled');
```

#### 12. `findings`
```sql
CREATE TABLE findings (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id     UUID NOT NULL,
    project_id          UUID NOT NULL,
    first_seen_scan_id  UUID, -- Nullable so 180-day scan retention pruning preserves active findings
    last_seen_scan_id   UUID,
    fingerprint         TEXT NOT NULL, -- SHA-256 (dep) or HMAC-SHA256 (secret)
    finding_type        TEXT NOT NULL CHECK (finding_type IN ('dependency', 'secret')),
    severity            TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    status              TEXT NOT NULL CHECK (status IN ('open', 'in_progress', 'resolved', 'false_positive', 'ignored')),
    status_reason       TEXT,
    rule_id             TEXT NOT NULL, -- Advisory ID (GHSA/CVE) or secret rule ID
    title               TEXT NOT NULL,
    description         TEXT NOT NULL,
    file_path           TEXT NOT NULL,
    line_start          INTEGER,
    line_end            INTEGER,
    metadata            JSONB NOT NULL DEFAULT '{}'::jsonb, -- Strictly zero-prefix [REDACTED] for secrets
    assigned_to         UUID REFERENCES users(id) ON DELETE SET NULL,
    first_seen_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at         TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (organization_id, id),
    UNIQUE (organization_id, project_id, fingerprint),
    FOREIGN KEY (organization_id, project_id) REFERENCES projects(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, first_seen_scan_id) REFERENCES scans(organization_id, id) ON DELETE SET NULL (first_seen_scan_id),
    FOREIGN KEY (organization_id, last_seen_scan_id) REFERENCES scans(organization_id, id) ON DELETE SET NULL (last_seen_scan_id),
    CONSTRAINT chk_finding_suppression_reason CHECK (
        status NOT IN ('false_positive', 'ignored') OR (status_reason IS NOT NULL AND LENGTH(TRIM(status_reason)) > 0)
    )
);

-- Fast inbox filtering & dashboard severity counts for open/active findings
CREATE INDEX idx_findings_org_open
    ON findings (organization_id, severity, finding_type, project_id)
    WHERE status IN ('open', 'in_progress');
CREATE INDEX idx_findings_org_list ON findings (organization_id, status, severity, last_seen_at DESC);
CREATE INDEX idx_findings_assigned ON findings (organization_id, assigned_to) WHERE assigned_to IS NOT NULL;
CREATE INDEX idx_findings_resolved_trend ON findings (organization_id, resolved_at) WHERE resolved_at IS NOT NULL;
CREATE INDEX idx_findings_first_seen_trend ON findings (organization_id, first_seen_at);
```

#### 13. `scan_findings`
Join table capturing which findings were observed in a specific scan and their disposition in that scan.
```sql
CREATE TABLE scan_findings (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL,
    scan_id         UUID NOT NULL,
    finding_id      UUID NOT NULL,
    disposition     TEXT NOT NULL CHECK (disposition IN ('new', 'existing', 'reopened')),
    line_start      INTEGER,
    line_end        INTEGER,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (organization_id, scan_id, finding_id),
    FOREIGN KEY (organization_id, scan_id) REFERENCES scans(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, finding_id) REFERENCES findings(organization_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_scan_findings_scan_id ON scan_findings (organization_id, scan_id);
CREATE INDEX idx_scan_findings_finding_id ON scan_findings (organization_id, finding_id);
```

#### 14. `finding_events`
Append-only triage, lifecycle, and comment history for a finding.
```sql
CREATE TABLE finding_events (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL,
    finding_id      UUID NOT NULL,
    actor_user_id   UUID REFERENCES users(id) ON DELETE SET NULL, -- NULL for worker auto-events
    scan_id         UUID, -- Populated for created/reopened/auto_resolved events
    event_type      TEXT NOT NULL CHECK (
        event_type IN ('created', 'reopened', 'auto_resolved', 'status_changed', 'assigned', 'comment_added')
    ),
    payload         JSONB NOT NULL DEFAULT '{}'::jsonb, -- e.g. {from_status, to_status, reason} or {comment}
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (organization_id, finding_id) REFERENCES findings(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, scan_id) REFERENCES scans(organization_id, id) ON DELETE SET NULL (scan_id)
);

CREATE INDEX idx_finding_events_finding ON finding_events (organization_id, finding_id, created_at ASC);
```

#### 15. `audit_logs`
Security-sensitive actions across organizations (and platform auth events where `organization_id` is `NULL`). Retained across soft/hard org deletion until the `365-day` audit retention window expires.
```sql
CREATE TABLE audit_logs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID REFERENCES organizations(id) ON DELETE SET NULL, -- NULL for global auth events or hard-purged orgs
    actor_user_id   UUID REFERENCES users(id) ON DELETE SET NULL,
    action          TEXT NOT NULL, -- e.g., 'auth.login', 'auth.password_reset_completed', 'project.created', 'org.soft_deleted'
    resource_type   TEXT NOT NULL,
    resource_id     UUID,
    ip_address      INET,
    user_agent      TEXT,
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_logs_org_created ON audit_logs (organization_id, created_at DESC)
    WHERE organization_id IS NOT NULL;
CREATE INDEX idx_audit_logs_actor ON audit_logs (actor_user_id, created_at DESC);
CREATE INDEX idx_audit_logs_created_at ON audit_logs (created_at);
```

---

## 4. Composite Foreign Keys & Cross-Tenant Integrity

Every child entity (`scans`, `findings`, `scan_findings`, `finding_events`) carries `organization_id` and enforces a composite foreign key to its parent's `UNIQUE (organization_id, id)` constraint:
- `scans(organization_id, project_id)` -> `projects(organization_id, id)` (`ON DELETE CASCADE`)
- `findings(organization_id, project_id)` -> `projects(organization_id, id)` (`ON DELETE CASCADE`)
- `findings(organization_id, first_seen_scan_id)` -> `scans(organization_id, id)` (`ON DELETE SET NULL (first_seen_scan_id)`)
- `findings(organization_id, last_seen_scan_id)` -> `scans(organization_id, id)` (`ON DELETE SET NULL (last_seen_scan_id)`)
- `scan_findings(organization_id, scan_id)` -> `scans(organization_id, id)` (`ON DELETE CASCADE`)
- `scan_findings(organization_id, finding_id)` -> `findings(organization_id, id)` (`ON DELETE CASCADE`)
- `finding_events(organization_id, finding_id)` -> `findings(organization_id, id)` (`ON DELETE CASCADE`)
- `finding_events(organization_id, scan_id)` -> `scans(organization_id, id)` (`ON DELETE SET NULL (scan_id)`)

Using PostgreSQL 16 column-specific `ON DELETE SET NULL (col)` preserves `organization_id NOT NULL` integrity when historical scans are pruned after `180 days`. This guarantees structurally that a bug in Go code cannot link a finding from Org A to a project or scan belonging to Org B.

---

## 5. Least-Privilege Database Roles, RLS Policies & Hardened `SECURITY DEFINER` Functions

### 5.1 Split Least-Privilege Database Roles
Migrations run as `securestack_owner`, while runtime binaries use strictly separated least-privilege roles — all created with `NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`:
```sql
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

CREATE ROLE securestack_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE securestack_queue_definer NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;

CREATE ROLE securestack_api LOGIN PASSWORD '...' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE securestack_worker LOGIN PASSWORD '...' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE securestack_advisory_sync LOGIN PASSWORD '...' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
```
**Privilege Separation Matrix:**
- `securestack_api`: `SELECT, INSERT, UPDATE, DELETE` on user/org/project/scan/finding tables (subject to RLS); `SELECT, INSERT` only (no `UPDATE`/`DELETE`) on `finding_events` and `audit_logs`; `SELECT` only on `vulnerability_advisories` and `advisory_dataset_state`; **no** `EXECUTE` on worker queue functions (`claim_next_scan`, `fail_exhausted_scans`).
- `securestack_worker`: `SELECT, INSERT, UPDATE` on scan/finding/blob-cleanup tables (subject to RLS); `SELECT, INSERT` on `finding_events` and `audit_logs`; `SELECT` only on `vulnerability_advisories`, `advisory_dataset_state`, `projects`, `organizations`; `EXECUTE` on `claim_next_scan` and `fail_exhausted_scans`; **no** write access to `users`, `refresh_tokens`, `password_reset_tokens`, or `vulnerability_advisories`.
- `securestack_advisory_sync`: `SELECT, INSERT, DELETE` on `vulnerability_advisories`; `SELECT, UPDATE` on `advisory_dataset_state`; `SELECT, INSERT, UPDATE` on `advisory_sync_runs`. Zero grants on any tenant, user, credential, or audit table.
- `securestack_queue_definer`: `NOLOGIN` owner of queue `SECURITY DEFINER` functions with minimal grants (`SELECT (id, deleted_at)` on `organizations` and `projects`; `SELECT (id, organization_id, project_id, status, next_run_at, created_at, lease_expires_at, attempt_count, max_attempts, cancel_requested_at)` and `UPDATE (status, worker_id, attempt_count, started_at, lease_expires_at, error_code, error_message, completed_at)` on `scans`).

### 5.2 Tenant Policies
```sql
ALTER TABLE projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE projects FORCE ROW LEVEL SECURITY;

ALTER TABLE scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE scans FORCE ROW LEVEL SECURITY;

ALTER TABLE findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE findings FORCE ROW LEVEL SECURITY;

ALTER TABLE scan_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE scan_findings FORCE ROW LEVEL SECURITY;

ALTER TABLE finding_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE finding_events FORCE ROW LEVEL SECURITY;

ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;

-- Standard policy for strict tenant tables (applies to both API and worker runtime roles)
CREATE POLICY tenant_isolation_projects ON projects
    FOR ALL TO securestack_api, securestack_worker
    USING (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

CREATE POLICY tenant_isolation_scans ON scans
    FOR ALL TO securestack_api, securestack_worker
    USING (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

CREATE POLICY tenant_isolation_findings ON findings
    FOR ALL TO securestack_api, securestack_worker
    USING (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

CREATE POLICY tenant_isolation_scan_findings ON scan_findings
    FOR ALL TO securestack_api, securestack_worker
    USING (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

CREATE POLICY tenant_isolation_finding_events ON finding_events
    FOR ALL TO securestack_api, securestack_worker
    USING (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

-- Queue definer policy on scans allows cross-tenant claim/reap ONLY inside audited SECURITY DEFINER functions
CREATE POLICY queue_definer_scans_select ON scans
    FOR SELECT TO securestack_queue_definer
    USING (status IN ('queued', 'running'));

CREATE POLICY queue_definer_scans_update ON scans
    FOR UPDATE TO securestack_queue_definer
    USING (status IN ('queued', 'running'))
    WITH CHECK (status IN ('running', 'failed'));

-- audit_logs allows inserts for platform auth events (organization_id IS NULL)
-- and scopes reads/writes when organization_id is present; UPDATE/DELETE denied at GRANT level
CREATE POLICY tenant_isolation_audit_logs_select ON audit_logs
    FOR SELECT TO securestack_api, securestack_worker
    USING (
        organization_id IS NOT NULL
        AND organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid
    );

CREATE POLICY tenant_isolation_audit_logs_insert ON audit_logs
    FOR INSERT TO securestack_api, securestack_worker
    WITH CHECK (
        organization_id IS NULL
        OR organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid
    );
```

### 5.3 Hardened `SECURITY DEFINER` Worker Queue Functions
Because `scans` enforces `FORCE ROW LEVEL SECURITY` and workers poll across active organizations, queue claiming and dead-lease failure handling run inside tightly scoped `SECURITY DEFINER` functions owned by `securestack_queue_definer`.

**Mandatory `SECURITY DEFINER` Invariants:**
1. Owned by dedicated `NOLOGIN` role `securestack_queue_definer` (zero `BYPASSRLS`, minimal column grants).
2. Fixed `SET search_path = pg_catalog, pg_temp` on every function to prevent search-path shadowing.
3. Explicit schema qualification (`public.scans`, `public.projects`, `public.organizations`) on all object references.
4. `REVOKE ALL ON FUNCTION ... FROM PUBLIC;` followed by `GRANT EXECUTE` strictly to `securestack_worker` (never `securestack_api`).
5. Strict input validation and bounded parameters (`p_worker_id` non-empty `<= 128` chars; `p_max_org_running` `BETWEEN 1 AND 10`); zero dynamic SQL (`EXECUTE`).
6. Excludes soft-deleted organizations/projects (`deleted_at IS NULL`), excludes `cancel_requested_at IS NOT NULL`, and returns only minimal identifiers (`scan_id`, `organization_id`, `project_id`).

```sql
CREATE OR REPLACE FUNCTION public.claim_next_scan(
    p_worker_id TEXT,
    p_max_org_running INT DEFAULT 3
)
RETURNS TABLE (
    scan_id UUID,
    organization_id UUID,
    project_id UUID
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF p_worker_id IS NULL OR length(btrim(p_worker_id)) = 0 OR length(p_worker_id) > 128 THEN
        RAISE EXCEPTION 'invalid worker_id' USING ERRCODE = '22023';
    END IF;
    IF p_max_org_running IS NULL OR p_max_org_running < 1 OR p_max_org_running > 10 THEN
        RAISE EXCEPTION 'p_max_org_running out of bounds [1..10]' USING ERRCODE = '22023';
    END IF;

    RETURN QUERY
    WITH running_counts AS (
        SELECT s_run.organization_id, COUNT(*)::INT AS active_cnt
        FROM public.scans s_run
        WHERE s_run.status = 'running' AND s_run.lease_expires_at >= NOW()
        GROUP BY s_run.organization_id
    ),
    candidate AS (
        SELECT s.id
        FROM public.scans s
        JOIN public.organizations o ON o.id = s.organization_id AND o.deleted_at IS NULL
        JOIN public.projects p ON p.organization_id = s.organization_id AND p.id = s.project_id AND p.deleted_at IS NULL
        LEFT JOIN running_counts rc ON rc.organization_id = s.organization_id
        WHERE (
            (s.status = 'queued' AND s.next_run_at <= NOW())
            OR (s.status = 'running' AND s.lease_expires_at < NOW() AND s.attempt_count < s.max_attempts)
        )
        AND s.cancel_requested_at IS NULL
        AND COALESCE(rc.active_cnt, 0) < p_max_org_running
        ORDER BY s.next_run_at ASC, s.created_at ASC
        LIMIT 1
        FOR UPDATE OF s SKIP LOCKED
    )
    UPDATE public.scans s
    SET status = 'running',
        worker_id = p_worker_id,
        attempt_count = s.attempt_count + 1,
        started_at = COALESCE(s.started_at, NOW()),
        lease_expires_at = NOW() + INTERVAL '2 minutes'
    FROM candidate c
    WHERE s.id = c.id
    RETURNING s.id, s.organization_id, s.project_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.fail_exhausted_scans()
RETURNS TABLE (
    scan_id UUID,
    organization_id UUID
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    RETURN QUERY
    WITH expired AS (
        SELECT s.id
        FROM public.scans s
        WHERE s.status = 'running'
          AND s.lease_expires_at < NOW()
          AND s.attempt_count >= s.max_attempts
        FOR UPDATE OF s SKIP LOCKED
    )
    UPDATE public.scans s
    SET status = 'failed',
        error_code = 'WORKER_LEASE_EXHAUSTED',
        error_message = 'Scan failed after exceeding maximum worker retry attempts',
        completed_at = NOW()
    FROM expired e
    WHERE s.id = e.id
    RETURNING s.id, s.organization_id;
END;
$$;

ALTER FUNCTION public.claim_next_scan(TEXT, INT) OWNER TO securestack_queue_definer;
ALTER FUNCTION public.fail_exhausted_scans() OWNER TO securestack_queue_definer;

REVOKE ALL ON FUNCTION public.claim_next_scan(TEXT, INT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.fail_exhausted_scans() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.claim_next_scan(TEXT, INT) TO securestack_worker;
GRANT EXECUTE ON FUNCTION public.fail_exhausted_scans() TO securestack_worker;
```
Once `claim_next_scan` returns `(scan_id, organization_id, project_id)`, the worker executes all subsequent reads and writes inside `WithTenantTx(ctx, job.OrganizationID, ...)`.

---

## 6. Indexing Strategy Summary

- **Queue Dispatch:** `idx_scans_queue` partial index on `(next_run_at, created_at) WHERE status = 'queued'` keeps polling O(1)/index-only even with millions of historical completed scans.
- **Dashboard Aggregations:** `idx_findings_org_open` partial index on `(organization_id, severity, finding_type, project_id) WHERE status IN ('open', 'in_progress')` serves summary counts and top-affected-project queries directly from active findings.
- **30-Day Trend Queries:** `idx_findings_first_seen_trend` and `idx_findings_resolved_trend` support date-bucketed aggregations scoped by `organization_id`.
- **Advisory Matching:** `idx_advisories_version_lookup (dataset_version, ecosystem, package_name)` enables fast `ANY($2)` batch lookups pinned to the scan's `advisory_dataset_version` without table locks during OSV sync.
- **Soft-Delete Uniqueness:** Partial unique indexes (`WHERE deleted_at IS NULL`) on `users`, `organizations`, and `projects` allow deleted slugs/emails to be safely reclaimed after logical deletion.

---

## 7. Soft Deletion, Data Retention & Atomic OSV Lifecycle

1. **Forward-Only Migrations:** Schema changes are authored as sequential SQL files (`migrations/000001_init.up.sql`) applied atomically as `securestack_owner` before API/worker startup.
2. **Last-Owner Integrity:** Modifying or deleting an `owner` row in `organization_memberships` executes `SELECT id FROM organization_memberships WHERE organization_id = $1 AND role = 'owner' FOR UPDATE` inside a transaction and rejects the operation if `COUNT(*) <= 1`.
3. **Soft Deletion Semantics (`users`, `organizations`, `projects`):**
   - **Project soft delete:** Sets `projects.deleted_at = NOW()`, immediately clears `encrypted_credential = NULL`, `credential_nonce = NULL`, `credential_key_version = NULL` (enforced by `chk_project_deleted_no_credential`), cancels active `queued`/`running` scans for the project, deletes staged archive blobs via `BlobStore`, and records `project.soft_deleted` in `audit_logs`.
   - **Organization soft delete:** Sets `organizations.deleted_at = NOW()`, cascades soft deletion + immediate PAT purge across all org projects, cancels active org scans, deletes staged org blobs, revokes all pending `organization_invitations` (`revoked_at = NOW()`), and records `org.soft_deleted` in `audit_logs`.
   - **API Visibility:** All API queries filter `deleted_at IS NULL`; soft-deleted orgs and projects return `404 NOT_FOUND` on every route.
4. **Data Retention & Automated Pruning Schedule:**

| Data / Artifact | Retention Window | Cleanup Mechanism & Notes |
| :--- | :--- | :--- |
| **Ephemeral Scan Workspace (`/tmp/scans/<scan_id>`)** | `0 seconds` post-scan | `defer os.RemoveAll` runs unconditionally on completion, failure, cancellation, or panic. |
| **Staged Upload Blobs (`BlobStore`)** | Immediate post-extract (`24 hours` orphan max) | Deleted immediately after successful archive extraction or terminal scan failure; orphan reaper sweeps blobs `> 24h` with no active scan. |
| **Encrypted Git PATs** | Immediate purge on soft delete | Cleared synchronously (`NULL`) in the project/org soft-delete transaction. |
| **Soft-Deleted Projects & Organizations** | `30 days` grace window | Background retention job hard-deletes rows where `deleted_at < NOW() - INTERVAL '30 days'` (cascading child findings/events/scans; `audit_logs.organization_id` becomes `NULL`). |
| **Expired / Revoked Tokens (`refresh_tokens`, `organization_invitations`, `password_reset_tokens`)** | `30 days` past expiry/revocation | Periodic maintenance prunes terminal/expired rows older than `30 days`. |
| **Historical Scans & `scan_findings`** | `180 days` (`SECURESTACK_SCAN_RETENTION_DAYS`) | Terminal scans older than retention window are pruned; `findings.first_seen_scan_id`/`last_seen_scan_id` and `finding_events.scan_id` are set to `NULL` via column-specific FKs so open/triaged findings persist. |
| **Append-Only `audit_logs`** | `365 days` (`SECURESTACK_AUDIT_RETENTION_DAYS`) | Retained for compliance across org deletions (`ON DELETE SET NULL`), then pruned once `created_at` exceeds `365 days`. |
| **OSV Dataset Generations & Sync Runs** | `15 minutes` old generation grace; `90 days` `advisory_sync_runs` | `securestack_advisory_sync` deletes `dataset_version < active_version` rows only after a `15m` grace window (3x max scan duration) so active scans finish cleanly. |

5. **Atomic OSV Dataset Replacement Sequence:**
   - Validate feed/bundle manifest & SHA-256 checksum -> insert `advisory_sync_runs` (`status = 'running'`).
   - Bulk-load (`COPY`) normalized advisories with `dataset_version = active_version + 1`.
   - Verify non-zero ecosystem counts and sanity thresholds (abort and delete staged version on failure, leaving `active_version` untouched).
   - Atomically update `advisory_dataset_state SET active_version = next_version, last_synced_at = NOW(), last_status = 'succeeded', ... WHERE id = 1` and mark `advisory_sync_runs.status = 'succeeded'`.
   - Delete superseded `vulnerability_advisories` generations after the `15-minute` grace window.
