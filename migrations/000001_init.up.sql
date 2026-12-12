-- SecureStack v1.1 Initial Schema (15 Core Tables)
-- Forward-only migration executed as securestack_owner.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. users
CREATE TABLE users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email           TEXT NOT NULL,
    full_name       TEXT NOT NULL,
    password_hash   TEXT NOT NULL,
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    deleted_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX uq_users_email_lower ON users (LOWER(email)) WHERE deleted_at IS NULL;

-- 2. refresh_tokens
CREATE TABLE refresh_tokens (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    family_id       UUID NOT NULL,
    token_hash      BYTEA NOT NULL UNIQUE,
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

-- 3. password_reset_tokens (operator-issued, no SMTP)
CREATE TABLE password_reset_tokens (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash          BYTEA NOT NULL UNIQUE,
    issued_by_operator  TEXT NOT NULL,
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

-- 4. organizations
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

-- 5. organization_memberships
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

-- 6. organization_invitations
CREATE TABLE organization_invitations (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    email           TEXT NOT NULL,
    role            TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member', 'viewer')),
    token_hash      BYTEA NOT NULL UNIQUE,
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

-- 7. advisory_dataset_state (singleton id = 1)
CREATE TABLE advisory_dataset_state (
    id                  INTEGER PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    active_version      BIGINT NOT NULL DEFAULT 0,
    source_mode         TEXT NOT NULL DEFAULT 'online' CHECK (source_mode IN ('online', 'offline')),
    source_ref          TEXT,
    bundle_sha256       TEXT,
    source_etag         TEXT,
    ecosystem_counts    JSONB NOT NULL DEFAULT '{}'::jsonb,
    advisory_count      INTEGER NOT NULL DEFAULT 0,
    last_synced_at      TIMESTAMPTZ,
    last_attempt_at     TIMESTAMPTZ,
    last_status         TEXT NOT NULL DEFAULT 'missing' CHECK (last_status IN ('missing', 'succeeded', 'failed')),
    last_error          TEXT,
    stale_after_hours   INTEGER NOT NULL DEFAULT 48 CHECK (stale_after_hours > 0),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO advisory_dataset_state (id) VALUES (1);

-- 8. advisory_sync_runs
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

-- 9. vulnerability_advisories
CREATE TABLE vulnerability_advisories (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    dataset_version     BIGINT NOT NULL,
    advisory_id         TEXT NOT NULL,
    ecosystem           TEXT NOT NULL CHECK (ecosystem IN ('go', 'npm', 'pypi')),
    package_name        TEXT NOT NULL,
    aliases             TEXT[] NOT NULL DEFAULT '{}',
    severity            TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    cvss_score          NUMERIC(3,1) CHECK (cvss_score >= 0.0 AND cvss_score <= 10.0),
    cvss_vector         TEXT,
    summary             TEXT NOT NULL,
    details             TEXT,
    affected_ranges     JSONB NOT NULL,
    fixed_versions      TEXT[] NOT NULL DEFAULT '{}',
    references_json     JSONB NOT NULL DEFAULT '[]'::jsonb,
    published_at        TIMESTAMPTZ,
    modified_at         TIMESTAMPTZ NOT NULL,
    synced_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (dataset_version, advisory_id, ecosystem, package_name)
);

CREATE INDEX idx_advisories_version_lookup ON vulnerability_advisories (dataset_version, ecosystem, package_name);
CREATE INDEX idx_advisories_aliases ON vulnerability_advisories USING GIN (aliases);

-- 10. projects
CREATE TABLE projects (
    id                          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id             UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name                        TEXT NOT NULL,
    slug                        TEXT NOT NULL,
    source_type                 TEXT NOT NULL CHECK (source_type IN ('git_url', 'archive_upload')),
    repository_url              TEXT,
    default_branch              TEXT NOT NULL DEFAULT 'main',
    encrypted_credential        BYTEA,
    credential_nonce            BYTEA,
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

-- 11. scans
CREATE TABLE scans (
    id                          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id             UUID NOT NULL,
    project_id                  UUID NOT NULL,
    triggered_by                UUID REFERENCES users(id) ON DELETE SET NULL,
    trigger_type                TEXT NOT NULL CHECK (trigger_type IN ('manual', 'archive_upload')),
    status                      TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed', 'canceled')),
    branch                      TEXT,
    commit_sha                  TEXT,
    advisory_dataset_version    BIGINT,
    archive_storage_key         TEXT,
    archive_sha256              TEXT,
    archive_size_bytes          BIGINT,
    attempt_count               INTEGER NOT NULL DEFAULT 0,
    max_attempts                INTEGER NOT NULL DEFAULT 3,
    next_run_at                 TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    worker_id                   TEXT,
    lease_expires_at            TIMESTAMPTZ,
    cancel_requested_at         TIMESTAMPTZ,
    error_code                  TEXT,
    error_message               TEXT,
    findings_total_count        INTEGER NOT NULL DEFAULT 0,
    findings_new_count          INTEGER NOT NULL DEFAULT 0,
    findings_resolved_count     INTEGER NOT NULL DEFAULT 0,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    started_at                  TIMESTAMPTZ,
    completed_at                TIMESTAMPTZ,
    UNIQUE (organization_id, id),
    FOREIGN KEY (organization_id, project_id) REFERENCES projects(organization_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_scans_queue ON scans (next_run_at, created_at) WHERE status = 'queued';
CREATE INDEX idx_scans_running_lease ON scans (lease_expires_at) WHERE status = 'running';
CREATE INDEX idx_scans_org_active ON scans (organization_id, status) WHERE status IN ('queued', 'running');
CREATE INDEX idx_scans_org_created ON scans (organization_id, created_at DESC);
CREATE INDEX idx_scans_project_created ON scans (organization_id, project_id, created_at DESC);
CREATE INDEX idx_scans_completed_retention ON scans (completed_at) WHERE status IN ('completed', 'failed', 'canceled');

-- 12. findings
CREATE TABLE findings (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id     UUID NOT NULL,
    project_id          UUID NOT NULL,
    first_seen_scan_id  UUID,
    last_seen_scan_id   UUID,
    fingerprint         TEXT NOT NULL,
    finding_type        TEXT NOT NULL CHECK (finding_type IN ('dependency', 'secret')),
    severity            TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    status              TEXT NOT NULL CHECK (status IN ('open', 'in_progress', 'resolved', 'false_positive', 'ignored')),
    status_reason       TEXT,
    rule_id             TEXT NOT NULL,
    title               TEXT NOT NULL,
    description         TEXT NOT NULL,
    file_path           TEXT NOT NULL,
    line_start          INTEGER,
    line_end            INTEGER,
    metadata            JSONB NOT NULL DEFAULT '{}'::jsonb,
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

CREATE INDEX idx_findings_org_open
    ON findings (organization_id, severity, finding_type, project_id)
    WHERE status IN ('open', 'in_progress');
CREATE INDEX idx_findings_org_list ON findings (organization_id, status, severity, last_seen_at DESC);
CREATE INDEX idx_findings_assigned ON findings (organization_id, assigned_to) WHERE assigned_to IS NOT NULL;
CREATE INDEX idx_findings_resolved_trend ON findings (organization_id, resolved_at) WHERE resolved_at IS NOT NULL;
CREATE INDEX idx_findings_first_seen_trend ON findings (organization_id, first_seen_at);

-- 13. scan_findings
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

-- 14. finding_events
CREATE TABLE finding_events (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL,
    finding_id      UUID NOT NULL,
    actor_user_id   UUID REFERENCES users(id) ON DELETE SET NULL,
    scan_id         UUID,
    event_type      TEXT NOT NULL CHECK (
        event_type IN ('created', 'reopened', 'auto_resolved', 'status_changed', 'assigned', 'comment_added')
    ),
    payload         JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (organization_id, finding_id) REFERENCES findings(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, scan_id) REFERENCES scans(organization_id, id) ON DELETE SET NULL (scan_id)
);

CREATE INDEX idx_finding_events_finding ON finding_events (organization_id, finding_id, created_at ASC);

-- 15. audit_logs
CREATE TABLE audit_logs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID REFERENCES organizations(id) ON DELETE SET NULL,
    actor_user_id   UUID REFERENCES users(id) ON DELETE SET NULL,
    action          TEXT NOT NULL,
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
