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

-- Remaining tenant tables deferred to schema extension
