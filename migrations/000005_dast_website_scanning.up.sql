-- SecureStack Phase 1: Authorized Passive Website Scanning (DAST)
--   1. Allow projects.source_type = 'website'
--   2. Create public.dast_targets with FORCE ROW LEVEL SECURITY
--   3. Extend public.scans with trigger_type='dast', scan_mode, and dast_target_id
--   4. Allow findings.finding_type = 'dast'

-- 1. Extend projects.source_type and chk_project_source_fields
DO $$
DECLARE
    r RECORD;
BEGIN
    FOR r IN
        SELECT conname
        FROM pg_constraint
        WHERE conrelid = 'public.projects'::regclass
          AND contype = 'c'
          AND (
              conname = 'projects_source_type_check'
              OR conname = 'chk_project_source_fields'
              OR pg_get_constraintdef(oid) LIKE '%source_type%'
          )
    LOOP
        EXECUTE format('ALTER TABLE public.projects DROP CONSTRAINT %I', r.conname);
    END LOOP;
END
$$;

ALTER TABLE public.projects
    ADD CONSTRAINT projects_source_type_check
    CHECK (source_type IN ('git_url', 'archive_upload', 'website'));

ALTER TABLE public.projects
    ADD CONSTRAINT chk_project_source_fields
    CHECK (
        (source_type = 'git_url' AND repository_url IS NOT NULL)
        OR (source_type = 'archive_upload' AND repository_url IS NULL AND encrypted_credential IS NULL)
        OR (source_type = 'website' AND repository_url IS NULL AND encrypted_credential IS NULL)
    );

-- 2. Create public.dast_targets (domain ownership verified targets per project)
CREATE TABLE public.dast_targets (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id     UUID NOT NULL,
    project_id          UUID NOT NULL,
    origin              TEXT NOT NULL,
    hostname            TEXT NOT NULL,
    verification_method TEXT NOT NULL CHECK (verification_method IN ('dns_txt', 'well_known')),
    verification_token  TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'verified', 'revoked')),
    verified_at         TIMESTAMPTZ,
    expires_at          TIMESTAMPTZ,
    last_verified_at    TIMESTAMPTZ,
    created_by          UUID REFERENCES public.users(id) ON DELETE SET NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (organization_id, id),
    UNIQUE (organization_id, project_id, origin),
    FOREIGN KEY (organization_id, project_id) REFERENCES public.projects(organization_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_dast_targets_org_project
    ON public.dast_targets (organization_id, project_id, created_at DESC);

ALTER TABLE public.dast_targets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.dast_targets FORCE ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE, DELETE ON public.dast_targets TO securestack_api;
GRANT SELECT ON public.dast_targets TO securestack_worker;
GRANT SELECT, DELETE ON public.dast_targets TO securestack_retention_definer;

CREATE POLICY tenant_isolation_dast_targets ON public.dast_targets
    FOR ALL TO securestack_api, securestack_worker
    USING (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

-- 3. Extend public.scans
DO $$
DECLARE
    r RECORD;
BEGIN
    FOR r IN
        SELECT conname
        FROM pg_constraint
        WHERE conrelid = 'public.scans'::regclass
          AND contype = 'c'
          AND (
              conname = 'scans_trigger_type_check'
              OR pg_get_constraintdef(oid) LIKE '%trigger_type%'
          )
    LOOP
        EXECUTE format('ALTER TABLE public.scans DROP CONSTRAINT %I', r.conname);
    END LOOP;
END
$$;

ALTER TABLE public.scans
    ADD CONSTRAINT scans_trigger_type_check
    CHECK (trigger_type IN ('manual', 'archive_upload', 'dast'));

ALTER TABLE public.scans
    ADD COLUMN scan_mode TEXT NOT NULL DEFAULT 'source'
    CHECK (scan_mode IN ('source', 'dast'));

ALTER TABLE public.scans
    ADD COLUMN dast_target_id UUID;

ALTER TABLE public.scans
    ADD CONSTRAINT fk_scans_dast_target
    FOREIGN KEY (organization_id, dast_target_id)
    REFERENCES public.dast_targets(organization_id, id)
    ON DELETE SET NULL (dast_target_id);

-- 4. Extend public.findings
DO $$
DECLARE
    r RECORD;
BEGIN
    FOR r IN
        SELECT conname
        FROM pg_constraint
        WHERE conrelid = 'public.findings'::regclass
          AND contype = 'c'
          AND (
              conname = 'findings_finding_type_check'
              OR pg_get_constraintdef(oid) LIKE '%finding_type%'
          )
    LOOP
        EXECUTE format('ALTER TABLE public.findings DROP CONSTRAINT %I', r.conname);
    END LOOP;
END
$$;

ALTER TABLE public.findings
    ADD CONSTRAINT findings_finding_type_check
    CHECK (finding_type IN ('dependency', 'secret', 'dast'));
