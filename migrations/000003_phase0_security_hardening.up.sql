-- SecureStack Phase 0 Security Hardening:
--   GAP-D14: Enable and force RLS on organization_memberships and organization_invitations
--   GAP-M08: Immutable audit_logs trigger and SECURITY DEFINER retention purger under FORCE RLS

-- 1. Enable & FORCE RLS on organization_memberships and organization_invitations (GAP-D14)
ALTER TABLE public.organization_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.organization_memberships FORCE ROW LEVEL SECURITY;

ALTER TABLE public.organization_invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.organization_invitations FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation_org_memberships ON public.organization_memberships
    FOR ALL TO securestack_api, securestack_worker
    USING (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

CREATE POLICY user_self_org_memberships_select ON public.organization_memberships
    FOR SELECT TO securestack_api
    USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);

CREATE POLICY tenant_isolation_org_invitations ON public.organization_invitations
    FOR ALL TO securestack_api, securestack_worker
    USING (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

CREATE POLICY token_lookup_org_invitations_select ON public.organization_invitations
    FOR SELECT TO securestack_api
    USING (token_hash = decode(NULLIF(current_setting('app.current_invite_token_hash', true), ''), 'hex'));

-- 2. Dedicated least-privilege retention definer role (GAP-M08)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'securestack_retention_definer') THEN
        CREATE ROLE securestack_retention_definer NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO securestack_retention_definer;

GRANT SELECT, DELETE ON
    public.refresh_tokens,
    public.organization_invitations,
    public.password_reset_tokens,
    public.projects,
    public.organizations,
    public.scans,
    public.audit_logs
TO securestack_retention_definer;

-- Scoped RLS policies for securestack_retention_definer (active only when app.retention_purge = 'on')
CREATE POLICY retention_invitations_select ON public.organization_invitations
    FOR SELECT TO securestack_retention_definer
    USING (expires_at < NOW() OR revoked_at IS NOT NULL);

CREATE POLICY retention_invitations_delete ON public.organization_invitations
    FOR DELETE TO securestack_retention_definer
    USING ((expires_at < NOW() OR revoked_at IS NOT NULL) AND current_setting('app.retention_purge', true) = 'on');

CREATE POLICY retention_projects_select ON public.projects
    FOR SELECT TO securestack_retention_definer
    USING (deleted_at IS NOT NULL);

CREATE POLICY retention_projects_delete ON public.projects
    FOR DELETE TO securestack_retention_definer
    USING (deleted_at IS NOT NULL AND current_setting('app.retention_purge', true) = 'on');

CREATE POLICY retention_scans_select ON public.scans
    FOR SELECT TO securestack_retention_definer
    USING (status IN ('completed', 'failed', 'canceled') AND completed_at IS NOT NULL);

CREATE POLICY retention_scans_delete ON public.scans
    FOR DELETE TO securestack_retention_definer
    USING (
        status IN ('completed', 'failed', 'canceled')
        AND completed_at IS NOT NULL
        AND current_setting('app.retention_purge', true) = 'on'
    );

CREATE POLICY retention_audit_logs_select ON public.audit_logs
    FOR SELECT TO securestack_retention_definer
    USING (current_setting('app.retention_purge', true) = 'on');

CREATE POLICY retention_audit_logs_delete ON public.audit_logs
    FOR DELETE TO securestack_retention_definer
    USING (current_setting('app.retention_purge', true) = 'on');

-- 3. Immutable audit_logs trigger (GAP-M08)
CREATE OR REPLACE FUNCTION public.prevent_audit_log_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF current_user = 'securestack_retention_definer'
           AND current_setting('app.retention_purge', true) = 'on' THEN
            RETURN OLD;
        END IF;
        RAISE EXCEPTION 'audit_logs is append-only; direct deletion is forbidden' USING ERRCODE = '42501';
    END IF;

    IF TG_OP = 'UPDATE' THEN
        -- Allow strictly FK ON DELETE SET NULL(organization_id) during retention organization purge
        IF current_user IN ('securestack_owner', 'securestack_retention_definer')
           AND current_setting('app.retention_purge', true) = 'on'
           AND NEW.organization_id IS NULL
           AND OLD.organization_id IS NOT NULL
           AND NEW.id = OLD.id
           AND NEW.actor_user_id IS NOT DISTINCT FROM OLD.actor_user_id
           AND NEW.action = OLD.action
           AND NEW.resource_type = OLD.resource_type
           AND NEW.resource_id IS NOT DISTINCT FROM OLD.resource_id
           AND NEW.ip_address IS NOT DISTINCT FROM OLD.ip_address
           AND NEW.user_agent IS NOT DISTINCT FROM OLD.user_agent
           AND NEW.metadata = OLD.metadata
           AND NEW.created_at = OLD.created_at THEN
            RETURN NEW;
        END IF;
        RAISE EXCEPTION 'audit_logs is append-only; updates are forbidden' USING ERRCODE = '42501';
    END IF;

    RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON public.audit_logs;
CREATE TRIGGER trg_audit_logs_immutable
    BEFORE UPDATE OR DELETE ON public.audit_logs
    FOR EACH ROW
    EXECUTE FUNCTION public.prevent_audit_log_mutation();

-- 4. Hardened SECURITY DEFINER retention purger (GAP-M08)
CREATE OR REPLACE FUNCTION public.purge_retention_data(
    p_soft_delete_cutoff TIMESTAMPTZ,
    p_token_cutoff       TIMESTAMPTZ,
    p_scan_cutoff        TIMESTAMPTZ,
    p_audit_cutoff       TIMESTAMPTZ
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF p_token_cutoff IS NULL OR p_token_cutoff > NOW() THEN
        RAISE EXCEPTION 'invalid p_token_cutoff' USING ERRCODE = '22023';
    END IF;
    IF p_soft_delete_cutoff IS NULL OR p_soft_delete_cutoff > NOW() - INTERVAL '1 day' THEN
        RAISE EXCEPTION 'p_soft_delete_cutoff must be >= 1 day in the past' USING ERRCODE = '22023';
    END IF;
    IF p_scan_cutoff IS NULL OR p_scan_cutoff > NOW() - INTERVAL '1 day' THEN
        RAISE EXCEPTION 'p_scan_cutoff must be >= 1 day in the past' USING ERRCODE = '22023';
    END IF;
    IF p_audit_cutoff IS NULL OR p_audit_cutoff > NOW() - INTERVAL '30 days' THEN
        RAISE EXCEPTION 'p_audit_cutoff must be >= 30 days in the past' USING ERRCODE = '22023';
    END IF;

    PERFORM set_config('app.retention_purge', 'on', true);

    DELETE FROM public.refresh_tokens
    WHERE expires_at < p_token_cutoff
       OR (revoked_at IS NOT NULL AND revoked_at < p_token_cutoff);

    DELETE FROM public.organization_invitations
    WHERE expires_at < p_token_cutoff
       OR (revoked_at IS NOT NULL AND revoked_at < p_token_cutoff);

    DELETE FROM public.password_reset_tokens
    WHERE expires_at < p_token_cutoff
       OR (revoked_at IS NOT NULL AND revoked_at < p_token_cutoff);

    DELETE FROM public.projects
    WHERE deleted_at IS NOT NULL AND deleted_at < p_soft_delete_cutoff;

    DELETE FROM public.organizations
    WHERE deleted_at IS NOT NULL AND deleted_at < p_soft_delete_cutoff;

    DELETE FROM public.scans
    WHERE status IN ('completed', 'failed', 'canceled') AND completed_at < p_scan_cutoff;

    DELETE FROM public.audit_logs
    WHERE created_at < p_audit_cutoff;

    PERFORM set_config('app.retention_purge', 'off', true);
END;
$$;

ALTER FUNCTION public.purge_retention_data(TIMESTAMPTZ, TIMESTAMPTZ, TIMESTAMPTZ, TIMESTAMPTZ) OWNER TO securestack_retention_definer;

REVOKE ALL ON FUNCTION public.purge_retention_data(TIMESTAMPTZ, TIMESTAMPTZ, TIMESTAMPTZ, TIMESTAMPTZ) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.purge_retention_data(TIMESTAMPTZ, TIMESTAMPTZ, TIMESTAMPTZ, TIMESTAMPTZ) TO securestack_worker;

-- Revoke direct DELETE privileges from securestack_worker now that retention executes via SECURITY DEFINER
REVOKE DELETE ON
    public.organizations,
    public.projects,
    public.scans,
    public.audit_logs,
    public.refresh_tokens,
    public.organization_invitations,
    public.password_reset_tokens
FROM securestack_worker;
