-- SecureStack GitHub App Integration — Stage A:
--   1. public.github_install_states (single-use CSPRNG OAuth/install state nonce)
--   2. public.github_installations (tenant-isolated GitHub App installations)
--   3. FORCE ROW LEVEL SECURITY + retention definer cleanup integration

-- 1. Single-use OAuth/installation CSRF state records
CREATE TABLE public.github_install_states (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    user_id         UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    state_hash      BYTEA NOT NULL UNIQUE,
    expires_at      TIMESTAMPTZ NOT NULL,
    consumed_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_gh_install_state_window CHECK (expires_at > created_at)
);

CREATE INDEX idx_github_install_states_org
    ON public.github_install_states (organization_id, created_at DESC);
CREATE INDEX idx_github_install_states_expires
    ON public.github_install_states (expires_at)
    WHERE consumed_at IS NULL;

ALTER TABLE public.github_install_states ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.github_install_states FORCE ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE ON public.github_install_states TO securestack_api;
GRANT SELECT, DELETE ON public.github_install_states TO securestack_retention_definer;

CREATE POLICY tenant_isolation_github_install_states ON public.github_install_states
    FOR ALL TO securestack_api
    USING (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

CREATE POLICY retention_github_install_states_select ON public.github_install_states
    FOR SELECT TO securestack_retention_definer
    USING (expires_at < NOW() OR consumed_at IS NOT NULL);

CREATE POLICY retention_github_install_states_delete ON public.github_install_states
    FOR DELETE TO securestack_retention_definer
    USING ((expires_at < NOW() OR consumed_at IS NOT NULL) AND current_setting('app.retention_purge', true) = 'on');

-- 2. Organization-bound GitHub App installations
CREATE TABLE public.github_installations (
    id                     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id        UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    github_installation_id BIGINT NOT NULL CHECK (github_installation_id > 0),
    account_id             BIGINT NOT NULL CHECK (account_id > 0),
    account_login          TEXT NOT NULL,
    account_type           TEXT NOT NULL CHECK (account_type IN ('User', 'Organization')),
    repository_selection   TEXT NOT NULL CHECK (repository_selection IN ('all', 'selected')),
    permissions_json       JSONB NOT NULL DEFAULT '{}'::jsonb,
    connected_by_user_id   UUID REFERENCES public.users(id) ON DELETE SET NULL,
    suspended_at           TIMESTAMPTZ,
    uninstalled_at         TIMESTAMPTZ,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (organization_id, id)
);

-- Guarantees an active GitHub App installation can only belong to one SecureStack org at a time.
CREATE UNIQUE INDEX uq_github_installations_active_ext_id
    ON public.github_installations (github_installation_id)
    WHERE uninstalled_at IS NULL;

CREATE INDEX idx_github_installations_org_active
    ON public.github_installations (organization_id, created_at DESC)
    WHERE uninstalled_at IS NULL;

ALTER TABLE public.github_installations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.github_installations FORCE ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE ON public.github_installations TO securestack_api;
GRANT SELECT ON public.github_installations TO securestack_worker;
GRANT SELECT, DELETE ON public.github_installations TO securestack_retention_definer;

CREATE POLICY tenant_isolation_github_installations ON public.github_installations
    FOR ALL TO securestack_api, securestack_worker
    USING (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

CREATE POLICY retention_github_installations_select ON public.github_installations
    FOR SELECT TO securestack_retention_definer
    USING (uninstalled_at IS NOT NULL);

CREATE POLICY retention_github_installations_delete ON public.github_installations
    FOR DELETE TO securestack_retention_definer
    USING (uninstalled_at IS NOT NULL AND current_setting('app.retention_purge', true) = 'on');

-- 3. Extend SECURITY DEFINER retention purger to cover expired install states and uninstalled installations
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

    DELETE FROM public.github_install_states
    WHERE expires_at < p_token_cutoff
       OR (consumed_at IS NOT NULL AND consumed_at < p_token_cutoff);

    DELETE FROM public.github_installations
    WHERE uninstalled_at IS NOT NULL AND uninstalled_at < p_soft_delete_cutoff;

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
