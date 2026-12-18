-- SecureStack v1.1 Least-Privilege Roles, RLS Policies & Hardened SECURITY DEFINER Queue Functions

REVOKE CREATE ON SCHEMA public FROM PUBLIC;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'securestack_owner') THEN
        CREATE ROLE securestack_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'securestack_queue_definer') THEN
        CREATE ROLE securestack_queue_definer NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'securestack_api') THEN
        CREATE ROLE securestack_api LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'securestack_worker') THEN
        CREATE ROLE securestack_worker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'securestack_advisory_sync') THEN
        CREATE ROLE securestack_advisory_sync LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO securestack_api, securestack_worker, securestack_advisory_sync, securestack_queue_definer;

-- API role grants
GRANT SELECT, INSERT, UPDATE, DELETE ON
    public.users,
    public.refresh_tokens,
    public.password_reset_tokens,
    public.organizations,
    public.organization_memberships,
    public.organization_invitations,
    public.projects,
    public.scans,
    public.findings,
    public.scan_findings
TO securestack_api;

GRANT SELECT, INSERT ON public.finding_events, public.audit_logs TO securestack_api;
GRANT SELECT ON public.vulnerability_advisories, public.advisory_dataset_state, public.advisory_sync_runs TO securestack_api;

-- Worker role grants
GRANT SELECT, INSERT, UPDATE ON
    public.scans,
    public.findings,
    public.scan_findings
TO securestack_worker;

GRANT SELECT, DELETE ON public.refresh_tokens, public.organization_invitations, public.password_reset_tokens TO securestack_worker;
GRANT SELECT, DELETE ON public.organizations, public.projects, public.scans, public.audit_logs TO securestack_worker;
GRANT SELECT, INSERT ON public.finding_events, public.audit_logs TO securestack_worker;
GRANT SELECT ON public.vulnerability_advisories, public.advisory_dataset_state TO securestack_worker;

-- Advisory sync role grants (strictly advisory tables)
GRANT SELECT, INSERT, DELETE ON public.vulnerability_advisories TO securestack_advisory_sync;
GRANT SELECT, UPDATE ON public.advisory_dataset_state TO securestack_advisory_sync;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.advisory_sync_runs TO securestack_advisory_sync;

-- Queue definer minimal column grants
GRANT SELECT (id, deleted_at) ON public.organizations TO securestack_queue_definer;
GRANT SELECT (id, organization_id, deleted_at) ON public.projects TO securestack_queue_definer;
GRANT SELECT (id, organization_id, project_id, status, next_run_at, created_at, started_at, lease_expires_at, attempt_count, max_attempts, cancel_requested_at) ON public.scans TO securestack_queue_definer;
GRANT UPDATE (status, worker_id, attempt_count, started_at, lease_expires_at, error_code, error_message, completed_at) ON public.scans TO securestack_queue_definer;

-- Enable and force RLS on all tenant-scoped tables
ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.projects FORCE ROW LEVEL SECURITY;

ALTER TABLE public.scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.scans FORCE ROW LEVEL SECURITY;

ALTER TABLE public.findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.findings FORCE ROW LEVEL SECURITY;

ALTER TABLE public.scan_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.scan_findings FORCE ROW LEVEL SECURITY;

ALTER TABLE public.finding_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.finding_events FORCE ROW LEVEL SECURITY;

ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation_projects ON public.projects
    FOR ALL TO securestack_api, securestack_worker
    USING (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

CREATE POLICY tenant_isolation_scans ON public.scans
    FOR ALL TO securestack_api, securestack_worker
    USING (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

CREATE POLICY tenant_isolation_findings ON public.findings
    FOR ALL TO securestack_api, securestack_worker
    USING (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

CREATE POLICY tenant_isolation_scan_findings ON public.scan_findings
    FOR ALL TO securestack_api, securestack_worker
    USING (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

CREATE POLICY tenant_isolation_finding_events ON public.finding_events
    FOR ALL TO securestack_api, securestack_worker
    USING (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

-- Queue definer policies on projects & scans
CREATE POLICY queue_definer_projects_select ON public.projects
    FOR SELECT TO securestack_queue_definer
    USING (deleted_at IS NULL);

CREATE POLICY queue_definer_scans_select ON public.scans
    FOR SELECT TO securestack_queue_definer
    USING (status IN ('queued', 'running'));

CREATE POLICY queue_definer_scans_update ON public.scans
    FOR UPDATE TO securestack_queue_definer
    USING (status IN ('queued', 'running'))
    WITH CHECK (status IN ('running', 'failed'));

CREATE POLICY tenant_isolation_audit_logs_select ON public.audit_logs
    FOR SELECT TO securestack_api, securestack_worker
    USING (
        organization_id IS NOT NULL
        AND organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid
    );

CREATE POLICY tenant_isolation_audit_logs_insert ON public.audit_logs
    FOR INSERT TO securestack_api, securestack_worker
    WITH CHECK (
        organization_id IS NULL
        OR organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid
    );

-- Hardened SECURITY DEFINER worker functions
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
