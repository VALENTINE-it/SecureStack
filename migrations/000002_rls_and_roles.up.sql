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
GRANT SELECT (id, deleted_at) ON public.organizations, public.projects TO securestack_queue_definer;
GRANT SELECT (id, organization_id, project_id, status, next_run_at, created_at, lease_expires_at, attempt_count, max_attempts, cancel_requested_at) ON public.scans TO securestack_queue_definer;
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

-- Queue definer functions pending
