import { useCallback, useEffect, useState } from 'react';
import { Link, useParams, useSearchParams } from 'react-router-dom';
import { api } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { AppShell } from '../components/AppShell';
import { Icon } from '../components/Icons';
import {
  FindingStatusBadge,
  formatRelativeTime,
  SeverityBadge,
} from '../components/SeverityBadge';
import type { Finding, Project } from '../types/api';

export function FindingsPage() {
  const { orgId = '' } = useParams<{ orgId: string }>();
  const [searchParams] = useSearchParams();
  const { activeOrg } = useAuth();
  const [findings, setFindings] = useState<Finding[]>([]);
  const [projects, setProjects] = useState<Project[]>([]);
  const [search, setSearch] = useState('');
  const [projectId, setProjectId] = useState(searchParams.get('projectId') ?? '');
  const [findingType, setFindingType] = useState('');
  const [severity, setSeverity] = useState(searchParams.get('severity') ?? '');
  const [status, setStatus] = useState('');

  const load = useCallback(async () => {
    if (!orgId) return;
    const [fRes, pRes] = await Promise.all([
      api.listFindings(orgId, {
        search,
        projectId: projectId || undefined,
        findingType: findingType || undefined,
        severity: severity || undefined,
        status: status || undefined,
      }),
      api.listProjects(orgId),
    ]);
    setFindings(fRes.data);
    setProjects(pRes.data);
  }, [orgId, search, projectId, findingType, severity, status]);

  useEffect(() => {
    load().catch(() => {});
  }, [load]);

  const openCount = findings.filter(
    (f) => f.status === 'open' || f.status === 'in_progress',
  ).length;

  return (
    <AppShell breadcrumb="Findings" openFindingsCount={openCount}>
      <section className="mb-5 flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="mb-2 font-mono text-xs font-medium uppercase tracking-[.14em] text-[#50665d]">
            {activeOrg?.name ?? 'Organization'} / Workspace
          </p>
          <h1 className="text-4xl font-extrabold tracking-[-.055em] text-[#172d25]">
            Findings
          </h1>
          <p className="mt-1 text-sm text-[#50665d]">
            Deduplicated dependency vulnerabilities and zero-prefix{' '}
            <code className="rounded bg-[#eef4ef] px-1.5 py-0.5 font-mono text-xs text-[#245c43]">
              [REDACTED]
            </code>{' '}
            secret alerts.
          </p>
        </div>
      </section>

      <div className="mb-4 grid gap-2.5 rounded-2xl border border-[#dfe6e1] bg-white p-4 sm:grid-cols-2 lg:grid-cols-5">
        <div className="relative lg:col-span-1">
          <Icon
            name="search"
            size={15}
            className="pointer-events-none absolute left-3 top-3.5 text-[#50665d]"
          />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search rule, file, title…"
            className="min-h-11 w-full rounded-lg border border-[#d9e0dc] bg-white pl-9 pr-3 text-sm text-[#172d25] outline-none focus:border-[#47845f]"
          />
        </div>

        <select
          aria-label="Filter by project"
          value={projectId}
          onChange={(e) => setProjectId(e.target.value)}
          className="min-h-11 rounded-lg border border-[#d9e0dc] bg-white px-3 text-sm font-semibold text-[#263b34] outline-none focus:border-[#47845f]"
        >
          <option value="">All projects</option>
          {projects.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name}
            </option>
          ))}
        </select>

        <select
          aria-label="Filter by type"
          value={findingType}
          onChange={(e) => setFindingType(e.target.value)}
          className="min-h-11 rounded-lg border border-[#d9e0dc] bg-white px-3 text-sm font-semibold text-[#263b34] outline-none focus:border-[#47845f]"
        >
          <option value="">All types</option>
          <option value="dependency">Dependency</option>
          <option value="secret">Secret</option>
        </select>

        <select
          aria-label="Filter by severity"
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="min-h-11 rounded-lg border border-[#d9e0dc] bg-white px-3 text-sm font-semibold text-[#263b34] outline-none focus:border-[#47845f]"
        >
          <option value="">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
        </select>

        <select
          aria-label="Filter by status"
          value={status}
          onChange={(e) => setStatus(e.target.value)}
          className="min-h-11 rounded-lg border border-[#d9e0dc] bg-white px-3 text-sm font-semibold text-[#263b34] outline-none focus:border-[#47845f]"
        >
          <option value="">All statuses</option>
          <option value="open">Open</option>
          <option value="in_progress">In progress</option>
          <option value="resolved">Resolved</option>
          <option value="false_positive">False positive</option>
          <option value="ignored">Ignored</option>
        </select>
      </div>

      <div className="overflow-hidden rounded-2xl border border-[#dfe6e1] bg-white">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[780px] text-left">
            <thead className="border-b border-[#e1e9e3] bg-[#f3f6f3] text-sm font-bold text-[#395349]">
              <tr>
                <th className="px-5 py-3">Severity</th>
                <th className="px-4 py-3">Finding</th>
                <th className="px-4 py-3">Type</th>
                <th className="px-4 py-3">Project</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Last seen</th>
              </tr>
            </thead>
            <tbody>
              {findings.length === 0 ? (
                <tr>
                  <td
                    colSpan={6}
                    className="px-6 py-10 text-center text-sm text-[#50665d]"
                  >
                    No findings match your current filters.
                  </td>
                </tr>
              ) : (
                findings.map((f) => (
                  <tr
                    key={f.id}
                    className="border-b border-[#e1e9e3] last:border-0 hover:bg-[#f7faf7]"
                  >
                    <td className="px-5 py-3.5">
                      <SeverityBadge severity={f.severity} />
                    </td>
                    <td className="px-4 py-3.5">
                      <Link
                        to={`/orgs/${orgId}/findings/${f.id}`}
                        className="block text-sm font-extrabold text-[#172d25] hover:text-[#276143] hover:underline"
                      >
                        {f.title}
                      </Link>
                      <p className="mt-0.5 font-mono text-xs text-[#50665d]">
                        {f.file_path}
                        {f.line_start ? `:${f.line_start}` : ''} · {f.rule_id}
                      </p>
                    </td>
                    <td className="px-4 py-3.5">
                      <span className="rounded-md bg-[#eef4ef] px-2 py-0.5 font-mono text-xs font-semibold text-[#245c43]">
                        {f.finding_type}
                      </span>
                    </td>
                    <td className="px-4 py-3.5 text-sm font-semibold text-[#395349]">
                      {f.project_name ?? f.project_id.slice(0, 8)}
                    </td>
                    <td className="px-4 py-3.5">
                      <FindingStatusBadge status={f.status} />
                    </td>
                    <td className="px-4 py-3.5 text-sm text-[#50665d]">
                      {formatRelativeTime(f.last_seen_at)}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </AppShell>
  );
}
