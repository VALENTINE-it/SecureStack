import { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { api } from '../api/client';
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
  const [findings, setFindings] = useState<Finding[]>([]);
  const [projects, setProjects] = useState<Project[]>([]);
  const [search, setSearch] = useState('');
  const [projectId, setProjectId] = useState('');
  const [findingType, setFindingType] = useState('');
  const [severity, setSeverity] = useState('');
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
      <div className="mb-6 flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div>
          <h1 className="text-[28px] font-bold tracking-[-0.03em] text-[#202128]">
            Findings inbox
          </h1>
          <p className="mt-1 text-[13px] text-[#82838a]">
            Deduplicated dependency vulnerabilities and zero-prefix{' '}
            <code className="rounded bg-[#efeeeb] px-1.5 py-0.5 font-mono text-[11px]">
              [REDACTED]
            </code>{' '}
            secret alerts.
          </p>
        </div>
      </div>

      <div className="mb-4 grid gap-2.5 rounded-2xl border border-[#e8e7e3] bg-white p-4 shadow-[0_7px_28px_rgba(33,34,40,.035)] sm:grid-cols-2 lg:grid-cols-5">
        <div className="relative lg:col-span-1">
          <Icon
            name="search"
            size={15}
            className="pointer-events-none absolute left-3 top-2.5 text-[#86878d]"
          />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search rule, file, title…"
            className="h-9 w-full rounded-xl border border-[#deddd9] pl-9 pr-3 text-xs outline-none focus:border-[#6150ce]"
          />
        </div>

        <select
          aria-label="Filter by project"
          value={projectId}
          onChange={(e) => setProjectId(e.target.value)}
          className="h-9 rounded-xl border border-[#deddd9] bg-white px-3 text-xs text-[#484950] outline-none focus:border-[#6150ce]"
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
          className="h-9 rounded-xl border border-[#deddd9] bg-white px-3 text-xs text-[#484950] outline-none focus:border-[#6150ce]"
        >
          <option value="">All types</option>
          <option value="dependency">Dependency</option>
          <option value="secret">Secret</option>
        </select>

        <select
          aria-label="Filter by severity"
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="h-9 rounded-xl border border-[#deddd9] bg-white px-3 text-xs text-[#484950] outline-none focus:border-[#6150ce]"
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
          className="h-9 rounded-xl border border-[#deddd9] bg-white px-3 text-xs text-[#484950] outline-none focus:border-[#6150ce]"
        >
          <option value="">All statuses</option>
          <option value="open">Open</option>
          <option value="in_progress">In progress</option>
          <option value="resolved">Resolved</option>
          <option value="false_positive">False positive</option>
          <option value="ignored">Ignored</option>
        </select>
      </div>

      <div className="overflow-hidden rounded-2xl border border-[#e8e7e3] bg-white shadow-[0_7px_28px_rgba(33,34,40,.035)]">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[780px] text-left">
            <thead className="border-b border-[#eeedea] bg-[#fafaf8] text-[10px] font-bold uppercase tracking-[0.1em] text-[#a1a2a7]">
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
                    className="px-6 py-10 text-center text-sm text-[#86878d]"
                  >
                    No findings match your current filters.
                  </td>
                </tr>
              ) : (
                findings.map((f) => (
                  <tr
                    key={f.id}
                    className="border-b border-[#f0efec] last:border-0 hover:bg-[#fbfbfa]"
                  >
                    <td className="px-5 py-3.5">
                      <SeverityBadge severity={f.severity} />
                    </td>
                    <td className="px-4 py-3.5">
                      <Link
                        to={`/orgs/${orgId}/findings/${f.id}`}
                        className="block font-bold text-[13px] text-[#2c2d35] hover:text-[#6150ce]"
                      >
                        {f.title}
                      </Link>
                      <p className="mt-0.5 font-mono text-[11px] text-[#86878d]">
                        {f.file_path}
                        {f.line_start ? `:${f.line_start}` : ''} · {f.rule_id}
                      </p>
                    </td>
                    <td className="px-4 py-3.5">
                      <span className="rounded-md bg-[#f3f2ef] px-2 py-0.5 font-mono text-[11px] text-[#5e5f66]">
                        {f.finding_type}
                      </span>
                    </td>
                    <td className="px-4 py-3.5 text-xs font-semibold text-[#484950]">
                      {f.project_name ?? f.project_id.slice(0, 8)}
                    </td>
                    <td className="px-4 py-3.5">
                      <FindingStatusBadge status={f.status} />
                    </td>
                    <td className="px-4 py-3.5 text-xs text-[#898a91]">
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
