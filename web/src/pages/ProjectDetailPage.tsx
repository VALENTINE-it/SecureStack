import { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { api } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { AppShell } from '../components/AppShell';
import { Icon } from '../components/Icons';
import { PinwheelLoader } from '../components/PinwheelLoader';
import {
  FindingStatusBadge,
  formatRelativeTime,
  ScanStatusBadge,
  SeverityBadge,
} from '../components/SeverityBadge';
import { StartScanModal } from '../components/StartScanModal';
import type { Finding, Project, Scan } from '../types/api';

export function ProjectDetailPage() {
  const { orgId = '', projectId = '' } = useParams<{
    orgId: string;
    projectId: string;
  }>();
  const { can } = useAuth();
  const navigate = useNavigate();

  const [project, setProject] = useState<Project | null>(null);
  const [scans, setScans] = useState<Scan[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [scanOpen, setScanOpen] = useState(false);

  const load = useCallback(async () => {
    if (!orgId || !projectId) return;
    const [p, sRes, fRes] = await Promise.all([
      api.getProject(orgId, projectId),
      api.listScans(orgId, { projectId }),
      api.listFindings(orgId, { projectId }),
    ]);
    setProject(p);
    setScans(sRes.data);
    setFindings(fRes.data);
  }, [orgId, projectId]);

  useEffect(() => {
    load().catch(() => {});
  }, [load]);

  useEffect(() => {
    const hasActive = scans.some((s) => s.status === 'queued' || s.status === 'running');
    if (!hasActive) return;
    const timer = window.setInterval(() => {
      load().catch(() => {});
    }, 2000);
    return () => window.clearInterval(timer);
  }, [scans, load]);

  const handleSoftDelete = async () => {
    await api.deleteProject(orgId, projectId);
    navigate(`/orgs/${orgId}/projects`);
  };

  return (
    <AppShell breadcrumb={project?.name ?? 'Project'}>
      <div className="mb-5">
        <Link
          to={`/orgs/${orgId}/projects`}
          className="text-sm font-bold text-[#276143] hover:underline"
        >
          ← Back to projects
        </Link>
      </div>

      {!project ? (
        <div className="flex items-center justify-center rounded-2xl border border-[#dfe6e1] bg-white p-10">
          <PinwheelLoader label="Loading project…" />
        </div>
      ) : (
        <div className="space-y-4">
          <div className="flex flex-col justify-between gap-4 rounded-2xl border border-[#dfe6e1] bg-white p-6 sm:flex-row sm:items-center">
            <div>
              <div className="flex flex-wrap items-center gap-2.5">
                <h1 className="text-2xl font-extrabold tracking-tight text-[#172d25]">
                  {project.name}
                </h1>
                <span className="rounded-md bg-[#eef4ef] px-2 py-0.5 font-mono text-xs font-semibold text-[#245c43]">
                  {project.source_type}
                </span>
                {project.has_repository_token && (
                  <span className="rounded-full bg-[#e1f3df] px-2.5 py-0.5 text-xs font-bold text-[#275630]">
                    Encrypted PAT
                  </span>
                )}
              </div>
              <p className="mt-1 font-mono text-xs text-[#50665d]">
                {project.repository_url ?? 'Uploaded archive project'} · Branch:{' '}
                {project.default_branch}
              </p>
            </div>

            <div className="flex items-center gap-2">
              {can('scan:trigger') && (
                <button
                  type="button"
                  onClick={() => setScanOpen(true)}
                  className="inline-flex min-h-11 items-center gap-2 rounded-lg bg-[#bcef78] px-4 text-sm font-extrabold text-[#142b22] transition hover:bg-[#d0fa9d]"
                >
                  <Icon name="plus" size={16} /> Run scan
                </button>
              )}
              {can('project:manage') && (
                <button
                  type="button"
                  onClick={handleSoftDelete}
                  className="inline-flex min-h-11 items-center gap-1.5 rounded-lg border border-[#e8c6c4] bg-[#fbe9e8] px-3.5 text-sm font-bold text-[#9b342e] hover:bg-[#f7d8d6]"
                  title="Soft-deletes project, purges encrypted PAT immediately, retained 30 days"
                >
                  <Icon name="trash" size={15} /> Delete
                </button>
              )}
            </div>
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <div className="overflow-hidden rounded-2xl border border-[#dfe6e1] bg-white">
              <div className="border-b border-[#e1e9e3] px-5 py-4">
                <h2 className="text-lg font-extrabold tracking-tight text-[#172d25]">
                  Recent scans ({scans.length})
                </h2>
              </div>
              <div className="divide-y divide-[#e1e9e3]">
                {scans.map((s) => (
                  <Link
                    key={s.id}
                    to={`/orgs/${orgId}/scans/${s.id}`}
                    className="flex items-center justify-between px-5 py-3.5 hover:bg-[#f7faf7]"
                  >
                    <div>
                      <ScanStatusBadge status={s.status} />
                      <p className="mt-1 font-mono text-xs text-[#50665d]">
                        {s.branch ?? 'archive'}
                        {s.commit_sha ? ` @ ${s.commit_sha.slice(0, 7)}` : ''} ·{' '}
                        {formatRelativeTime(s.created_at)}
                      </p>
                      {s.status === 'failed' && s.error_message && (
                        <p className="mt-1 text-xs font-semibold text-[#9b342e]">
                          {s.error_message}
                        </p>
                      )}
                    </div>
                    <span className="text-sm font-bold text-[#172d25]">
                      {s.findings_total_count} findings
                    </span>
                  </Link>
                ))}
              </div>
            </div>

            <div className="overflow-hidden rounded-2xl border border-[#dfe6e1] bg-white">
              <div className="border-b border-[#e1e9e3] px-5 py-4">
                <h2 className="text-lg font-extrabold tracking-tight text-[#172d25]">
                  Findings ({findings.length})
                </h2>
              </div>
              <div className="divide-y divide-[#e1e9e3]">
                {findings.map((f) => (
                  <Link
                    key={f.id}
                    to={`/orgs/${orgId}/findings/${f.id}`}
                    className="flex items-center justify-between px-5 py-3.5 hover:bg-[#f7faf7]"
                  >
                    <div className="min-w-0 pr-3">
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={f.severity} />
                        <span className="truncate text-sm font-extrabold text-[#172d25]">
                          {f.title}
                        </span>
                      </div>
                      <p className="mt-1 truncate font-mono text-xs text-[#50665d]">
                        {f.file_path} · {f.rule_id}
                      </p>
                    </div>
                    <FindingStatusBadge status={f.status} />
                  </Link>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      <StartScanModal
        open={scanOpen}
        orgId={orgId}
        initialProjectId={projectId}
        onClose={() => setScanOpen(false)}
        onStarted={() => load()}
      />
    </AppShell>
  );
}
