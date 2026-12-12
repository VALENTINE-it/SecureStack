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

  const handleSoftDelete = async () => {
    await api.deleteProject(orgId, projectId);
    navigate(`/orgs/${orgId}/projects`);
  };

  return (
    <AppShell breadcrumb={project?.name ?? 'Project'}>
      <div className="mb-5">
        <Link
          to={`/orgs/${orgId}/projects`}
          className="text-xs font-semibold text-[#6150ce] hover:underline"
        >
          ← Back to projects
        </Link>
      </div>

      {!project ? (
        <div className="flex items-center justify-center rounded-2xl border border-[#e8e7e3] bg-white p-10">
          <PinwheelLoader label="Loading project…" />
        </div>
      ) : (
        <div className="space-y-4">
          <div className="flex flex-col justify-between gap-4 rounded-2xl border border-[#e8e7e3] bg-white p-6 shadow-[0_7px_28px_rgba(33,34,40,.035)] sm:flex-row sm:items-center">
            <div>
              <div className="flex items-center gap-2.5">
                <h1 className="text-xl font-bold text-[#202128]">
                  {project.name}
                </h1>
                <span className="rounded-md bg-[#f3f2ef] px-2 py-0.5 font-mono text-[11px] text-[#5e5f66]">
                  {project.source_type}
                </span>
                {project.has_repository_token && (
                  <span className="rounded-md bg-[#e9f4ef] px-2 py-0.5 text-[10px] font-bold text-[#368066]">
                    Encrypted PAT
                  </span>
                )}
              </div>
              <p className="mt-1 font-mono text-xs text-[#86878d]">
                {project.repository_url ?? 'Uploaded archive project'} · Branch:{' '}
                {project.default_branch}
              </p>
            </div>

            <div className="flex items-center gap-2">
              {can('scan:trigger') && (
                <button
                  type="button"
                  onClick={() => setScanOpen(true)}
                  className="flex h-9 items-center gap-2 rounded-xl bg-[#6150ce] px-4 text-xs font-bold text-white shadow-[0_6px_16px_rgba(97,80,206,.25)] hover:bg-[#5745c3]"
                >
                  <Icon name="plus" size={14} /> Run scan
                </button>
              )}
              {can('project:manage') && (
                <button
                  type="button"
                  onClick={handleSoftDelete}
                  className="flex h-9 items-center gap-1.5 rounded-xl border border-[#e8c6c4] bg-[#fbe9e8] px-3 text-xs font-bold text-[#bc4e49] hover:bg-[#f7d8d6]"
                  title="Soft-deletes project, purges encrypted PAT immediately, retained 30 days"
                >
                  <Icon name="trash" size={14} /> Delete
                </button>
              )}
            </div>
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <div className="overflow-hidden rounded-2xl border border-[#e8e7e3] bg-white shadow-[0_7px_28px_rgba(33,34,40,.035)]">
              <div className="border-b border-[#eeedea] px-5 py-4">
                <h2 className="text-[15px] font-bold text-[#25262d]">
                  Recent scans ({scans.length})
                </h2>
              </div>
              <div className="divide-y divide-[#f0efec]">
                {scans.map((s) => (
                  <Link
                    key={s.id}
                    to={`/orgs/${orgId}/scans/${s.id}`}
                    className="flex items-center justify-between px-5 py-3.5 hover:bg-[#fbfbfa]"
                  >
                    <div>
                      <ScanStatusBadge status={s.status} />
                      <p className="mt-1 font-mono text-[11px] text-[#86878d]">
                        {s.branch ?? 'archive'} · {formatRelativeTime(s.created_at)}
                      </p>
                    </div>
                    <span className="text-xs font-semibold text-[#484950]">
                      {s.findings_total_count} findings
                    </span>
                  </Link>
                ))}
              </div>
            </div>

            <div className="overflow-hidden rounded-2xl border border-[#e8e7e3] bg-white shadow-[0_7px_28px_rgba(33,34,40,.035)]">
              <div className="border-b border-[#eeedea] px-5 py-4">
                <h2 className="text-[15px] font-bold text-[#25262d]">
                  Findings ({findings.length})
                </h2>
              </div>
              <div className="divide-y divide-[#f0efec]">
                {findings.map((f) => (
                  <Link
                    key={f.id}
                    to={`/orgs/${orgId}/findings/${f.id}`}
                    className="flex items-center justify-between px-5 py-3.5 hover:bg-[#fbfbfa]"
                  >
                    <div className="min-w-0 pr-3">
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={f.severity} />
                        <span className="truncate text-xs font-bold text-[#2c2d35]">
                          {f.title}
                        </span>
                      </div>
                      <p className="mt-1 truncate font-mono text-[11px] text-[#86878d]">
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
