import { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { api } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { AppShell } from '../components/AppShell';
import { Icon } from '../components/Icons';
import { formatRelativeTime, ScanStatusBadge } from '../components/SeverityBadge';
import { StartScanModal } from '../components/StartScanModal';
import type { Scan } from '../types/api';

export function ScansPage() {
  const { orgId = '' } = useParams<{ orgId: string }>();
  const { can, activeOrg } = useAuth();
  const [scans, setScans] = useState<Scan[]>([]);
  const [statusFilter, setStatusFilter] = useState('');
  const [modalOpen, setModalOpen] = useState(false);

  const load = useCallback(async () => {
    if (!orgId) return;
    const res = await api.listScans(orgId, {
      status: statusFilter || undefined,
    });
    setScans(res.data);
  }, [orgId, statusFilter]);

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

  const handleCancel = async (scanId: string) => {
    await api.cancelScan(orgId, scanId);
    await load();
  };

  return (
    <AppShell breadcrumb="Scans">
      <section className="mb-5 flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="mb-2 font-mono text-xs font-medium uppercase tracking-[.14em] text-[#50665d]">
            {activeOrg?.name ?? 'Organization'} / Workspace
          </p>
          <h1 className="text-4xl font-extrabold tracking-[-.055em] text-[#172d25]">
            Scans
          </h1>
          <p className="mt-1 text-sm text-[#50665d]">
            Asynchronous Git and archive scans pinned to atomic OSV dataset versions.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Filter scan status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="min-h-11 rounded-lg border border-[#d9e0dc] bg-white px-3 text-sm font-semibold text-[#263b34] outline-none focus:border-[#47845f]"
          >
            <option value="">All statuses</option>
            <option value="queued">Queued</option>
            <option value="running">Running</option>
            <option value="completed">Completed</option>
            <option value="failed">Failed</option>
            <option value="canceled">Canceled</option>
          </select>

          {can('scan:trigger') && (
            <button
              type="button"
              onClick={() => setModalOpen(true)}
              className="inline-flex min-h-11 items-center gap-2 rounded-lg bg-[#bcef78] px-4 text-sm font-extrabold text-[#142b22] transition hover:bg-[#d0fa9d]"
            >
              <Icon name="plus" size={16} /> Start new scan
            </button>
          )}
        </div>
      </section>

      <div className="overflow-hidden rounded-2xl border border-[#dfe6e1] bg-white">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[740px] text-left">
            <thead className="border-b border-[#e1e9e3] bg-[#f3f6f3] text-sm font-bold text-[#395349]">
              <tr>
                <th className="px-6 py-3">Project</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Trigger / Ref</th>
                <th className="px-4 py-3">OSV Version</th>
                <th className="px-4 py-3">Findings</th>
                <th className="px-4 py-3">Started</th>
                <th className="px-5 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {scans.map((scan) => (
                <tr
                  key={scan.id}
                  className="border-b border-[#e1e9e3] last:border-0 hover:bg-[#f7faf7]"
                >
                  <td className="px-6 py-3.5">
                    <Link
                      to={`/orgs/${orgId}/scans/${scan.id}`}
                      className="text-sm font-extrabold text-[#172d25] hover:text-[#276143] hover:underline"
                    >
                      {scan.project_name ?? scan.project_id.slice(0, 8)}
                    </Link>
                    <p className="font-mono text-xs text-[#50665d]">
                      {scan.id.slice(0, 12)}
                    </p>
                  </td>
                  <td className="px-4 py-3.5">
                    <ScanStatusBadge status={scan.status} />
                    {scan.status === 'failed' && scan.error_message && (
                      <p className="mt-1 max-w-xs text-xs font-semibold text-[#9b342e]">
                        {scan.error_message}
                      </p>
                    )}
                  </td>
                  <td className="px-4 py-3.5 font-mono text-xs text-[#395349]">
                    {scan.trigger_type === 'archive_upload'
                      ? 'archive_upload'
                      : `${scan.branch ?? 'main'}${scan.commit_sha ? ` @ ${scan.commit_sha.slice(0, 7)}` : ''}`}
                  </td>
                  <td className="px-4 py-3.5 font-mono text-xs text-[#395349]">
                    {scan.advisory_dataset_version
                      ? `v${scan.advisory_dataset_version}`
                      : '—'}
                  </td>
                  <td className="px-4 py-3.5 text-sm text-[#172d25]">
                    <span className="font-bold">{scan.findings_total_count}</span>{' '}
                    <span className="text-xs text-[#50665d]">
                      (+{scan.findings_new_count} / -{scan.findings_resolved_count})
                    </span>
                  </td>
                  <td className="px-4 py-3.5 text-sm text-[#50665d]">
                    {formatRelativeTime(scan.started_at ?? scan.created_at)}
                  </td>
                  <td className="px-5 py-3.5 text-right">
                    {can('scan:trigger') &&
                      (scan.status === 'queued' || scan.status === 'running') && (
                        <button
                          type="button"
                          onClick={() => handleCancel(scan.id)}
                          className="rounded-lg border border-[#e8c6c4] bg-[#fbe9e8] px-3 py-1.5 text-xs font-bold text-[#9b342e] hover:bg-[#f7d8d6]"
                        >
                          Cancel
                        </button>
                      )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <StartScanModal
        open={modalOpen}
        orgId={orgId}
        onClose={() => setModalOpen(false)}
        onStarted={() => load()}
      />
    </AppShell>
  );
}
