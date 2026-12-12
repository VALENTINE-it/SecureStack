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
  const { can } = useAuth();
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

  const handleCancel = async (scanId: string) => {
    await api.cancelScan(orgId, scanId);
    await load();
  };

  return (
    <AppShell breadcrumb="Scans">
      <div className="mb-6 flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div>
          <h1 className="text-[28px] font-bold tracking-[-0.03em] text-[#202128]">
            Scan history
          </h1>
          <p className="mt-1 text-[13px] text-[#82838a]">
            Asynchronous Git and archive scans pinned to atomic OSV dataset versions.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <select
            aria-label="Filter scan status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="h-10 rounded-xl border border-[#deddd9] bg-white px-3 text-xs font-semibold text-[#484950] outline-none"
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
              className="flex h-10 items-center gap-2 rounded-xl bg-[#6150ce] px-4 text-xs font-bold text-white shadow-[0_6px_16px_rgba(97,80,206,.25)] hover:bg-[#5745c3]"
            >
              <Icon name="plus" size={14} /> Start new scan
            </button>
          )}
        </div>
      </div>

      <div className="overflow-hidden rounded-2xl border border-[#e8e7e3] bg-white shadow-[0_7px_28px_rgba(33,34,40,.035)]">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[740px] text-left">
            <thead className="border-b border-[#eeedea] bg-[#fafaf8] text-[10px] font-bold uppercase tracking-[0.1em] text-[#a1a2a7]">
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
                  className="border-b border-[#f0efec] last:border-0 hover:bg-[#fbfbfa]"
                >
                  <td className="px-6 py-3.5">
                    <Link
                      to={`/orgs/${orgId}/scans/${scan.id}`}
                      className="font-bold text-[13px] text-[#2c2d35] hover:text-[#6150ce]"
                    >
                      {scan.project_name ?? scan.project_id.slice(0, 8)}
                    </Link>
                    <p className="font-mono text-[10px] text-[#9c9da2]">
                      {scan.id.slice(0, 12)}
                    </p>
                  </td>
                  <td className="px-4 py-3.5">
                    <ScanStatusBadge status={scan.status} />
                  </td>
                  <td className="px-4 py-3.5 font-mono text-xs text-[#5e5f66]">
                    {scan.trigger_type === 'archive_upload'
                      ? 'archive_upload'
                      : `${scan.branch ?? 'main'}${scan.commit_sha ? ` @ ${scan.commit_sha.slice(0, 7)}` : ''}`}
                  </td>
                  <td className="px-4 py-3.5 font-mono text-xs text-[#5e5f66]">
                    {scan.advisory_dataset_version
                      ? `v${scan.advisory_dataset_version}`
                      : '—'}
                  </td>
                  <td className="px-4 py-3.5 text-xs text-[#484950]">
                    <span className="font-bold">{scan.findings_total_count}</span>{' '}
                    <span className="text-[#92939a]">
                      (+{scan.findings_new_count} / -{scan.findings_resolved_count})
                    </span>
                  </td>
                  <td className="px-4 py-3.5 text-xs text-[#898a91]">
                    {formatRelativeTime(scan.started_at ?? scan.created_at)}
                  </td>
                  <td className="px-5 py-3.5 text-right">
                    {can('scan:trigger') &&
                      (scan.status === 'queued' || scan.status === 'running') && (
                        <button
                          type="button"
                          onClick={() => handleCancel(scan.id)}
                          className="rounded-lg border border-[#e8c6c4] bg-[#fbe9e8] px-2.5 py-1 text-[11px] font-bold text-[#bc4e49] hover:bg-[#f7d8d6]"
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
