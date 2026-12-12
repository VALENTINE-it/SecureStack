import { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { api } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { AppShell } from '../components/AppShell';
import { PinwheelLoader } from '../components/PinwheelLoader';
import {
  FindingStatusBadge,
  formatRelativeTime,
  ScanStatusBadge,
  SeverityBadge,
} from '../components/SeverityBadge';
import type { Finding, Scan } from '../types/api';

export function ScanDetailPage() {
  const { orgId = '', scanId = '' } = useParams<{
    orgId: string;
    scanId: string;
  }>();
  const { can } = useAuth();
  const [scan, setScan] = useState<Scan | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);

  const load = useCallback(async () => {
    if (!orgId || !scanId) return;
    const s = await api.getScan(orgId, scanId);
    setScan(s);
    const fRes = await api.listFindings(orgId, { projectId: s.project_id });
    setFindings(fRes.data);
  }, [orgId, scanId]);

  useEffect(() => {
    load().catch(() => {});
  }, [load]);

  const handleCancel = async () => {
    if (!scan) return;
    const updated = await api.cancelScan(orgId, scan.id);
    setScan(updated);
  };

  return (
    <AppShell breadcrumb="Scan detail">
      <div className="mb-5">
        <Link
          to={`/orgs/${orgId}/scans`}
          className="text-xs font-semibold text-[#6150ce] hover:underline"
        >
          ← Back to scans
        </Link>
      </div>

      {!scan ? (
        <div className="flex items-center justify-center rounded-2xl border border-[#e8e7e3] bg-white p-10">
          <PinwheelLoader label="Loading scan…" />
        </div>
      ) : (
        <div className="space-y-4">
          <div className="rounded-2xl border border-[#e8e7e3] bg-white p-6 shadow-[0_7px_28px_rgba(33,34,40,.035)]">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <div className="flex items-center gap-3">
                  <h1 className="text-xl font-bold text-[#202128]">
                    {scan.project_name ?? 'Scan'}
                  </h1>
                  <ScanStatusBadge status={scan.status} />
                </div>
                <p className="mt-1 font-mono text-xs text-[#86878d]">
                  ID: {scan.id} · Trigger: {scan.trigger_type}
                  {scan.branch ? ` · Branch: ${scan.branch}` : ''}
                  {scan.advisory_dataset_version
                    ? ` · OSV v${scan.advisory_dataset_version}`
                    : ''}
                </p>
              </div>
              {can('scan:trigger') &&
                (scan.status === 'queued' || scan.status === 'running') && (
                  <button
                    type="button"
                    onClick={handleCancel}
                    className="h-9 rounded-xl border border-[#e8c6c4] bg-[#fbe9e8] px-4 text-xs font-bold text-[#bc4e49]"
                  >
                    Cancel scan
                  </button>
                )}
            </div>

            <div className="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-4">
              <div className="rounded-xl bg-[#fafaf8] p-3">
                <p className="text-[11px] text-[#86878d]">Total detected</p>
                <p className="mt-1 text-xl font-bold text-[#25262d]">
                  {scan.findings_total_count}
                </p>
              </div>
              <div className="rounded-xl bg-[#fafaf8] p-3">
                <p className="text-[11px] text-[#86878d]">New</p>
                <p className="mt-1 text-xl font-bold text-[#bc4e49]">
                  +{scan.findings_new_count}
                </p>
              </div>
              <div className="rounded-xl bg-[#fafaf8] p-3">
                <p className="text-[11px] text-[#86878d]">Auto-resolved</p>
                <p className="mt-1 text-xl font-bold text-[#368066]">
                  -{scan.findings_resolved_count}
                </p>
              </div>
              <div className="rounded-xl bg-[#fafaf8] p-3">
                <p className="text-[11px] text-[#86878d]">Created</p>
                <p className="mt-1 text-sm font-semibold text-[#25262d]">
                  {formatRelativeTime(scan.created_at)}
                </p>
              </div>
            </div>
          </div>

          <div className="overflow-hidden rounded-2xl border border-[#e8e7e3] bg-white shadow-[0_7px_28px_rgba(33,34,40,.035)]">
            <div className="border-b border-[#eeedea] px-6 py-4">
              <h2 className="text-[15px] font-bold text-[#25262d]">
                Observed findings
              </h2>
            </div>
            <div className="divide-y divide-[#f0efec]">
              {findings.map((f) => (
                <Link
                  key={f.id}
                  to={`/orgs/${orgId}/findings/${f.id}`}
                  className="flex items-center justify-between px-6 py-3.5 hover:bg-[#fbfbfa]"
                >
                  <div className="flex items-center gap-3">
                    <SeverityBadge severity={f.severity} />
                    <div>
                      <p className="text-xs font-bold text-[#2c2d35]">{f.title}</p>
                      <p className="font-mono text-[11px] text-[#86878d]">
                        {f.file_path} · {f.rule_id}
                      </p>
                    </div>
                  </div>
                  <FindingStatusBadge status={f.status} />
                </Link>
              ))}
            </div>
          </div>
        </div>
      )}
    </AppShell>
  );
}
