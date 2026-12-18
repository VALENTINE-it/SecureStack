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

  useEffect(() => {
    if (!scan || (scan.status !== 'queued' && scan.status !== 'running')) return;
    const timer = window.setInterval(() => {
      load().catch(() => {});
    }, 2000);
    return () => window.clearInterval(timer);
  }, [scan, load]);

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
          className="text-sm font-bold text-[#276143] hover:underline"
        >
          ← Back to scans
        </Link>
      </div>

      {!scan ? (
        <div className="flex items-center justify-center rounded-2xl border border-[#dfe6e1] bg-white p-10">
          <PinwheelLoader label="Loading scan…" />
        </div>
      ) : (
        <div className="space-y-4">
          <div className="rounded-2xl border border-[#dfe6e1] bg-white p-6">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <div className="flex items-center gap-3">
                  <h1 className="text-2xl font-extrabold tracking-tight text-[#172d25]">
                    {scan.project_name ?? 'Scan'}
                  </h1>
                  <ScanStatusBadge status={scan.status} />
                </div>
                <p className="mt-1 font-mono text-xs text-[#50665d]">
                  ID: {scan.id} · Trigger: {scan.trigger_type}
                  {scan.branch ? ` · Branch: ${scan.branch}` : ''}
                  {scan.commit_sha ? ` · Commit: ${scan.commit_sha.slice(0, 7)}` : ''}
                  {scan.advisory_dataset_version
                    ? ` · OSV v${scan.advisory_dataset_version}`
                    : ''}
                </p>
                {scan.status === 'failed' && scan.error_message && (
                  <div
                    role="alert"
                    className="mt-3 rounded-xl border border-[#f2c9c7] bg-[#fbe9e8] px-3.5 py-2.5 text-sm font-semibold text-[#9b342e]"
                  >
                    {scan.error_code ? `${scan.error_code}: ` : ''}
                    {scan.error_message}
                  </div>
                )}
              </div>
              {can('scan:trigger') &&
                (scan.status === 'queued' || scan.status === 'running') && (
                  <button
                    type="button"
                    onClick={handleCancel}
                    className="min-h-11 rounded-lg border border-[#e8c6c4] bg-[#fbe9e8] px-4 text-sm font-bold text-[#9b342e] hover:bg-[#f7d8d6]"
                  >
                    Cancel scan
                  </button>
                )}
            </div>

            <div className="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-4">
              <div className="rounded-xl border border-[#e1e9e3] bg-[#f3f6f3] p-3.5">
                <p className="text-xs font-semibold text-[#50665d]">
                  Total detected
                </p>
                <p className="mt-1 text-2xl font-extrabold tracking-tight text-[#172d25]">
                  {scan.findings_total_count}
                </p>
              </div>
              <div className="rounded-xl border border-[#e1e9e3] bg-[#f3f6f3] p-3.5">
                <p className="text-xs font-semibold text-[#50665d]">New</p>
                <p className="mt-1 text-2xl font-extrabold tracking-tight text-[#9b342e]">
                  +{scan.findings_new_count}
                </p>
              </div>
              <div className="rounded-xl border border-[#e1e9e3] bg-[#f3f6f3] p-3.5">
                <p className="text-xs font-semibold text-[#50665d]">
                  Auto-resolved
                </p>
                <p className="mt-1 text-2xl font-extrabold tracking-tight text-[#275630]">
                  -{scan.findings_resolved_count}
                </p>
              </div>
              <div className="rounded-xl border border-[#e1e9e3] bg-[#f3f6f3] p-3.5">
                <p className="text-xs font-semibold text-[#50665d]">Created</p>
                <p className="mt-1 text-base font-bold text-[#172d25]">
                  {formatRelativeTime(scan.created_at)}
                </p>
              </div>
            </div>
          </div>

          <div className="overflow-hidden rounded-2xl border border-[#dfe6e1] bg-white">
            <div className="border-b border-[#e1e9e3] px-6 py-4">
              <h2 className="text-lg font-extrabold tracking-tight text-[#172d25]">
                Observed findings
              </h2>
            </div>
            <div className="divide-y divide-[#e1e9e3]">
              {findings.map((f) => (
                <Link
                  key={f.id}
                  to={`/orgs/${orgId}/findings/${f.id}`}
                  className="flex items-center justify-between px-6 py-3.5 hover:bg-[#f7faf7]"
                >
                  <div className="flex items-center gap-3">
                    <SeverityBadge severity={f.severity} />
                    <div>
                      <p className="text-sm font-extrabold text-[#172d25]">
                        {f.title}
                      </p>
                      <p className="font-mono text-xs text-[#50665d]">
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
