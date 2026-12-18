import { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { api } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { AdvisoryCard } from '../components/AdvisoryCard';
import { AppShell } from '../components/AppShell';
import { Icon, type IconName } from '../components/Icons';
import { KpiCard } from '../components/KpiCard';
import { RadarIllustration } from '../components/RadarIllustration';
import { formatRelativeTime } from '../components/SeverityBadge';
import { StartScanModal } from '../components/StartScanModal';
import { TrendChart } from '../components/TrendChart';
import type { DashboardSummary } from '../types/api';

const SECURITY_CONTROLS: Array<{
  title: string;
  detail: string;
  icon: IconName;
  ready: boolean;
}> = [
  {
    title: 'Network isolation',
    detail: 'Pinned-IP CONNECT proxy',
    icon: 'lock',
    ready: true,
  },
  {
    title: 'Advisory intelligence',
    detail: 'OSV dataset · online & offline',
    icon: 'database',
    ready: true,
  },
  {
    title: 'Secret handling',
    detail: 'Zero-prefix [REDACTED]',
    icon: 'shield',
    ready: true,
  },
  {
    title: 'Memory boundaries',
    detail: 'Accepted MVP risk',
    icon: 'alert',
    ready: false,
  },
];

export function OverviewPage() {
  const { orgId = '' } = useParams<{ orgId: string }>();
  const { can } = useAuth();
  const navigate = useNavigate();

  const [days, setDays] = useState(30);
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [scanModalOpen, setScanModalOpen] = useState(false);

  const loadSummary = useCallback(async () => {
    if (!orgId) return;
    const data = await api.getDashboardSummary(orgId, { days });
    setSummary(data);
  }, [orgId, days]);

  useEffect(() => {
    loadSummary().catch(() => {});
  }, [loadSummary]);

  const recentScans = summary?.recent_scans ?? [];
  const topAffectedProjects = summary?.top_affected_projects ?? [];

  const activeScansCount = recentScans.filter(
    (s) => s.status === 'queued' || s.status === 'running',
  ).length;

  const riskScore = summary
    ? Math.max(
        18,
        100 -
          summary.open_by_severity.critical * 5 -
          summary.open_by_severity.high * 2,
      )
    : null;

  return (
    <AppShell
      breadcrumb="Overview"
      openFindingsCount={summary?.open_findings_total}
    >
      <section className="relative isolate mb-5 overflow-hidden rounded-2xl bg-[#19372c] px-5 py-6 text-white sm:px-8 sm:py-7">
        <RadarIllustration />
        <div className="relative max-w-lg">
          <p className="mb-3 flex items-center gap-2 font-mono text-xs font-medium uppercase tracking-[.15em] text-[#c4edac]">
            <span className="size-2 rounded-full bg-[#bcef78]" />
            Application security
          </p>
          <h1 className="text-[clamp(2rem,4.1vw,3.35rem)] font-extrabold leading-[1.08] tracking-[-.065em]">
            Security overview
          </h1>
          <p className="mt-3 max-w-[33ch] text-sm leading-6 text-[#e0eee5] sm:max-w-[46ch]">
            Track vulnerable dependencies, exposed secrets, and scan activity
            across your projects. Last checked{' '}
            {formatRelativeTime(recentScans[0]?.completed_at ?? null)}.
          </p>
          <div className="mt-5 flex flex-wrap gap-2">
            {can('scan:trigger') && (
              <button
                type="button"
                onClick={() => setScanModalOpen(true)}
                className="inline-flex min-h-11 items-center justify-center gap-2 rounded-lg bg-[#bcef78] px-4 text-sm font-extrabold text-[#142b22] transition hover:bg-[#d0fa9d]"
              >
                <Icon name="plus" size={17} />
                Start new scan
              </button>
            )}
            {can('project:manage') && (
              <button
                type="button"
                onClick={() => navigate(`/orgs/${orgId}/projects`)}
                className="inline-flex min-h-11 items-center gap-2 rounded-lg border border-[#6b937d] bg-[#19372c] px-4 text-sm font-extrabold text-white transition hover:bg-[#2a4e3e]"
              >
                <Icon name="code" size={17} />
                Add project
              </button>
            )}
          </div>
        </div>
      </section>

      <section
        aria-label="Workspace metrics"
        className="grid grid-cols-2 gap-3 md:grid-cols-4"
      >
        <KpiCard
          label="Open findings"
          value={summary?.open_findings_total ?? 0}
          hint={`Across ${topAffectedProjects.length} projects`}
          accent="bg-[#e7f0e9] text-[#245c43]"
          icon="alert"
          onClick={() => navigate(`/orgs/${orgId}/findings`)}
        />
        <KpiCard
          label="Critical"
          value={summary?.open_by_severity.critical ?? 0}
          hint={
            (summary?.open_by_severity.critical ?? 0) > 0
              ? 'Needs attention'
              : 'No critical findings'
          }
          accent="bg-[#fbe9e7] text-[#9b342e]"
          icon="shield"
          onClick={() => navigate(`/orgs/${orgId}/findings?severity=critical`)}
        />
        <KpiCard
          label="Active scans"
          value={activeScansCount}
          hint={activeScansCount > 0 ? 'Processing now' : 'No scans running'}
          accent="bg-[#e6eef8] text-[#2b5382]"
          icon="activity"
          onClick={() => navigate(`/orgs/${orgId}/scans`)}
        />
        <KpiCard
          label="Risk score"
          value={riskScore ?? '—'}
          hint={
            riskScore === null
              ? 'Loading…'
              : riskScore >= 70
                ? '/ 100 · Good'
                : '/ 100 · Needs triage'
          }
          accent="bg-[#edf4df] text-[#405b2c]"
          icon="check"
          onClick={() => navigate(`/orgs/${orgId}/projects`)}
        />
      </section>

      <section className="mt-4 grid gap-4 xl:grid-cols-[minmax(0,1.75fr)_minmax(0,1fr)]">
        <TrendChart
          points={summary?.trend ?? []}
          days={days}
          onDaysChange={setDays}
          openBySeverity={
            summary?.open_by_severity ?? {
              critical: 0,
              high: 0,
              medium: 0,
              low: 0,
              info: 0,
            }
          }
          onSelectSeverity={(sev) =>
            navigate(`/orgs/${orgId}/findings?severity=${sev}`)
          }
        />

        <AdvisoryCard
          advisory={
            summary?.advisory_intelligence ?? {
              freshness_status: 'missing',
              active_version: 0,
              source_mode: 'online',
              last_synced_at: null,
              advisory_count: 0,
              stale_after_hours: 48,
            }
          }
        />
      </section>

      <section className="mt-4 grid gap-4 xl:grid-cols-[minmax(0,1.75fr)_minmax(0,1fr)]">
        <div className="overflow-hidden rounded-2xl border border-[#dfe6e1] bg-white">
          <div className="flex items-center justify-between px-5 py-4 sm:px-6">
            <div>
              <h2 className="text-lg font-extrabold tracking-tight text-[#172d25]">
                Projects at risk
              </h2>
              <p className="mt-1 text-sm text-[#50665d]">
                Ranked by critical and open findings
              </p>
            </div>
            <Link
              to={`/orgs/${orgId}/projects`}
              className="flex min-h-11 shrink-0 items-center gap-1 pl-2 text-sm font-extrabold text-[#276143] hover:underline"
            >
              View all <Icon name="arrow" size={12} />
            </Link>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <thead className="border-y border-[#e1e9e3] bg-[#f3f6f3] text-sm font-bold text-[#395349]">
                <tr>
                  <th className="px-4 py-2.5 sm:px-6">Project</th>
                  <th className="px-2 py-2.5 sm:px-3">Open</th>
                  <th className="px-2 py-2.5 sm:px-3">Critical</th>
                  <th className="hidden px-3 py-2.5 sm:table-cell">Last scan</th>
                </tr>
              </thead>
              <tbody>
                {topAffectedProjects.map((proj) => (
                  <tr
                    key={proj.project_id}
                    onClick={() =>
                      navigate(`/orgs/${orgId}/projects/${proj.project_id}`)
                    }
                    className="cursor-pointer border-b border-[#e1e9e3] last:border-0 hover:bg-[#f7faf7]"
                  >
                    <td className="px-4 py-2 sm:px-6">
                      <div className="flex items-center gap-2.5">
                        <span className="hidden size-8 shrink-0 items-center justify-center rounded-lg bg-[#e7f0e9] text-[#245c43] sm:flex">
                          <Icon name="code" size={15} />
                        </span>
                        <div className="min-w-0">
                          <p className="text-sm font-extrabold text-[#172d25]">
                            {proj.project_name}
                          </p>
                          <p className="font-mono text-xs text-[#50665d]">
                            {proj.branch ?? 'archive'}
                          </p>
                        </div>
                      </div>
                    </td>
                    <td className="px-2 py-2.5 text-sm font-bold text-[#172d25] sm:px-3">
                      {proj.open_total}
                    </td>
                    <td className="px-2 py-2.5 sm:px-3">
                      <span
                        className={`inline-flex min-w-6 justify-center rounded-md px-1.5 py-1 text-sm font-bold ${
                          proj.critical_count > 0
                            ? 'bg-[#fbe9e8] text-[#9b342e]'
                            : 'bg-[#edf3f0] text-[#31614f]'
                        }`}
                      >
                        {proj.critical_count}
                      </span>
                    </td>
                    <td className="hidden px-3 py-2.5 text-sm text-[#50665d] sm:table-cell">
                      {formatRelativeTime(proj.last_scan_at)}
                    </td>
                  </tr>
                ))}
                {topAffectedProjects.length === 0 && (
                  <tr>
                    <td colSpan={4} className="p-4 text-sm text-[#50665d]">
                      No projects have open findings.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="rounded-2xl border border-[#dfe6e1] bg-white p-4 sm:p-6">
          <div className="flex items-start justify-between gap-2">
            <div>
              <h2 className="text-lg font-extrabold tracking-tight text-[#172d25]">
                Security controls
              </h2>
              <p className="mt-1 text-sm text-[#50665d]">
                Architecture decisions · v1.1
              </p>
            </div>
            <span className="shrink-0 rounded-full bg-[#eef4f1] px-2.5 py-1 text-xs font-bold text-[#315b49]">
              3 / 4 ready
            </span>
          </div>

          <div className="mt-3 divide-y divide-[#e1e9e3]">
            {SECURITY_CONTROLS.map((ctrl) => (
              <div key={ctrl.title} className="flex items-center gap-3 py-2.5">
                <div
                  className={`flex size-8 shrink-0 items-center justify-center rounded-lg ${
                    ctrl.ready
                      ? 'bg-[#e7f0e9] text-[#245c43]'
                      : 'bg-[#f7eee3] text-[#80501d]'
                  }`}
                >
                  <Icon name={ctrl.icon} size={15} />
                </div>
                <div className="min-w-0 flex-1">
                  <p className="text-sm font-extrabold text-[#172d25]">
                    {ctrl.title}
                  </p>
                  <p className="truncate text-sm text-[#50665d]">
                    {ctrl.detail}
                  </p>
                </div>
                <div
                  className={`flex size-5 shrink-0 items-center justify-center rounded-full ${
                    ctrl.ready
                      ? 'bg-[#e7f3ed] text-[#275b45]'
                      : 'bg-[#f8ede2] text-[#80501d]'
                  }`}
                >
                  <Icon name={ctrl.ready ? 'check' : 'alert'} size={11} />
                </div>
              </div>
            ))}
          </div>
        </div>
      </section>

      <StartScanModal
        open={scanModalOpen}
        orgId={orgId}
        onClose={() => setScanModalOpen(false)}
        onStarted={(scan) => navigate(`/orgs/${orgId}/scans/${scan.id}`)}
      />
    </AppShell>
  );
}
