import { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { api } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { AdvisoryCard } from '../components/AdvisoryCard';
import { AppShell } from '../components/AppShell';
import { Icon, type IconName } from '../components/Icons';
import { KpiCard } from '../components/KpiCard';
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
    detail: 'OSV dataset · fresh',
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

const PROJECT_COLORS = [
  'bg-[#7358e8]',
  'bg-[#e18d4f]',
  'bg-[#42a087]',
  'bg-[#477db6]',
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

  const activeScansCount =
    summary?.recent_scans.filter(
      (s) => s.status === 'queued' || s.status === 'running',
    ).length ?? 0;

  const riskScore = summary
    ? Math.max(
        18,
        100 -
          summary.open_by_severity.critical * 5 -
          summary.open_by_severity.high * 2,
      )
    : 72;

  return (
    <AppShell
      breadcrumb="Overview"
      openFindingsCount={summary?.open_findings_total}
    >
      <section className="mb-7 flex flex-col justify-between gap-5 sm:flex-row sm:items-end">
        <div>
          <div className="mb-2 flex items-center gap-2.5">
            <span className="rounded-md bg-[#e9f4ef] px-2 py-1 text-[10px] font-bold uppercase tracking-[0.1em] text-[#368066]">
              Protected
            </span>
            <span className="text-[11px] font-medium text-[#96979d]">
              Last checked{' '}
              {formatRelativeTime(summary?.recent_scans[0]?.completed_at ?? null)}
            </span>
          </div>
          <h1 className="text-[30px] font-bold tracking-[-0.03em] text-[#202128]">
            Security overview
          </h1>
          <p className="mt-1 text-[13px] text-[#82838a]">
            Monitor vulnerabilities, secrets, and security posture across your organization.
          </p>
        </div>

        {can('scan:trigger') && (
          <button
            type="button"
            onClick={() => setScanModalOpen(true)}
            className="flex h-10 items-center justify-center gap-2 rounded-xl bg-[#6150ce] px-4 text-[12px] font-bold text-white shadow-[0_6px_16px_rgba(97,80,206,.25)] transition hover:bg-[#5745c3]"
          >
            <Icon name="plus" size={15} />
            Start new scan
          </button>
        )}
      </section>

      <section className="grid grid-cols-2 gap-3.5 xl:grid-cols-4">
        <KpiCard
          label="Open findings"
          value={summary?.open_findings_total ?? 0}
          hint={`across ${summary?.top_affected_projects.length ?? 0} projects`}
          accent="bg-[#f2eefa] text-[#6a52d5]"
          icon="alert"
        />
        <KpiCard
          label="Critical"
          value={summary?.open_by_severity.critical ?? 0}
          hint="needs attention"
          accent="bg-[#fbeceb] text-[#c04f4a]"
          icon="shield"
        />
        <KpiCard
          label="Active scans"
          value={activeScansCount}
          hint="processing now"
          accent="bg-[#eaf2f8] text-[#477da7]"
          icon="activity"
        />
        <KpiCard
          label="Risk score"
          value={riskScore}
          hint={riskScore >= 70 ? '/ 100 · Good' : '/ 100 · Needs triage'}
          accent="bg-[#e9f5ef] text-[#37846b]"
          icon="check"
        />
      </section>

      <section className="mt-4 grid gap-4 xl:grid-cols-[1.45fr_.8fr]">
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
        />

        <AdvisoryCard
          advisory={
            summary?.advisory_intelligence ?? {
              freshness_status: 'fresh',
              active_version: 12,
              source_mode: 'online',
              last_synced_at: null,
              advisory_count: 0,
              stale_after_hours: 48,
            }
          }
        />
      </section>

      <section className="mt-4 grid gap-4 xl:grid-cols-[1.35fr_.9fr]">
        <div className="overflow-hidden rounded-2xl border border-[#e8e7e3] bg-white shadow-[0_7px_28px_rgba(33,34,40,.035)]">
          <div className="flex items-center justify-between px-5 py-4 sm:px-6">
            <div>
              <h2 className="text-[15px] font-bold text-[#303139]">
                Projects at risk
              </h2>
              <p className="mt-0.5 text-[11px] text-[#96979c]">
                Sorted by open finding severity
              </p>
            </div>
            <Link
              to={`/orgs/${orgId}/projects`}
              className="flex items-center gap-1 text-[11px] font-bold text-[#6652d0] hover:underline"
            >
              View all <Icon name="arrow" size={12} />
            </Link>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full min-w-[540px] text-left">
              <thead className="border-y border-[#eeedea] bg-[#fafaf8] text-[10px] font-bold uppercase tracking-[0.1em] text-[#a1a2a7]">
                <tr>
                  <th className="px-6 py-2.5">Project</th>
                  <th className="px-3 py-2.5">Findings</th>
                  <th className="px-3 py-2.5">Critical</th>
                  <th className="px-3 py-2.5">Last scan</th>
                  <th className="w-10" />
                </tr>
              </thead>
              <tbody>
                {(summary?.top_affected_projects ?? []).map((proj, idx) => (
                  <tr
                    key={proj.project_id}
                    onClick={() =>
                      navigate(`/orgs/${orgId}/projects/${proj.project_id}`)
                    }
                    className="cursor-pointer border-b border-[#f0efec] last:border-0 hover:bg-[#fbfbfa]"
                  >
                    <td className="px-6 py-3.5">
                      <div className="flex items-center gap-3">
                        <span
                          className={`flex h-7 w-7 items-center justify-center rounded-lg ${
                            PROJECT_COLORS[idx % PROJECT_COLORS.length]
                          } text-white`}
                        >
                          <Icon name="code" size={13} />
                        </span>
                        <div>
                          <p className="text-[12px] font-bold text-[#3a3b43]">
                            {proj.project_name}
                          </p>
                          <p className="mt-0.5 font-mono text-[10px] text-[#9c9da2]">
                            {proj.branch ?? 'archive'}
                          </p>
                        </div>
                      </div>
                    </td>
                    <td className="px-3 py-3.5 text-[12px] font-bold text-[#5e5f66]">
                      {proj.open_total}
                    </td>
                    <td className="px-3 py-3.5">
                      <span
                        className={`inline-flex min-w-6 justify-center rounded-md px-2 py-0.5 text-[11px] font-bold ${
                          proj.critical_count > 0
                            ? 'bg-[#fbe9e8] text-[#bc4e49]'
                            : 'bg-[#edf3f0] text-[#518372]'
                        }`}
                      >
                        {proj.critical_count}
                      </span>
                    </td>
                    <td className="px-3 py-3.5 text-[11px] text-[#898a91]">
                      {formatRelativeTime(proj.last_scan_at)}
                    </td>
                    <td className="pr-5 text-[#a0a1a5]">
                      <Icon name="more" size={14} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="rounded-2xl border border-[#e8e7e3] bg-white p-5 shadow-[0_7px_28px_rgba(33,34,40,.035)] sm:p-6">
          <div className="flex items-start justify-between">
            <div>
              <h2 className="text-[15px] font-bold text-[#303139]">
                Security controls
              </h2>
              <p className="mt-0.5 text-[11px] text-[#96979c]">
                Architecture readiness · v1.1
              </p>
            </div>
            <span className="rounded-full bg-[#eef4f1] px-2.5 py-1 text-[10px] font-bold text-[#46816e]">
              3 / 4 ready
            </span>
          </div>

          <div className="mt-5 space-y-1">
            {SECURITY_CONTROLS.map((ctrl) => (
              <div
                key={ctrl.title}
                className="flex items-center gap-3 rounded-xl p-2.5 hover:bg-[#fafaf8]"
              >
                <div
                  className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-[10px] ${
                    ctrl.ready
                      ? 'bg-[#edeaf9] text-[#6755ca]'
                      : 'bg-[#f7eee3] text-[#b8793e]'
                  }`}
                >
                  <Icon name={ctrl.icon} size={15} />
                </div>
                <div className="min-w-0 flex-1">
                  <p className="text-[12px] font-bold text-[#484950]">
                    {ctrl.title}
                  </p>
                  <p className="mt-0.5 truncate text-[11px] text-[#97989d]">
                    {ctrl.detail}
                  </p>
                </div>
                <div
                  className={`flex h-5 w-5 items-center justify-center rounded-full ${
                    ctrl.ready
                      ? 'bg-[#e7f3ed] text-[#388167]'
                      : 'bg-[#f8ede2] text-[#b9793d]'
                  }`}
                >
                  <Icon name={ctrl.ready ? 'check' : 'alert'} size={11} />
                </div>
              </div>
            ))}
          </div>

          <Link
            to={`/orgs/${orgId}/findings`}
            className="mt-4 flex w-full items-center justify-center gap-2 rounded-xl bg-[#f2f0fb] py-2.5 text-[12px] font-bold text-[#6250ca] transition hover:bg-[#ebe8f9]"
          >
            Triage open findings <Icon name="arrow" size={13} />
          </Link>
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
