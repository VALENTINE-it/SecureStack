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

      <StartScanModal open={scanModalOpen} orgId={orgId} onClose={() => setScanModalOpen(false)} onStarted={(scan) => navigate(`/orgs/${orgId}/scans/${scan.id}`)} />
    </AppShell>
  );
}
