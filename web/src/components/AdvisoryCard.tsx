import { useState } from 'react';
import { api } from '../api/client';
import type { AdvisoryIntelligence, AdvisorySyncRun } from '../types/api';
import { Icon } from './Icons';
import { formatRelativeTime } from './SeverityBadge';

const FRESHNESS_STYLE = {
  fresh: {
    pill: 'bg-[#314d45] text-[#72d2ae]',
    dot: 'bg-[#67c8a5]',
    label: 'Fresh',
  },
  stale: {
    pill: 'bg-[#4c3c27] text-[#f2b56e]',
    dot: 'bg-[#df9b4f]',
    label: 'Stale',
  },
  missing: {
    pill: 'bg-[#4f2c2d] text-[#f49692]',
    dot: 'bg-[#c5504b]',
    label: 'Missing',
  },
};

export function AdvisoryCard({
  advisory,
}: {
  advisory: AdvisoryIntelligence;
}) {
  const [openHistory, setOpenHistory] = useState(false);
  const [runs, setRuns] = useState<AdvisorySyncRun[]>([]);

  const badge = FRESHNESS_STYLE[advisory.freshness_status];

  const handleOpenHistory = async () => {
    const data = await api.listSyncRuns();
    setRuns(data);
    setOpenHistory(true);
  };

  return (
    <>
      <div className="flex flex-col justify-between rounded-2xl border border-[#e8e7e3] bg-[#252832] p-5 text-white shadow-[0_10px_30px_rgba(28,30,38,.12)] sm:p-6">
        <div>
          <div className="flex items-start justify-between">
            <div>
              <div className="mb-3 flex h-9 w-9 items-center justify-center rounded-xl bg-[#353945] text-[#a99df3]">
                <Icon name="database" size={18} />
              </div>
              <h2 className="text-[15px] font-bold">Advisory intelligence</h2>
              <p className="mt-0.5 text-[11px] text-[#9b9eaa]">
                OSV vulnerability dataset
              </p>
            </div>
            <span
              className={`flex items-center gap-1.5 rounded-full px-2.5 py-1 text-[11px] font-bold ${badge.pill}`}
            >
              <i className={`h-1.5 w-1.5 rounded-full ${badge.dot}`} />
              {badge.label}
            </span>
          </div>

          <div className="my-5 border-t border-[#3b3e48]" />

          <dl className="space-y-3">
            <div className="flex justify-between">
              <dt className="text-[12px] text-[#9da0ab]">Dataset version</dt>
              <dd className="font-mono text-[12px] text-[#e6e7ea]">
                v{advisory.active_version}
              </dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-[12px] text-[#9da0ab]">Last sync</dt>
              <dd className="text-[12px] font-semibold text-[#e6e7ea]">
                {formatRelativeTime(advisory.last_synced_at)}
              </dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-[12px] text-[#9da0ab]">Advisories</dt>
              <dd className="text-[12px] font-semibold text-[#e6e7ea]">
                {advisory.advisory_count.toLocaleString()}
              </dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-[12px] text-[#9da0ab]">Sync mode</dt>
              <dd className="rounded bg-[#393d48] px-2 py-0.5 font-mono text-[11px] text-[#c6c8cf]">
                {advisory.source_mode}
              </dd>
            </div>
          </dl>
        </div>

        <button
          type="button"
          onClick={handleOpenHistory}
          className="mt-6 flex w-full items-center justify-center gap-2 rounded-xl border border-[#444854] bg-[#30333d] py-2.5 text-[12px] font-bold text-[#e6e7eb] transition hover:bg-[#383c47]"
        >
          View sync history <Icon name="arrow" size={14} />
        </button>
      </div>

      {openHistory && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-[#10121a]/45 p-4">
          <div className="w-full max-w-lg rounded-2xl border border-[#e8e7e3] bg-white p-6 shadow-2xl">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-base font-bold text-[#25262d]">
                  OSV Sync History
                </h3>
                <p className="mt-0.5 text-xs text-[#86878d]">
                  Atomic generation-keyed dataset replacements (stale threshold:{' '}
                  {advisory.stale_after_hours}h)
                </p>
              </div>
              <button
                type="button"
                onClick={() => setOpenHistory(false)}
                className="rounded-lg p-1.5 text-[#777982] hover:bg-[#f0efec]"
                aria-label="Close sync history"
              >
                <Icon name="x" size={18} />
              </button>
            </div>
            <div className="mt-4 divide-y divide-[#f0efec] rounded-xl border border-[#ecebe7]">
              {runs.map((run) => (
                <div
                  key={run.id}
                  className="flex items-center justify-between px-4 py-3 text-xs"
                >
                  <div>
                    <p className="font-mono font-semibold text-[#25262d]">
                      v{run.dataset_version} · {run.source_mode}
                    </p>
                    <p className="mt-0.5 text-[#86878d]">
                      Go {run.ecosystem_counts.go?.toLocaleString() ?? 0} · npm{' '}
                      {run.ecosystem_counts.npm?.toLocaleString() ?? 0} · PyPI{' '}
                      {run.ecosystem_counts.pypi?.toLocaleString() ?? 0}
                    </p>
                  </div>
                  <div className="text-right">
                    <span className="inline-block rounded-full bg-[#e9f4ef] px-2 py-0.5 text-[10px] font-bold text-[#368066]">
                      {run.status}
                    </span>
                    <p className="mt-1 text-[11px] text-[#92939a]">
                      {formatRelativeTime(run.completed_at ?? run.started_at)}
                    </p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </>
  );
}
