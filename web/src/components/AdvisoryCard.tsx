import type { AdvisoryIntelligence } from '../types/api';
import { Icon } from './Icons';
import { formatRelativeTime } from './SeverityBadge';

const FRESHNESS_STYLE = {
  fresh: {
    pill: 'bg-[#e1f3df] text-[#275630]',
    label: 'Fresh',
  },
  stale: {
    pill: 'bg-[#f9ead6] text-[#754613]',
    label: 'Stale',
  },
  missing: {
    pill: 'bg-[#fbe9e8] text-[#9b342e]',
    label: 'Missing',
  },
};

export function AdvisoryCard({
  advisory,
}: {
  advisory: AdvisoryIntelligence;
}) {
  const badge = FRESHNESS_STYLE[advisory.freshness_status];

  return (
    <div className="flex flex-col rounded-2xl border border-[#dfe6e1] bg-white p-4 sm:p-6">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <div className="mb-3 flex size-9 items-center justify-center rounded-lg bg-[#e7f0e9] text-[#245c43]">
            <Icon name="database" size={18} />
          </div>
          <h2 className="text-lg font-extrabold tracking-tight text-[#172d25]">
            Advisory intelligence
          </h2>
          <p className="mt-1 text-sm text-[#50665d]">
            OSV vulnerability dataset
          </p>
        </div>
        <span
          className={`flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-bold ${badge.pill}`}
        >
          <i className="size-1.5 rounded-full bg-current" />
          {badge.label}
        </span>
      </div>

      <dl className="my-4 space-y-2.5 border-t border-[#e1e9e3] pt-4 text-sm">
        <div className="flex flex-wrap justify-between gap-x-3">
          <dt className="text-[#50665d]">Dataset version</dt>
          <dd className="font-mono font-bold text-[#172d25]">
            v{advisory.active_version}
          </dd>
        </div>
        <div className="flex flex-wrap justify-between gap-x-3">
          <dt className="text-[#50665d]">Last sync</dt>
          <dd className="font-bold text-[#172d25]">
            {formatRelativeTime(advisory.last_synced_at)}
          </dd>
        </div>
        <div className="flex flex-wrap justify-between gap-x-3">
          <dt className="text-[#50665d]">Advisories</dt>
          <dd className="font-bold text-[#172d25]">
            {advisory.advisory_count.toLocaleString()}
          </dd>
        </div>
        <div className="flex flex-wrap justify-between gap-x-3">
          <dt className="text-[#50665d]">Sync mode</dt>
          <dd className="rounded bg-[#eef4ef] px-2 py-0.5 font-mono text-xs font-bold capitalize text-[#245c43]">
            {advisory.source_mode}
          </dd>
        </div>
        <div className="flex flex-wrap justify-between gap-x-3">
          <dt className="text-[#50665d]">Stale threshold</dt>
          <dd className="font-mono font-bold text-[#172d25]">
            {advisory.stale_after_hours}h
          </dd>
        </div>
      </dl>
    </div>
  );
}
