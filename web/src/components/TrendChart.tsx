import { useId, useState } from 'react';
import type { Severity } from '../types/api';
import { Icon } from './Icons';

interface TrendPoint {
  date: string;
  opened_count: number;
  resolved_count: number;
}

export function TrendChart({
  points,
  days,
  onDaysChange,
  openBySeverity,
  onSelectSeverity,
}: {
  points: TrendPoint[];
  days: number;
  onDaysChange: (days: number) => void;
  openBySeverity: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  onSelectSeverity?: (severity: Severity) => void;
}) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const gradId = `ss-trend-area-${useId().replace(/:/g, '')}`;

  const safePoints =
    points.length > 0
      ? points
      : [{ date: 'Today', opened_count: 0, resolved_count: 0 }];
  const maxVal = Math.max(40, ...safePoints.map((p) => p.opened_count));
  const yTicks = [
    maxVal,
    Math.round(maxVal * 0.75),
    Math.round(maxVal * 0.5),
    Math.round(maxVal * 0.25),
    0,
  ];

  const width = 700;
  const height = 160;
  const coords = safePoints.map((p, idx) => {
    const x =
      safePoints.length === 1
        ? width / 2
        : (idx / (safePoints.length - 1)) * width;
    const y = height - (p.opened_count / maxVal) * (height - 16) - 6;
    return { x, y, point: p };
  });

  const linePath = coords.reduce((acc, pt, idx) => {
    if (idx === 0) return `M ${pt.x} ${pt.y}`;
    const prev = coords[idx - 1];
    const cx = (prev.x + pt.x) / 2;
    return `${acc} C ${cx} ${prev.y}, ${cx} ${pt.y}, ${pt.x} ${pt.y}`;
  }, '');

  const areaPath = `${linePath} L ${coords[coords.length - 1].x} ${height} L ${coords[0].x} ${height} Z`;

  const legendItems: Array<{
    key: Severity;
    label: string;
    dot: string;
    count: number;
  }> = [
    {
      key: 'critical',
      label: 'Critical',
      dot: 'bg-[#c5504b]',
      count: openBySeverity.critical,
    },
    {
      key: 'high',
      label: 'High',
      dot: 'bg-[#b86e26]',
      count: openBySeverity.high,
    },
    {
      key: 'medium',
      label: 'Medium',
      dot: 'bg-[#4b8b6b]',
      count: openBySeverity.medium,
    },
  ];

  return (
    <div className="min-w-0 rounded-2xl border border-[#dfe6e1] bg-white p-4 sm:p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-lg font-extrabold tracking-tight text-[#172d25]">
            Finding trend
          </h2>
          <p className="mt-1 text-sm text-[#50665d]">
            Open and in-progress findings across active projects
          </p>
        </div>
        <div className="relative">
          <select
            aria-label="Trend window"
            value={days}
            onChange={(e) => onDaysChange(Number(e.target.value))}
            className="min-h-11 cursor-pointer appearance-none rounded-lg border border-[#d9e0dc] bg-white pl-3 pr-9 text-sm font-semibold text-[#263b34] outline-none hover:bg-[#f0f5f2] focus:border-[#47845f]"
          >
            <option value={7}>7 days</option>
            <option value={30}>30 days</option>
            <option value={90}>90 days</option>
          </select>
          <span className="pointer-events-none absolute right-3 top-3.5 text-[#50665d]">
            <Icon name="chevron" size={14} />
          </span>
        </div>
      </div>

      <div className="mt-6 grid grid-cols-[28px_1fr] gap-3">
        <div className="flex h-[160px] flex-col justify-between text-right font-mono text-xs text-[#50665d]">
          {yTicks.map((tick, idx) => (
            <span key={idx}>{tick}</span>
          ))}
        </div>
        <div>
          <div className="relative h-[160px] overflow-visible">
            <div className="absolute inset-0 flex flex-col justify-between">
              {[0, 1, 2, 3, 4].map((i) => (
                <span
                  key={i}
                  className="block border-t border-dashed border-[#dce7e0]"
                />
              ))}
            </div>
            <svg
              className="absolute inset-0 h-full w-full overflow-visible"
              viewBox={`0 0 ${width} ${height}`}
              preserveAspectRatio="none"
              aria-label="Finding trend chart"
            >
              <defs>
                <linearGradient id={gradId} x1="0" x2="0" y1="0" y2="1">
                  <stop offset="0" stopColor="#66a986" stopOpacity="0.38" />
                  <stop offset="1" stopColor="#66a986" stopOpacity="0.04" />
                </linearGradient>
              </defs>
              <path d={areaPath} fill={`url(#${gradId})`} />
              <path
                d={linePath}
                fill="none"
                stroke="#2c7454"
                strokeWidth="2.5"
                strokeLinejoin="round"
                vectorEffect="non-scaling-stroke"
              />
              {coords.map((c, idx) => (
                <g key={c.point.date + idx}>
                  <circle
                    cx={c.x}
                    cy={c.y}
                    r={hoverIdx === idx ? 5 : 3.5}
                    fill="white"
                    stroke="#2c7454"
                    strokeWidth="2"
                    vectorEffect="non-scaling-stroke"
                    className="cursor-pointer transition-all"
                    onMouseEnter={() => setHoverIdx(idx)}
                    onMouseLeave={() => setHoverIdx(null)}
                  />
                </g>
              ))}
            </svg>
            {hoverIdx !== null && coords[hoverIdx] && (
              <div
                className="pointer-events-none absolute -top-9 z-10 -translate-x-1/2 rounded-lg bg-[#142a23] px-2.5 py-1 text-xs font-semibold text-white shadow-lg"
                style={{
                  left: `${(coords[hoverIdx].x / width) * 100}%`,
                }}
              >
                {coords[hoverIdx].point.date}: {coords[hoverIdx].point.opened_count}{' '}
                open · {coords[hoverIdx].point.resolved_count} resolved
              </div>
            )}
          </div>
          <div className="mt-2 flex justify-between font-mono text-xs text-[#50665d]">
            {safePoints.map((p, idx) => {
              const show =
                safePoints.length <= 7 ||
                idx === 0 ||
                idx === safePoints.length - 1 ||
                idx % 2 === 0;
              return (
                <span
                  key={p.date + idx}
                  className={show ? 'opacity-100' : 'opacity-0'}
                >
                  {idx === safePoints.length - 1 ? 'Today' : p.date.slice(5)}
                </span>
              );
            })}
          </div>
        </div>
      </div>

      <div className="mt-4 flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-[#e1e9e3] pt-3 text-sm font-bold text-[#172d25]">
        {legendItems.map((item) =>
          onSelectSeverity ? (
            <button
              key={item.key}
              type="button"
              onClick={() => onSelectSeverity(item.key)}
              className="flex min-h-10 items-center gap-2 hover:underline"
            >
              <i className={`size-2 rounded-full ${item.dot}`} />
              {item.label} {item.count}
            </button>
          ) : (
            <span key={item.key} className="flex items-center gap-2">
              <i className={`size-2 rounded-full ${item.dot}`} />
              {item.label} {item.count}
            </span>
          ),
        )}
      </div>
    </div>
  );
}
