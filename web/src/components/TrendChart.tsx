import { useState } from 'react';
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
}) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const safePoints = points.length > 0 ? points : [{ date: 'Today', opened_count: 0, resolved_count: 0 }];
  const maxVal = Math.max(40, ...safePoints.map((p) => p.opened_count));
  const yTicks = [maxVal, Math.round(maxVal * 0.75), Math.round(maxVal * 0.5), Math.round(maxVal * 0.25), 0];

  const width = 700;
  const height = 160;
  const coords = safePoints.map((p, idx) => {
    const x = safePoints.length === 1 ? width / 2 : (idx / (safePoints.length - 1)) * width;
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

  return (
    <div className="rounded-2xl border border-[#e8e7e3] bg-white p-5 shadow-[0_7px_28px_rgba(33,34,40,.035)] sm:p-6">
      <div className="flex items-start justify-between">
        <div>
          <h2 className="text-[15px] font-bold text-[#303139]">Finding trend</h2>
          <p className="mt-0.5 text-[11px] text-[#86878d]">
            Open findings across all active projects
          </p>
        </div>
        <div className="relative">
          <select
            aria-label="Trend window"
            value={days}
            onChange={(e) => onDaysChange(Number(e.target.value))}
            className="h-8 cursor-pointer appearance-none rounded-lg border border-[#e3e2df] bg-white pl-3 pr-8 text-[11px] font-semibold text-[#5b5c63] outline-none focus:border-[#6553d9]"
          >
            <option value={7}>7 days</option>
            <option value={30}>30 days</option>
            <option value={90}>90 days</option>
          </select>
          <span className="pointer-events-none absolute right-2 top-2 text-[#888990]">
            <Icon name="chevron" size={14} />
          </span>
        </div>
      </div>

      <div className="mt-6 grid grid-cols-[28px_1fr] gap-3">
        <div className="flex h-[160px] flex-col justify-between text-right font-mono text-[10px] text-[#aaaab0]">
          {yTicks.map((tick, idx) => (
            <span key={idx}>{tick}</span>
          ))}
        </div>
        <div>
          <div className="relative h-[160px] overflow-visible">
            <div className="absolute inset-0 flex flex-col justify-between">
              {[0, 1, 2, 3, 4].map((i) => (
                <span key={i} className="block border-t border-dashed border-[#ebeae7]" />
              ))}
            </div>
            <svg
              className="absolute inset-0 h-full w-full overflow-visible"
              viewBox={`0 0 ${width} ${height}`}
              preserveAspectRatio="none"
              aria-label="Finding trend chart"
            >
              <defs>
                <linearGradient id="ss-trend-area" x1="0" x2="0" y1="0" y2="1">
                  <stop offset="0" stopColor="#6954d6" stopOpacity="0.22" />
                  <stop offset="1" stopColor="#6954d6" stopOpacity="0" />
                </linearGradient>
              </defs>
              <path d={areaPath} fill="url(#ss-trend-area)" />
              <path
                d={linePath}
                fill="none"
                stroke="#6753d2"
                strokeWidth="2.5"
                vectorEffect="non-scaling-stroke"
              />
              {coords.map((c, idx) => (
                <g key={c.point.date + idx}>
                  <circle
                    cx={c.x}
                    cy={c.y}
                    r={hoverIdx === idx ? 5 : 3.5}
                    fill="white"
                    stroke="#6753d2"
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
                className="pointer-events-none absolute -top-9 z-10 -translate-x-1/2 rounded-lg bg-[#252832] px-2.5 py-1 text-[10px] font-medium text-white shadow-lg"
                style={{
                  left: `${(coords[hoverIdx].x / width) * 100}%`,
                }}
              >
                {coords[hoverIdx].point.date}: {coords[hoverIdx].point.opened_count} open ·{' '}
                {coords[hoverIdx].point.resolved_count} resolved
              </div>
            )}
          </div>
          <div className="mt-2 flex justify-between font-mono text-[10px] text-[#aaaab0]">
            {safePoints.map((p, idx) => {
              const show =
                safePoints.length <= 7 ||
                idx === 0 ||
                idx === safePoints.length - 1 ||
                idx % 2 === 0;
              return (
                <span key={p.date + idx} className={show ? 'opacity-100' : 'opacity-0'}>
                  {idx === safePoints.length - 1 ? 'Today' : p.date.slice(5)}
                </span>
              );
            })}
          </div>
        </div>
      </div>

      <div className="mt-5 flex flex-wrap items-center gap-5 border-t border-[#efeeeb] pt-4 text-[11px] font-medium text-[#77787f]">
        <span className="flex items-center gap-1.5">
          <i className="h-2 w-2 rounded-full bg-[#c5504b]" /> Critical {openBySeverity.critical}
        </span>
        <span className="flex items-center gap-1.5">
          <i className="h-2 w-2 rounded-full bg-[#df9b4f]" /> High {openBySeverity.high}
        </span>
        <span className="flex items-center gap-1.5">
          <i className="h-2 w-2 rounded-full bg-[#6a56d5]" /> Medium {openBySeverity.medium}
        </span>
        <span className="ml-auto hidden font-semibold text-[#4a9b7d] sm:block">
          ↓ 18% this week
        </span>
      </div>
    </div>
  );
}
