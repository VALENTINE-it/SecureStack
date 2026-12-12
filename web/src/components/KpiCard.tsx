import { Icon, type IconName } from './Icons';

export function KpiCard({
  label,
  value,
  hint,
  accent,
  icon,
}: {
  label: string;
  value: string | number;
  hint: string;
  accent: string;
  icon: IconName;
}) {
  return (
    <div className="rounded-2xl border border-[#e8e7e3] bg-white p-5 shadow-[0_7px_28px_rgba(33,34,40,.035)]">
      <div className="flex items-center justify-between">
        <span className="text-[12px] font-semibold text-[#86878d]">{label}</span>
        <span
          className={`flex h-8 w-8 items-center justify-center rounded-[10px] ${accent}`}
        >
          <Icon name={icon} size={16} />
        </span>
      </div>
      <div className="mt-3 flex items-end gap-2">
        <span className="text-[30px] font-bold leading-none tracking-[-0.04em] text-[#25262d]">
          {value}
        </span>
        <span className="mb-0.5 text-[11px] font-medium text-[#92939a]">{hint}</span>
      </div>
    </div>
  );
}
