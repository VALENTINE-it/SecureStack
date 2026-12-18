import { Icon, type IconName } from './Icons';

export function KpiCard({
  label,
  value,
  hint,
  accent,
  icon,
  onClick,
}: {
  label: string;
  value: string | number;
  hint: string;
  accent: string;
  icon: IconName;
  onClick?: () => void;
}) {
  const cardClasses =
    'min-w-0 rounded-2xl border border-[#dfe6e1] bg-white p-4 text-left transition sm:p-5';

  const content = (
    <>
      <div className="flex items-center justify-between gap-2">
        <span className="text-sm font-bold text-[#395349]">{label}</span>
        <span
          className={`flex size-8 shrink-0 items-center justify-center rounded-lg ${accent}`}
        >
          <Icon name={icon} size={16} />
        </span>
      </div>
      <div className="mt-3">
        <span className="text-[34px] font-extrabold leading-none tracking-[-0.055em] text-[#172d25]">
          {value}
        </span>
        <p className="mt-2 text-sm text-[#50665d]">{hint}</p>
      </div>
    </>
  );

  if (onClick) {
    return (
      <button
        type="button"
        onClick={onClick}
        className={`${cardClasses} w-full cursor-pointer hover:border-[#719586]`}
      >
        {content}
      </button>
    );
  }

  return <div className={cardClasses}>{content}</div>;
}
