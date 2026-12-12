import type { FindingStatus, ScanStatus, Severity } from '../types/api';

const SEVERITY_STYLES: Record<Severity, { pill: string; dot: string; label: string }> = {
  critical: {
    pill: 'bg-[#fbe9e8] text-[#bc4e49]',
    dot: 'bg-[#c5504b]',
    label: 'Critical',
  },
  high: {
    pill: 'bg-[#f8ede2] text-[#b9793d]',
    dot: 'bg-[#df9b4f]',
    label: 'High',
  },
  medium: {
    pill: 'bg-[#f2eefa] text-[#6a52d5]',
    dot: 'bg-[#6a56d5]',
    label: 'Medium',
  },
  low: {
    pill: 'bg-[#eaf2f8] text-[#477da7]',
    dot: 'bg-[#477db6]',
    label: 'Low',
  },
  info: {
    pill: 'bg-[#f1f1ef] text-[#6d6e75]',
    dot: 'bg-[#94959c]',
    label: 'Info',
  },
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  const s = SEVERITY_STYLES[severity];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-[11px] font-bold ${s.pill}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${s.dot}`} />
      {s.label}
    </span>
  );
}

const FINDING_STATUS_STYLES: Record<FindingStatus, { pill: string; label: string }> = {
  open: { pill: 'bg-[#fbe9e8] text-[#bc4e49]', label: 'Open' },
  in_progress: { pill: 'bg-[#eaf2f8] text-[#477da7]', label: 'In progress' },
  resolved: { pill: 'bg-[#e9f4ef] text-[#368066]', label: 'Resolved' },
  false_positive: { pill: 'bg-[#f3f2ef] text-[#676870]', label: 'False positive' },
  ignored: { pill: 'bg-[#f3f2ef] text-[#676870]', label: 'Ignored' },
};

export function FindingStatusBadge({ status }: { status: FindingStatus }) {
  const s = FINDING_STATUS_STYLES[status];
  return (
    <span
      className={`inline-flex items-center rounded-md px-2 py-0.5 text-[11px] font-semibold ${s.pill}`}
    >
      {s.label}
    </span>
  );
}

const SCAN_STATUS_STYLES: Record<ScanStatus, { pill: string; dot: string; label: string }> = {
  queued: { pill: 'bg-[#f8ede2] text-[#b9793d]', dot: 'bg-[#df9b4f]', label: 'Queued' },
  running: { pill: 'bg-[#eaf2f8] text-[#477da7]', dot: 'bg-[#477db6]', label: 'Running' },
  completed: { pill: 'bg-[#e9f4ef] text-[#368066]', dot: 'bg-[#40a17d]', label: 'Completed' },
  failed: { pill: 'bg-[#fbe9e8] text-[#bc4e49]', dot: 'bg-[#c5504b]', label: 'Failed' },
  canceled: { pill: 'bg-[#f1f1ef] text-[#6d6e75]', dot: 'bg-[#94959c]', label: 'Canceled' },
};

export function ScanStatusBadge({ status }: { status: ScanStatus }) {
  const s = SCAN_STATUS_STYLES[status];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${s.pill}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${s.dot}`} />
      {s.label}
    </span>
  );
}

/** Validates external advisory URLs to block javascript:/data: XSS schemes. */
export function isSafeHttpUrl(rawUrl: string | null | undefined): rawUrl is string {
  if (!rawUrl) return false;
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

export function formatRelativeTime(iso: string | null | undefined): string {
  if (!iso) return 'Never';
  const diffMs = Date.now() - new Date(iso).getTime();
  if (Number.isNaN(diffMs)) return iso;
  const mins = Math.max(0, Math.floor(diffMs / 60_000));
  if (mins < 1) return 'Just now';
  if (mins < 60) return `${mins} min ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs} hr ago`;
  const days = Math.floor(hrs / 24);
  if (days === 1) return 'Yesterday';
  return `${days}d ago`;
}
