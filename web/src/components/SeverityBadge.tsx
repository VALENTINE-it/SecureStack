import type { FindingStatus, ScanStatus, Severity } from '../types/api';

const SEVERITY_STYLES: Record<Severity, { pill: string; dot: string; label: string }> = {
  critical: {
    pill: 'bg-[#fbe9e8] text-[#9b342e]',
    dot: 'bg-[#c5504b]',
    label: 'Critical',
  },
  high: {
    pill: 'bg-[#f9ead6] text-[#754613]',
    dot: 'bg-[#b86e26]',
    label: 'High',
  },
  medium: {
    pill: 'bg-[#e7f0e9] text-[#245c43]',
    dot: 'bg-[#4b8b6b]',
    label: 'Medium',
  },
  low: {
    pill: 'bg-[#e6eef8] text-[#2b5382]',
    dot: 'bg-[#2b5382]',
    label: 'Low',
  },
  info: {
    pill: 'bg-[#eef4ef] text-[#395349]',
    dot: 'bg-[#50665d]',
    label: 'Info',
  },
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  const s = SEVERITY_STYLES[severity];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-bold ${s.pill}`}
    >
      <span className={`size-1.5 rounded-full ${s.dot}`} />
      {s.label}
    </span>
  );
}

const FINDING_STATUS_STYLES: Record<FindingStatus, { pill: string; label: string }> = {
  open: { pill: 'bg-[#fbe9e8] text-[#9b342e]', label: 'Open' },
  in_progress: { pill: 'bg-[#e6eef8] text-[#2b5382]', label: 'In progress' },
  resolved: { pill: 'bg-[#e1f3df] text-[#275630]', label: 'Resolved' },
  false_positive: { pill: 'bg-[#eef4ef] text-[#395349]', label: 'False positive' },
  ignored: { pill: 'bg-[#eef4ef] text-[#50665d]', label: 'Ignored' },
};

export function FindingStatusBadge({ status }: { status: FindingStatus }) {
  const s = FINDING_STATUS_STYLES[status];
  return (
    <span
      className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-bold ${s.pill}`}
    >
      {s.label}
    </span>
  );
}

const SCAN_STATUS_STYLES: Record<ScanStatus, { pill: string; dot: string; label: string }> = {
  queued: { pill: 'bg-[#f9ead6] text-[#754613]', dot: 'bg-[#b86e26]', label: 'Queued' },
  running: { pill: 'bg-[#e6eef8] text-[#2b5382]', dot: 'bg-[#2b5382]', label: 'Running' },
  completed: { pill: 'bg-[#e1f3df] text-[#275630]', dot: 'bg-[#275630]', label: 'Completed' },
  failed: { pill: 'bg-[#fbe9e8] text-[#9b342e]', dot: 'bg-[#c5504b]', label: 'Failed' },
  canceled: { pill: 'bg-[#eef4ef] text-[#50665d]', dot: 'bg-[#50665d]', label: 'Canceled' },
};

export function ScanStatusBadge({ status }: { status: ScanStatus }) {
  const s = SCAN_STATUS_STYLES[status];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-bold ${s.pill}`}
    >
      <span className={`size-1.5 rounded-full ${s.dot}`} />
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
