import React, { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { api, ApiClientError } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { AppShell } from '../components/AppShell';
import { Icon } from '../components/Icons';
import { PinwheelLoader } from '../components/PinwheelLoader';
import {
  FindingStatusBadge,
  formatRelativeTime,
  isSafeHttpUrl,
  SeverityBadge,
} from '../components/SeverityBadge';
import type {
  DependencyFindingMetadata,
  Finding,
  FindingEvent,
  FindingStatus,
  Member,
  SecretFindingMetadata,
} from '../types/api';

export function FindingDetailPage() {
  const { orgId = '', findingId = '' } = useParams<{
    orgId: string;
    findingId: string;
  }>();
  const { can } = useAuth();

  const [finding, setFinding] = useState<Finding | null>(null);
  const [events, setEvents] = useState<FindingEvent[]>([]);
  const [members, setMembers] = useState<Member[]>([]);
  const [status, setStatus] = useState<FindingStatus>('open');
  const [statusReason, setStatusReason] = useState('');
  const [assignedTo, setAssignedTo] = useState<string>('');
  const [comment, setComment] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    if (!orgId || !findingId) return;
    const [f, eRes, mRes] = await Promise.all([
      api.getFinding(orgId, findingId),
      api.listFindingEvents(orgId, findingId),
      api.listMembers(orgId),
    ]);
    setFinding(f);
    setStatus(f.status);
    setStatusReason(f.status_reason ?? '');
    setAssignedTo(f.assigned_to ?? '');
    setEvents(eRes.data);
    setMembers(mRes.data);
  }, [orgId, findingId]);

  useEffect(() => {
    load().catch(() => {});
  }, [load]);

  const handleSaveTriage = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (
      (status === 'false_positive' || status === 'ignored') &&
      !statusReason.trim()
    ) {
      setError(
        'status_reason is required when marking a finding as false_positive or ignored.',
      );
      return;
    }

    setSaving(true);
    try {
      const updated = await api.updateFinding(orgId, findingId, {
        status,
        status_reason: statusReason.trim() || null,
        assigned_to: assignedTo || null,
      });
      setFinding(updated);
      const eRes = await api.listFindingEvents(orgId, findingId);
      setEvents(eRes.data);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : 'Failed to save triage.');
    } finally {
      setSaving(false);
    }
  };

  const handleAddComment = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!comment.trim()) return;
    await api.addFindingComment(orgId, findingId, comment);
    setComment('');
    const eRes = await api.listFindingEvents(orgId, findingId);
    setEvents(eRes.data);
  };

  const isSecret = finding?.finding_type === 'secret';
  const secretMeta = isSecret ? (finding.metadata as SecretFindingMetadata) : null;
  const depMeta =
    finding && !isSecret ? (finding.metadata as DependencyFindingMetadata) : null;

  return (
    <AppShell breadcrumb="Finding detail">
      <div className="mb-5">
        <Link
          to={`/orgs/${orgId}/findings`}
          className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#6150ce] hover:underline"
        >
          ← Back to findings
        </Link>
      </div>

      {!finding ? (
        <div className="flex items-center justify-center rounded-2xl border border-[#e8e7e3] bg-white p-10">
          <PinwheelLoader label="Loading finding…" />
        </div>
      ) : (
        <div className="grid gap-5 lg:grid-cols-[1.45fr_.85fr]">
          <div className="space-y-4">
            <div className="rounded-2xl border border-[#e8e7e3] bg-white p-6 shadow-[0_7px_28px_rgba(33,34,40,.035)]">
              <div className="flex flex-wrap items-center gap-2.5">
                <SeverityBadge severity={finding.severity} />
                <FindingStatusBadge status={finding.status} />
                <span className="rounded bg-[#f3f2ef] px-2 py-0.5 font-mono text-[11px] text-[#5e5f66]">
                  {finding.rule_id}
                </span>
              </div>

              <h1 className="mt-3 text-xl font-bold tracking-[-0.02em] text-[#202128]">
                {finding.title}
              </h1>
              <p className="mt-2 text-sm leading-relaxed text-[#5e5f66]">
                {finding.description}
              </p>

              <div className="mt-5 rounded-xl border border-[#eeedea] bg-[#fafaf8] p-4">
                <p className="text-[11px] font-bold uppercase tracking-wider text-[#86878d]">
                  Location
                </p>
                <p className="mt-1 font-mono text-xs text-[#25262d]">
                  {finding.file_path}
                  {finding.line_start ? `:${finding.line_start}` : ''}
                  {finding.line_end && finding.line_end !== finding.line_start
                    ? `-${finding.line_end}`
                    : ''}
                </p>

                {secretMeta && (
                  <div className="mt-4 space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="text-[11px] font-bold uppercase tracking-wider text-[#86878d]">
                        Redacted snippet (zero-prefix)
                      </span>
                      <span className="rounded bg-[#e9f4ef] px-2 py-0.5 font-mono text-[10px] font-bold text-[#368066]">
                        {secretMeta.redacted_preview}
                      </span>
                    </div>
                    <pre className="overflow-x-auto rounded-xl bg-[#252832] p-3.5 font-mono text-xs text-[#e6e7ea]">
                      {secretMeta.redacted_snippet}
                    </pre>
                  </div>
                )}

                {depMeta && (
                  <dl className="mt-4 grid grid-cols-2 gap-3 text-xs sm:grid-cols-3">
                    <div>
                      <dt className="text-[#86878d]">Ecosystem</dt>
                      <dd className="mt-0.5 font-mono font-semibold text-[#25262d]">
                        {depMeta.ecosystem}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-[#86878d]">Package</dt>
                      <dd className="mt-0.5 font-mono font-semibold text-[#25262d]">
                        {depMeta.package_name}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-[#86878d]">Installed</dt>
                      <dd className="mt-0.5 font-mono font-semibold text-[#bc4e49]">
                        {depMeta.installed_version}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-[#86878d]">Fixed versions</dt>
                      <dd className="mt-0.5 font-mono font-semibold text-[#368066]">
                        {depMeta.fixed_versions.length > 0
                          ? depMeta.fixed_versions.join(', ')
                          : 'None published'}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-[#86878d]">CVSS score</dt>
                      <dd className="mt-0.5 font-mono font-semibold text-[#25262d]">
                        {depMeta.cvss_score ?? 'N/A'}
                      </dd>
                    </div>
                    {isSafeHttpUrl(depMeta.advisory_url) && (
                      <div>
                        <dt className="text-[#86878d]">Reference</dt>
                        <dd className="mt-0.5">
                          <a
                            href={depMeta.advisory_url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="font-semibold text-[#6150ce] hover:underline"
                          >
                            OSV Advisory ↗
                          </a>
                        </dd>
                      </div>
                    )}
                  </dl>
                )}
              </div>
            </div>

            <div className="rounded-2xl border border-[#e8e7e3] bg-white p-6 shadow-[0_7px_28px_rgba(33,34,40,.035)]">
              <h2 className="text-[15px] font-bold text-[#25262d]">
                Audit trail & comments
              </h2>
              <div className="mt-4 space-y-3">
                {events.map((evt) => (
                  <div
                    key={evt.id}
                    className="rounded-xl border border-[#f0efec] bg-[#fafaf8] px-4 py-3 text-xs"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-bold text-[#34353c]">
                        {evt.actor_name ?? 'System Worker'} ·{' '}
                        <span className="font-mono text-[#6150ce]">
                          {evt.event_type}
                        </span>
                      </span>
                      <span className="text-[#92939a]">
                        {formatRelativeTime(evt.created_at)}
                      </span>
                    </div>
                    {typeof evt.payload.comment === 'string' && (
                      <p className="mt-1.5 text-[#484950]">
                        {evt.payload.comment}
                      </p>
                    )}
                    {typeof evt.payload.to_status === 'string' && (
                      <p className="mt-1 text-[#5e5f66]">
                        Transitioned to{' '}
                        <span className="font-mono font-semibold">
                          {evt.payload.to_status}
                        </span>
                        {typeof evt.payload.reason === 'string' &&
                          evt.payload.reason &&
                          ` — "${evt.payload.reason}"`}
                      </p>
                    )}
                  </div>
                ))}
              </div>

              {can('comment') && (
                <form onSubmit={handleAddComment} className="mt-4 flex gap-2">
                  <input
                    type="text"
                    value={comment}
                    onChange={(e) => setComment(e.target.value)}
                    placeholder="Add a triage note or rotation confirmation…"
                    className="h-9 flex-1 rounded-xl border border-[#deddd9] px-3 text-xs outline-none focus:border-[#6150ce]"
                  />
                  <button
                    type="submit"
                    className="h-9 rounded-xl bg-[#6150ce] px-4 text-xs font-bold text-white hover:bg-[#5745c3]"
                  >
                    Post
                  </button>
                </form>
              )}
            </div>
          </div>

          <div className="space-y-4">
            <div className="rounded-2xl border border-[#e8e7e3] bg-white p-6 shadow-[0_7px_28px_rgba(33,34,40,.035)]">
              <h2 className="text-[15px] font-bold text-[#25262d]">
                Triage controls
              </h2>

              {can('triage') ? (
                <form onSubmit={handleSaveTriage} className="mt-4 space-y-4">
                  <div>
                    <label
                      htmlFor="triage-status"
                      className="block text-xs font-semibold text-[#484950]"
                    >
                      Status
                    </label>
                    <select
                      id="triage-status"
                      value={status}
                      onChange={(e) => setStatus(e.target.value as FindingStatus)}
                      className="mt-1.5 h-10 w-full rounded-xl border border-[#deddd9] bg-white px-3 text-xs font-semibold text-[#27282f] outline-none focus:border-[#6150ce]"
                    >
                      <option value="open">open</option>
                      <option value="in_progress">in_progress</option>
                      <option value="resolved">resolved</option>
                      <option value="false_positive">false_positive</option>
                      <option value="ignored">ignored</option>
                    </select>
                  </div>

                  <div>
                    <label
                      htmlFor="triage-reason"
                      className="block text-xs font-semibold text-[#484950]"
                    >
                      Status reason{' '}
                      {(status === 'false_positive' || status === 'ignored') && (
                        <span className="text-[#bc4e49]">(required)</span>
                      )}
                    </label>
                    <textarea
                      id="triage-reason"
                      rows={3}
                      value={statusReason}
                      onChange={(e) => setStatusReason(e.target.value)}
                      placeholder="Explain why this finding is suppressed or resolved…"
                      className="mt-1.5 w-full rounded-xl border border-[#deddd9] p-3 text-xs outline-none focus:border-[#6150ce]"
                    />
                  </div>

                  <div>
                    <label
                      htmlFor="triage-assignee"
                      className="block text-xs font-semibold text-[#484950]"
                    >
                      Assignee
                    </label>
                    <select
                      id="triage-assignee"
                      value={assignedTo}
                      onChange={(e) => setAssignedTo(e.target.value)}
                      className="mt-1.5 h-10 w-full rounded-xl border border-[#deddd9] bg-white px-3 text-xs text-[#27282f] outline-none focus:border-[#6150ce]"
                    >
                      <option value="">Unassigned</option>
                      {members.map((m) => (
                        <option key={m.user_id} value={m.user_id}>
                          {m.full_name} ({m.role})
                        </option>
                      ))}
                    </select>
                  </div>

                  {error && (
                    <div
                      role="alert"
                      className="rounded-xl border border-[#f2c9c7] bg-[#fbe9e8] px-3 py-2 text-xs font-medium text-[#bc4e49]"
                    >
                      {error}
                    </div>
                  )}

                  <button
                    type="submit"
                    disabled={saving}
                    className="flex h-10 w-full items-center justify-center gap-2 rounded-xl bg-[#6150ce] text-xs font-bold text-white shadow-[0_6px_16px_rgba(97,80,206,.25)] hover:bg-[#5745c3] disabled:opacity-60"
                  >
                    <Icon name="check" size={14} />
                    {saving ? 'Saving…' : 'Update finding'}
                  </button>
                </form>
              ) : (
                <p className="mt-3 rounded-xl bg-[#fafaf8] p-3 text-xs text-[#86878d]">
                  Read-only access (`viewer`). Contact a project member or admin to update triage status.
                </p>
              )}
            </div>
          </div>
        </div>
      )}
    </AppShell>
  );
}
