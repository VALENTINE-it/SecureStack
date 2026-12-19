import React, { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { api, ApiClientError } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { AppShell } from '../components/AppShell';
import { Icon } from '../components/Icons';
import { PinwheelLoader } from '../components/PinwheelLoader';
import { FindingStatusBadge, formatRelativeTime, isSafeHttpUrl, SeverityBadge, } from '../components/SeverityBadge';
export function FindingDetailPage() {
    const { orgId = '', findingId = '' } = useParams();
    const { can } = useAuth();
    const [finding, setFinding] = useState(null);
    const [events, setEvents] = useState([]);
    const [members, setMembers] = useState([]);
    const [status, setStatus] = useState('open');
    const [statusReason, setStatusReason] = useState('');
    const [assignedTo, setAssignedTo] = useState('');
    const [comment, setComment] = useState('');
    const [error, setError] = useState(null);
    const [saving, setSaving] = useState(false);
    const load = useCallback(async () => {
        if (!orgId || !findingId)
            return;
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
        load().catch(() => { });
    }, [load]);
    const handleSaveTriage = async (e) => {
        e.preventDefault();
        setError(null);
        if ((status === 'false_positive' || status === 'ignored') &&
            !statusReason.trim()) {
            setError('status_reason is required when marking a finding as false_positive or ignored.');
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
        }
        catch (err) {
            setError(err instanceof ApiClientError ? err.message : 'Failed to save triage.');
        }
        finally {
            setSaving(false);
        }
    };
    const handleAddComment = async (e) => {
        e.preventDefault();
        if (!comment.trim())
            return;
        await api.addFindingComment(orgId, findingId, comment);
        setComment('');
        const eRes = await api.listFindingEvents(orgId, findingId);
        setEvents(eRes.data);
    };
    const isSecret = finding?.finding_type === 'secret';
    const isDep = finding?.finding_type === 'dependency';
    const isDast = finding?.finding_type === 'dast';
    const secretMeta = isSecret ? finding.metadata : null;
    const depMeta = isDep ? finding.metadata : null;
    const dastMeta = isDast ? finding.metadata : null;
    return (<AppShell breadcrumb="Finding detail">
      <div className="mb-5">
        <Link to={`/orgs/${orgId}/findings`} className="inline-flex items-center gap-1.5 text-sm font-bold text-[#276143] hover:underline">
          ← Back to findings
        </Link>
      </div>

      {!finding ? (<div className="flex items-center justify-center rounded-2xl border border-[#dfe6e1] bg-white p-10">
          <PinwheelLoader label="Loading finding…"/>
        </div>) : (<div className="grid gap-5 lg:grid-cols-[1.45fr_.85fr]">
          <div className="space-y-4">
            <div className="rounded-2xl border border-[#dfe6e1] bg-white p-6">
              <div className="flex flex-wrap items-center gap-2.5">
                <SeverityBadge severity={finding.severity}/>
                <FindingStatusBadge status={finding.status}/>
                <span className="rounded-md bg-[#eef4ef] px-2 py-0.5 font-mono text-xs font-semibold text-[#245c43]">
                  {finding.rule_id}
                </span>
              </div>

              <h1 className="mt-3 text-2xl font-extrabold tracking-tight text-[#172d25]">
                {finding.title}
              </h1>
              <p className="mt-2 text-sm leading-relaxed text-[#50665d]">
                {finding.description}
              </p>

              <div className="mt-5 rounded-xl border border-[#e1e9e3] bg-[#f3f6f3] p-4">
                <p className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#50665d]">
                  Location
                </p>
                <p className="mt-1 font-mono text-xs font-semibold text-[#172d25]">
                  {finding.file_path}
                  {finding.line_start ? `:${finding.line_start}` : ''}
                  {finding.line_end && finding.line_end !== finding.line_start
                ? `-${finding.line_end}`
                : ''}
                </p>

                {secretMeta && (<div className="mt-4 space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#50665d]">
                        Redacted snippet (zero-prefix)
                      </span>
                      <span className="rounded-full bg-[#e1f3df] px-2.5 py-0.5 font-mono text-xs font-bold text-[#275630]">
                        {secretMeta.redacted_preview}
                      </span>
                    </div>
                    <pre className="overflow-x-auto rounded-xl bg-[#142a23] p-3.5 font-mono text-xs text-[#e6f0ea]">
                      {secretMeta.redacted_snippet}
                    </pre>
                  </div>)}

                {depMeta && (<dl className="mt-4 grid grid-cols-2 gap-3 text-xs sm:grid-cols-3">
                    <div>
                      <dt className="text-[#50665d]">Ecosystem</dt>
                      <dd className="mt-0.5 font-mono font-bold text-[#172d25]">
                        {depMeta.ecosystem}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-[#50665d]">Package</dt>
                      <dd className="mt-0.5 font-mono font-bold text-[#172d25]">
                        {depMeta.package_name}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-[#50665d]">Installed</dt>
                      <dd className="mt-0.5 font-mono font-bold text-[#9b342e]">
                        {depMeta.installed_version}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-[#50665d]">Fixed versions</dt>
                      <dd className="mt-0.5 font-mono font-bold text-[#275630]">
                        {(depMeta.fixed_versions ?? []).length > 0
                    ? depMeta.fixed_versions.join(', ')
                    : 'None published'}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-[#50665d]">CVSS score</dt>
                      <dd className="mt-0.5 font-mono font-bold text-[#172d25]">
                        {depMeta.cvss_score ?? 'N/A'}
                      </dd>
                    </div>
                    {isSafeHttpUrl(depMeta.advisory_url) && (<div>
                        <dt className="text-[#50665d]">Reference</dt>
                        <dd className="mt-0.5">
                          <a href={depMeta.advisory_url} target="_blank" rel="noopener noreferrer" className="font-bold text-[#276143] hover:underline">
                            OSV Advisory ↗
                          </a>
                        </dd>
                      </div>)}
                  </dl>)}

                {dastMeta && (<div className="mt-4 space-y-3 text-xs">
                    <dl className="grid grid-cols-2 gap-3 sm:grid-cols-3">
                      <div>
                        <dt className="text-[#50665d]">CWE</dt>
                        <dd className="mt-0.5 font-mono font-bold text-[#172d25]">
                          {dastMeta.cwe_id ?? 'N/A'}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-[#50665d]">OWASP</dt>
                        <dd className="mt-0.5 font-mono font-bold text-[#172d25]">
                          {dastMeta.owasp ?? 'N/A'}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-[#50665d]">Confidence</dt>
                        <dd className="mt-0.5 font-mono font-bold text-[#172d25]">
                          {dastMeta.confidence ?? 'medium'}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-[#50665d]">Classification</dt>
                        <dd className="mt-0.5 font-mono font-bold text-[#172d25]">
                          {dastMeta.classification ?? 'potential'}
                        </dd>
                      </div>
                      <div className="sm:col-span-2">
                        <dt className="text-[#50665d]">Evidence source</dt>
                        <dd className="mt-0.5 font-mono font-bold text-[#275630]">
                          {dastMeta.evidence_source ?? 'live_authorized_passive'}
                        </dd>
                      </div>
                    </dl>
                    {dastMeta.evidence && (<div>
                        <p className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#50665d]">
                          Observed evidence
                        </p>
                        <pre className="mt-1 overflow-x-auto rounded-xl bg-[#142a23] p-3 font-mono text-xs text-[#e6f0ea]">
                          {dastMeta.evidence}
                        </pre>
                      </div>)}
                    {dastMeta.remediation && (<div className="rounded-xl border border-[#d6e7db] bg-[#eef6f0] p-3">
                        <p className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#245c43]">
                          Remediation
                        </p>
                        <p className="mt-1 text-xs leading-relaxed text-[#172d25]">
                          {dastMeta.remediation}
                        </p>
                      </div>)}
                  </div>)}
              </div>
            </div>

            <div className="rounded-2xl border border-[#dfe6e1] bg-white p-6">
              <h2 className="text-lg font-extrabold tracking-tight text-[#172d25]">
                Audit trail & comments
              </h2>
              <div className="mt-4 space-y-3">
                {events.map((evt) => (<div key={evt.id} className="rounded-xl border border-[#e1e9e3] bg-[#f3f6f3] px-4 py-3 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-bold text-[#172d25]">
                        {evt.actor_name ?? 'System Worker'} ·{' '}
                        <span className="font-mono text-[#276143]">
                          {evt.event_type}
                        </span>
                      </span>
                      <span className="text-[#50665d]">
                        {formatRelativeTime(evt.created_at)}
                      </span>
                    </div>
                    {typeof evt.payload.comment === 'string' && (<p className="mt-1.5 text-sm text-[#395349]">
                        {evt.payload.comment}
                      </p>)}
                    {typeof evt.payload.to_status === 'string' && (<p className="mt-1 text-[#50665d]">
                        Transitioned to{' '}
                        <span className="font-mono font-bold text-[#172d25]">
                          {evt.payload.to_status}
                        </span>
                        {typeof evt.payload.reason === 'string' &&
                        evt.payload.reason &&
                        ` — "${evt.payload.reason}"`}
                      </p>)}
                  </div>))}
              </div>

              {can('comment') && (<form onSubmit={handleAddComment} className="mt-4 flex gap-2">
                  <input type="text" value={comment} onChange={(e) => setComment(e.target.value)} placeholder="Add a triage note or rotation confirmation…" className="min-h-11 flex-1 rounded-lg border border-[#d9e0dc] bg-white px-3 text-sm text-[#172d25] outline-none focus:border-[#47845f]"/>
                  <button type="submit" className="min-h-11 rounded-lg bg-[#bcef78] px-4 text-sm font-extrabold text-[#142b22] transition hover:bg-[#d0fa9d]">
                    Post
                  </button>
                </form>)}
            </div>
          </div>

          <div className="space-y-4">
            <div className="rounded-2xl border border-[#dfe6e1] bg-white p-6">
              <h2 className="text-lg font-extrabold tracking-tight text-[#172d25]">
                Triage controls
              </h2>

              {can('triage') ? (<form onSubmit={handleSaveTriage} className="mt-4 space-y-4">
                  <div>
                    <label htmlFor="triage-status" className="block text-sm font-bold text-[#172d25]">
                      Status
                    </label>
                    <select id="triage-status" value={status} onChange={(e) => setStatus(e.target.value)} className="mt-1.5 min-h-11 w-full rounded-lg border border-[#d9e0dc] bg-white px-3 text-sm font-semibold text-[#263b34] outline-none focus:border-[#47845f]">
                      <option value="open">open</option>
                      <option value="in_progress">in_progress</option>
                      <option value="resolved">resolved</option>
                      <option value="false_positive">false_positive</option>
                      <option value="ignored">ignored</option>
                    </select>
                  </div>

                  <div>
                    <label htmlFor="triage-reason" className="block text-sm font-bold text-[#172d25]">
                      Status reason{' '}
                      {(status === 'false_positive' || status === 'ignored') && (<span className="text-[#9b342e]">(required)</span>)}
                    </label>
                    <textarea id="triage-reason" rows={3} value={statusReason} onChange={(e) => setStatusReason(e.target.value)} placeholder="Explain why this finding is suppressed or resolved…" className="mt-1.5 w-full rounded-lg border border-[#d9e0dc] bg-white p-3 text-sm text-[#172d25] outline-none focus:border-[#47845f]"/>
                  </div>

                  <div>
                    <label htmlFor="triage-assignee" className="block text-sm font-bold text-[#172d25]">
                      Assignee
                    </label>
                    <select id="triage-assignee" value={assignedTo} onChange={(e) => setAssignedTo(e.target.value)} className="mt-1.5 min-h-11 w-full rounded-lg border border-[#d9e0dc] bg-white px-3 text-sm font-semibold text-[#263b34] outline-none focus:border-[#47845f]">
                      <option value="">Unassigned</option>
                      {members.map((m) => (<option key={m.user_id} value={m.user_id}>
                          {m.full_name} ({m.role})
                        </option>))}
                    </select>
                  </div>

                  {error && (<div role="alert" className="rounded-xl border border-[#f2c9c7] bg-[#fbe9e8] px-3 py-2 text-xs font-semibold text-[#9b342e]">
                      {error}
                    </div>)}

                  <button type="submit" disabled={saving} className="flex min-h-11 w-full items-center justify-center gap-2 rounded-lg bg-[#bcef78] text-sm font-extrabold text-[#142b22] transition hover:bg-[#d0fa9d] disabled:opacity-60">
                    <Icon name="check" size={15}/>
                    {saving ? 'Saving…' : 'Update finding'}
                  </button>
                </form>) : (<p className="mt-3 rounded-xl border border-[#e1e9e3] bg-[#f3f6f3] p-3 text-sm text-[#50665d]">
                  Read-only access (`viewer`). Contact a project member or admin to update triage status.
                </p>)}
            </div>
          </div>
        </div>)}
    </AppShell>);
}
