import { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { api, ApiClientError } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { AppShell } from '../components/AppShell';
import { Icon } from '../components/Icons';
import { PinwheelLoader } from '../components/PinwheelLoader';
import { FindingStatusBadge, formatRelativeTime, ScanStatusBadge, SeverityBadge, } from '../components/SeverityBadge';
import { StartScanModal } from '../components/StartScanModal';

const TARGET_STATUS_STYLE = {
    verified: 'bg-[#e1f3df] text-[#275630]',
    pending: 'bg-[#fdf6e7] text-[#7a5411]',
    expired: 'bg-[#fbe9e8] text-[#9b342e]',
};

const CATALOG_STATUS_LABEL = {
    implemented_dast_passive: 'DAST Passive',
    implemented_sca: 'SCA Active',
    implemented_secrets: 'Secrets Active',
    planned_phase2_sast: 'Phase 2 SAST',
    defensive_posture_check: 'Posture Check',
};

export function ProjectDetailPage() {
    const { orgId = '', projectId = '' } = useParams();
    const { can } = useAuth();
    const navigate = useNavigate();
    const [project, setProject] = useState(null);
    const [scans, setScans] = useState([]);
    const [findings, setFindings] = useState([]);
    const [targets, setTargets] = useState([]);
    const [scanOpen, setScanOpen] = useState(false);

    // DAST target form state
    const [newOrigin, setNewOrigin] = useState('');
    const [newMethod, setNewMethod] = useState('dns_txt');
    const [targetError, setTargetError] = useState(null);
    const [targetBusyId, setTargetBusyId] = useState(null);

    // 60-class defensive vulnerability catalog state
    const [catalogOpen, setCatalogOpen] = useState(false);
    const [catalogItems, setCatalogItems] = useState([]);

    const load = useCallback(async () => {
        if (!orgId || !projectId)
            return;
        const [p, sRes, fRes] = await Promise.all([
            api.getProject(orgId, projectId),
            api.listScans(orgId, { projectId }),
            api.listFindings(orgId, { projectId }),
        ]);
        setProject(p);
        setScans(sRes.data);
        setFindings(fRes.data);
        if (p.source_type === 'website') {
            const tRes = await api.listDASTTargets(orgId, projectId);
            setTargets(tRes.data ?? []);
        }
        else {
            setTargets([]);
        }
    }, [orgId, projectId]);

    useEffect(() => {
        load().catch(() => { });
    }, [load]);

    useEffect(() => {
        const hasActive = scans.some((s) => s.status === 'queued' || s.status === 'running');
        if (!hasActive)
            return;
        const timer = window.setInterval(() => {
            load().catch(() => { });
        }, 2000);
        return () => window.clearInterval(timer);
    }, [scans, load]);

    useEffect(() => {
        if (!catalogOpen || catalogItems.length > 0)
            return;
        api.getVulnerabilityCatalog()
            .then((res) => setCatalogItems(res.data ?? []))
            .catch(() => setCatalogItems([]));
    }, [catalogOpen, catalogItems.length]);

    const handleSoftDelete = async () => {
        await api.deleteProject(orgId, projectId);
        navigate(`/orgs/${orgId}/projects`);
    };

    const handleAddTarget = async (e) => {
        e.preventDefault();
        setTargetError(null);
        if (!newOrigin.trim()) {
            setTargetError('Enter a public HTTPS origin (e.g. https://example.com).');
            return;
        }
        try {
            await api.createDASTTarget(orgId, projectId, {
                origin: newOrigin.trim(),
                verification_method: newMethod,
            });
            setNewOrigin('');
            await load();
        }
        catch (err) {
            setTargetError(err instanceof ApiClientError ? err.message : 'Unable to register target.');
        }
    };

    const handleVerifyTarget = async (targetId) => {
        setTargetError(null);
        setTargetBusyId(targetId);
        try {
            await api.verifyDASTTarget(orgId, projectId, targetId);
            await load();
        }
        catch (err) {
            setTargetError(err instanceof ApiClientError ? err.message : 'Verification failed.');
        }
        finally {
            setTargetBusyId(null);
        }
    };

    const handleScanTarget = async (targetId) => {
        setTargetError(null);
        setTargetBusyId(targetId);
        try {
            const sc = await api.triggerDASTScan(orgId, projectId, targetId);
            await load();
            if (sc?.id) {
                navigate(`/orgs/${orgId}/scans/${sc.id}`);
            }
        }
        catch (err) {
            setTargetError(err instanceof ApiClientError ? err.message : 'Unable to trigger website scan.');
        }
        finally {
            setTargetBusyId(null);
        }
    };

    const handleDeleteTarget = async (targetId) => {
        setTargetError(null);
        setTargetBusyId(targetId);
        try {
            await api.deleteDASTTarget(orgId, projectId, targetId);
            await load();
        }
        catch (err) {
            setTargetError(err instanceof ApiClientError ? err.message : 'Unable to delete target.');
        }
        finally {
            setTargetBusyId(null);
        }
    };

    return (<AppShell breadcrumb={project?.name ?? 'Project'}>
      <div className="mb-5">
        <Link to={`/orgs/${orgId}/projects`} className="text-sm font-bold text-[#276143] hover:underline">
          ← Back to projects
        </Link>
      </div>

      {!project ? (<div className="flex items-center justify-center rounded-2xl border border-[#dfe6e1] bg-white p-10">
          <PinwheelLoader label="Loading project…"/>
        </div>) : (<div className="space-y-4">
          <div className="flex flex-col justify-between gap-4 rounded-2xl border border-[#dfe6e1] bg-white p-6 sm:flex-row sm:items-center">
            <div>
              <div className="flex flex-wrap items-center gap-2.5">
                <h1 className="text-2xl font-extrabold tracking-tight text-[#172d25]">
                  {project.name}
                </h1>
                <span className="rounded-md bg-[#eef4ef] px-2 py-0.5 font-mono text-xs font-semibold text-[#245c43]">
                  {project.source_type}
                </span>
                {project.has_repository_token && (<span className="rounded-full bg-[#e1f3df] px-2.5 py-0.5 text-xs font-bold text-[#275630]">
                    Encrypted PAT
                  </span>)}
              </div>
              <p className="mt-1 font-mono text-xs text-[#50665d]">
                {project.source_type === 'website'
                ? 'Authorized passive HTTPS website scanner (domain verification required)'
                : `${project.repository_url ?? 'Uploaded archive project'} · Branch: ${project.default_branch}`}
              </p>
            </div>

            <div className="flex items-center gap-2">
              {can('scan:trigger') && (<button type="button" onClick={() => setScanOpen(true)} className="inline-flex min-h-11 items-center gap-2 rounded-lg bg-[#bcef78] px-4 text-sm font-extrabold text-[#142b22] transition hover:bg-[#d0fa9d]">
                  <Icon name="plus" size={16}/> Run scan
                </button>)}
              {can('project:manage') && (<button type="button" onClick={handleSoftDelete} className="inline-flex min-h-11 items-center gap-1.5 rounded-lg border border-[#e8c6c4] bg-[#fbe9e8] px-3.5 text-sm font-bold text-[#9b342e] hover:bg-[#f7d8d6]" title="Soft-deletes project, purges encrypted PAT immediately, retained 30 days">
                  <Icon name="trash" size={15}/> Delete
                </button>)}
            </div>
          </div>

          {project.source_type === 'website' && (<div className="rounded-2xl border border-[#dfe6e1] bg-white p-6">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-lg font-extrabold tracking-tight text-[#172d25]">
                    Authorized Website Targets (DAST)
                  </h2>
                  <p className="mt-0.5 text-xs text-[#50665d]">
                    Passive read-only posture checks (GET/HEAD/OPTIONS only). Public HTTPS origins require verified domain ownership.
                  </p>
                </div>
                <button type="button" onClick={() => setCatalogOpen((v) => !v)} className="min-h-10 rounded-lg border border-[#d9e0dc] bg-white px-3 text-xs font-bold text-[#245c43] hover:bg-[#f0f5f2]">
                  {catalogOpen ? 'Hide 60-class matrix' : 'View 60-class coverage matrix'}
                </button>
              </div>

              {can('project:manage') && (<form onSubmit={handleAddTarget} className="mt-4 grid gap-2.5 sm:grid-cols-[1fr_180px_auto]">
                  <input type="url" value={newOrigin} onChange={(e) => setNewOrigin(e.target.value)} placeholder="https://example.com" className="min-h-11 rounded-lg border border-[#d9e0dc] px-3 font-mono text-sm outline-none focus:border-[#47845f]"/>
                  <select aria-label="Verification method" value={newMethod} onChange={(e) => setNewMethod(e.target.value)} className="min-h-11 rounded-lg border border-[#d9e0dc] bg-white px-3 text-sm font-semibold text-[#263b34] outline-none focus:border-[#47845f]">
                    <option value="dns_txt">DNS TXT record</option>
                    <option value="well_known">.well-known file</option>
                  </select>
                  <button type="submit" className="inline-flex min-h-11 items-center justify-center gap-1.5 rounded-lg bg-[#19372c] px-4 text-sm font-bold text-white hover:bg-[#244e3f]">
                    <Icon name="plus" size={15}/> Add target
                  </button>
                </form>)}

              {targetError && (<div className="mt-3 rounded-xl border border-[#f2c9c7] bg-[#fbe9e8] px-3 py-2 text-xs font-semibold text-[#9b342e]">
                  {targetError}
                </div>)}

              <div className="mt-4 divide-y divide-[#e1e9e3] rounded-xl border border-[#e1e9e3]">
                {targets.length === 0 ? (<p className="p-4 text-sm text-[#50665d]">
                    No website targets registered yet.
                  </p>) : (targets.map((t) => (<div key={t.id} className="flex flex-col gap-3 p-4 lg:flex-row lg:items-center lg:justify-between">
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-sm font-bold text-[#172d25]">
                            {t.origin}
                          </span>
                          <span className={`rounded-full px-2.5 py-0.5 text-xs font-bold ${TARGET_STATUS_STYLE[t.status] ?? 'bg-[#eef4ef] text-[#245c43]'}`}>
                            {t.status}
                          </span>
                          <span className="rounded-md bg-[#eef4ef] px-2 py-0.5 font-mono text-[11px] font-semibold text-[#245c43]">
                            {t.verification_method}
                          </span>
                        </div>
                        <p className="break-all font-mono text-[11px] text-[#50665d]">
                          Publish <strong className="text-[#172d25]">{t.verification_record}</strong> ={' '}
                          <code className="rounded bg-[#f3f6f3] px-1 py-0.5 text-[#245c43]">
                            {t.expected_value}
                          </code>
                        </p>
                        {t.expires_at && (<p className="text-[11px] text-[#50665d]">
                            Expires: {new Date(t.expires_at).toLocaleDateString()}
                          </p>)}
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        {can('project:manage') && (<button type="button" disabled={targetBusyId === t.id} onClick={() => handleVerifyTarget(t.id)} className="min-h-10 rounded-lg border border-[#d9e0dc] bg-white px-3 text-xs font-bold text-[#172d25] hover:bg-[#f0f5f2] disabled:opacity-60">
                            Verify ownership
                          </button>)}
                        {can('scan:trigger') && (<button type="button" disabled={t.status !== 'verified' || targetBusyId === t.id} onClick={() => handleScanTarget(t.id)} className="min-h-10 rounded-lg bg-[#bcef78] px-3 text-xs font-extrabold text-[#142b22] hover:bg-[#d0fa9d] disabled:opacity-50">
                            Run website scan
                          </button>)}
                        {can('project:manage') && (<button type="button" disabled={targetBusyId === t.id} onClick={() => handleDeleteTarget(t.id)} className="min-h-10 rounded-lg border border-[#e8c6c4] bg-[#fbe9e8] px-3 text-xs font-bold text-[#9b342e] hover:bg-[#f7d8d6] disabled:opacity-60">
                            Remove
                          </button>)}
                      </div>
                    </div>)))}
              </div>

              {catalogOpen && (<div className="mt-4 overflow-hidden rounded-xl border border-[#dfe6e1]">
                  <div className="border-b border-[#e1e9e3] bg-[#f3f6f3] px-4 py-2.5 text-xs font-extrabold text-[#172d25]">
                    60-Class Defensive Vulnerability Coverage Matrix ({catalogItems.length} classes)
                  </div>
                  <div className="max-h-96 overflow-y-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="sticky top-0 border-b border-[#e1e9e3] bg-white font-bold text-[#395349]">
                        <tr>
                          <th className="px-3 py-2">#</th>
                          <th className="px-3 py-2">Vulnerability Class</th>
                          <th className="px-3 py-2">CWE</th>
                          <th className="px-3 py-2">Status</th>
                          <th className="px-3 py-2">Defensive Strategy</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#e1e9e3]">
                        {catalogItems.map((item) => (<tr key={item.id} className="hover:bg-[#f7faf7]">
                            <td className="px-3 py-2 font-mono text-[#50665d]">{item.id}</td>
                            <td className="px-3 py-2 font-bold text-[#172d25]">{item.name}</td>
                            <td className="px-3 py-2 font-mono text-[#245c43]">{item.cwe}</td>
                            <td className="px-3 py-2">
                              <span className="rounded-md bg-[#eef4ef] px-1.5 py-0.5 font-mono text-[10px] font-bold text-[#245c43]">
                                {CATALOG_STATUS_LABEL[item.phase1_status] ?? item.phase1_status}
                              </span>
                            </td>
                            <td className="px-3 py-2 text-[#50665d]">{item.defensive_guidance}</td>
                          </tr>))}
                      </tbody>
                    </table>
                  </div>
                </div>)}
            </div>)}

          <div className="grid gap-4 lg:grid-cols-2">
            <div className="overflow-hidden rounded-2xl border border-[#dfe6e1] bg-white">
              <div className="border-b border-[#e1e9e3] px-5 py-4">
                <h2 className="text-lg font-extrabold tracking-tight text-[#172d25]">
                  Recent scans ({scans.length})
                </h2>
              </div>
              <div className="divide-y divide-[#e1e9e3]">
                {scans.map((s) => (<Link key={s.id} to={`/orgs/${orgId}/scans/${s.id}`} className="flex items-center justify-between px-5 py-3.5 hover:bg-[#f7faf7]">
                    <div>
                      <ScanStatusBadge status={s.status}/>
                      <p className="mt-1 font-mono text-xs text-[#50665d]">
                        {s.scan_mode === 'dast' ? 'website (passive DAST)' : (s.branch ?? 'archive')}
                        {s.commit_sha ? ` @ ${s.commit_sha.slice(0, 7)}` : ''} ·{' '}
                        {formatRelativeTime(s.created_at)}
                      </p>
                      {s.status === 'failed' && s.error_message && (<p className="mt-1 text-xs font-semibold text-[#9b342e]">
                          {s.error_message}
                        </p>)}
                    </div>
                    <span className="text-sm font-bold text-[#172d25]">
                      {s.findings_total_count} findings
                    </span>
                  </Link>))}
              </div>
            </div>

            <div className="overflow-hidden rounded-2xl border border-[#dfe6e1] bg-white">
              <div className="border-b border-[#e1e9e3] px-5 py-4">
                <h2 className="text-lg font-extrabold tracking-tight text-[#172d25]">
                  Findings ({findings.length})
                </h2>
              </div>
              <div className="divide-y divide-[#e1e9e3]">
                {findings.map((f) => (<Link key={f.id} to={`/orgs/${orgId}/findings/${f.id}`} className="flex items-center justify-between px-5 py-3.5 hover:bg-[#f7faf7]">
                    <div className="min-w-0 pr-3">
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={f.severity}/>
                        <span className="truncate text-sm font-extrabold text-[#172d25]">
                          {f.title}
                        </span>
                      </div>
                      <p className="mt-1 truncate font-mono text-xs text-[#50665d]">
                        {f.file_path} · {f.rule_id}
                      </p>
                    </div>
                    <FindingStatusBadge status={f.status}/>
                  </Link>))}
              </div>
            </div>
          </div>
        </div>)}

      <StartScanModal open={scanOpen} orgId={orgId} initialProjectId={projectId} onClose={() => setScanOpen(false)} onStarted={() => load()}/>
    </AppShell>);
}
