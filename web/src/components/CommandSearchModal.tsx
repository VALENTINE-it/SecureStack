import { useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { api } from '../api/client';
import type { Finding, Project, Scan } from '../types/api';
import { Icon } from './Icons';
import { SeverityBadge } from './SeverityBadge';

export function CommandSearchModal({
  open,
  orgId,
  onClose,
}: {
  open: boolean;
  orgId: string;
  onClose: () => void;
}) {
  const navigate = useNavigate();
  const [query, setQuery] = useState('');
  const [projects, setProjects] = useState<Project[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);

  useEffect(() => {
    if (!open || !orgId) return;
    setQuery('');
    Promise.all([
      api.listProjects(orgId),
      api.listFindings(orgId),
      api.listScans(orgId),
    ])
      .then(([p, f, s]) => {
        setProjects(p.data);
        setFindings(f.data);
        setScans(s.data);
      })
      .catch(() => {});
  }, [open, orgId]);

  const results = useMemo(() => {
    const q = query.trim().toLowerCase();
    const matchedProjects = projects
      .filter((p) => !q || p.name.toLowerCase().includes(q) || p.slug.includes(q))
      .slice(0, 4);
    const matchedFindings = findings
      .filter(
        (f) =>
          !q ||
          f.title.toLowerCase().includes(q) ||
          f.file_path.toLowerCase().includes(q) ||
          f.rule_id.toLowerCase().includes(q),
      )
      .slice(0, 5);
    const matchedScans = scans
      .filter(
        (s) =>
          !q ||
          (s.project_name ?? '').toLowerCase().includes(q) ||
          s.status.includes(q),
      )
      .slice(0, 3);
    return { matchedProjects, matchedFindings, matchedScans };
  }, [query, projects, findings, scans]);

  if (!open) return null;

  const go = (path: string) => {
    navigate(path);
    onClose();
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-[#10121a]/45 px-4 pt-20"
      onClick={onClose}
    >
      <div
        className="w-full max-w-xl overflow-hidden rounded-2xl border border-[#e8e7e3] bg-white shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-3 border-b border-[#eeedea] px-4 py-3">
          <Icon name="search" size={17} className="text-[#86878d]" />
          <input
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to findings, projects, rule IDs, or scans…"
            className="w-full bg-transparent text-sm text-[#25262d] outline-none placeholder:text-[#9a9ba1]"
          />
          <button
            type="button"
            onClick={onClose}
            className="rounded border border-[#e2e1de] px-1.5 py-0.5 font-mono text-[10px] text-[#86878d]"
          >
            ESC
          </button>
        </div>

        <div className="max-h-[420px] overflow-y-auto p-3">
          {results.matchedFindings.length > 0 && (
            <div className="mb-3">
              <p className="px-2 pb-1 text-[10px] font-bold uppercase tracking-wider text-[#9a9ba1]">
                Findings
              </p>
              {results.matchedFindings.map((f) => (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => go(`/orgs/${orgId}/findings/${f.id}`)}
                  className="flex w-full items-center justify-between rounded-xl px-3 py-2 text-left hover:bg-[#fafaf8]"
                >
                  <div className="min-w-0 pr-3">
                    <p className="truncate text-xs font-bold text-[#2c2d35]">
                      {f.title}
                    </p>
                    <p className="truncate font-mono text-[11px] text-[#86878d]">
                      {f.file_path} · {f.rule_id}
                    </p>
                  </div>
                  <SeverityBadge severity={f.severity} />
                </button>
              ))}
            </div>
          )}

          {results.matchedProjects.length > 0 && (
            <div className="mb-3">
              <p className="px-2 pb-1 text-[10px] font-bold uppercase tracking-wider text-[#9a9ba1]">
                Projects
              </p>
              {results.matchedProjects.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => go(`/orgs/${orgId}/projects/${p.id}`)}
                  className="flex w-full items-center justify-between rounded-xl px-3 py-2 text-left hover:bg-[#fafaf8]"
                >
                  <div className="flex items-center gap-2.5">
                    <Icon name="code" size={14} className="text-[#6553d9]" />
                    <span className="text-xs font-bold text-[#2c2d35]">
                      {p.name}
                    </span>
                  </div>
                  <span className="font-mono text-[11px] text-[#86878d]">
                    {p.default_branch}
                  </span>
                </button>
              ))}
            </div>
          )}

          {results.matchedScans.length > 0 && (
            <div>
              <p className="px-2 pb-1 text-[10px] font-bold uppercase tracking-wider text-[#9a9ba1]">
                Scans
              </p>
              {results.matchedScans.map((s) => (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => go(`/orgs/${orgId}/scans/${s.id}`)}
                  className="flex w-full items-center justify-between rounded-xl px-3 py-2 text-left hover:bg-[#fafaf8]"
                >
                  <span className="text-xs font-semibold text-[#2c2d35]">
                    {s.project_name} ({s.trigger_type})
                  </span>
                  <span className="font-mono text-[11px] text-[#86878d]">
                    {s.status}
                  </span>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
