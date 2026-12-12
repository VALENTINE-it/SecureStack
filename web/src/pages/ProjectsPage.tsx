import React, { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { api, ApiClientError } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { AppShell } from '../components/AppShell';
import { Icon } from '../components/Icons';
import { formatRelativeTime } from '../components/SeverityBadge';
import { isValidBranchRef } from '../components/StartScanModal';
import type { Project, SourceType } from '../types/api';

function isValidHttpsRepoUrl(raw: string): boolean {
  try {
    const u = new URL(raw);
    if (u.protocol !== 'https:') return false;
    if (u.port && u.port !== '443') return false;
    if (u.username || u.password) return false;
    // Reject bare IPv4/IPv6/decimal literals
    if (/^\d+$/.test(u.hostname) || /^\d+\.\d+\.\d+\.\d+$/.test(u.hostname) || u.hostname.startsWith('[')) {
      return false;
    }
    return u.hostname.includes('.');
  } catch {
    return false;
  }
}

export function ProjectsPage() {
  const { orgId = '' } = useParams<{ orgId: string }>();
  const { can } = useAuth();
  const navigate = useNavigate();

  const [projects, setProjects] = useState<Project[]>([]);
  const [search, setSearch] = useState('');
  const [createOpen, setCreateOpen] = useState(false);

  const [name, setName] = useState('');
  const [slug, setSlug] = useState('');
  const [sourceType, setSourceType] = useState<SourceType>('git_url');
  const [repoUrl, setRepoUrl] = useState('');
  const [branch, setBranch] = useState('main');
  const [pat, setPat] = useState('');
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!orgId) return;
    const res = await api.listProjects(orgId, search);
    setProjects(res.data);
  }, [orgId, search]);

  useEffect(() => {
    load().catch(() => {});
  }, [load]);

  const handleNameChange = (val: string) => {
    setName(val);
    setSlug(
      val
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-|-$/g, '')
        .slice(0, 63),
    );
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!name.trim() || !slug.trim()) {
      setError('Name and slug are required.');
      return;
    }
    if (sourceType === 'git_url') {
      if (!isValidHttpsRepoUrl(repoUrl.trim())) {
        setError(
          'Repository URL must be a valid https:// hostname (port 443, no IP literals or credentials).',
        );
        return;
      }
      if (!isValidBranchRef(branch)) {
        setError('Invalid default_branch ref.');
        return;
      }
    }

    try {
      const created = await api.createProject(orgId, {
        name: name.trim(),
        slug: slug.trim(),
        source_type: sourceType,
        repository_url: sourceType === 'git_url' ? repoUrl.trim() : undefined,
        default_branch: sourceType === 'git_url' ? branch.trim() : 'main',
        repository_token:
          sourceType === 'git_url' && pat.trim() ? pat.trim() : undefined,
      });
      setCreateOpen(false);
      setName('');
      setSlug('');
      setRepoUrl('');
      setPat('');
      navigate(`/orgs/${orgId}/projects/${created.id}`);
    } catch (err) {
      setError(
        err instanceof ApiClientError ? err.message : 'Unable to create project.',
      );
    }
  };

  return (
    <AppShell breadcrumb="Projects">
      <div className="mb-6 flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div>
          <h1 className="text-[28px] font-bold tracking-[-0.03em] text-[#202128]">
            Projects
          </h1>
          <p className="mt-1 text-[13px] text-[#82838a]">
            Connect Git repositories (write-only AES-256-GCM PATs) or upload source archives.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <div className="relative">
            <Icon
              name="search"
              size={14}
              className="pointer-events-none absolute left-3 top-3 text-[#86878d]"
            />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter projects…"
              className="h-10 rounded-xl border border-[#deddd9] bg-white pl-9 pr-3 text-xs outline-none focus:border-[#6150ce]"
            />
          </div>
          {can('project:manage') && (
            <button
              type="button"
              onClick={() => setCreateOpen(true)}
              className="flex h-10 items-center gap-2 rounded-xl bg-[#6150ce] px-4 text-xs font-bold text-white shadow-[0_6px_16px_rgba(97,80,206,.25)] hover:bg-[#5745c3]"
            >
              <Icon name="plus" size={14} /> New project
            </button>
          )}
        </div>
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        {projects.map((p) => {
          const s = p.open_findings_summary ?? {
            critical: 0,
            high: 0,
            medium: 0,
            low: 0,
            info: 0,
          };
          const openTotal = s.critical + s.high + s.medium + s.low + s.info;
          return (
            <Link
              key={p.id}
              to={`/orgs/${orgId}/projects/${p.id}`}
              className="rounded-2xl border border-[#e8e7e3] bg-white p-5 shadow-[0_7px_28px_rgba(33,34,40,.035)] transition hover:border-[#cfcceb]"
            >
              <div className="flex items-start justify-between">
                <div className="flex items-center gap-3">
                  <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-[#edeafc] text-[#5b48cb]">
                    <Icon
                      name={p.source_type === 'git_url' ? 'git' : 'upload'}
                      size={17}
                    />
                  </div>
                  <div>
                    <h2 className="text-[15px] font-bold text-[#25262d]">
                      {p.name}
                    </h2>
                    <p className="font-mono text-[11px] text-[#86878d]">
                      {p.source_type === 'git_url'
                        ? p.repository_url
                        : 'archive_upload'}
                    </p>
                  </div>
                </div>
                {p.has_repository_token && (
                  <span className="rounded-md bg-[#e9f4ef] px-2 py-0.5 text-[10px] font-bold text-[#368066]">
                    PAT encrypted
                  </span>
                )}
              </div>

              <div className="mt-5 flex items-center justify-between border-t border-[#f0efec] pt-3.5 text-xs">
                <div className="flex items-center gap-3">
                  <span className="font-bold text-[#2c2d35]">
                    {openTotal} open
                  </span>
                  {s.critical > 0 && (
                    <span className="rounded bg-[#fbe9e8] px-1.5 py-0.5 text-[10px] font-bold text-[#bc4e49]">
                      {s.critical} critical
                    </span>
                  )}
                </div>
                <span className="text-[#898a91]">
                  Last scan: {formatRelativeTime(p.last_scan_at)}
                </span>
              </div>
            </Link>
          );
        })}
      </div>

      {createOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-[#10121a]/45 p-4">
          <div className="w-full max-w-md rounded-2xl border border-[#e8e7e3] bg-white p-6 shadow-2xl">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-bold text-[#25262d]">
                Create project
              </h3>
              <button
                type="button"
                onClick={() => setCreateOpen(false)}
                className="rounded-lg p-1.5 text-[#777982] hover:bg-[#f0efec]"
              >
                <Icon name="x" size={18} />
              </button>
            </div>

            <form onSubmit={handleCreate} className="mt-4 space-y-3.5">
              <div>
                <label className="block text-xs font-semibold text-[#484950]">
                  Project name
                </label>
                <input
                  type="text"
                  value={name}
                  onChange={(e) => handleNameChange(e.target.value)}
                  placeholder="Payments API"
                  className="mt-1 h-9 w-full rounded-xl border border-[#deddd9] px-3 text-xs outline-none focus:border-[#6150ce]"
                />
              </div>

              <div>
                <label className="block text-xs font-semibold text-[#484950]">
                  Slug
                </label>
                <input
                  type="text"
                  value={slug}
                  onChange={(e) => setSlug(e.target.value)}
                  placeholder="payments-api"
                  className="mt-1 h-9 w-full rounded-xl border border-[#deddd9] px-3 font-mono text-xs outline-none focus:border-[#6150ce]"
                />
              </div>

              <div>
                <label className="block text-xs font-semibold text-[#484950]">
                  Source type
                </label>
                <select
                  value={sourceType}
                  onChange={(e) => setSourceType(e.target.value as SourceType)}
                  className="mt-1 h-9 w-full rounded-xl border border-[#deddd9] bg-white px-3 text-xs outline-none focus:border-[#6150ce]"
                >
                  <option value="git_url">git_url (HTTPS repository)</option>
                  <option value="archive_upload">
                    archive_upload (.zip / .tar.gz)
                  </option>
                </select>
              </div>

              {sourceType === 'git_url' && (
                <>
                  <div>
                    <label className="block text-xs font-semibold text-[#484950]">
                      Repository URL (HTTPS :443 only)
                    </label>
                    <input
                      type="url"
                      value={repoUrl}
                      onChange={(e) => setRepoUrl(e.target.value)}
                      placeholder="https://github.com/acme/payments-api.git"
                      className="mt-1 h-9 w-full rounded-xl border border-[#deddd9] px-3 font-mono text-xs outline-none focus:border-[#6150ce]"
                    />
                  </div>
                  <div className="grid grid-cols-2 gap-2.5">
                    <div>
                      <label className="block text-xs font-semibold text-[#484950]">
                        Default branch
                      </label>
                      <input
                        type="text"
                        value={branch}
                        onChange={(e) => setBranch(e.target.value)}
                        className="mt-1 h-9 w-full rounded-xl border border-[#deddd9] px-3 font-mono text-xs outline-none focus:border-[#6150ce]"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-semibold text-[#484950]">
                        PAT (write-only)
                      </label>
                      <input
                        type="password"
                        value={pat}
                        onChange={(e) => setPat(e.target.value)}
                        placeholder="Optional token"
                        className="mt-1 h-9 w-full rounded-xl border border-[#deddd9] px-3 font-mono text-xs outline-none focus:border-[#6150ce]"
                      />
                    </div>
                  </div>
                </>
              )}

              {error && (
                <div className="rounded-xl border border-[#f2c9c7] bg-[#fbe9e8] px-3 py-2 text-xs font-medium text-[#bc4e49]">
                  {error}
                </div>
              )}

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setCreateOpen(false)}
                  className="h-9 rounded-xl border border-[#deddd9] px-4 text-xs font-semibold text-[#5e5f66]"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="h-9 rounded-xl bg-[#6150ce] px-4 text-xs font-bold text-white hover:bg-[#5745c3]"
                >
                  Create project
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </AppShell>
  );
}
