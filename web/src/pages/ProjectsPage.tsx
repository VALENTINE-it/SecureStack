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
    if (
      /^\d+$/.test(u.hostname) ||
      /^\d+\.\d+\.\d+\.\d+$/.test(u.hostname) ||
      u.hostname.startsWith('[')
    ) {
      return false;
    }
    return u.hostname.includes('.');
  } catch {
    return false;
  }
}

export function ProjectsPage() {
  const { orgId = '' } = useParams<{ orgId: string }>();
  const { can, activeOrg } = useAuth();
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
      <section className="mb-5 flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="mb-2 font-mono text-xs font-medium uppercase tracking-[.14em] text-[#50665d]">
            {activeOrg?.name ?? 'Organization'} / Workspace
          </p>
          <h1 className="text-4xl font-extrabold tracking-[-.055em] text-[#172d25]">
            Projects
          </h1>
          <p className="mt-1 text-sm text-[#50665d]">
            Connect Git repositories (write-only AES-256-GCM PATs) or upload source archives.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Icon
              name="search"
              size={15}
              className="pointer-events-none absolute left-3 top-3.5 text-[#50665d]"
            />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter projects…"
              className="min-h-11 rounded-lg border border-[#d9e0dc] bg-white pl-9 pr-3 text-sm text-[#172d25] outline-none focus:border-[#47845f]"
            />
          </div>
          {can('project:manage') && (
            <button
              type="button"
              onClick={() => setCreateOpen(true)}
              className="inline-flex min-h-11 items-center gap-2 rounded-lg bg-[#bcef78] px-4 text-sm font-extrabold text-[#142b22] transition hover:bg-[#d0fa9d]"
            >
              <Icon name="plus" size={16} /> New project
            </button>
          )}
        </div>
      </section>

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
              className="rounded-2xl border border-[#dfe6e1] bg-white p-5 transition hover:border-[#719586]"
            >
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-center gap-3">
                  <div className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-[#e7f0e9] text-[#245c43]">
                    <Icon
                      name={p.source_type === 'git_url' ? 'git' : 'upload'}
                      size={17}
                    />
                  </div>
                  <div className="min-w-0">
                    <h2 className="text-base font-extrabold text-[#172d25]">
                      {p.name}
                    </h2>
                    <p className="truncate font-mono text-xs text-[#50665d]">
                      {p.source_type === 'git_url'
                        ? p.repository_url
                        : 'archive_upload'}
                    </p>
                  </div>
                </div>
                {p.has_repository_token && (
                  <span className="shrink-0 rounded-full bg-[#e1f3df] px-2.5 py-0.5 text-xs font-bold text-[#275630]">
                    PAT encrypted
                  </span>
                )}
              </div>

              <div className="mt-5 flex items-center justify-between border-t border-[#e1e9e3] pt-3.5 text-sm">
                <div className="flex items-center gap-3">
                  <span className="font-bold text-[#172d25]">
                    {openTotal} open
                  </span>
                  {s.critical > 0 && (
                    <span className="rounded-full bg-[#fbe9e8] px-2 py-0.5 text-xs font-bold text-[#9b342e]">
                      {s.critical} critical
                    </span>
                  )}
                </div>
                <span className="text-xs text-[#50665d]">
                  Last scan: {formatRelativeTime(p.last_scan_at)}
                </span>
              </div>
            </Link>
          );
        })}
      </div>

      {createOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-[#0d211a]/65 p-4"
          onClick={() => setCreateOpen(false)}
        >
          <div
            className="w-full max-w-md rounded-2xl border border-[#dfe6e1] bg-white p-6 text-[#172d25] shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between gap-3">
              <h3 className="text-xl font-extrabold tracking-tight text-[#172d25]">
                Create project
              </h3>
              <button
                type="button"
                onClick={() => setCreateOpen(false)}
                className="grid min-h-11 w-11 shrink-0 place-items-center rounded-lg border border-[#d9e0dc] bg-white text-[#263b34] hover:bg-[#f0f5f2]"
                aria-label="Close modal"
              >
                <Icon name="x" size={18} />
              </button>
            </div>

            <form onSubmit={handleCreate} className="mt-4 space-y-3.5">
              <div>
                <label className="block text-sm font-extrabold text-[#172d25]">
                  Project name
                </label>
                <input
                  type="text"
                  value={name}
                  onChange={(e) => handleNameChange(e.target.value)}
                  placeholder="Payments API"
                  className="mt-1 min-h-11 w-full rounded-lg border border-[#d9e0dc] px-3 text-sm outline-none focus:border-[#47845f]"
                />
              </div>

              <div>
                <label className="block text-sm font-extrabold text-[#172d25]">
                  Slug
                </label>
                <input
                  type="text"
                  value={slug}
                  onChange={(e) => setSlug(e.target.value)}
                  placeholder="payments-api"
                  className="mt-1 min-h-11 w-full rounded-lg border border-[#d9e0dc] px-3 font-mono text-sm outline-none focus:border-[#47845f]"
                />
              </div>

              <div>
                <label className="block text-sm font-extrabold text-[#172d25]">
                  Source type
                </label>
                <select
                  value={sourceType}
                  onChange={(e) => setSourceType(e.target.value as SourceType)}
                  className="mt-1 min-h-11 w-full rounded-lg border border-[#d9e0dc] bg-white px-3 text-sm font-semibold text-[#263b34] outline-none focus:border-[#47845f]"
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
                    <label className="block text-sm font-extrabold text-[#172d25]">
                      Repository URL (HTTPS :443 only)
                    </label>
                    <input
                      type="url"
                      value={repoUrl}
                      onChange={(e) => setRepoUrl(e.target.value)}
                      placeholder="https://github.com/acme/payments-api.git"
                      className="mt-1 min-h-11 w-full rounded-lg border border-[#d9e0dc] px-3 font-mono text-sm outline-none focus:border-[#47845f]"
                    />
                  </div>
                  <div className="grid grid-cols-2 gap-2.5">
                    <div>
                      <label className="block text-sm font-extrabold text-[#172d25]">
                        Default branch
                      </label>
                      <input
                        type="text"
                        value={branch}
                        onChange={(e) => setBranch(e.target.value)}
                        className="mt-1 min-h-11 w-full rounded-lg border border-[#d9e0dc] px-3 font-mono text-sm outline-none focus:border-[#47845f]"
                      />
                    </div>
                    <div>
                      <label className="block text-sm font-extrabold text-[#172d25]">
                        PAT (write-only)
                      </label>
                      <input
                        type="password"
                        value={pat}
                        onChange={(e) => setPat(e.target.value)}
                        placeholder="Optional token"
                        className="mt-1 min-h-11 w-full rounded-lg border border-[#d9e0dc] px-3 font-mono text-sm outline-none focus:border-[#47845f]"
                      />
                    </div>
                  </div>
                </>
              )}

              {error && (
                <div className="rounded-xl border border-[#f2c9c7] bg-[#fbe9e8] px-3 py-2 text-xs font-semibold text-[#9b342e]">
                  {error}
                </div>
              )}

              <div className="flex justify-end gap-2 border-t border-[#dfe6e1] pt-4">
                <button
                  type="button"
                  onClick={() => setCreateOpen(false)}
                  className="min-h-11 rounded-lg border border-[#d9e0dc] bg-white px-4 text-sm font-semibold text-[#263b34] hover:bg-[#f0f5f2]"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="inline-flex min-h-11 items-center gap-2 rounded-lg bg-[#bcef78] px-4 text-sm font-extrabold text-[#142b22] transition hover:bg-[#d0fa9d]"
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
