import React, { useEffect, useState } from 'react';
import { api, ApiClientError } from '../api/client';
import type { Project, Scan } from '../types/api';
import { Icon } from './Icons';

const BRANCH_REF_RE = /^[a-zA-Z0-9._/-]{1,255}$/;

export function isValidBranchRef(branch: string): boolean {
  const b = branch.trim();
  if (!b) return false;
  if (b.startsWith('-') || b.startsWith('/') || b.endsWith('/')) return false;
  if (b.includes('..') || b.includes('@{')) return false;
  return BRANCH_REF_RE.test(b);
}

export function StartScanModal({
  open,
  orgId,
  initialProjectId,
  onClose,
  onStarted,
}: {
  open: boolean;
  orgId: string;
  initialProjectId?: string;
  onClose: () => void;
  onStarted: (scan: Scan) => void;
}) {
  const [projects, setProjects] = useState<Project[]>([]);
  const [selectedId, setSelectedId] = useState<string>('');
  const [branch, setBranch] = useState<string>('main');
  const [file, setFile] = useState<File | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open || !orgId) return;
    setError(null);
    api
      .listProjects(orgId)
      .then((res) => {
        setProjects(res.data);
        const target =
          res.data.find((p) => p.id === initialProjectId) ?? res.data[0];
        if (target) {
          setSelectedId(target.id);
          setBranch(target.default_branch || 'main');
        }
      })
      .catch(() => setError('Failed to load projects.'));
  }, [open, orgId, initialProjectId]);

  if (!open) return null;

  const selectedProject = projects.find((p) => p.id === selectedId) ?? null;

  const handleProjectChange = (id: string) => {
    setSelectedId(id);
    const next = projects.find((p) => p.id === id);
    if (next) setBranch(next.default_branch || 'main');
    setFile(null);
    setError(null);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedProject) return;
    setError(null);

    if (selectedProject.source_type === 'git_url') {
      if (!isValidBranchRef(branch)) {
        setError(
          'Invalid branch name. Avoid leading "-", "/", "..", or "@{".',
        );
        return;
      }
    } else {
      if (!file) {
        setError('Please select a .zip or .tar.gz archive (max 50 MB).');
        return;
      }
      if (file.size > 50 * 1024 * 1024) {
        setError('Archive exceeds the 50 MB compressed upload limit.');
        return;
      }
    }

    setSubmitting(true);
    try {
      const scan =
        selectedProject.source_type === 'git_url'
          ? await api.triggerGitScan(orgId, selectedProject.id, branch.trim())
          : await api.uploadArchiveScan(orgId, selectedProject.id, file!);
      onStarted(scan);
      onClose();
    } catch (err) {
      setError(
        err instanceof ApiClientError ? err.message : 'Unable to start scan.',
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#0d211a]/65 p-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-md rounded-2xl border border-[#dfe6e1] bg-white p-6 text-[#172d25] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between gap-3">
          <div>
            <h3 className="text-xl font-extrabold tracking-tight text-[#172d25]">
              Start new scan
            </h3>
              <p className="mt-0.5 text-sm text-[#50665d]">
                Runs immediately in isolated ephemeral workspaces
              </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="grid min-h-11 w-11 shrink-0 place-items-center rounded-lg border border-[#d9e0dc] bg-white text-[#263b34] hover:bg-[#f0f5f2]"
            aria-label="Close modal"
          >
            <Icon name="x" size={18} />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          <div>
            <label className="block text-sm font-extrabold text-[#172d25]">
              Project
            </label>
            <select
              value={selectedId}
              onChange={(e) => handleProjectChange(e.target.value)}
              className="mt-1.5 min-h-11 w-full rounded-lg border border-[#d9e0dc] bg-white px-3 text-sm font-semibold text-[#263b34] outline-none focus:border-[#47845f]"
            >
              {projects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.source_type === 'git_url' ? 'Git' : 'Archive'})
                </option>
              ))}
            </select>
          </div>

          {selectedProject?.source_type === 'git_url' ? (
            <div>
              <label className="block text-sm font-extrabold text-[#172d25]">
                Branch ref
              </label>
              <input
                type="text"
                value={branch}
                onChange={(e) => setBranch(e.target.value)}
                placeholder="main"
                className="mt-1.5 min-h-11 w-full rounded-lg border border-[#d9e0dc] px-3 font-mono text-sm text-[#172d25] outline-none focus:border-[#47845f]"
              />
              <p className="mt-1 text-xs text-[#50665d]">
                Shallow clone via pinned-IP proxy (`submodule.recurse=false`).
              </p>
            </div>
          ) : (
            <div>
              <label className="block text-sm font-extrabold text-[#172d25]">
                Source archive (.zip or .tar.gz)
              </label>
              <input
                type="file"
                accept=".zip,.tar.gz,.tgz"
                onChange={(e) => setFile(e.target.files?.[0] ?? null)}
                className="mt-1.5 block w-full rounded-xl border border-dashed border-[#d9e0dc] bg-[#f7faf7] p-3 text-xs text-[#395349]"
              />
              <p className="mt-1 text-xs text-[#50665d]">
                Max 50 MB compressed · 250 MB uncompressed · stored temporarily via BlobStore.
              </p>
            </div>
          )}

          {error && (
            <div className="rounded-xl border border-[#f2c9c7] bg-[#fbe9e8] px-3 py-2 text-xs font-semibold text-[#9b342e]">
              {error}
            </div>
          )}

          <div className="flex justify-end gap-2 border-t border-[#dfe6e1] pt-4">
            <button
              type="button"
              onClick={onClose}
              className="min-h-11 rounded-lg border border-[#d9e0dc] bg-white px-4 text-sm font-semibold text-[#263b34] hover:bg-[#f0f5f2]"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting || !selectedProject}
              className="inline-flex min-h-11 items-center gap-2 rounded-lg bg-[#bcef78] px-4 text-sm font-extrabold text-[#142b22] transition hover:bg-[#d0fa9d] disabled:opacity-60"
            >
              <Icon name={submitting ? 'clock' : 'plus'} size={15} />
              {submitting ? 'Running scan…' : 'Run scan'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
