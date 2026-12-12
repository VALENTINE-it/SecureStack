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
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-[#10121a]/45 p-4">
      <div className="w-full max-w-md rounded-2xl border border-[#e8e7e3] bg-white p-6 shadow-2xl">
        <div className="flex items-center justify-between">
          <div>
            <h3 className="text-base font-bold text-[#25262d]">Start new scan</h3>
            <p className="mt-0.5 text-xs text-[#86878d]">
              Queued asynchronously in isolated ephemeral workspaces
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-[#777982] hover:bg-[#f0efec]"
            aria-label="Close modal"
          >
            <Icon name="x" size={18} />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          <div>
            <label className="block text-xs font-semibold text-[#484950]">
              Project
            </label>
            <select
              value={selectedId}
              onChange={(e) => handleProjectChange(e.target.value)}
              className="mt-1.5 h-10 w-full rounded-xl border border-[#deddd9] bg-white px-3 text-sm text-[#27282f] outline-none focus:border-[#6150ce]"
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
              <label className="block text-xs font-semibold text-[#484950]">
                Branch ref
              </label>
              <input
                type="text"
                value={branch}
                onChange={(e) => setBranch(e.target.value)}
                placeholder="main"
                className="mt-1.5 h-10 w-full rounded-xl border border-[#deddd9] px-3 font-mono text-sm text-[#27282f] outline-none focus:border-[#6150ce]"
              />
              <p className="mt-1 text-[11px] text-[#86878d]">
                Shallow clone via pinned-IP proxy (`submodule.recurse=false`).
              </p>
            </div>
          ) : (
            <div>
              <label className="block text-xs font-semibold text-[#484950]">
                Source archive (.zip or .tar.gz)
              </label>
              <input
                type="file"
                accept=".zip,.tar.gz,.tgz"
                onChange={(e) => setFile(e.target.files?.[0] ?? null)}
                className="mt-1.5 block w-full rounded-xl border border-dashed border-[#d4d3ce] bg-[#fafaf8] p-3 text-xs text-[#5e5f66]"
              />
              <p className="mt-1 text-[11px] text-[#86878d]">
                Max 50 MB compressed · 250 MB uncompressed · stored temporarily via BlobStore.
              </p>
            </div>
          )}

          {error && (
            <div className="rounded-xl border border-[#f2c9c7] bg-[#fbe9e8] px-3 py-2 text-xs font-medium text-[#bc4e49]">
              {error}
            </div>
          )}

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="h-9 rounded-xl border border-[#deddd9] bg-white px-4 text-xs font-semibold text-[#5e5f66] hover:bg-[#fafaf8]"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting || !selectedProject}
              className="flex h-9 items-center gap-2 rounded-xl bg-[#6150ce] px-4 text-xs font-bold text-white shadow-[0_6px_16px_rgba(97,80,206,.25)] hover:bg-[#5745c3] disabled:opacity-60"
            >
              <Icon name={submitting ? 'clock' : 'plus'} size={14} />
              {submitting ? 'Queuing…' : 'Queue scan'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
