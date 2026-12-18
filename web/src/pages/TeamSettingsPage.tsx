import React, { useCallback, useEffect, useState } from 'react';
import { useParams } from 'react-router-dom';
import { api, ApiClientError } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { AppShell } from '../components/AppShell';
import { Icon } from '../components/Icons';
import { formatRelativeTime } from '../components/SeverityBadge';
import type { Invitation, Member, Role } from '../types/api';

export function TeamSettingsPage() {
  const { orgId = '' } = useParams<{ orgId: string }>();
  const { can, user, activeOrg } = useAuth();

  const [members, setMembers] = useState<Member[]>([]);
  const [invitations, setInvitations] = useState<Invitation[]>([]);
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteRole, setInviteRole] = useState<Role>('member');
  const [createdInviteUrl, setCreatedInviteUrl] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!orgId) return;
    const mRes = await api.listMembers(orgId);
    setMembers(mRes.data);
    if (can('invite:manage')) {
      const iRes = await api.listInvitations(orgId);
      setInvitations(iRes.data);
    }
  }, [orgId, can]);

  useEffect(() => {
    load().catch(() => {});
  }, [load]);

  const handleInvite = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setCreatedInviteUrl(null);
    if (!inviteEmail.trim()) {
      setError('Email is required.');
      return;
    }
    try {
      const inv = await api.createInvitation(orgId, inviteEmail.trim(), inviteRole);
      setInviteEmail('');
      if (inv.invite_token) {
        setCreatedInviteUrl(
          `${window.location.origin}/invitations/${inv.invite_token}`,
        );
      }
      await load();
    } catch (err) {
      setError(
        err instanceof ApiClientError ? err.message : 'Failed to create invitation.',
      );
    }
  };

  const handleRoleChange = async (userId: string, role: Role) => {
    setError(null);
    try {
      await api.updateMemberRole(orgId, userId, role);
      await load();
    } catch (err) {
      setError(
        err instanceof ApiClientError ? err.message : 'Unable to change role.',
      );
    }
  };

  const handleRemoveMember = async (userId: string) => {
    setError(null);
    try {
      await api.removeMember(orgId, userId);
      await load();
    } catch (err) {
      setError(
        err instanceof ApiClientError ? err.message : 'Unable to remove member.',
      );
    }
  };

  const handleRevokeInvite = async (invId: string) => {
    await api.revokeInvitation(orgId, invId);
    await load();
  };

  const handleCopy = async () => {
    if (!createdInviteUrl) return;
    await navigator.clipboard?.writeText(createdInviteUrl);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1800);
  };

  return (
    <AppShell breadcrumb="Team">
      <section className="mb-5">
        <p className="mb-2 font-mono text-xs font-medium uppercase tracking-[.14em] text-[#50665d]">
          {activeOrg?.name ?? 'Organization'} / Workspace
        </p>
        <h1 className="text-4xl font-extrabold tracking-[-.055em] text-[#172d25]">
          Team
        </h1>
        <p className="mt-1 text-sm text-[#50665d]">
          Organization RBAC and out-of-band invitations (no SMTP — invite links are shown once on creation).
        </p>
      </section>

      {error && (
        <div
          role="alert"
          className="mb-4 rounded-xl border border-[#f2c9c7] bg-[#fbe9e8] px-4 py-3 text-sm font-semibold text-[#9b342e]"
        >
          {error}
        </div>
      )}

      <div className="grid gap-5 lg:grid-cols-[1.25fr_.95fr]">
        <div className="overflow-hidden rounded-2xl border border-[#dfe6e1] bg-white">
          <div className="border-b border-[#e1e9e3] px-6 py-4">
            <h2 className="text-lg font-extrabold tracking-tight text-[#172d25]">
              Members ({members.length})
            </h2>
          </div>
          <div className="divide-y divide-[#e1e9e3]">
            {members.map((m) => (
              <div
                key={m.user_id}
                className="flex flex-wrap items-center justify-between gap-3 px-6 py-3.5"
              >
                <div>
                  <p className="text-sm font-extrabold text-[#172d25]">
                    {m.full_name}{' '}
                    {m.user_id === user?.id && (
                      <span className="ml-1 rounded-full bg-[#e7f0e9] px-2 py-0.5 text-xs font-bold text-[#245c43]">
                        You
                      </span>
                    )}
                  </p>
                  <p className="font-mono text-xs text-[#50665d]">{m.email}</p>
                </div>

                <div className="flex items-center gap-2">
                  {can('invite:manage') ? (
                    <select
                      aria-label={`Role for ${m.full_name}`}
                      value={m.role}
                      disabled={m.role === 'owner' && !can('owner:assign')}
                      onChange={(e) =>
                        handleRoleChange(m.user_id, e.target.value as Role)
                      }
                      className="min-h-10 rounded-lg border border-[#d9e0dc] bg-white px-2.5 text-sm font-semibold text-[#263b34] outline-none focus:border-[#47845f] disabled:opacity-60"
                    >
                      {can('owner:assign') && <option value="owner">owner</option>}
                      <option value="admin">admin</option>
                      <option value="member">member</option>
                      <option value="viewer">viewer</option>
                    </select>
                  ) : (
                    <span className="rounded-md bg-[#eef4ef] px-2.5 py-1 text-xs font-bold capitalize text-[#395349]">
                      {m.role}
                    </span>
                  )}

                  {can('invite:manage') &&
                    (m.role !== 'owner' || can('owner:assign')) && (
                      <button
                        type="button"
                        onClick={() => handleRemoveMember(m.user_id)}
                        className="grid size-10 place-items-center rounded-lg text-[#50665d] hover:bg-[#fbe9e8] hover:text-[#9b342e]"
                        aria-label={`Remove ${m.full_name}`}
                      >
                        <Icon name="trash" size={15} />
                      </button>
                    )}
                </div>
              </div>
            ))}
          </div>
        </div>

        {can('invite:manage') && (
          <div className="space-y-4">
            <div className="rounded-2xl border border-[#dfe6e1] bg-white p-6">
              <h2 className="text-lg font-extrabold tracking-tight text-[#172d25]">
                Create out-of-band invitation
              </h2>
              <p className="mt-1 text-sm text-[#50665d]">
                Tokens are SHA-256 hashed at rest, expire in 7 days, and are never emailed.
              </p>

              <form onSubmit={handleInvite} className="mt-4 space-y-3">
                <input
                  type="email"
                  value={inviteEmail}
                  onChange={(e) => setInviteEmail(e.target.value)}
                  placeholder="teammate@company.com"
                  className="min-h-11 w-full rounded-lg border border-[#d9e0dc] bg-white px-3 text-sm outline-none focus:border-[#47845f]"
                />
                <div className="flex gap-2">
                  <select
                    aria-label="Invitation role"
                    value={inviteRole}
                    onChange={(e) => setInviteRole(e.target.value as Role)}
                    className="min-h-11 flex-1 rounded-lg border border-[#d9e0dc] bg-white px-3 text-sm font-semibold text-[#263b34] outline-none focus:border-[#47845f]"
                  >
                    {can('owner:assign') && <option value="owner">owner</option>}
                    <option value="admin">admin</option>
                    <option value="member">member</option>
                    <option value="viewer">viewer</option>
                  </select>
                  <button
                    type="submit"
                    className="min-h-11 rounded-lg bg-[#bcef78] px-4 text-sm font-extrabold text-[#142b22] transition hover:bg-[#d0fa9d]"
                  >
                    Mint invite link
                  </button>
                </div>
              </form>

              {createdInviteUrl && (
                <div className="mt-4 rounded-xl border border-[#9ac2ae] bg-[#e2f3e8] p-3">
                  <p className="text-xs font-bold text-[#275630]">
                    Share this one-time invite link (shown once):
                  </p>
                  <div className="mt-2 flex items-center gap-2">
                    <code className="flex-1 truncate rounded bg-white px-2.5 py-1.5 font-mono text-xs text-[#172d25]">
                      {createdInviteUrl}
                    </code>
                    <button
                      type="button"
                      onClick={handleCopy}
                      className="flex min-h-9 items-center gap-1 rounded-lg bg-[#19372c] px-3 text-xs font-bold text-white hover:bg-[#2a4e3e]"
                    >
                      <Icon name="copy" size={12} />
                      {copied ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                </div>
              )}
            </div>

            <div className="overflow-hidden rounded-2xl border border-[#dfe6e1] bg-white">
              <div className="border-b border-[#e1e9e3] px-5 py-3.5">
                <h3 className="font-mono text-xs font-bold uppercase tracking-wider text-[#50665d]">
                  Invitations
                </h3>
              </div>
              <div className="divide-y divide-[#e1e9e3]">
                {invitations.map((inv) => (
                  <div
                    key={inv.id}
                    className="flex items-center justify-between px-5 py-3 text-sm"
                  >
                    <div>
                      <p className="font-bold text-[#172d25]">{inv.email}</p>
                      <p className="text-xs text-[#50665d]">
                        {inv.role} · {inv.status} · created{' '}
                        {formatRelativeTime(inv.created_at)}
                      </p>
                    </div>
                    {inv.status === 'pending' && (
                      <button
                        type="button"
                        onClick={() => handleRevokeInvite(inv.id)}
                        className="rounded-lg border border-[#e8c6c4] bg-[#fbe9e8] px-3 py-1 text-xs font-bold text-[#9b342e] hover:bg-[#f7d8d6]"
                      >
                        Revoke
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>
    </AppShell>
  );
}
