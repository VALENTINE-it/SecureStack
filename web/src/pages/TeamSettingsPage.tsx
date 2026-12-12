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
  const { can, user } = useAuth();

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
    <AppShell breadcrumb="Team & Access">
      <div className="mb-6">
        <h1 className="text-[28px] font-bold tracking-[-0.03em] text-[#202128]">
          Team & invitations
        </h1>
        <p className="mt-1 text-[13px] text-[#82838a]">
          Organization RBAC and out-of-band invitations (no SMTP — invite links are shown once on creation).
        </p>
      </div>

      {error && (
        <div
          role="alert"
          className="mb-4 rounded-xl border border-[#f2c9c7] bg-[#fbe9e8] px-4 py-3 text-xs font-semibold text-[#bc4e49]"
        >
          {error}
        </div>
      )}

      <div className="grid gap-5 lg:grid-cols-[1.25fr_.95fr]">
        <div className="overflow-hidden rounded-2xl border border-[#e8e7e3] bg-white shadow-[0_7px_28px_rgba(33,34,40,.035)]">
          <div className="border-b border-[#eeedea] px-6 py-4">
            <h2 className="text-[15px] font-bold text-[#25262d]">
              Members ({members.length})
            </h2>
          </div>
          <div className="divide-y divide-[#f0efec]">
            {members.map((m) => (
              <div
                key={m.user_id}
                className="flex flex-wrap items-center justify-between gap-3 px-6 py-3.5"
              >
                <div>
                  <p className="text-xs font-bold text-[#2c2d35]">
                    {m.full_name}{' '}
                    {m.user_id === user?.id && (
                      <span className="ml-1 rounded bg-[#edeafc] px-1.5 py-0.5 text-[10px] text-[#5b48cb]">
                        You
                      </span>
                    )}
                  </p>
                  <p className="font-mono text-[11px] text-[#86878d]">
                    {m.email}
                  </p>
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
                      className="h-8 rounded-lg border border-[#deddd9] bg-white px-2.5 text-xs font-semibold text-[#484950] disabled:opacity-60"
                    >
                      {can('owner:assign') && <option value="owner">owner</option>}
                      <option value="admin">admin</option>
                      <option value="member">member</option>
                      <option value="viewer">viewer</option>
                    </select>
                  ) : (
                    <span className="rounded-md bg-[#f3f2ef] px-2.5 py-1 text-xs font-semibold capitalize text-[#484950]">
                      {m.role}
                    </span>
                  )}

                  {can('invite:manage') &&
                    (m.role !== 'owner' || can('owner:assign')) && (
                      <button
                        type="button"
                        onClick={() => handleRemoveMember(m.user_id)}
                        className="rounded-lg p-1.5 text-[#92939a] hover:bg-[#fbe9e8] hover:text-[#bc4e49]"
                        aria-label={`Remove ${m.full_name}`}
                      >
                        <Icon name="trash" size={14} />
                      </button>
                    )}
                </div>
              </div>
            ))}
          </div>
        </div>

        {can('invite:manage') && (
          <div className="space-y-4">
            <div className="rounded-2xl border border-[#e8e7e3] bg-white p-6 shadow-[0_7px_28px_rgba(33,34,40,.035)]">
              <h2 className="text-[15px] font-bold text-[#25262d]">
                Create out-of-band invitation
              </h2>
              <p className="mt-1 text-xs text-[#86878d]">
                Tokens are SHA-256 hashed at rest, expire in 7 days, and are never emailed.
              </p>

              <form onSubmit={handleInvite} className="mt-4 space-y-3">
                <input
                  type="email"
                  value={inviteEmail}
                  onChange={(e) => setInviteEmail(e.target.value)}
                  placeholder="teammate@company.com"
                  className="h-9 w-full rounded-xl border border-[#deddd9] px-3 text-xs outline-none focus:border-[#6150ce]"
                />
                <div className="flex gap-2">
                  <select
                    aria-label="Invitation role"
                    value={inviteRole}
                    onChange={(e) => setInviteRole(e.target.value as Role)}
                    className="h-9 flex-1 rounded-xl border border-[#deddd9] bg-white px-3 text-xs font-semibold text-[#484950]"
                  >
                    {can('owner:assign') && <option value="owner">owner</option>}
                    <option value="admin">admin</option>
                    <option value="member">member</option>
                    <option value="viewer">viewer</option>
                  </select>
                  <button
                    type="submit"
                    className="h-9 rounded-xl bg-[#6150ce] px-4 text-xs font-bold text-white hover:bg-[#5745c3]"
                  >
                    Mint invite link
                  </button>
                </div>
              </form>

              {createdInviteUrl && (
                <div className="mt-4 rounded-xl border border-[#cde6da] bg-[#e9f4ef] p-3">
                  <p className="text-[11px] font-bold text-[#368066]">
                    Share this one-time invite link (shown once):
                  </p>
                  <div className="mt-1.5 flex items-center gap-2">
                    <code className="flex-1 truncate rounded bg-white px-2 py-1 font-mono text-[11px] text-[#25262d]">
                      {createdInviteUrl}
                    </code>
                    <button
                      type="button"
                      onClick={handleCopy}
                      className="flex h-7 items-center gap-1 rounded-lg bg-[#368066] px-2.5 text-[11px] font-bold text-white"
                    >
                      <Icon name="copy" size={12} />
                      {copied ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                </div>
              )}
            </div>

            <div className="overflow-hidden rounded-2xl border border-[#e8e7e3] bg-white shadow-[0_7px_28px_rgba(33,34,40,.035)]">
              <div className="border-b border-[#eeedea] px-5 py-3.5">
                <h3 className="text-xs font-bold uppercase tracking-wider text-[#86878d]">
                  Invitations
                </h3>
              </div>
              <div className="divide-y divide-[#f0efec]">
                {invitations.map((inv) => (
                  <div
                    key={inv.id}
                    className="flex items-center justify-between px-5 py-3 text-xs"
                  >
                    <div>
                      <p className="font-semibold text-[#2c2d35]">{inv.email}</p>
                      <p className="text-[11px] text-[#86878d]">
                        {inv.role} · {inv.status} · created{' '}
                        {formatRelativeTime(inv.created_at)}
                      </p>
                    </div>
                    {inv.status === 'pending' && (
                      <button
                        type="button"
                        onClick={() => handleRevokeInvite(inv.id)}
                        className="rounded-lg border border-[#e8c6c4] bg-[#fbe9e8] px-2.5 py-1 text-[11px] font-bold text-[#bc4e49]"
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
