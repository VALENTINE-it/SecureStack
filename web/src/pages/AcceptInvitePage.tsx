import { useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { api, ApiClientError } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { Icon } from '../components/Icons';

export function AcceptInvitePage() {
  const { token = '' } = useParams<{ token: string }>();
  const { authenticated, refreshProfile } = useAuth();
  const navigate = useNavigate();
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleAccept = async () => {
    setError(null);
    setSubmitting(true);
    try {
      const res = await api.acceptInvitation(token);
      await refreshProfile();
      navigate(`/orgs/${res.organization_id}/dashboard`, { replace: true });
    } catch (err) {
      setError(
        err instanceof ApiClientError
          ? err.message
          : 'Unable to accept invitation.',
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#f3f6f3] px-4 text-[#172d25]">
      <div className="w-full max-w-md rounded-2xl border border-[#dfe6e1] bg-white p-8">
        <div className="mb-5 flex items-center gap-3">
          <div className="flex size-10 items-center justify-center rounded-lg bg-[#bcef78] text-[#142a23]">
            <Icon name="users" size={18} />
          </div>
          <span className="text-base font-extrabold tracking-tight text-[#172d25]">
            Organization invitation
          </span>
        </div>

        <p className="text-sm leading-relaxed text-[#50665d]">
          Accept this invitation to join the organization. Your authenticated email address must match the invited email.
        </p>

        {error && (
          <div className="mt-4 rounded-xl border border-[#f2c9c7] bg-[#fbe9e8] px-3 py-2 text-xs font-semibold text-[#9b342e]">
            {error}
          </div>
        )}

        <div className="mt-5">
          {authenticated ? (
            <button
              type="button"
              disabled={submitting}
              onClick={handleAccept}
              className="min-h-11 w-full rounded-lg bg-[#bcef78] text-sm font-extrabold text-[#142b22] transition hover:bg-[#d0fa9d] disabled:opacity-60"
            >
              {submitting ? 'Joining…' : 'Accept invitation'}
            </button>
          ) : (
            <Link
              to="/login"
              className="flex min-h-11 items-center justify-center rounded-lg bg-[#bcef78] text-sm font-extrabold text-[#142b22] transition hover:bg-[#d0fa9d]"
            >
              Sign in to accept
            </Link>
          )}
        </div>
      </div>
    </div>
  );
}
