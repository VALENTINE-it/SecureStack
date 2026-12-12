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
    <div className="flex min-h-screen items-center justify-center bg-[#f7f7f5] px-4">
      <div className="w-full max-w-md rounded-2xl border border-[#e8e7e3] bg-white p-8 shadow-[0_7px_28px_rgba(33,34,40,.05)]">
        <div className="mb-5 flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-[10px] bg-[#6553d9] text-white">
            <Icon name="users" size={18} />
          </div>
          <span className="text-base font-bold text-[#202128]">
            Organization invitation
          </span>
        </div>

        <p className="text-xs leading-relaxed text-[#5e5f66]">
          Accept this invitation to join the organization. Your authenticated email address must match the invited email.
        </p>

        {error && (
          <div className="mt-4 rounded-xl border border-[#f2c9c7] bg-[#fbe9e8] px-3 py-2 text-xs font-medium text-[#bc4e49]">
            {error}
          </div>
        )}

        <div className="mt-5">
          {authenticated ? (
            <button
              type="button"
              disabled={submitting}
              onClick={handleAccept}
              className="h-10 w-full rounded-xl bg-[#6150ce] text-xs font-bold text-white hover:bg-[#5745c3] disabled:opacity-60"
            >
              {submitting ? 'Joining…' : 'Accept invitation'}
            </button>
          ) : (
            <Link
              to="/login"
              className="flex h-10 items-center justify-center rounded-xl bg-[#6150ce] text-xs font-bold text-white"
            >
              Sign in to accept
            </Link>
          )}
        </div>
      </div>
    </div>
  );
}
