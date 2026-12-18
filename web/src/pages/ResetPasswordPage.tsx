import React, { useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { api, ApiClientError } from '../api/client';
import { Icon } from '../components/Icons';

export function ResetPasswordPage() {
  const { token = '' } = useParams<{ token: string }>();
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [done, setDone] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (newPassword.length < 12 || newPassword.length > 128) {
      setError('Password must be between 12 and 128 characters.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }
    try {
      await api.confirmPasswordReset(token, newPassword);
      setDone(true);
    } catch (err) {
      setError(
        err instanceof ApiClientError
          ? err.message
          : 'Unable to reset password.',
      );
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#f3f6f3] px-4 text-[#172d25]">
      <div className="w-full max-w-md rounded-2xl border border-[#dfe6e1] bg-white p-8">
        <div className="mb-6 flex items-center gap-3">
          <div className="flex size-10 items-center justify-center rounded-lg bg-[#bcef78] text-[#142a23]">
            <Icon name="lock" size={18} />
          </div>
          <span className="text-base font-extrabold tracking-tight text-[#172d25]">
            Set new password
          </span>
        </div>

        {done ? (
          <div className="space-y-4">
            <p className="rounded-xl border border-[#9ac2ae] bg-[#e7f3ed] p-3 text-xs font-semibold text-[#275630]">
              Password updated and all active sessions revoked. You can now sign in with your new password.
            </p>
            <Link
              to="/login"
              className="flex min-h-11 items-center justify-center rounded-lg bg-[#bcef78] text-sm font-extrabold text-[#142b22] transition hover:bg-[#d0fa9d]"
            >
              Return to sign in
            </Link>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-4">
            <p className="text-sm text-[#50665d]">
              Redeem your operator-issued one-time password reset token.
            </p>
            <div>
              <label
                htmlFor="reset-new-password"
                className="block text-sm font-bold text-[#172d25]"
              >
                New password (12–128 chars)
              </label>
              <input
                id="reset-new-password"
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className="mt-1.5 min-h-11 w-full rounded-lg border border-[#d9e0dc] bg-white px-3 text-sm text-[#172d25] outline-none focus:border-[#47845f]"
                required
              />
            </div>
            <div>
              <label
                htmlFor="reset-confirm-password"
                className="block text-sm font-bold text-[#172d25]"
              >
                Confirm password
              </label>
              <input
                id="reset-confirm-password"
                type="password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                className="mt-1.5 min-h-11 w-full rounded-lg border border-[#d9e0dc] bg-white px-3 text-sm text-[#172d25] outline-none focus:border-[#47845f]"
                required
              />
            </div>
            {error && (
              <div className="rounded-xl border border-[#f2c9c7] bg-[#fbe9e8] px-3 py-2 text-xs font-semibold text-[#9b342e]">
                {error}
              </div>
            )}
            <button
              type="submit"
              className="min-h-11 w-full rounded-lg bg-[#bcef78] text-sm font-extrabold text-[#142b22] transition hover:bg-[#d0fa9d]"
            >
              Confirm password reset
            </button>
          </form>
        )}
      </div>
    </div>
  );
}
