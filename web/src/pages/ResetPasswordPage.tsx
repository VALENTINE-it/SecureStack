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
    <div className="flex min-h-screen items-center justify-center bg-[#f7f7f5] px-4">
      <div className="w-full max-w-md rounded-2xl border border-[#e8e7e3] bg-white p-8 shadow-[0_7px_28px_rgba(33,34,40,.05)]">
        <div className="mb-6 flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-[10px] bg-[#6553d9] text-white">
            <Icon name="lock" size={18} />
          </div>
          <span className="text-base font-bold text-[#202128]">
            Set new password
          </span>
        </div>

        {done ? (
          <div className="space-y-4">
            <p className="rounded-xl bg-[#e9f4ef] p-3 text-xs font-semibold text-[#368066]">
              Password updated and all active sessions revoked. You can now sign in with your new password.
            </p>
            <Link
              to="/login"
              className="flex h-10 items-center justify-center rounded-xl bg-[#6150ce] text-xs font-bold text-white"
            >
              Return to sign in
            </Link>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-4">
            <p className="text-xs text-[#86878d]">
              Redeem your operator-issued one-time password reset token.
            </p>
            <div>
              <label className="block text-xs font-semibold text-[#484950]">
                New password (12–128 chars)
              </label>
              <input
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className="mt-1.5 h-10 w-full rounded-xl border border-[#deddd9] px-3 text-sm outline-none focus:border-[#6150ce]"
                required
              />
            </div>
            <div>
              <label className="block text-xs font-semibold text-[#484950]">
                Confirm password
              </label>
              <input
                type="password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                className="mt-1.5 h-10 w-full rounded-xl border border-[#deddd9] px-3 text-sm outline-none focus:border-[#6150ce]"
                required
              />
            </div>
            {error && (
              <div className="rounded-xl border border-[#f2c9c7] bg-[#fbe9e8] px-3 py-2 text-xs font-medium text-[#bc4e49]">
                {error}
              </div>
            )}
            <button
              type="submit"
              className="h-10 w-full rounded-xl bg-[#6150ce] text-xs font-bold text-white hover:bg-[#5745c3]"
            >
              Confirm password reset
            </button>
          </form>
        )}
      </div>
    </div>
  );
}
