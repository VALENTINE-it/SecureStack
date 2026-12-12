import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ApiClientError } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { Icon } from '../components/Icons';
import { ThemeSwitch } from '../components/ThemeSwitch';
import { useTheme } from '../theme/ThemeContext';

export function RegisterPage() {
  const { register } = useAuth();
  const { theme, setTheme } = useTheme();
  const navigate = useNavigate();
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (password.length < 12 || password.length > 128) {
      setError('Password must be between 12 and 128 characters.');
      return;
    }
    setSubmitting(true);
    try {
      await register(email, password, fullName);
      navigate('/', { replace: true });
    } catch (err) {
      setError(
        err instanceof ApiClientError ? err.message : 'Registration failed.',
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="relative flex min-h-screen items-center justify-center bg-[#f7f7f5] px-4">
      <div className="absolute right-6 top-6">
        <ThemeSwitch
          checked={theme === 'light'}
          onChange={(isLight) => setTheme(isLight ? 'light' : 'dark')}
          scale={0.6}
          ariaLabel="Toggle light and dark mode"
        />
      </div>
      <div className="w-full max-w-md rounded-2xl border border-[#e8e7e3] bg-white p-8 shadow-[0_7px_28px_rgba(33,34,40,.05)]">
        <div className="mb-6 flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-[10px] bg-[#6553d9] text-white">
            <Icon name="shield" size={19} />
          </div>
          <span className="text-base font-bold text-[#202128]">SecureStack</span>
        </div>

        <h1 className="text-xl font-bold text-[#202128]">Create account</h1>
        <p className="mt-1 text-xs text-[#86878d]">
          Passwords are hashed with Argon2id (12–128 characters).
        </p>

        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          <div>
            <label className="block text-xs font-semibold text-[#484950]">
              Full name
            </label>
            <input
              type="text"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              className="mt-1.5 h-10 w-full rounded-xl border border-[#deddd9] px-3 text-sm outline-none focus:border-[#6150ce]"
              required
            />
          </div>
          <div>
            <label className="block text-xs font-semibold text-[#484950]">
              Work email
            </label>
            <input
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="mt-1.5 h-10 w-full rounded-xl border border-[#deddd9] px-3 text-sm outline-none focus:border-[#6150ce]"
              required
            />
          </div>
          <div>
            <label className="block text-xs font-semibold text-[#484950]">
              Password
            </label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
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
            disabled={submitting}
            className="h-10 w-full rounded-xl bg-[#6150ce] text-xs font-bold text-white shadow-[0_6px_16px_rgba(97,80,206,.25)] hover:bg-[#5745c3] disabled:opacity-60"
          >
            {submitting ? 'Creating account…' : 'Create account'}
          </button>
        </form>

        <p className="mt-5 border-t border-[#f0efec] pt-4 text-center text-xs text-[#86878d]">
          Already registered?{' '}
          <Link to="/login" className="font-semibold text-[#6150ce] hover:underline">
            Sign in
          </Link>
        </p>
      </div>
    </div>
  );
}
