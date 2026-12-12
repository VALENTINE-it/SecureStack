import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ApiClientError } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { Icon } from '../components/Icons';
import { ThemeSwitch } from '../components/ThemeSwitch';
import { useTheme } from '../theme/ThemeContext';

export function LoginPage() {
  const { login } = useAuth();
  const { theme, setTheme } = useTheme();
  const navigate = useNavigate();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await login(email, password);
      navigate('/', { replace: true });
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : 'Sign-in failed.');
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
          <div className="flex h-9 w-9 items-center justify-center rounded-[10px] bg-[#6553d9] text-white shadow-[0_5px_14px_rgba(101,83,217,.25)]">
            <Icon name="shield" size={19} />
          </div>
          <div>
            <p className="text-base font-bold tracking-[-0.02em] text-[#202128]">
              SecureStack
            </p>
            <p className="text-[11px] text-[#86878d]">
              Developer-first application security
            </p>
          </div>
        </div>

        <h1 className="text-xl font-bold text-[#202128]">Sign in</h1>
        <p className="mt-1 text-xs text-[#86878d]">
          Access JWTs are kept strictly in memory with HttpOnly cookie refresh.
        </p>

        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          <div>
            <label
              htmlFor="login-email"
              className="block text-xs font-semibold text-[#484950]"
            >
              Work email
            </label>
            <input
              id="login-email"
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="you@company.com"
              autoComplete="email"
              className="mt-1.5 h-10 w-full rounded-xl border border-[#deddd9] px-3 text-sm outline-none focus:border-[#6150ce]"
              required
            />
          </div>

          <div>
            <label
              htmlFor="login-password"
              className="block text-xs font-semibold text-[#484950]"
            >
              Password
            </label>
            <input
              id="login-password"
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter your password"
              autoComplete="current-password"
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
            {submitting ? 'Signing in…' : 'Sign in'}
          </button>
        </form>

        <div className="mt-5 flex items-center justify-between border-t border-[#f0efec] pt-4 text-xs text-[#86878d]">
          <Link to="/register" className="font-semibold text-[#6150ce] hover:underline">
            Create account
          </Link>
          <span>Reset via operator CLI</span>
        </div>
      </div>
    </div>
  );
}
