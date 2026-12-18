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
    <div className="min-h-screen bg-[#f3f6f3] text-[#172d25]">
      <header className="border-b border-[#3a5649] bg-[#142a23] text-white">
        <div className="mx-auto flex min-h-[68px] max-w-[1250px] items-center justify-between px-4 sm:px-8">
          <Link
            to="/"
            className="inline-flex items-center gap-2.5 text-base font-extrabold tracking-tight"
          >
            <span className="grid size-8 place-items-center rounded-lg bg-[#bcef78] text-[#142a23]">
              <Icon name="shield" size={18} />
            </span>
            SecureStack
          </Link>
          <div className="flex items-center gap-3">
            <ThemeSwitch
              checked={theme === 'light'}
              onChange={(isLight) => setTheme(isLight ? 'light' : 'dark')}
              scale={0.56}
              ariaLabel="Toggle light and dark mode"
            />
          </div>
        </div>
      </header>

      <main className="flex min-h-[calc(100vh-68px)] items-center justify-center px-4 py-10">
        <div className="w-full max-w-md rounded-2xl border border-[#dfe6e1] bg-white p-8">
          <div className="mb-6 flex items-center gap-3">
            <div className="flex size-10 items-center justify-center rounded-lg bg-[#bcef78] text-[#142a23]">
              <Icon name="shield" size={20} />
            </div>
            <div>
              <p className="text-base font-extrabold tracking-tight text-[#172d25]">
                SecureStack
              </p>
              <p className="text-xs text-[#50665d]">
                Developer-first application security
              </p>
            </div>
          </div>

          <h1 className="text-2xl font-extrabold tracking-tight text-[#172d25]">
            Sign up
          </h1>
          <p className="mt-1 text-sm text-[#50665d]">
            Passwords are hashed with Argon2id (12–128 characters).
          </p>

          <form onSubmit={handleSubmit} className="mt-6 space-y-4">
            <div>
              <label
                htmlFor="register-full-name"
                className="block text-sm font-bold text-[#172d25]"
              >
                Full name
              </label>
              <input
                id="register-full-name"
                type="text"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                placeholder="Alex Morgan"
                autoComplete="name"
                className="mt-1.5 min-h-11 w-full rounded-lg border border-[#d9e0dc] bg-white px-3 text-sm text-[#172d25] outline-none focus:border-[#47845f]"
                required
              />
            </div>

            <div>
              <label
                htmlFor="register-email"
                className="block text-sm font-bold text-[#172d25]"
              >
                Work email
              </label>
              <input
                id="register-email"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@company.com"
                autoComplete="email"
                className="mt-1.5 min-h-11 w-full rounded-lg border border-[#d9e0dc] bg-white px-3 text-sm text-[#172d25] outline-none focus:border-[#47845f]"
                required
              />
            </div>

            <div>
              <label
                htmlFor="register-password"
                className="block text-sm font-bold text-[#172d25]"
              >
                Password
              </label>
              <input
                id="register-password"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="12–128 characters"
                autoComplete="new-password"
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
              disabled={submitting}
              className="min-h-11 w-full rounded-lg bg-[#bcef78] text-sm font-extrabold text-[#142b22] transition hover:bg-[#d0fa9d] disabled:opacity-60"
            >
              {submitting ? 'Signing up…' : 'Sign up'}
            </button>
          </form>

          <div className="mt-6 flex items-center justify-between border-t border-[#e1e9e3] pt-4 text-xs text-[#50665d]">
            <span>Already have an account?</span>
            <Link
              to="/login"
              className="font-bold text-[#276143] hover:underline"
            >
              Sign in
            </Link>
          </div>
        </div>
      </main>
    </div>
  );
}
