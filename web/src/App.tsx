import React, { useState } from 'react';
import { BrowserRouter, Navigate, Outlet, Route, Routes } from 'react-router-dom';
import { api, ApiClientError } from './api/client';
import { AuthProvider, useAuth } from './auth/AuthContext';
import { OrgRouteSync, RequireAuth } from './auth/RouteGuard';
import { Icon } from './components/Icons';
import { PinwheelLoader } from './components/PinwheelLoader';
import { ThemeSwitch } from './components/ThemeSwitch';
import { ThemeProvider, useTheme } from './theme/ThemeContext';
import { AcceptInvitePage } from './pages/AcceptInvitePage';
import { FindingDetailPage } from './pages/FindingDetailPage';
import { FindingsPage } from './pages/FindingsPage';
import { LandingPage } from './pages/LandingPage';
import { LoginPage } from './pages/LoginPage';
import { OverviewPage } from './pages/OverviewPage';
import { ProjectDetailPage } from './pages/ProjectDetailPage';
import { ProjectsPage } from './pages/ProjectsPage';
import { RegisterPage } from './pages/RegisterPage';
import { ResetPasswordPage } from './pages/ResetPasswordPage';
import { ScanDetailPage } from './pages/ScanDetailPage';
import { ScansPage } from './pages/ScansPage';
import { TeamSettingsPage } from './pages/TeamSettingsPage';

function toSlug(val: string): string {
  return val
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 63);
}

function CreateOrganizationView() {
  const { user, refreshProfile, logout } = useAuth();
  const { theme, setTheme } = useTheme();
  const [name, setName] = useState('');
  const [slug, setSlug] = useState('');
  const [slugEdited, setSlugEdited] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleNameChange = (val: string) => {
    setName(val);
    if (!slugEdited) {
      setSlug(toSlug(val));
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const trimmedName = name.trim();
    const trimmedSlug = slug.trim().toLowerCase();
    if (!trimmedName || !/^[a-z0-9]([a-z0-9-]{1,61}[a-z0-9])?$/.test(trimmedSlug)) {
      setError(
        'Enter an organization name and a lowercase slug (3–63 alphanumeric characters or hyphens).',
      );
      return;
    }
    setSubmitting(true);
    try {
      await api.createOrganization(trimmedName, trimmedSlug);
      await refreshProfile();
    } catch (err) {
      setError(
        err instanceof ApiClientError
          ? err.message
          : 'Unable to create organization.',
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#f3f6f3] text-[#172d25]">
      <header className="border-b border-[#3a5649] bg-[#142a23] text-white">
        <div className="mx-auto flex min-h-[68px] max-w-[1250px] items-center justify-between px-4 sm:px-8">
          <div className="inline-flex items-center gap-2.5 text-base font-extrabold tracking-tight">
            <span className="grid size-8 place-items-center rounded-lg bg-[#bcef78] text-[#142a23]">
              <Icon name="shield" size={18} />
            </span>
            SecureStack
          </div>
          <div className="flex items-center gap-3">
            <ThemeSwitch
              checked={theme === 'light'}
              onChange={(isLight) => setTheme(isLight ? 'light' : 'dark')}
              scale={0.56}
              ariaLabel="Toggle light and dark mode"
            />
            <button
              type="button"
              onClick={() => {
                void logout();
              }}
              className="inline-flex min-h-10 items-center gap-1.5 rounded-lg border border-[#4d6d59] px-3 text-sm font-bold text-[#e3eee6] hover:bg-white/10"
            >
              <Icon name="logout" size={14} />
              Sign out
            </button>
          </div>
        </div>
      </header>

      <main className="flex min-h-[calc(100vh-68px)] items-center justify-center px-4 py-10">
        <div className="w-full max-w-md rounded-2xl border border-[#dfe6e1] bg-white p-8">
          <h1 className="text-2xl font-extrabold tracking-tight text-[#172d25]">
            Create your workspace
          </h1>
          <p className="mt-1 text-sm text-[#50665d]">
            Signed in as <span className="font-semibold text-[#172d25]">{user?.email}</span>. Create an organization to start scanning projects.
          </p>

          <form onSubmit={handleSubmit} className="mt-6 space-y-4">
            <div>
              <label
                htmlFor="org-name"
                className="block text-sm font-bold text-[#172d25]"
              >
                Organization name
              </label>
              <input
                id="org-name"
                type="text"
                value={name}
                onChange={(e) => handleNameChange(e.target.value)}
                placeholder="Engineering Team"
                className="mt-1.5 min-h-11 w-full rounded-lg border border-[#d9e0dc] bg-white px-3 text-sm text-[#172d25] outline-none focus:border-[#47845f]"
                required
              />
            </div>

            <div>
              <label
                htmlFor="org-slug"
                className="block text-sm font-bold text-[#172d25]"
              >
                Organization slug
              </label>
              <input
                id="org-slug"
                type="text"
                value={slug}
                onChange={(e) => {
                  setSlugEdited(true);
                  setSlug(e.target.value);
                }}
                placeholder="engineering-team"
                className="mt-1.5 min-h-11 w-full rounded-lg border border-[#d9e0dc] bg-white px-3 font-mono text-sm text-[#172d25] outline-none focus:border-[#47845f]"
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
              {submitting ? 'Creating workspace…' : 'Create workspace'}
            </button>
          </form>
        </div>
      </main>
    </div>
  );
}

function RootRedirect() {
  const { loading, authenticated, activeOrg } = useAuth();
  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#f3f6f3]">
        <PinwheelLoader label="Loading SecureStack…" />
      </div>
    );
  }
  if (!authenticated) {
    return <LandingPage />;
  }
  if (!activeOrg) {
    return <CreateOrganizationView />;
  }
  return <Navigate to={`/orgs/${activeOrg.id}/dashboard`} replace />;
}

function OrgLayout() {
  return (
    <RequireAuth>
      <OrgRouteSync>
        <Outlet />
      </OrgRouteSync>
    </RequireAuth>
  );
}

export function AppRoutes() {
  return (
    <Routes>
      <Route path="/" element={<RootRedirect />} />
      <Route path="/login" element={<LoginPage />} />
      <Route path="/register" element={<RegisterPage />} />
      <Route path="/reset-password/:token" element={<ResetPasswordPage />} />
      <Route path="/invitations/:token" element={<AcceptInvitePage />} />

      <Route path="/orgs/:orgId" element={<OrgLayout />}>
        <Route index element={<Navigate to="dashboard" replace />} />
        <Route path="dashboard" element={<OverviewPage />} />
        <Route path="projects" element={<ProjectsPage />} />
        <Route path="projects/:projectId" element={<ProjectDetailPage />} />
        <Route path="scans" element={<ScansPage />} />
        <Route path="scans/:scanId" element={<ScanDetailPage />} />
        <Route path="findings" element={<FindingsPage />} />
        <Route path="findings/:findingId" element={<FindingDetailPage />} />
        <Route path="settings/members" element={<TeamSettingsPage />} />
      </Route>

      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

export default function App() {
  return (
    <ThemeProvider>
      <BrowserRouter>
        <AuthProvider>
          <AppRoutes />
        </AuthProvider>
      </BrowserRouter>
    </ThemeProvider>
  );
}
