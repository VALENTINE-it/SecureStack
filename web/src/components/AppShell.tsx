import React, { useEffect, useState } from 'react';
import { Link, NavLink, useNavigate } from 'react-router-dom';
import { useAuth } from '../auth/AuthContext';
import { useTheme } from '../theme/ThemeContext';
import { CommandSearchModal } from './CommandSearchModal';
import { Icon, type IconName } from './Icons';
import { ThemeSwitch } from './ThemeSwitch';

interface NavItem {
  label: string;
  to: string;
  icon: IconName;
  badge?: number;
}

const OUTLINE_BTN_CLS =
  'min-h-11 rounded-lg border border-[#d9e0dc] bg-white px-3 text-sm font-semibold text-[#263b34] transition hover:bg-[#f0f5f2]';

export function AppShell({
  breadcrumb,
  openFindingsCount,
  children,
}: {
  breadcrumb: string;
  openFindingsCount?: number;
  children: React.ReactNode;
}) {
  const { user, organizations, activeOrg, setActiveOrgId, logout } = useAuth();
  const { theme, setTheme } = useTheme();
  const navigate = useNavigate();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [docsOpen, setDocsOpen] = useState(false);
  const [accountMenuOpen, setAccountMenuOpen] = useState(false);

  const orgId = activeOrg?.id ?? '';

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setSearchOpen((prev) => !prev);
      } else if (e.key === 'Escape') {
        setSearchOpen(false);
        setDocsOpen(false);
        setAccountMenuOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const navItems: NavItem[] = orgId
    ? [
        { label: 'Overview', to: `/orgs/${orgId}/dashboard`, icon: 'grid' },
        {
          label: 'Findings',
          to: `/orgs/${orgId}/findings`,
          icon: 'alert',
          badge: openFindingsCount,
        },
        { label: 'Scans', to: `/orgs/${orgId}/scans`, icon: 'activity' },
        { label: 'Projects', to: `/orgs/${orgId}/projects`, icon: 'code' },
        { label: 'Team', to: `/orgs/${orgId}/settings/members`, icon: 'users' },
      ]
    : [];

  const initials = (user?.full_name ?? 'SS')
    .split(' ')
    .map((p) => p[0])
    .join('')
    .slice(0, 2)
    .toUpperCase();

  const orgInitial = (activeOrg?.name ?? 'S').slice(0, 1).toUpperCase();

  const handleOrgSwitch = (nextOrgId: string) => {
    setActiveOrgId(nextOrgId);
    navigate(`/orgs/${nextOrgId}/dashboard`);
  };

  return (
    <div className="min-h-screen bg-[#f3f6f3] text-[#172d25]">
      {sidebarOpen && (
        <button
          type="button"
          className="fixed inset-0 z-30 bg-[#0d211a]/45 lg:hidden"
          onClick={() => setSidebarOpen(false)}
          aria-label="Close menu"
        />
      )}

      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-[232px] flex-col overflow-y-auto border-r border-[#28443a] bg-[#142a23] px-4 pb-5 pt-6 text-white transition-transform lg:visible lg:translate-x-0 ${
          sidebarOpen ? 'visible translate-x-0' : 'invisible -translate-x-full'
        }`}
      >
        <div className="mb-7 flex items-center justify-between px-2">
          <Link
            to={orgId ? `/orgs/${orgId}/dashboard` : '/'}
            className="flex items-center gap-2.5"
          >
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-[#bcef78] text-[#142a23]">
              <Icon name="shield" size={18} />
            </div>
            <span className="text-[17px] font-extrabold tracking-[-0.04em]">
              SecureStack
            </span>
          </Link>
          <button
            type="button"
            onClick={() => setSidebarOpen(false)}
            className="grid min-h-11 min-w-11 place-items-center text-[#d3e3da] lg:hidden"
            aria-label="Close menu"
          >
            <Icon name="x" />
          </button>
        </div>

        <div className="mb-7 rounded-xl border border-[#3c544a] bg-[#20382f] px-3 py-3">
          <div className="flex items-center gap-3">
            <span className="grid size-8 shrink-0 place-items-center rounded-lg bg-[#456454] font-bold text-white">
              {orgInitial}
            </span>
            <div className="min-w-0">
              <p className="truncate text-sm font-bold text-white">
                {activeOrg?.name ?? 'Organization'}
              </p>
              <p className="text-xs text-[#bed0c5]">Workspace</p>
            </div>
          </div>

          {organizations.length > 1 && (
            <select
              aria-label="Active organization"
              value={orgId}
              onChange={(e) => handleOrgSwitch(e.target.value)}
              className="mt-2.5 h-8 w-full rounded-lg border border-[#3c544a] bg-[#142a23] px-2 text-xs font-semibold text-white outline-none focus:border-[#bcef78]"
            >
              {organizations.map((o) => (
                <option key={o.id} value={o.id}>
                  {o.name} ({o.role})
                </option>
              ))}
            </select>
          )}
        </div>

        <p className="mb-2 px-3 font-mono text-xs uppercase tracking-[.13em] text-[#b0c5b8]">
          Workspace
        </p>

        <nav aria-label="Primary navigation" className="space-y-1">
          {navItems.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              onClick={() => setSidebarOpen(false)}
              className={({ isActive }) =>
                `flex min-h-11 w-full items-center gap-3 rounded-lg px-3 text-sm font-bold transition-colors ${
                  isActive
                    ? 'bg-[#bcef78] text-[#172d25]'
                    : 'text-[#d3e3da] hover:bg-[#2b4439]'
                }`
              }
            >
              <Icon name={item.icon} size={17} />
              <span>{item.label}</span>
              {typeof item.badge === 'number' && item.badge > 0 && (
                <span className="ml-auto rounded-md bg-[#304e40] px-2 py-0.5 text-xs font-bold text-white">
                  {item.badge}
                </span>
              )}
            </NavLink>
          ))}
        </nav>

        <div className="mt-7 px-3 font-mono text-xs uppercase tracking-[0.13em] text-[#b0c5b8]">
          Resources
        </div>
        <button
          type="button"
          onClick={() => setDocsOpen(true)}
          className="mt-2 flex min-h-11 w-full items-center gap-3 rounded-lg px-3 text-sm font-bold text-[#d3e3da] transition-colors hover:bg-[#2b4439]"
        >
          <Icon name="file" size={17} />
          Documentation
          <span className="ml-auto rounded bg-[#304e40] px-1.5 py-0.5 text-xs font-bold text-white">
            v1.1
          </span>
        </button>

        <div className="mt-auto pt-8">
          <div className="mb-4 flex items-center gap-2 rounded-lg border border-[#3c544a] px-3 py-3 text-sm font-bold text-[#d3e3da]">
            <span className="size-2 shrink-0 rounded-full bg-[#bcef78]" />
            All systems operational
          </div>

          <div className="relative flex items-center gap-3 border-t border-[#3c544a] px-2 pt-4">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-[#456454] text-xs font-bold text-white">
              {initials}
            </div>
            <div className="min-w-0 flex-1">
              <p className="truncate text-sm font-bold text-white">
                {user?.full_name ?? 'Account'}
              </p>
              <p className="text-sm capitalize text-[#bed0c5]">
                {activeOrg?.role ?? 'member'}
              </p>
            </div>
            <button
              type="button"
              onClick={() => setAccountMenuOpen((v) => !v)}
              className="grid size-11 place-items-center rounded-lg text-[#d3e3da] hover:bg-[#2b4439]"
              aria-label="Account options"
            >
              <Icon name="more" size={17} />
            </button>

            {accountMenuOpen && (
              <div className="absolute bottom-14 right-0 z-50 w-56 rounded-xl border border-[#3c544a] bg-[#19372c] p-2 text-white shadow-2xl">
                <button
                  type="button"
                  onClick={async () => {
                    setAccountMenuOpen(false);
                    await logout();
                    navigate('/login');
                  }}
                  className="flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-xs font-bold text-[#ffb4ae] hover:bg-[#2b4439]"
                >
                  <Icon name="logout" size={14} />
                  Sign out
                </button>
              </div>
            )}
          </div>
        </div>
      </aside>

      <main className="min-h-screen lg:ml-[232px]">
        <header className="sticky top-0 z-20 flex h-[68px] items-center justify-between border-b border-[#dfe6e1] bg-[#f3f6f3]/95 px-4 backdrop-blur-xl sm:px-8 lg:px-9">
          <div className="flex items-center gap-3">
            <button
              type="button"
              className="grid size-11 place-items-center text-[#172d25] lg:hidden"
              onClick={() => setSidebarOpen(true)}
              aria-label="Open menu"
              aria-expanded={sidebarOpen}
            >
              <Icon name="menu" size={21} />
            </button>
            <div className="hidden items-center gap-2 text-sm sm:flex">
              <span className="text-[#50665d]">
                {activeOrg?.name ?? 'Organization'}
              </span>
              <span className="text-[#638276]">/</span>
              <span className="font-bold text-[#172d25]">{breadcrumb}</span>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <ThemeSwitch
              checked={theme === 'light'}
              onChange={(isLight) => setTheme(isLight ? 'light' : 'dark')}
              scale={0.56}
              ariaLabel="Toggle light and dark mode"
            />
            <button
              type="button"
              onClick={() => setSearchOpen(true)}
              className={`${OUTLINE_BTN_CLS} flex items-center gap-2`}
              aria-label="Search workspace"
            >
              <Icon name="search" size={15} />
              <span className="hidden sm:inline">Search</span>
              <kbd className="ml-3 hidden rounded border border-[#dfe6e1] bg-[#f3f6f3] px-1.5 py-0.5 font-mono text-xs text-[#50665d] sm:inline">
                ⌘ K
              </kbd>
            </button>
          </div>
        </header>

        <div className="mx-auto max-w-[1460px] px-4 py-6 sm:px-8 lg:px-9">
          {children}
          <footer className="mt-6 flex flex-wrap items-center justify-between gap-2 border-t border-[#dfe6e1] py-4 text-sm text-[#50665d]">
            <span>SecureStack · Developer-first application security</span>
            <span className="font-mono text-xs">
              API v1 · PostgreSQL 16 · OSV intelligence
            </span>
          </footer>
        </div>
      </main>

      <CommandSearchModal
        open={searchOpen}
        orgId={orgId}
        onClose={() => setSearchOpen(false)}
      />

      {docsOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-[#0d211a]/65 p-4"
          onClick={() => setDocsOpen(false)}
        >
          <div
            className="w-full max-w-lg rounded-2xl border border-[#dfe6e1] bg-white p-6 text-[#172d25] shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between gap-3">
              <h3 className="text-xl font-extrabold tracking-tight text-[#172d25]">
                SecureStack v1.1 Architecture Notes
              </h3>
              <button
                type="button"
                onClick={() => setDocsOpen(false)}
                className={`${OUTLINE_BTN_CLS} grid w-11 shrink-0 place-items-center px-0`}
                aria-label="Close documentation"
              >
                <Icon name="x" size={18} />
              </button>
            </div>
            <ul className="mt-4 space-y-3 text-sm text-[#50665d]">
              <li>
                <strong className="text-[#172d25]">Zero-Prefix Redaction:</strong>{' '}
                All detected secrets are replaced completely with{' '}
                <code className="rounded bg-[#eef4ef] px-1.5 py-0.5 font-mono text-xs text-[#245c43]">
                  [REDACTED]
                </code>{' '}
                in worker memory before storage.
              </li>
              <li>
                <strong className="text-[#172d25]">In-Memory Access JWT:</strong>{' '}
                Access tokens live solely in JS memory with single-flight cookie refresh.
              </li>
              <li>
                <strong className="text-[#172d25]">No SMTP / Out-of-Band Tokens:</strong>{' '}
                Invitations return a one-time link on creation; password resets are minted by operators via{' '}
                <code className="rounded bg-[#eef4ef] px-1.5 py-0.5 font-mono text-xs text-[#245c43]">
                  cmd/admin
                </code>
                .
              </li>
              <li>
                <strong className="text-[#172d25]">Static Scanners & SSRF Guard:</strong>{' '}
                Go/npm/PyPI lockfiles are parsed statically; Git clones run through a pinned-IP CONNECT proxy with submodules disabled.
              </li>
            </ul>
          </div>
        </div>
      )}
    </div>
  );
}
