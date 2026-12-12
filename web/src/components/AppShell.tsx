import React, { useEffect, useState } from 'react';
import { NavLink, useNavigate } from 'react-router-dom';
import { isLiveApiMode } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { useTheme } from '../theme/ThemeContext';
import type { Role } from '../types/api';
import { CommandSearchModal } from './CommandSearchModal';
import { Icon, type IconName } from './Icons';
import { ThemeSwitch } from './ThemeSwitch';

interface NavItem {
  label: string;
  to: string;
  icon: IconName;
  badge?: number;
}

export function AppShell({
  breadcrumb,
  openFindingsCount,
  children,
}: {
  breadcrumb: string;
  openFindingsCount?: number;
  children: React.ReactNode;
}) {
  const { user, organizations, activeOrg, setActiveOrgId, logout, switchDemoRole } =
    useAuth();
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

  const handleOrgSwitch = (nextOrgId: string) => {
    setActiveOrgId(nextOrgId);
    navigate(`/orgs/${nextOrgId}/dashboard`);
  };

  return (
    <div className="min-h-screen bg-[#f7f7f5] text-[#27282f]">
      {sidebarOpen && (
        <button
          type="button"
          className="fixed inset-0 z-30 bg-[#10121a]/35 lg:hidden"
          onClick={() => setSidebarOpen(false)}
          aria-label="Close menu"
        />
      )}

      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-[248px] flex-col border-r border-[#e9e8e5] bg-[#fafaf8] px-4 pb-5 pt-6 transition-transform lg:translate-x-0 ${
          sidebarOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="mb-6 flex items-center justify-between px-2">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-[10px] bg-[#6553d9] text-white shadow-[0_5px_14px_rgba(101,83,217,.25)]">
              <Icon name="shield" size={18} />
            </div>
            <span className="text-[16px] font-bold tracking-[-0.02em] text-[#202128]">
              SecureStack
            </span>
          </div>
          <button
            type="button"
            onClick={() => setSidebarOpen(false)}
            className="text-[#777982] lg:hidden"
            aria-label="Close menu"
          >
            <Icon name="x" />
          </button>
        </div>

        {organizations.length > 1 && (
          <div className="mb-5 px-1">
            <select
              aria-label="Active organization"
              value={orgId}
              onChange={(e) => handleOrgSwitch(e.target.value)}
              className="h-8 w-full rounded-xl border border-[#e7e5df] bg-white px-2.5 text-xs font-semibold text-[#34353c] outline-none focus:border-[#6553d9]"
            >
              {organizations.map((o) => (
                <option key={o.id} value={o.id}>
                  {o.name} ({o.role})
                </option>
              ))}
            </select>
          </div>
        )}

        <nav aria-label="Primary navigation" className="space-y-1">
          {navItems.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              onClick={() => setSidebarOpen(false)}
              className={({ isActive }) =>
                `flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-[13px] font-semibold transition-colors ${
                  isActive
                    ? 'bg-[#edeafc] text-[#5b48cb]'
                    : 'text-[#676972] hover:bg-[#f0efec] hover:text-[#292a31]'
                }`
              }
            >
              <Icon name={item.icon} size={17} />
              <span>{item.label}</span>
              {typeof item.badge === 'number' && item.badge > 0 && (
                <span className="ml-auto rounded-full bg-white px-2 py-0.5 text-[10px] font-bold text-[#6250d1] shadow-sm">
                  {item.badge}
                </span>
              )}
            </NavLink>
          ))}
        </nav>

        <div className="mt-7 px-3 text-[10px] font-bold uppercase tracking-[0.13em] text-[#aaa9ae]">
          Workspace
        </div>
        <button
          type="button"
          onClick={() => setDocsOpen(true)}
          className="mt-2 flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-[13px] font-semibold text-[#666872] hover:bg-[#f0efec]"
        >
          <Icon name="file" size={17} />
          Documentation
          <span className="ml-auto rounded bg-[#e5f3ed] px-1.5 py-0.5 text-[9px] font-bold text-[#33806a]">
            v1.1
          </span>
        </button>

        <div className="mt-auto">
          <div className="mx-1 mb-4 rounded-2xl border border-[#e7e5df] bg-white p-3.5 shadow-[0_8px_30px_rgba(30,32,40,.04)]">
            <div className="mb-2 flex items-center justify-between">
              <div className="flex items-center gap-2 text-[11px] font-bold text-[#34353c]">
                <span className="h-2 w-2 rounded-full bg-[#40a17d] shadow-[0_0_0_3px_#e6f4ee]" />
                All systems operational
              </div>
              <span className="font-mono text-[10px] text-[#999a9f]">99.99%</span>
            </div>
            <div className="h-1 overflow-hidden rounded-full bg-[#eeede9]">
              <div className="h-full w-full bg-[#44a784]" />
            </div>
          </div>

          <div className="relative flex items-center gap-3 border-t border-[#e8e7e3] px-2 pt-4">
            <div className="flex h-9 w-9 items-center justify-center rounded-full bg-[#2c303c] text-[11px] font-bold text-white">
              {initials}
            </div>
            <div className="min-w-0 flex-1">
              <p className="truncate text-[12px] font-bold text-[#34353c]">
                {user?.full_name ?? 'Account'}
              </p>
              <p className="text-[11px] capitalize text-[#92939a]">
                {activeOrg?.role ?? 'member'}
              </p>
            </div>
            <button
              type="button"
              onClick={() => setAccountMenuOpen((v) => !v)}
              className="rounded-lg p-1 text-[#898a91] hover:bg-[#f0efec]"
              aria-label="Account options"
            >
              <Icon name="more" size={17} />
            </button>

            {accountMenuOpen && (
              <div className="absolute bottom-14 right-0 z-50 w-56 rounded-2xl border border-[#e8e7e3] bg-white p-2 shadow-xl">
                {!isLiveApiMode() && activeOrg && (
                  <div className="border-b border-[#f0efec] px-2 pb-2 mb-1">
                    <p className="mb-1.5 text-[10px] font-bold uppercase tracking-wider text-[#9a9ba1]">
                      Preview RBAC Role
                    </p>
                    <div className="grid grid-cols-2 gap-1">
                      {(['owner', 'admin', 'member', 'viewer'] as Role[]).map((r) => (
                        <button
                          key={r}
                          type="button"
                          onClick={() => {
                            switchDemoRole(r);
                            setAccountMenuOpen(false);
                          }}
                          className={`rounded-lg px-2 py-1 text-[11px] font-semibold capitalize ${
                            activeOrg.role === r
                              ? 'bg-[#edeafc] text-[#5b48cb]'
                              : 'text-[#5e5f66] hover:bg-[#f6f5f2]'
                          }`}
                        >
                          {r}
                        </button>
                      ))}
                    </div>
                  </div>
                )}
                <button
                  type="button"
                  onClick={async () => {
                    setAccountMenuOpen(false);
                    await logout();
                    navigate('/login');
                  }}
                  className="flex w-full items-center gap-2 rounded-xl px-2.5 py-2 text-xs font-semibold text-[#bc4e49] hover:bg-[#fbe9e8]"
                >
                  <Icon name="logout" size={14} />
                  Sign out
                </button>
              </div>
            )}
          </div>
        </div>
      </aside>

      <main className="min-h-screen lg:ml-[248px]">
        <header className="sticky top-0 z-20 flex h-[68px] items-center justify-between border-b border-[#e8e7e4] bg-[#f7f7f5]/90 px-5 backdrop-blur-xl sm:px-8 lg:px-10">
          <div className="flex items-center gap-3">
            <button
              type="button"
              className="text-[#565861] lg:hidden"
              onClick={() => setSidebarOpen(true)}
              aria-label="Open menu"
            >
              <Icon name="menu" size={21} />
            </button>
            <div className="hidden items-center gap-2 text-[12px] sm:flex">
              <span className="font-medium text-[#9a9ba1]">
                {activeOrg?.name ?? 'Organization'}
              </span>
              <span className="text-[#c5c5c7]">/</span>
              <span className="font-semibold text-[#41424a]">{breadcrumb}</span>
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
              className="hidden h-9 items-center gap-2 rounded-xl border border-[#deddd9] bg-white px-3 text-[12px] font-medium text-[#787980] shadow-sm hover:border-[#c8c7c2] sm:flex"
            >
              <Icon name="search" size={15} />
              Search
              <kbd className="ml-5 rounded border border-[#e2e1de] bg-[#f8f8f6] px-1.5 py-0.5 font-sans text-[10px] text-[#999a9e]">
                ⌘ K
              </kbd>
            </button>
            <button
              type="button"
              onClick={() => setDocsOpen(true)}
              className="flex h-9 w-9 items-center justify-center rounded-xl border border-[#deddd9] bg-white text-[#777880] shadow-sm hover:bg-[#fafaf8]"
              aria-label="Help"
            >
              <Icon name="help" size={16} />
            </button>
            {orgId && (
              <button
                type="button"
                onClick={() => navigate(`/orgs/${orgId}/settings/members`)}
                className="flex h-9 w-9 items-center justify-center rounded-xl border border-[#deddd9] bg-white text-[#777880] shadow-sm hover:bg-[#fafaf8]"
                aria-label="Settings"
              >
                <Icon name="settings" size={16} />
              </button>
            )}
          </div>
        </header>

        <div className="mx-auto max-w-[1400px] px-5 py-7 sm:px-8 lg:px-10 lg:py-9">
          {children}
          <footer className="mt-10 flex flex-col gap-2 border-t border-[#e7e6e2] py-5 text-[11px] text-[#a0a1a6] sm:flex-row sm:items-center sm:justify-between">
            <span>SecureStack · Developer-first application security</span>
            <span className="font-mono">API v1 · PostgreSQL 16 · OSV online</span>
          </footer>
        </div>
      </main>

      <CommandSearchModal
        open={searchOpen}
        orgId={orgId}
        onClose={() => setSearchOpen(false)}
      />

      {docsOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-[#10121a]/45 p-4">
          <div className="w-full max-w-lg rounded-2xl border border-[#e8e7e3] bg-white p-6 shadow-2xl">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-bold text-[#25262d]">
                SecureStack v1.1 Architecture Notes
              </h3>
              <button
                type="button"
                onClick={() => setDocsOpen(false)}
                className="rounded-lg p-1.5 text-[#777982] hover:bg-[#f0efec]"
              >
                <Icon name="x" size={18} />
              </button>
            </div>
            <ul className="mt-4 space-y-2.5 text-xs text-[#5e5f66]">
              <li>
                <strong className="text-[#25262d]">Zero-Prefix Redaction:</strong>{' '}
                All detected secrets are replaced completely with{' '}
                <code className="rounded bg-[#f3f2ef] px-1 py-0.5 font-mono">
                  [REDACTED]
                </code>{' '}
                in worker memory before storage.
              </li>
              <li>
                <strong className="text-[#25262d]">In-Memory Access JWT:</strong>{' '}
                Access tokens live solely in JS memory with single-flight cookie refresh.
              </li>
              <li>
                <strong className="text-[#25262d]">No SMTP / Out-of-Band Tokens:</strong>{' '}
                Invitations return a one-time link on creation; password resets are minted by operators via{' '}
                <code className="rounded bg-[#f3f2ef] px-1 py-0.5 font-mono">
                  cmd/admin
                </code>
                .
              </li>
              <li>
                <strong className="text-[#25262d]">Static Scanners & SSRF Guard:</strong>{' '}
                Go/npm/PyPI lockfiles are parsed statically; Git clones run through a pinned-IP CONNECT proxy with submodules disabled.
              </li>
            </ul>
          </div>
        </div>
      )}
    </div>
  );
}
