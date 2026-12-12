import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from 'react';
import {
  api,
  isLiveApiMode,
  refreshTokenSingleFlight,
  setInMemoryAccessToken,
  setMockActiveRole,
  setOnSessionInvalidated,
} from '../api/client';
import type { OrganizationSummary, Role, User } from '../types/api';

export type RbacAction =
  | 'view'
  | 'triage'
  | 'comment'
  | 'scan:trigger'
  | 'project:manage'
  | 'invite:manage'
  | 'owner:assign'
  | 'org:update'
  | 'org:delete';

const ROLE_ALLOW: Record<RbacAction, Role[]> = {
  view: ['owner', 'admin', 'member', 'viewer'],
  triage: ['owner', 'admin', 'member'],
  comment: ['owner', 'admin', 'member'],
  'scan:trigger': ['owner', 'admin', 'member'],
  'project:manage': ['owner', 'admin'],
  'invite:manage': ['owner', 'admin'],
  'owner:assign': ['owner'],
  'org:update': ['owner', 'admin'],
  'org:delete': ['owner'],
};

interface AuthContextValue {
  loading: boolean;
  authenticated: boolean;
  user: User | null;
  organizations: OrganizationSummary[];
  activeOrg: OrganizationSummary | null;
  setActiveOrgId: (orgId: string) => void;
  can: (action: RbacAction, orgId?: string) => boolean;
  login: (email: string, password: string) => Promise<void>;
  register: (email: string, password: string, fullName: string) => Promise<void>;
  logout: () => Promise<void>;
  refreshProfile: () => Promise<void>;
  switchDemoRole: (role: Role) => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [loading, setLoading] = useState(true);
  const [user, setUser] = useState<User | null>(null);
  const [organizations, setOrganizations] = useState<OrganizationSummary[]>([]);
  const [activeOrgId, setActiveOrgId] = useState<string>('');

  const loadProfile = useCallback(async () => {
    const me = await api.getMe();
    setUser(me.user);
    setOrganizations(me.organizations);
    setActiveOrgId((prev) =>
      prev && me.organizations.some((o) => o.id === prev)
        ? prev
        : me.organizations[0]?.id ?? '',
    );
  }, []);

  useEffect(() => {
    setOnSessionInvalidated(() => {
      setUser(null);
      setOrganizations([]);
      setActiveOrgId('');
    });

    let active = true;
    (async () => {
      try {
        if (isLiveApiMode()) {
          const token = await refreshTokenSingleFlight();
          if (token && active) {
            await loadProfile();
          }
        } else {
          setInMemoryAccessToken('mock_jwt_initial');
          if (active) {
            await loadProfile();
          }
        }
      } catch {
        if (active) {
          setUser(null);
        }
      } finally {
        if (active) setLoading(false);
      }
    })();

    return () => {
      active = false;
      setOnSessionInvalidated(null);
    };
  }, [loadProfile]);

  const login = useCallback(
    async (email: string, password: string) => {
      await api.login(email, password);
      await loadProfile();
    },
    [loadProfile],
  );

  const register = useCallback(
    async (email: string, password: string, fullName: string) => {
      await api.register(email, password, fullName);
      await loadProfile();
    },
    [loadProfile],
  );

  const logout = useCallback(async () => {
    await api.logout();
    setUser(null);
    setOrganizations([]);
    setActiveOrgId('');
  }, []);

  const activeOrg = useMemo(
    () => organizations.find((o) => o.id === activeOrgId) ?? organizations[0] ?? null,
    [organizations, activeOrgId],
  );

  const can = useCallback(
    (action: RbacAction, orgId?: string) => {
      const target = orgId
        ? organizations.find((o) => o.id === orgId)
        : activeOrg;
      if (!target) return false;
      return ROLE_ALLOW[action].includes(target.role);
    },
    [organizations, activeOrg],
  );

  const switchDemoRole = useCallback(
    (role: Role) => {
      if (isLiveApiMode() || !activeOrg) return;
      setMockActiveRole(activeOrg.id, role);
      setOrganizations((prev) =>
        prev.map((o) => (o.id === activeOrg.id ? { ...o, role } : o)),
      );
    },
    [activeOrg],
  );

  const value = useMemo<AuthContextValue>(
    () => ({
      loading,
      authenticated: Boolean(user),
      user,
      organizations,
      activeOrg,
      setActiveOrgId,
      can,
      login,
      register,
      logout,
      refreshProfile: loadProfile,
      switchDemoRole,
    }),
    [
      loading,
      user,
      organizations,
      activeOrg,
      can,
      login,
      register,
      logout,
      loadProfile,
      switchDemoRole,
    ],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
