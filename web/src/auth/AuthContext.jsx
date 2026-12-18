import React, { createContext, useCallback, useContext, useEffect, useMemo, useState, } from 'react';
import { api, refreshTokenSingleFlight, setOnSessionInvalidated, } from '../api/client';
const ROLE_ALLOW = {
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
const AuthContext = createContext(null);
export function AuthProvider({ children }) {
    const [loading, setLoading] = useState(true);
    const [user, setUser] = useState(null);
    const [organizations, setOrganizations] = useState([]);
    const [activeOrgId, setActiveOrgId] = useState('');
    const loadProfile = useCallback(async () => {
        const me = await api.getMe();
        setUser(me.user);
        setOrganizations(me.organizations);
        setActiveOrgId((prev) => prev && me.organizations.some((o) => o.id === prev)
            ? prev
            : me.organizations[0]?.id ?? '');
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
                const token = await refreshTokenSingleFlight();
                if (token && active) {
                    await loadProfile();
                }
            }
            catch {
                if (active) {
                    setUser(null);
                }
            }
            finally {
                if (active)
                    setLoading(false);
            }
        })();
        return () => {
            active = false;
            setOnSessionInvalidated(null);
        };
    }, [loadProfile]);
    const login = useCallback(async (email, password) => {
        await api.login(email, password);
        await loadProfile();
    }, [loadProfile]);
    const register = useCallback(async (email, password, fullName) => {
        await api.register(email, password, fullName);
        await loadProfile();
    }, [loadProfile]);
    const logout = useCallback(async () => {
        await api.logout();
        setUser(null);
        setOrganizations([]);
        setActiveOrgId('');
    }, []);
    const activeOrg = useMemo(() => organizations.find((o) => o.id === activeOrgId) ?? organizations[0] ?? null, [organizations, activeOrgId]);
    const can = useCallback((action, orgId) => {
        const target = orgId
            ? organizations.find((o) => o.id === orgId)
            : activeOrg;
        if (!target)
            return false;
        return ROLE_ALLOW[action].includes(target.role);
    }, [organizations, activeOrg]);
    const value = useMemo(() => ({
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
    }), [
        loading,
        user,
        organizations,
        activeOrg,
        can,
        login,
        register,
        logout,
        loadProfile,
    ]);
    return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
export function useAuth() {
    const ctx = useContext(AuthContext);
    if (!ctx)
        throw new Error('useAuth must be used inside AuthProvider');
    return ctx;
}
