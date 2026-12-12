import React, { useEffect } from 'react';
import { Navigate, useLocation, useParams } from 'react-router-dom';
import { PinwheelLoader } from '../components/PinwheelLoader';
import { useAuth } from './AuthContext';

export function RequireAuth({ children }: { children: React.ReactNode }) {
  const { loading, authenticated } = useAuth();
  const location = useLocation();

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#f7f7f5]">
        <PinwheelLoader label="Verifying session…" />
      </div>
    );
  }

  if (!authenticated) {
    return <Navigate to="/login" state={{ from: location.pathname }} replace />;
  }

  return <>{children}</>;
}

export function OrgRouteSync({ children }: { children: React.ReactNode }) {
  const { orgId } = useParams<{ orgId: string }>();
  const { organizations, setActiveOrgId } = useAuth();

  useEffect(() => {
    if (orgId && organizations.some((o) => o.id === orgId)) {
      setActiveOrgId(orgId);
    }
  }, [orgId, organizations, setActiveOrgId]);

  if (orgId && organizations.length > 0 && !organizations.some((o) => o.id === orgId)) {
    return (
      <div className="flex min-h-[60vh] flex-col items-center justify-center p-8 text-center">
        <p className="font-mono text-xs uppercase tracking-widest text-[#96979c]">
          404 · Not Found
        </p>
        <h2 className="mt-2 text-xl font-bold text-[#25262d]">
          Organization unavailable
        </h2>
        <p className="mt-1 max-w-md text-sm text-[#86878d]">
          This organization does not exist, has been soft-deleted, or you do not have membership access.
        </p>
      </div>
    );
  }

  return <>{children}</>;
}
