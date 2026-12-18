import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setInMemoryAccessToken } from '../api/client';
import { AuthProvider } from '../auth/AuthContext';
import { OverviewPage } from '../pages/OverviewPage';
import { ThemeProvider } from '../theme/ThemeContext';
const TEST_ORG_ID = 'org-test-1';
function jsonResponse(body, status = 200) {
    return new Response(JSON.stringify(body), {
        status,
        headers: { 'Content-Type': 'application/json' },
    });
}
describe('OverviewPage', () => {
    beforeEach(() => {
        setInMemoryAccessToken(null);
        vi.stubGlobal('fetch', vi.fn(async (input) => {
            const url = typeof input === 'string' ? input : input.toString();
            if (url === '/api/v1/auth/refresh') {
                return jsonResponse({ access_token: 'test_jwt', expires_in: 900 });
            }
            if (url === '/api/v1/auth/me') {
                return jsonResponse({
                    user: {
                        id: 'user-1',
                        email: 'engineer@company.dev',
                        full_name: 'Test Engineer',
                        created_at: new Date().toISOString(),
                    },
                    organizations: [
                        {
                            id: TEST_ORG_ID,
                            name: 'Engineering Org',
                            slug: 'engineering-org',
                            role: 'owner',
                        },
                    ],
                });
            }
            if (url.startsWith(`/api/v1/orgs/${TEST_ORG_ID}/dashboard/summary`)) {
                return jsonResponse({
                    scope: {
                        organization_id: TEST_ORG_ID,
                        project_id: null,
                        days: 30,
                    },
                    open_findings_total: 28,
                    open_by_severity: {
                        critical: 4,
                        high: 11,
                        medium: 13,
                        low: 0,
                        info: 0,
                    },
                    open_by_type: { dependency: 23, secret: 5 },
                    recent_scans: [],
                    top_affected_projects: [
                        {
                            project_id: 'proj-1',
                            project_name: 'core-service',
                            branch: 'main',
                            critical_count: 3,
                            high_count: 4,
                            open_total: 12,
                            last_scan_at: new Date().toISOString(),
                        },
                        {
                            project_id: 'proj-2',
                            project_name: 'web-client',
                            branch: 'production',
                            critical_count: 1,
                            high_count: 4,
                            open_total: 9,
                            last_scan_at: new Date().toISOString(),
                        },
                    ],
                    advisory_intelligence: {
                        freshness_status: 'fresh',
                        active_version: 12,
                        source_mode: 'online',
                        last_synced_at: new Date().toISOString(),
                        advisory_count: 184291,
                        stale_after_hours: 48,
                    },
                    trend: [
                        { date: '2026-12-10', opened_count: 20, resolved_count: 5 },
                        { date: '2026-12-18', opened_count: 28, resolved_count: 10 },
                    ],
                });
            }
            return jsonResponse({ error: { code: 'NOT_FOUND', message: 'Not found' } }, 404);
        }));
    });
    afterEach(() => {
        vi.restoreAllMocks();
        vi.unstubAllGlobals();
    });
    it('renders KPI cards, finding trend, advisory intelligence, and projects at risk', async () => {
        render(<ThemeProvider>
        <MemoryRouter initialEntries={[`/orgs/${TEST_ORG_ID}/dashboard`]}>
          <AuthProvider>
            <Routes>
              <Route path="/orgs/:orgId/dashboard" element={<OverviewPage />}/>
            </Routes>
          </AuthProvider>
        </MemoryRouter>
      </ThemeProvider>);
        expect(await screen.findByRole('heading', { name: /Security overview/i })).toBeInTheDocument();
        await waitFor(() => {
            expect(screen.getAllByText('28').length).toBeGreaterThanOrEqual(1);
            expect(screen.getByText('184,291')).toBeInTheDocument();
        });
        expect(screen.getByRole('heading', { name: /Finding trend/i })).toBeInTheDocument();
        expect(screen.getByRole('heading', { name: /Advisory intelligence/i })).toBeInTheDocument();
        expect(screen.getByText('Fresh')).toBeInTheDocument();
        expect(screen.getByText('core-service')).toBeInTheDocument();
        expect(screen.getByText('web-client')).toBeInTheDocument();
    });
});
