import { render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setInMemoryAccessToken } from '../api/client';
import { AuthProvider } from '../auth/AuthContext';
import { FindingDetailPage } from '../pages/FindingDetailPage';
import { ThemeProvider } from '../theme/ThemeContext';

const TEST_ORG_ID = 'org-test-1';
const DAST_FINDING_ID = '77777777-7777-7777-7777-777777777701';

function jsonResponse(body, status = 200) {
    return new Response(JSON.stringify(body), {
        status,
        headers: { 'Content-Type': 'application/json' },
    });
}

describe('FindingDetailPage DAST rendering', () => {
    beforeEach(() => {
        setInMemoryAccessToken(null);
    });
    afterEach(() => {
        vi.restoreAllMocks();
        vi.unstubAllGlobals();
    });

    it('renders website (dast) finding evidence and remediation without crashing on depMeta.fixed_versions', async () => {
        vi.stubGlobal('fetch', vi.fn(async (input) => {
            const url = typeof input === 'string' ? input : input.toString();
            if (url === '/api/v1/auth/refresh') {
                return jsonResponse({ access_token: 'test_jwt', expires_in: 900 });
            }
            if (url === '/api/v1/auth/me') {
                return jsonResponse({
                    user: { id: 'user-1', email: 'owner@acme.dev', full_name: 'Owner', created_at: new Date().toISOString() },
                    organizations: [{ id: TEST_ORG_ID, name: 'Acme Labs', slug: 'acme-labs', role: 'owner' }],
                });
            }
            if (url === `/api/v1/orgs/${TEST_ORG_ID}/findings/${DAST_FINDING_ID}`) {
                return jsonResponse({
                    id: DAST_FINDING_ID,
                    organization_id: TEST_ORG_ID,
                    project_id: 'proj-1',
                    project_name: 'Public Site',
                    finding_type: 'dast',
                    severity: 'medium',
                    status: 'open',
                    status_reason: null,
                    rule_id: 'dast-missing-hsts',
                    title: 'Missing Strict-Transport-Security (HSTS) Header',
                    description: 'HTTPS responses omit the HSTS header.',
                    file_path: 'https://example.com/',
                    line_start: null,
                    line_end: null,
                    metadata: {
                        cwe_id: 'CWE-319',
                        owasp: 'A05:2021',
                        confidence: 'high',
                        classification: 'confirmed',
                        evidence_source: 'live_authorized_passive',
                        evidence: 'Strict-Transport-Security header not present',
                        remediation: 'Add Strict-Transport-Security: max-age=31536000; includeSubDomains.',
                    },
                    assigned_to: null,
                    first_seen_at: new Date().toISOString(),
                    last_seen_at: new Date().toISOString(),
                    resolved_at: null,
                });
            }
            if (url.startsWith(`/api/v1/orgs/${TEST_ORG_ID}/findings/${DAST_FINDING_ID}/events`)) {
                return jsonResponse({ data: [], pagination: { page: 1, per_page: 100, total_items: 0, total_pages: 1 } });
            }
            if (url.startsWith(`/api/v1/orgs/${TEST_ORG_ID}/members`)) {
                return jsonResponse({ data: [], pagination: { page: 1, per_page: 100, total_items: 0, total_pages: 1 } });
            }
            return jsonResponse({ error: { code: 'NOT_FOUND', message: 'Not found' } }, 404);
        }));

        render(
            <ThemeProvider>
                <MemoryRouter initialEntries={[`/orgs/${TEST_ORG_ID}/findings/${DAST_FINDING_ID}`]}>
                    <AuthProvider>
                        <Routes>
                            <Route path="/orgs/:orgId/findings/:findingId" element={<FindingDetailPage />}/>
                        </Routes>
                    </AuthProvider>
                </MemoryRouter>
            </ThemeProvider>
        );

        expect(await screen.findByText('Missing Strict-Transport-Security (HSTS) Header')).toBeInTheDocument();
        expect(screen.getByText('CWE-319')).toBeInTheDocument();
        expect(screen.getByText('live_authorized_passive')).toBeInTheDocument();
        expect(screen.getByText('Strict-Transport-Security header not present')).toBeInTheDocument();
        expect(screen.getByText('Add Strict-Transport-Security: max-age=31536000; includeSubDomains.')).toBeInTheDocument();
    });
});
