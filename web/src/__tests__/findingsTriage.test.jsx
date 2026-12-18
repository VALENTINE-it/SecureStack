import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setInMemoryAccessToken } from '../api/client';
import { AuthProvider } from '../auth/AuthContext';
import { FindingDetailPage } from '../pages/FindingDetailPage';
import { ThemeProvider } from '../theme/ThemeContext';
const TEST_ORG_ID = 'org-test-1';
const SECRET_FINDING_ID = '66666666-6666-6666-6666-666666666601';
function jsonResponse(body, status = 200) {
    return new Response(JSON.stringify(body), {
        status,
        headers: { 'Content-Type': 'application/json' },
    });
}
function setupApiMock(role) {
    let finding = {
        id: SECRET_FINDING_ID,
        organization_id: TEST_ORG_ID,
        project_id: 'proj-1',
        project_name: 'core-service',
        first_seen_scan_id: 'scan-1',
        last_seen_scan_id: 'scan-1',
        finding_type: 'secret',
        severity: 'critical',
        status: 'open',
        status_reason: null,
        rule_id: 'aws-access-key-id',
        title: 'Hardcoded Cloud IAM Access Key',
        description: 'Detected an embedded cloud IAM access key credential.',
        file_path: 'internal/config/storage.go',
        line_start: 24,
        line_end: 24,
        metadata: {
            redacted_preview: '[REDACTED]',
            redacted_snippet: 'const storageAccessKey = "[REDACTED]"',
        },
        assigned_to: null,
        first_seen_at: new Date().toISOString(),
        last_seen_at: new Date().toISOString(),
        resolved_at: null,
    };
    const events = [];
    vi.stubGlobal('fetch', vi.fn(async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        const method = (init?.method ?? 'GET').toUpperCase();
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
                        role,
                    },
                ],
            });
        }
        if (url === `/api/v1/orgs/${TEST_ORG_ID}/findings/${SECRET_FINDING_ID}` &&
            method === 'GET') {
            return jsonResponse(finding);
        }
        if (url === `/api/v1/orgs/${TEST_ORG_ID}/findings/${SECRET_FINDING_ID}` &&
            method === 'PATCH') {
            const patch = JSON.parse(String(init?.body ?? '{}'));
            finding = {
                ...finding,
                status: patch.status ?? finding.status,
                status_reason: patch.status_reason !== undefined
                    ? patch.status_reason
                    : finding.status_reason,
                assigned_to: patch.assigned_to !== undefined
                    ? patch.assigned_to
                    : finding.assigned_to,
            };
            events.push({
                id: `evt-${events.length + 1}`,
                organization_id: TEST_ORG_ID,
                finding_id: SECRET_FINDING_ID,
                actor_user_id: 'user-1',
                actor_name: 'Test Engineer',
                scan_id: null,
                event_type: 'status_changed',
                payload: {
                    to_status: finding.status,
                    reason: finding.status_reason,
                },
                created_at: new Date().toISOString(),
            });
            return jsonResponse(finding);
        }
        if (url.startsWith(`/api/v1/orgs/${TEST_ORG_ID}/findings/${SECRET_FINDING_ID}/events`)) {
            return jsonResponse({
                data: events,
                pagination: {
                    page: 1,
                    per_page: 100,
                    total_items: events.length,
                    total_pages: 1,
                },
            });
        }
        if (url.startsWith(`/api/v1/orgs/${TEST_ORG_ID}/members`)) {
            return jsonResponse({
                data: [
                    {
                        user_id: 'user-1',
                        email: 'engineer@company.dev',
                        full_name: 'Test Engineer',
                        role,
                        joined_at: new Date().toISOString(),
                    },
                ],
                pagination: { page: 1, per_page: 100, total_items: 1, total_pages: 1 },
            });
        }
        return jsonResponse({ error: { code: 'NOT_FOUND', message: 'Not found' } }, 404);
    }));
}
describe('FindingDetailPage triage & redaction', () => {
    beforeEach(() => {
        setInMemoryAccessToken(null);
    });
    afterEach(() => {
        vi.restoreAllMocks();
        vi.unstubAllGlobals();
    });
    it('displays zero-prefix [REDACTED] snippet and requires status_reason for false_positive', async () => {
        setupApiMock('owner');
        render(<ThemeProvider>
        <MemoryRouter initialEntries={[`/orgs/${TEST_ORG_ID}/findings/${SECRET_FINDING_ID}`]}>
          <AuthProvider>
            <Routes>
              <Route path="/orgs/:orgId/findings/:findingId" element={<FindingDetailPage />}/>
            </Routes>
          </AuthProvider>
        </MemoryRouter>
      </ThemeProvider>);
        expect(await screen.findByText('Hardcoded Cloud IAM Access Key')).toBeInTheDocument();
        // Zero-prefix redaction invariant
        expect(screen.getByText('[REDACTED]')).toBeInTheDocument();
        expect(screen.getByText('const storageAccessKey = "[REDACTED]"')).toBeInTheDocument();
        const statusSelect = screen.getByLabelText(/^Status$/i);
        fireEvent.change(statusSelect, { target: { value: 'false_positive' } });
        fireEvent.click(screen.getByRole('button', { name: /Update finding/i }));
        expect(await screen.findByRole('alert')).toHaveTextContent(/status_reason is required/i);
        fireEvent.change(screen.getByLabelText(/Status reason/i), {
            target: { value: 'Synthetic test key verified non-active' },
        });
        fireEvent.click(screen.getByRole('button', { name: /Update finding/i }));
        await waitFor(() => {
            expect(screen.queryByRole('alert')).not.toBeInTheDocument();
            expect(screen.getByText('False positive')).toBeInTheDocument();
        });
    });
    it('hides triage mutation controls for viewer role', async () => {
        setupApiMock('viewer');
        render(<ThemeProvider>
        <MemoryRouter initialEntries={[`/orgs/${TEST_ORG_ID}/findings/${SECRET_FINDING_ID}`]}>
          <AuthProvider>
            <Routes>
              <Route path="/orgs/:orgId/findings/:findingId" element={<FindingDetailPage />}/>
            </Routes>
          </AuthProvider>
        </MemoryRouter>
      </ThemeProvider>);
        expect(await screen.findByText(/Read-only access \(`viewer`\)/i)).toBeInTheDocument();
        expect(screen.queryByRole('button', { name: /Update finding/i })).not.toBeInTheDocument();
    });
});
