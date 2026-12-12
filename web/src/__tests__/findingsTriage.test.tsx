import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it } from 'vitest';
import { resetMockState, setMockActiveRole } from '../api/client';
import { DEMO_ORG_ID } from '../api/mockData';
import { AuthProvider } from '../auth/AuthContext';
import { FindingDetailPage } from '../pages/FindingDetailPage';

const SECRET_FINDING_ID = '66666666-6666-6666-6666-666666666601';

describe('FindingDetailPage triage & redaction', () => {
  beforeEach(() => {
    resetMockState();
  });

  it('displays zero-prefix [REDACTED] snippet and requires status_reason for false_positive', async () => {
    const user = userEvent.setup();

    render(
      <MemoryRouter
        initialEntries={[`/orgs/${DEMO_ORG_ID}/findings/${SECRET_FINDING_ID}`]}
      >
        <AuthProvider>
          <Routes>
            <Route
              path="/orgs/:orgId/findings/:findingId"
              element={<FindingDetailPage />}
            />
          </Routes>
        </AuthProvider>
      </MemoryRouter>,
    );

    expect(
      await screen.findByText('Hardcoded Cloud IAM Access Key'),
    ).toBeInTheDocument();

    // Zero-prefix redaction invariant
    expect(screen.getByText('[REDACTED]')).toBeInTheDocument();
    expect(
      screen.getByText('const storageAccessKey = "[REDACTED]"'),
    ).toBeInTheDocument();

    const statusSelect = screen.getByLabelText(/^Status$/i);
    await user.selectOptions(statusSelect, 'false_positive');
    await user.click(screen.getByRole('button', { name: /Update finding/i }));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      /status_reason is required/i,
    );

    await user.type(
      screen.getByLabelText(/Status reason/i),
      'Synthetic test key verified non-active',
    );
    await user.click(screen.getByRole('button', { name: /Update finding/i }));

    await waitFor(() => {
      expect(screen.queryByRole('alert')).not.toBeInTheDocument();
      expect(screen.getByText('False positive')).toBeInTheDocument();
    });
  });

  it('hides triage mutation controls for viewer role', async () => {
    setMockActiveRole(DEMO_ORG_ID, 'viewer');

    render(
      <MemoryRouter
        initialEntries={[`/orgs/${DEMO_ORG_ID}/findings/${SECRET_FINDING_ID}`]}
      >
        <AuthProvider>
          <Routes>
            <Route
              path="/orgs/:orgId/findings/:findingId"
              element={<FindingDetailPage />}
            />
          </Routes>
        </AuthProvider>
      </MemoryRouter>,
    );

    expect(
      await screen.findByText(/Read-only access \(`viewer`\)/i),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: /Update finding/i }),
    ).not.toBeInTheDocument();
  });
});
