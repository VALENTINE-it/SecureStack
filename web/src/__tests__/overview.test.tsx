import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it } from 'vitest';
import { resetMockState } from '../api/client';
import { DEMO_ORG_ID } from '../api/mockData';
import { AuthProvider } from '../auth/AuthContext';
import { OverviewPage } from '../pages/OverviewPage';

describe('OverviewPage', () => {
  beforeEach(() => {
    resetMockState();
  });

  it('renders KPI cards, finding trend, advisory intelligence, and projects at risk', async () => {
    render(
      <MemoryRouter initialEntries={[`/orgs/${DEMO_ORG_ID}/dashboard`]}>
        <AuthProvider>
          <Routes>
            <Route path="/orgs/:orgId/dashboard" element={<OverviewPage />} />
          </Routes>
        </AuthProvider>
      </MemoryRouter>,
    );

    expect(
      await screen.findByRole('heading', { name: /Security overview/i }),
    ).toBeInTheDocument();

    await waitFor(() => {
      expect(screen.getAllByText('28').length).toBeGreaterThanOrEqual(1);
      expect(screen.getByText('184,291')).toBeInTheDocument();
    });

    expect(
      screen.getByRole('heading', { name: /Finding trend/i }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole('heading', { name: /Advisory intelligence/i }),
    ).toBeInTheDocument();
    expect(screen.getByText('Fresh')).toBeInTheDocument();
    expect(screen.getByText('api-gateway')).toBeInTheDocument();
    expect(screen.getByText('customer-portal')).toBeInTheDocument();
  });
});
