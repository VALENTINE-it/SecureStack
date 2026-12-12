import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { api, resetMockState } from '../api/client';
import { AuthProvider } from '../auth/AuthContext';
import { LoginPage } from '../pages/LoginPage';

describe('LoginPage credential hygiene', () => {
  beforeEach(() => {
    resetMockState();
    vi.restoreAllMocks();
  });

  it('starts with empty email and password fields and no hardcoded dev credentials', async () => {
    render(
      <MemoryRouter initialEntries={['/login']}>
        <AuthProvider>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
          </Routes>
        </AuthProvider>
      </MemoryRouter>,
    );

    const emailInput = screen.getByLabelText(/Work email/i) as HTMLInputElement;
    const passwordInput = screen.getByLabelText(/Password/i) as HTMLInputElement;

    expect(emailInput.value).toBe('');
    expect(passwordInput.value).toBe('');
    expect(document.body.textContent ?? '').not.toContain('alex@acmelabs.dev');
    expect(document.body.textContent ?? '').not.toContain(
      'correct-horse-battery-staple',
    );
  });

  it('submits user-entered login credentials normally', async () => {
    const loginSpy = vi.spyOn(api, 'login');

    render(
      <MemoryRouter initialEntries={['/login']}>
        <AuthProvider>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route path="/" element={<div>Dashboard Redirect</div>} />
          </Routes>
        </AuthProvider>
      </MemoryRouter>,
    );

    const emailInput = screen.getByLabelText(/Work email/i);
    const passwordInput = screen.getByLabelText(/Password/i);

    fireEvent.change(emailInput, { target: { value: 'engineer@company.dev' } });
    fireEvent.change(passwordInput, {
      target: { value: 'valid-long-test-password-123' },
    });
    fireEvent.click(screen.getByRole('button', { name: /^Sign in$/i }));

    await waitFor(() => {
      expect(loginSpy).toHaveBeenCalledWith(
        'engineer@company.dev',
        'valid-long-test-password-123',
      );
    });
  });
});
