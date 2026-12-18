import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api, setInMemoryAccessToken } from '../api/client';
import { AuthProvider } from '../auth/AuthContext';
import { LoginPage } from '../pages/LoginPage';
describe('LoginPage credential hygiene', () => {
    beforeEach(() => {
        setInMemoryAccessToken(null);
        vi.stubGlobal('fetch', vi.fn(async () => new Response(null, { status: 401 })));
    });
    afterEach(() => {
        vi.restoreAllMocks();
        vi.unstubAllGlobals();
    });
    it('starts with empty email and password fields and no hardcoded dev credentials', async () => {
        render(<MemoryRouter initialEntries={['/login']}>
        <AuthProvider>
          <Routes>
            <Route path="/login" element={<LoginPage />}/>
          </Routes>
        </AuthProvider>
      </MemoryRouter>);
        const emailInput = screen.getByLabelText(/Work email/i);
        const passwordInput = screen.getByLabelText(/Password/i);
        expect(emailInput.value).toBe('');
        expect(passwordInput.value).toBe('');
        expect(document.body.textContent ?? '').not.toContain('alex@acmelabs.dev');
        expect(document.body.textContent ?? '').not.toContain('correct-horse-battery-staple');
    });
    it('submits user-entered login credentials normally', async () => {
        const loginSpy = vi.spyOn(api, 'login').mockResolvedValue({
            access_token: 'test_jwt',
            token_type: 'Bearer',
            expires_in: 900,
            user: {
                id: 'u-1',
                email: 'engineer@company.dev',
                full_name: 'Test Engineer',
                created_at: new Date().toISOString(),
            },
        });
        vi.spyOn(api, 'getMe').mockResolvedValue({
            user: {
                id: 'u-1',
                email: 'engineer@company.dev',
                full_name: 'Test Engineer',
                created_at: new Date().toISOString(),
            },
            organizations: [
                {
                    id: 'org-1',
                    name: 'Test Org',
                    slug: 'test-org',
                    role: 'owner',
                },
            ],
        });
        render(<MemoryRouter initialEntries={['/login']}>
        <AuthProvider>
          <Routes>
            <Route path="/login" element={<LoginPage />}/>
            <Route path="/" element={<div>Dashboard Redirect</div>}/>
          </Routes>
        </AuthProvider>
      </MemoryRouter>);
        const emailInput = screen.getByLabelText(/Work email/i);
        const passwordInput = screen.getByLabelText(/Password/i);
        fireEvent.change(emailInput, { target: { value: 'engineer@company.dev' } });
        fireEvent.change(passwordInput, {
            target: { value: 'valid-long-test-password-123' },
        });
        fireEvent.click(screen.getByRole('button', { name: /^Sign in$/i }));
        await waitFor(() => {
            expect(loginSpy).toHaveBeenCalledWith('engineer@company.dev', 'valid-long-test-password-123');
        });
    });
});
