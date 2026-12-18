import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AppRoutes } from '../App';
import { setInMemoryAccessToken } from '../api/client';
import { AuthProvider } from '../auth/AuthContext';
import { ThemeProvider } from '../theme/ThemeContext';
describe('LandingPage', () => {
    beforeEach(() => {
        setInMemoryAccessToken(null);
        vi.stubGlobal('fetch', vi.fn(async () => new Response(null, { status: 401 })));
    });
    afterEach(() => {
        vi.restoreAllMocks();
        vi.unstubAllGlobals();
    });
    it('renders Sign in and Get started buttons without repetitive links or mock data', async () => {
        const { container } = render(<ThemeProvider>
        <MemoryRouter initialEntries={['/']}>
          <AuthProvider>
            <AppRoutes />
          </AuthProvider>
        </MemoryRouter>
      </ThemeProvider>);
        const signInLink = await screen.findByRole('link', { name: 'Sign in' });
        const getStartedLink = screen.getByRole('link', { name: 'Get started' });
        expect(signInLink).toHaveAttribute('href', '/login');
        expect(getStartedLink).toHaveAttribute('href', '/register');
        const anchors = Array.from(container.querySelectorAll('a'));
        const countHref = (href) => anchors.filter((a) => a.getAttribute('href') === href).length;
        expect(countHref('/login')).toBe(1);
        expect(countHref('/register')).toBe(1);
        expect(countHref('#features')).toBe(1);
        expect(countHref('#workflow')).toBe(1);
        const text = document.body.textContent ?? '';
        expect(text).not.toContain('api-gateway');
        expect(text).not.toContain('Acme Labs');
        expect(text).not.toContain('Demo workspace');
        expect(text).not.toContain('Sandbox mode');
    });
});
