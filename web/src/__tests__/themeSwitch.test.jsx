import { fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it } from 'vitest';
import { ThemeSwitch } from '../components/ThemeSwitch';
import { ThemeProvider, useTheme } from '../theme/ThemeContext';
function ThemeHarness() {
    const { theme, setTheme } = useTheme();
    return (<ThemeSwitch checked={theme === 'light'} onChange={(isLight) => setTheme(isLight ? 'light' : 'dark')}/>);
}
describe('ThemeSwitch & ThemeProvider', () => {
    beforeEach(() => {
        window.localStorage.clear();
        document.documentElement.classList.remove('dark');
        delete document.documentElement.dataset.theme;
    });
    it('toggles between light and dark mode and persists selection', () => {
        render(<ThemeProvider>
        <ThemeHarness />
      </ThemeProvider>);
        const toggle = screen.getByRole('switch', {
            name: /Toggle light and dark mode/i,
        });
        expect(toggle.checked).toBe(true);
        expect(document.documentElement.classList.contains('dark')).toBe(false);
        fireEvent.click(toggle);
        expect(toggle.checked).toBe(false);
        expect(document.documentElement.classList.contains('dark')).toBe(true);
        expect(window.localStorage.getItem('securestack-theme')).toBe('dark');
        fireEvent.click(toggle);
        expect(toggle.checked).toBe(true);
        expect(document.documentElement.classList.contains('dark')).toBe(false);
        expect(window.localStorage.getItem('securestack-theme')).toBe('light');
    });
});
