import React, { createContext, useCallback, useContext, useEffect, useMemo, useState, } from 'react';
const STORAGE_KEY = 'securestack-theme';
const ThemeContext = createContext(null);
function readInitialTheme() {
    if (typeof window === 'undefined')
        return 'light';
    try {
        const stored = window.localStorage.getItem(STORAGE_KEY);
        if (stored === 'light' || stored === 'dark') {
            return stored;
        }
    }
    catch {
        // Ignore storage access errors in restricted browsers/sandboxes
    }
    try {
        if (window.matchMedia?.('(prefers-color-scheme: dark)').matches) {
            return 'dark';
        }
    }
    catch {
        // Default to light
    }
    return 'light';
}
function applyThemeToDocument(theme) {
    if (typeof document === 'undefined')
        return;
    const root = document.documentElement;
    root.classList.toggle('dark', theme === 'dark');
    root.dataset.theme = theme;
    root.style.colorScheme = theme;
}
export function ThemeProvider({ children }) {
    const [theme, setThemeState] = useState(readInitialTheme);
    const setTheme = useCallback((next) => {
        setThemeState(next);
    }, []);
    const toggleTheme = useCallback(() => {
        setThemeState((prev) => (prev === 'dark' ? 'light' : 'dark'));
    }, []);
    useEffect(() => {
        applyThemeToDocument(theme);
        try {
            window.localStorage.setItem(STORAGE_KEY, theme);
        }
        catch {
            // Ignore storage persistence errors
        }
    }, [theme]);
    const value = useMemo(() => ({ theme, setTheme, toggleTheme }), [theme, setTheme, toggleTheme]);
    return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}
const fallbackThemeContext = {
    theme: 'light',
    setTheme: (next) => {
        applyThemeToDocument(next);
        try {
            window.localStorage.setItem(STORAGE_KEY, next);
        }
        catch {
            // Ignore storage errors
        }
    },
    toggleTheme: () => {
        const isDark = typeof document !== 'undefined' &&
            document.documentElement.classList.contains('dark');
        const next = isDark ? 'light' : 'dark';
        applyThemeToDocument(next);
        try {
            window.localStorage.setItem(STORAGE_KEY, next);
        }
        catch {
            // Ignore storage errors
        }
    },
};
export function useTheme() {
    const ctx = useContext(ThemeContext);
    return ctx ?? fallbackThemeContext;
}
