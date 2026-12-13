"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useSyncExternalStore,
  type ReactNode,
} from "react";

/** Supported color themes for the application UI. */
export type Theme = "light" | "dark";

const STORAGE_KEY = "tuff-theme";

/** Value exposed by {@link ThemeContext} and returned by {@link useTheme}. */
interface ThemeContextType {
  /** Active color theme (`"light"` or `"dark"`). */
  theme: Theme;
  /** `true` once mounted on the client; `false` during SSR/initial hydration. */
  mounted: boolean;
  /** Persists an explicit theme choice to `localStorage` and updates the DOM. */
  setTheme: (next: Theme) => void;
  /** Toggles between `"light"` and `"dark"` and persists the selection. */
  toggleTheme: () => void;
}

const ThemeContext = createContext<ThemeContextType | undefined>(undefined);

const listeners = new Set<() => void>();

function emitChange() {
  listeners.forEach((listener) => listener());
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

function resolveClientTheme(): Theme {
  if (typeof window === "undefined") return "light";
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (saved === "light" || saved === "dark") return saved;
  } catch {
    // Storage can be blocked in private contexts; fall back to DOM / media query.
  }
  const attr = document.documentElement.dataset.theme;
  if (attr === "light" || attr === "dark") return attr;
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function getServerTheme(): Theme {
  return "light";
}

function applyThemeToDom(theme: Theme) {
  if (typeof document === "undefined") return;
  document.documentElement.dataset.theme = theme;
  document.documentElement.style.colorScheme = theme;
}

const emptySubscribe = () => () => {};

/**
 * Provides light/dark theme state backed by `document.documentElement.dataset.theme`,
 * `localStorage` (`"tuff-theme"`), and OS `prefers-color-scheme` changes.
 *
 * Uses `useSyncExternalStore` so SSR defaults to `"light"` (`mounted = false`) while
 * client reads stay synchronized with the pre-hydration theme script in `app/layout.tsx`.
 * System color-scheme changes update the DOM only when no explicit preference is saved.
 *
 * @param props.children React subtree that consumes theme context.
 */
export function ThemeProvider({ children }: { children: ReactNode }) {
  const theme = useSyncExternalStore(subscribe, resolveClientTheme, getServerTheme);
  const mounted = useSyncExternalStore(
    emptySubscribe,
    () => true,
    () => false,
  );

  useEffect(() => {
    applyThemeToDom(theme);
  }, [theme]);

  useEffect(() => {
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const onSystemChange = () => {
      try {
        const saved = window.localStorage.getItem(STORAGE_KEY);
        if (saved === "light" || saved === "dark") return;
      } catch {
        // Ignore storage errors.
      }
      applyThemeToDom(media.matches ? "dark" : "light");
      emitChange();
    };
    media.addEventListener("change", onSystemChange);
    return () => media.removeEventListener("change", onSystemChange);
  }, []);

  const setTheme = useCallback((next: Theme) => {
    applyThemeToDom(next);
    try {
      window.localStorage.setItem(STORAGE_KEY, next);
    } catch {
      // Ignore storage errors.
    }
    emitChange();
  }, []);

  const toggleTheme = useCallback(() => {
    const current = resolveClientTheme();
    setTheme(current === "dark" ? "light" : "dark");
  }, [setTheme]);

  return (
    <ThemeContext.Provider value={{ theme, mounted, setTheme, toggleTheme }}>
      {children}
    </ThemeContext.Provider>
  );
}

/**
 * Reads the current theme state and controls from the nearest {@link ThemeProvider}.
 *
 * @returns The active {@link ThemeContextType} (`theme`, `mounted`, `setTheme`, `toggleTheme`).
 * @throws {Error} If called outside of a {@link ThemeProvider}.
 */
export function useTheme() {
  const context = useContext(ThemeContext);
  if (context === undefined) {
    throw new Error("useTheme must be used within a ThemeProvider");
  }
  return context;
}
