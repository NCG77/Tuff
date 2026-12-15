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
  /** Persists an explicit theme choice (with in-memory fallback) and updates the DOM. */
  setTheme: (next: Theme) => void;
  /** Toggles between `"light"` and `"dark"` and persists the selection. */
  toggleTheme: () => void;
}

const ThemeContext = createContext<ThemeContextType | undefined>(undefined);

const listeners = new Set<() => void>();
/**
 * In-memory theme fallback for explicit selections within the current session
 * when `window.localStorage` is unavailable or throws (e.g., restricted contexts).
 */
let memoryTheme: Theme | null = null;

function emitChange() {
  listeners.forEach((listener) => listener());
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

/**
 * Resolves the active client theme in precedence order:
 * in-memory `memoryTheme`, `localStorage` (`"tuff-theme"`), `document.documentElement.dataset.theme`,
 * and OS `prefers-color-scheme` (defaulting to `"light"` during SSR).
 */
function resolveClientTheme(): Theme {
  if (typeof window === "undefined") return "light";
  if (memoryTheme === "light" || memoryTheme === "dark") return memoryTheme;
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

/**
 * Writes the theme to `document.documentElement.dataset.theme` and `style.colorScheme`.
 *
 * When `suppressTransitions` is `true`, temporarily adds the `theme-switching` class to
 * `<html>` (matched by `app/globals.css`), forces a synchronous style flush via `offsetHeight`,
 * and removes the class on the next animation frame so normal transitions remain intact.
 *
 * @param theme Target color theme to apply to the root element.
 * @param suppressTransitions Whether to disable CSS transitions across the theme repaint.
 */
function applyThemeToDom(theme: Theme, suppressTransitions = false) {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  if (suppressTransitions) {
    root.classList.add("theme-switching");
  }
  root.dataset.theme = theme;
  root.style.colorScheme = theme;
  if (suppressTransitions && typeof window !== "undefined") {
    // Force a synchronous style flush, then restore hover transitions on next frame.
    void root.offsetHeight;
    window.requestAnimationFrame(() => {
      root.classList.remove("theme-switching");
    });
  }
}

const emptySubscribe = () => () => {};

/**
 * Provides light/dark theme state backed by an in-memory fallback (`memoryTheme`),
 * `localStorage` (`"tuff-theme"`), `document.documentElement.dataset.theme`, and OS
 * `prefers-color-scheme` changes.
 *
 * Uses `useSyncExternalStore` so SSR defaults to `"light"` (`mounted = false`) while
 * client reads stay synchronized with the pre-hydration theme script in `app/layout.tsx`.
 * Explicit updates via `setTheme` / `toggleTheme` record `memoryTheme`, attempt to persist
 * to `localStorage`, and invoke {@link applyThemeToDom} with `suppressTransitions = true`
 * (`theme-switching` root class) to avoid transition lag across theme switches.
 * System color-scheme changes update the DOM when no explicit preference is saved in `localStorage`.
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
    memoryTheme = next;
    try {
      window.localStorage.setItem(STORAGE_KEY, next);
    } catch {
      // Ignore storage errors.
    }
    applyThemeToDom(next, true);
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
