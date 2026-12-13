"use client";

import { Moon, Sun } from "lucide-react";
import { useTheme } from "@/app/context/ThemeContext";

/** Props for {@link ThemeToggle}. */
interface ThemeToggleProps {
  /** Optional extra CSS class name(s) appended to the toggle button. */
  className?: string;
  /** Visual style variant: `"default"` uses surface tokens; `"overlay"` fits transparent dark hero headers. */
  variant?: "default" | "overlay";
  /** When `true`, renders a `"Light"` / `"Dark"` (or `"Theme"` pre-mount) text label alongside the icon. */
  showLabel?: boolean;
}

/**
 * Accessible button that toggles between light and dark themes via {@link useTheme}.
 *
 * Defers theme-specific icon/label switching until `mounted` is `true` so SSR output
 * matches the initial client render before hydration.
 *
 * @param props Component configuration options.
 */
export default function ThemeToggle({
  className,
  variant = "default",
  showLabel = false,
}: ThemeToggleProps) {
  const { theme, mounted, toggleTheme } = useTheme();
  const isDark = mounted && theme === "dark";

  const baseClass =
    variant === "overlay"
      ? "tuff-theme-toggle tuff-theme-toggle--overlay"
      : "tuff-theme-toggle";

  return (
    <button
      type="button"
      onClick={toggleTheme}
      className={className ? `${baseClass} ${className}` : baseClass}
      aria-label={isDark ? "Switch to light mode" : "Switch to dark mode"}
      title={isDark ? "Switch to light mode" : "Switch to dark mode"}
    >
      {mounted ? (
        isDark ? (
          <Sun size={16} aria-hidden="true" />
        ) : (
          <Moon size={16} aria-hidden="true" />
        )
      ) : (
        <Moon size={16} aria-hidden="true" />
      )}
      {showLabel && (
        <span className="tuff-theme-toggle-label">
          {mounted ? (isDark ? "Light" : "Dark") : "Theme"}
        </span>
      )}
    </button>
  );
}
