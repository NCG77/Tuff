"use client";

import { useEffect, useId, useMemo, useState, useSyncExternalStore } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import FormField from "@/app/components/FormField";
import ThemeToggle from "@/app/components/ThemeToggle";
import { useAuth } from "@/app/context/AuthContext";
import { logErrorForDebug } from "@/app/lib/errorHandler";
import {
  buildDashboardUrlWithPlanIntent,
  formatPlanIntentSummary,
  parsePlanIntent,
  savePlanIntentToSession,
  type PlanIntent,
} from "@/app/lib/planIntent";
import styles from "./index.module.css";

const MIN_PASSWORD_LENGTH = 8;

function subscribeToLocation(onStoreChange: () => void): () => void {
  if (typeof window === "undefined") return () => {};
  window.addEventListener("popstate", onStoreChange);
  return () => window.removeEventListener("popstate", onStoreChange);
}

function getLocationSearchSnapshot(): string {
  return typeof window === "undefined" ? "" : window.location.search;
}

function getServerLocationSearchSnapshot(): string {
  return "";
}

export default function SignupPage() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [error, setError] = useState("");
  const [errorTarget, setErrorTarget] = useState<"password" | "confirmPassword" | "form" | null>(
    null,
  );
  const [loading, setLoading] = useState(false);
  const locationSearch = useSyncExternalStore(
    subscribeToLocation,
    getLocationSearchSnapshot,
    getServerLocationSearchSnapshot,
  );
  const planIntent = useMemo<PlanIntent | null>(
    () => parsePlanIntent(locationSearch),
    [locationSearch],
  );
  const formErrorId = useId();
  const { signUp, signInWithGoogle, user, loading: authLoading } = useAuth();
  const router = useRouter();

  const readCurrentIntent = (): PlanIntent | null => {
    if (typeof window === "undefined") return planIntent;
    return parsePlanIntent(window.location.search) ?? planIntent;
  };

  useEffect(() => {
    if (planIntent) {
      savePlanIntentToSession(planIntent);
    }
  }, [planIntent]);

  useEffect(() => {
    if (!authLoading && user) {
      const intent = typeof window !== "undefined" ? parsePlanIntent(window.location.search) : null;
      if (intent) savePlanIntentToSession(intent);
      router.replace(buildDashboardUrlWithPlanIntent(intent));
    }
  }, [authLoading, user, router]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setErrorTarget(null);

    if (password !== confirmPassword) {
      setError("Passwords do not match");
      setErrorTarget("confirmPassword");
      return;
    }

    // Tuff holds AWS credentials that can stop and delete infrastructure, so
    // the 6-character Firebase floor is too low for this account.
    if (password.length < MIN_PASSWORD_LENGTH) {
      setError(`Password must be at least ${MIN_PASSWORD_LENGTH} characters`);
      setErrorTarget("password");
      return;
    }

    if (!/[a-zA-Z]/.test(password) || !/[0-9]/.test(password)) {
      setError("Password must include at least one letter and one number");
      setErrorTarget("password");
      return;
    }

    setLoading(true);

    try {
      const intent = readCurrentIntent();
      if (intent) savePlanIntentToSession(intent);
      await signUp(email, password);
      router.push(buildDashboardUrlWithPlanIntent(intent));
    } catch (err) {
      logErrorForDebug(err, 'Signup.handleSubmit');
      // AuthContext already mapped the Firebase code to readable copy.
      setError(err instanceof Error ? err.message : "Unable to create account. Please try again.");
      setErrorTarget("form");
    } finally {
      setLoading(false);
    }
  };

  const handleGoogleSignIn = async () => {
    setError("");
    setErrorTarget(null);
    setLoading(true);

    try {
      const intent = readCurrentIntent();
      if (intent) savePlanIntentToSession(intent);
      await signInWithGoogle();
      router.push(buildDashboardUrlWithPlanIntent(intent));
    } catch (err) {
      logErrorForDebug(err, 'Signup.handleGoogleSignIn');
      setError(err instanceof Error ? err.message : "Unable to sign in with Google. Please try again.");
      setErrorTarget("form");
    } finally {
      setLoading(false);
    }
  };

  const emailInvalid = Boolean(error) && errorTarget === "form";
  const passwordInvalid = Boolean(error) && errorTarget !== null;
  const confirmPasswordInvalid =
    Boolean(error) && (errorTarget === "confirmPassword" || errorTarget === "form");

  return (
    <div className={styles.page}>
      <header className={styles.topBar}>
        <Link href="/src/landing_page" className={styles.logoLink} aria-label="Back to Tuff">
          ← Back
        </Link>
        <ThemeToggle />
      </header>
      <main id="main-content" tabIndex={-1} className={styles.main}>
        <div className={styles.left}>
        <div className={styles.card}>
          <h1 className={styles.title}>Create Account</h1>
          <p className={styles.subtitle}>Get started with Tuff</p>

          {planIntent && (
            <div
              role="status"
              style={{
                marginBottom: "14px",
                padding: "8px 12px",
                borderRadius: "10px",
                border: "1px solid var(--border-control)",
                background: "var(--bg-subtle)",
                color: "var(--text-primary)",
                fontSize: "12.5px",
                fontWeight: 500,
              }}
            >
              Selected plan: <strong>{formatPlanIntentSummary(planIntent)}</strong> — checkout will open after signup.
            </div>
          )}

          {error && (
            <div id={formErrorId} className={styles.error} role="alert" aria-live="assertive">
              {error}
            </div>
          )}

          <form onSubmit={handleSubmit} className={styles.form}>
            <FormField
              label="Email"
              className={styles.inputGroup}
              labelClassName={styles.label}
              invalid={emailInvalid}
              externalErrorId={emailInvalid ? formErrorId : undefined}
            >
              {(fieldProps) => (
                <input
                  {...fieldProps}
                  type="email"
                  autoComplete="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className={styles.input}
                  placeholder="Enter your email"
                  required
                />
              )}
            </FormField>

            <FormField
              label="Password"
              className={styles.inputGroup}
              labelClassName={styles.label}
              hint={`At least ${MIN_PASSWORD_LENGTH} characters, including a letter and a number.`}
              hintClassName={styles.hintText}
              invalid={passwordInvalid}
              externalErrorId={passwordInvalid ? formErrorId : undefined}
            >
              {(fieldProps) => (
                <input
                  {...fieldProps}
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className={styles.input}
                  placeholder="Create a password"
                  autoComplete="new-password"
                  minLength={MIN_PASSWORD_LENGTH}
                  required
                />
              )}
            </FormField>

            <FormField
              label="Confirm Password"
              className={styles.inputGroup}
              labelClassName={styles.label}
              invalid={confirmPasswordInvalid}
              externalErrorId={confirmPasswordInvalid ? formErrorId : undefined}
            >
              {(fieldProps) => (
                <input
                  {...fieldProps}
                  type="password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  className={styles.input}
                  placeholder="Confirm your password"
                  autoComplete="new-password"
                  required
                />
              )}
            </FormField>

            <button
              type="submit"
              className={styles.submitButton}
              disabled={loading}
            >
              {loading ? "Creating account..." : "Sign Up"}
            </button>
          </form>

          <div className={styles.divider}>
            <span>or</span>
          </div>

          <button
            onClick={handleGoogleSignIn}
            className={styles.googleButton}
            disabled={loading}
          >
            <svg className={styles.googleIcon} viewBox="0 0 24 24">
              <path
                fill="#4285F4"
                d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z"
              />
              <path
                fill="#34A853"
                d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"
              />
              <path
                fill="#FBBC05"
                d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l2.85-2.22.81-.62z"
              />
              <path
                fill="#EA4335"
                d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z"
              />
            </svg>
            Continue with Google
          </button>

          <p className={styles.linkText}>
            Already have an account?{" "}
            <Link href="/src/login_page" className={styles.link}>
              Sign in
            </Link>
          </p>
        </div>
      </div>

        <div className={styles.right}>
          <div className={styles.brand}>
            <span>KNOW ABOUT WHERE YOU SPEND</span>
            <h2>Tuff: Your AI-Powered Cloud Cost Optimizer</h2>
            <p>
              Tuff analyzes and provides insights into your cloud spending, helping you optimize
              costs and improve efficiency.
            </p>
          </div>
        </div>
      </main>
    </div>
  );
}
