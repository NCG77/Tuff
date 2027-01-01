"use client"

import { useId, useState } from "react";
import { useRouter } from "next/navigation";
import FormField from "@/app/components/FormField";
import { useAuth } from "@/app/context/AuthContext";
import { logErrorForDebug } from "@/app/lib/errorHandler";
import AuthPageShell from "../AuthPageShell";
import styles from "../auth.module.css";

export default function Login() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const formErrorId = useId();
  const { signIn } = useAuth();
  const router = useRouter();

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setLoading(true);

    try {
      await signIn(email, password);
      router.push("/src/main_page");
    } catch (err) {
      logErrorForDebug(err, 'Login.handleSubmit');
      // AuthContext has already translated the Firebase error code into
      // readable copy. Re-running the mapper here discarded it, because a
      // plain Error carries no `code` and fell through to the generic message.
      setError(err instanceof Error ? err.message : "Unable to sign in. Please try again.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <AuthPageShell
      title="Welcome Back"
      subtitle="Sign in to continue to Tuff"
      error={error}
      setError={setError}
      loading={loading}
      setLoading={setLoading}
      formErrorId={formErrorId}
      googleLogContext="Login.handleGoogleSignIn"
      footerPrompt="Don't have an account?"
      footerLinkHref="/src/signup_page"
      footerLinkLabel="Sign up"
    >
      <form onSubmit={handleSubmit} className={styles.form}>
        <FormField
          label="Email"
          className={styles.inputGroup}
          labelClassName={styles.label}
          invalid={Boolean(error)}
          externalErrorId={error ? formErrorId : undefined}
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
          invalid={Boolean(error)}
          externalErrorId={error ? formErrorId : undefined}
        >
          {(fieldProps) => (
            <input
              {...fieldProps}
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className={styles.input}
              placeholder="Enter your password"
              required
            />
          )}
        </FormField>

        <button
          type="submit"
          className={styles.submitButton}
          disabled={loading}
        >
          {loading ? "Signing in..." : "Sign In"}
        </button>
      </form>
    </AuthPageShell>
  );
}
