"use client";

import { useId, useState } from "react";
import { useRouter } from "next/navigation";
import FormField from "@/app/components/FormField";
import { useAuth } from "@/app/context/AuthContext";
import { logErrorForDebug } from "@/app/lib/errorHandler";
import AuthPageShell from "../AuthPageShell";
import styles from "../auth.module.css";

const MIN_PASSWORD_LENGTH = 8;

export default function SignupPage() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [error, setError] = useState("");
  const [errorTarget, setErrorTarget] = useState<"password" | "confirmPassword" | "form" | null>(
    null,
  );
  const [loading, setLoading] = useState(false);
  const formErrorId = useId();
  const { signUp } = useAuth();
  const router = useRouter();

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
      await signUp(email, password);
      router.push("/src/main_page");
    } catch (err) {
      logErrorForDebug(err, 'Signup.handleSubmit');
      // AuthContext already mapped the Firebase code to readable copy.
      setError(err instanceof Error ? err.message : "Unable to create account. Please try again.");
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
    <AuthPageShell
      title="Create Account"
      subtitle="Get started with Tuff"
      error={error}
      setError={setError}
      loading={loading}
      setLoading={setLoading}
      formErrorId={formErrorId}
      googleLogContext="Signup.handleGoogleSignIn"
      footerPrompt="Already have an account?"
      footerLinkHref="/src/login_page"
      footerLinkLabel="Sign in"
      onBeforeGoogleSignIn={() => setErrorTarget(null)}
      onGoogleSignInError={() => setErrorTarget("form")}
    >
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
    </AuthPageShell>
  );
}
