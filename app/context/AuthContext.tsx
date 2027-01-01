"use client";

import {
  createContext,
  useContext,
  useEffect,
  useState,
  ReactNode,
} from "react";
import {
  User,
  onAuthStateChanged,
  signInWithEmailAndPassword,
  createUserWithEmailAndPassword,
  sendPasswordResetEmail,
  signOut,
  GoogleAuthProvider,
  signInWithPopup,
} from "firebase/auth";
import { auth } from "../lib/firebase";
import {
  getAuthErrorMessage,
  getPasswordResetErrorMessage,
  logErrorForDebug,
} from "../lib/errorHandler";
import { clearCredentials, purgeLegacyCredentials } from "../lib/credentials";
import { clearDashboardCache } from "../lib/sessionCache";

interface AuthContextType {
  user: User | null;
  loading: boolean;
  signIn: (email: string, password: string) => Promise<void>;
  signUp: (email: string, password: string) => Promise<void>;
  resetPassword: (email: string) => Promise<void>;
  signInWithGoogle: () => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

/**
 * Provides Firebase authentication state and actions to child components.
 *
 * When `auth` is `null` (such as Next.js prerendering or Preview builds missing
 * `NEXT_PUBLIC_FIREBASE_*` environment variables), resolves `loading` to
 * `false` with `user` as `null` without subscribing to Firebase Auth.
 */
export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(Boolean(auth));

  useEffect(() => {
    // Credentials written by older builds lived in localStorage and outlived
    // sign-out; remove them the first time the new client runs.
    purgeLegacyCredentials();

    // Unconfigured builds (e.g. Preview deployments without Firebase env vars)
    // skip the auth listener and settle into an unauthenticated state.
    if (!auth) {
      return;
    }

    const unsubscribe = onAuthStateChanged(auth, (nextUser) => {
      setUser(nextUser);
      setLoading(false);
      if (!nextUser) {
        // Never leave AWS keys or cached dashboard data behind for whoever signs in next.
        clearCredentials();
        clearDashboardCache();
      }
    });

    return () => unsubscribe();
  }, []);

  /**
   * Returns the initialized Firebase Auth client or throws if authentication
   * is unconfigured in this deployment (caught by auth action wrappers).
   */
  const requireAuthClient = () => {
    if (!auth) {
      throw new Error("Authentication is not configured for this deployment.");
    }
    return auth;
  };

  const signIn = async (email: string, password: string) => {
    try {
      await signInWithEmailAndPassword(requireAuthClient(), email, password);
    } catch (error) {
      logErrorForDebug(error, 'AuthContext.signIn');
      throw new Error(getAuthErrorMessage(error));
    }
  };

  const signUp = async (email: string, password: string) => {
    try {
      await createUserWithEmailAndPassword(requireAuthClient(), email, password);
    } catch (error) {
      logErrorForDebug(error, 'AuthContext.signUp');
      throw new Error(getAuthErrorMessage(error));
    }
  };

  const resetPassword = async (email: string) => {
    const client = requireAuthClient();
    const trimmedEmail = email.trim();
    if (!trimmedEmail) {
      throw new Error(getPasswordResetErrorMessage({ code: "auth/missing-email" }));
    }
    try {
      await sendPasswordResetEmail(client, trimmedEmail);
    } catch (error) {
      const code =
        error && typeof error === "object" && "code" in error
          ? (error as { code?: string }).code
          : undefined;
      if (code === "auth/user-not-found") {
        // Suppress account-not-found errors to prevent email enumeration when
        // Firebase Email Enumeration Protection is disabled.
        return;
      }
      logErrorForDebug(error, "AuthContext.resetPassword");
      throw new Error(getPasswordResetErrorMessage(error));
    }
  };

  const signInWithGoogle = async () => {
    try {
      const provider = new GoogleAuthProvider();
      await signInWithPopup(requireAuthClient(), provider);
    } catch (error) {
      logErrorForDebug(error, 'AuthContext.signInWithGoogle');
      throw new Error(getAuthErrorMessage(error));
    }
  };

  const logout = async () => {
    clearCredentials();
    clearDashboardCache();
    if (!auth) return;
    try {
      await signOut(auth);
    } catch (error) {
      logErrorForDebug(error, "AuthContext.logout");
      throw new Error("Could not sign you out. Please try again.");
    }
  };

  return (
    <AuthContext.Provider
      value={{ user, loading, signIn, signUp, resetPassword, signInWithGoogle, logout }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (context === undefined) {
    throw new Error("useAuth must be used within an AuthProvider");
  }
  return context;
}