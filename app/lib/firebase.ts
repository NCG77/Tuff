import { initializeApp, getApps, type FirebaseApp } from "firebase/app";
import { getAuth, type Auth } from "firebase/auth";

const firebaseConfig = {
  apiKey: process.env.NEXT_PUBLIC_FIREBASE_API_KEY,
  authDomain: process.env.NEXT_PUBLIC_FIREBASE_AUTH_DOMAIN,
  projectId: process.env.NEXT_PUBLIC_FIREBASE_PROJECT_ID,
  storageBucket: process.env.NEXT_PUBLIC_FIREBASE_STORAGE_BUCKET,
  messagingSenderId: process.env.NEXT_PUBLIC_FIREBASE_MESSAGING_SENDER_ID,
  appId: process.env.NEXT_PUBLIC_FIREBASE_APP_ID,
};

const requiredKeys = ['apiKey', 'authDomain', 'projectId', 'appId'] as const;
const missingKeys = requiredKeys.filter((key) => !firebaseConfig[key]);
if (missingKeys.length > 0) {
  for (const key of missingKeys) {
    console.error(`Missing Firebase config: ${key}`);
  }
}

// Guard initialization so Next.js prerendering / Preview builds without
// NEXT_PUBLIC_FIREBASE_* env vars do not crash with auth/invalid-api-key.
const hasMinimalConfig = Boolean(firebaseConfig.apiKey && firebaseConfig.projectId);

/**
 * Initialized Firebase app instance, or `null` when required config
 * (`NEXT_PUBLIC_FIREBASE_API_KEY` and `NEXT_PUBLIC_FIREBASE_PROJECT_ID`)
 * is absent (for example, during unconfigured Preview builds).
 */
const app: FirebaseApp | null = hasMinimalConfig
  ? (getApps().length === 0 ? initializeApp(firebaseConfig) : getApps()[0])
  : null;

/**
 * Firebase Auth client bound to {@link app}, or `null` when Firebase is not
 * initialized in the current deployment/build environment.
 */
const auth: Auth | null = app ? getAuth(app) : null;

export { app, auth };
