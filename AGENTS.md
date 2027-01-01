<!-- BEGIN:nextjs-agent-rules -->
# This is NOT the Next.js you know

This version has breaking changes — APIs, conventions, and file structure may all differ from your training data. Read the relevant guide in `node_modules/next/dist/docs/` before writing any code. Heed deprecation notices.
<!-- END:nextjs-agent-rules -->

## Local Verification & CI Checks

Before opening or updating a pull request, run the exact checks enforced by `.github/workflows/ci.yml`. Keep `package-lock.json` as the single npm lockfile (do not add `yarn.lock`, `pnpm-lock.yaml`, or `bun.lockb`).

### Pre-commit Hooks

Install hooks once after cloning, or run them across the full repository:

```bash
pre-commit install
pre-commit run --all-files
```

Pre-commit runs hygiene checks (merge conflict markers, private keys, YAML/JSON syntax, trailing whitespace, end-of-file newlines), `ruff` on staged `backend/` Python files, ESLint on staged frontend files, and `npm run type-check` when frontend TypeScript files change. Slow checks (`npm run test:unit`, `npm run build`, and `pytest backend/tests`) are intentionally excluded from pre-commit and should be run before pushing.

### Frontend Checks

```bash
npm run type-check
npm run lint
npm run test:unit

NEXT_PUBLIC_API_URL=http://localhost:8000 \
NEXT_PUBLIC_FIREBASE_API_KEY=ci-placeholder-key \
NEXT_PUBLIC_FIREBASE_AUTH_DOMAIN=ci-placeholder.firebaseapp.com \
NEXT_PUBLIC_FIREBASE_PROJECT_ID=ci-placeholder \
NEXT_PUBLIC_FIREBASE_STORAGE_BUCKET=ci-placeholder.appspot.com \
NEXT_PUBLIC_FIREBASE_MESSAGING_SENDER_ID=000000000000 \
NEXT_PUBLIC_FIREBASE_APP_ID=1:000000000000:web:ciplaceholder \
npm run build

npm run check:public-bundles
```

### Backend Checks

```bash
ruff check backend --select E9,F63,F7,F82
ENVIRONMENT=test FIREBASE_PROJECT_ID=ci-placeholder pytest backend/tests
```

Note: PostgreSQL RLS tests in `backend/tests/test_rls_postgres.py` are skipped locally unless `TEST_POSTGRES_URL` is configured, and run automatically in CI.
