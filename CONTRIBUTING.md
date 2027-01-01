# Contributing to Tuff

Thank you for your interest in contributing to Tuff. By participating in this
repository, you agree to abide by our [Code of Conduct](CODE_OF_CONDUCT.md).

> **Found a security issue?** Do **not** open a public issue. Please follow
> [SECURITY.md](SECURITY.md) instead.

## Development Setup

### Prerequisites

- **Node.js 20+** (see `.nvmrc`) and `npm`
- **Python 3.11+** (see `.python-version`)

### Frontend

```bash
cp .env.example .env.local
npm install
npm run dev
```

Use `npm` and keep `package-lock.json` as the single lockfile. Do not introduce
a second lockfile (`yarn.lock`, `pnpm-lock.yaml`, `bun.lockb`, etc.).

### Backend

```bash
cd backend
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
uvicorn app:app --reload
```

For full database, Firebase, AWS cross-account IAM, billing, and MCP setup
details, see [SETUP.md](SETUP.md) and [MCP_SETUP.md](MCP_SETUP.md).

## Making Changes

1. Fork the repository and create a branch from `main`:
   ```bash
   git checkout -b feat/short-description
   ```
2. Keep changes focused and minimal. Follow existing conventions in the
   codebase:
   - Validate external inputs and API boundaries using Pydantic (backend) or
     strict TypeScript checks (frontend).
   - Never commit secrets, `.env` files, AWS keys, tokens, or real account IDs.
   - If you change database models or schema, add an idempotent Alembic
     migration under `backend/migrations/versions/`.
   - Preserve Row-Level Security (RLS) tenant isolation on every database query
     and avoid exposing cross-tenant data or unredacted infrastructure details
     to LLMs.
   - Update relevant docs (`README.md`, `SETUP.md`, `docs/API.md`,
     `MCP_SETUP.md`) when behavior, env vars, or API contracts change.
3. Follow [Conventional Commits](https://www.conventionalcommits.org/) for
   commit messages (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`).

## Verification Before Opening a PR

Install the repository's pre-commit hooks once after cloning to run fast hygiene, Ruff, ESLint, and TypeScript checks automatically on `git commit`:

```bash
pre-commit install
```

Run the full set of checks relevant to your changes (or all of them for cross-stack PRs) before pushing:

```bash
# Run all pre-commit hooks across the repository
pre-commit run --all-files

# Backend syntax/undefined-name check and unit & API tests
ruff check backend --select E9,F63,F7,F82
backend/.venv/bin/pytest backend/tests -q   # Windows: backend\.venv\Scripts\pytest.exe backend/tests -q

# Frontend checks
npm run type-check
npm run lint
npm run test:unit
npm run build
npm run check:public-bundles
```

Note: PostgreSQL RLS tests in `backend/tests/test_rls_postgres.py` are skipped
locally unless `TEST_POSTGRES_URL` is configured, and run automatically in CI.

## Pull Request Process

- Fill out the [Pull Request template](.github/PULL_REQUEST_TEMPLATE.md).
- Ensure all CI checks pass.
- Do not include `TODO` stubs, skipped tests, or hardcoded mock data to force a
  passing build.
- Contributions are accepted under the repository's [Apache 2.0 License](LICENSE).
