## Summary

<!-- Describe what this PR changes and why. Link related issues (e.g., Fixes #123). -->

## Type of Change

- [ ] `feat`: New feature
- [ ] `fix`: Bug fix
- [ ] `refactor`: Code refactoring (no behavior change)
- [ ] `perf`: Performance improvement
- [ ] `docs`: Documentation only
- [ ] `test`: Tests only
- [ ] `chore` / `ci`: Build, dependencies, or CI configuration

## Checklist

- [ ] Changes follow [CONTRIBUTING.md](https://github.com/NCG77/Tuff/blob/main/CONTRIBUTING.md) and match existing repo tooling (no second lockfile).
- [ ] No secrets, `.env` values, AWS keys, or real account IDs are committed.
- [ ] External inputs and API boundaries are validated; tenant isolation (RLS / `connection_id` / `ExternalId`) is preserved.
- [ ] Any database schema change includes an idempotent Alembic migration under `backend/migrations/versions/`.
- [ ] Documentation (`README.md`, `SETUP.md`, `docs/API.md`, `MCP_SETUP.md`) is updated if behavior, env vars, or API contracts changed.
- [ ] Relevant checks pass locally:
  - [ ] `ruff check backend --select E9,F63,F7,F82`
  - [ ] `backend/.venv/bin/pytest backend/tests -q`
  - [ ] `npm run type-check`
  - [ ] `npm run lint`
  - [ ] `npm run test:unit`
  - [ ] `npm run build` & `npm run check:public-bundles` (for frontend / routing changes)

## Screenshots / Verification Notes (if applicable)

<!-- Paste test output summaries or before/after screenshots for UI changes. -->
