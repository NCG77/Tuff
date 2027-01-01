<!-- BEGIN:nextjs-agent-rules -->
# This is NOT the Next.js you know

This version has breaking changes — APIs, conventions, and file structure may all differ from your training data. Read the relevant guide in `node_modules/next/dist/docs/` before writing any code. Heed deprecation notices.
<!-- END:nextjs-agent-rules -->

## Backend Python Dependencies & Verification

Install locked runtime and dev dependencies into a local virtual environment (matching CI):

```bash
python -m venv backend/.venv
source backend/.venv/bin/activate  # Windows: backend\.venv\Scripts\activate
pip install -r backend/requirements.lock -r backend/requirements-dev.lock
```

After editing `backend/requirements.txt` or `backend/requirements-dev.in`, regenerate both lockfiles targeting Python 3.11 and commit the updated files:

```bash
uv pip compile --universal --python-version 3.11 backend/requirements.txt -o backend/requirements.lock
uv pip compile --universal --python-version 3.11 --constraint backend/requirements.lock backend/requirements-dev.in -o backend/requirements-dev.lock
```

Run local backend checks matching `.github/workflows/ci.yml`:

```bash
backend/.venv/bin/ruff check backend --select E9,F63,F7,F82
backend/.venv/bin/pip-audit -r backend/requirements.lock
ENVIRONMENT=test FIREBASE_PROJECT_ID=ci-placeholder backend/.venv/bin/pytest backend/tests
```
