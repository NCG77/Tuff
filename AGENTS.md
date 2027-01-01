<!-- BEGIN:nextjs-agent-rules -->
# This is NOT the Next.js you know

This version has breaking changes — APIs, conventions, and file structure may all differ from your training data. Read the relevant guide in `node_modules/next/dist/docs/` before writing any code. Heed deprecation notices.
<!-- END:nextjs-agent-rules -->

## Backend Python Verification

Before pushing any changes under `backend/`, run the exact lint, formatting, and test checks enforced by CI:

```bash
ruff check backend --config backend/pyproject.toml
ruff format --check backend --config backend/pyproject.toml
pytest backend/tests -q
```

