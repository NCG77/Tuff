<!-- BEGIN:nextjs-agent-rules -->
# This is NOT the Next.js you know

This version has breaking changes — APIs, conventions, and file structure may all differ from your training data. Read the relevant guide in `node_modules/next/dist/docs/` before writing any code. Heed deprecation notices.
<!-- END:nextjs-agent-rules -->

## Verification

CI enforces production dependency audits strictly (failing closed on vulnerabilities). Run these commands locally to match CI:

- **Frontend (npm production dependencies, high/critical):**
  ```bash
  npm audit --audit-level=high --omit=dev
  ```
- **Backend (Python dependencies):**
  ```bash
  pip-audit -r backend/requirements.txt
  ```

If an advisory has no upstream fix or is a confirmed false positive, pin a patched transitive version in `package.json` `overrides` or add a scoped, documented `--ignore-vuln` flag to `pip-audit` rather than re-enabling `continue-on-error: true`.
