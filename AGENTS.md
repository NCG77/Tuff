<!-- BEGIN:nextjs-agent-rules -->
# This is NOT the Next.js you know

This version has breaking changes — APIs, conventions, and file structure may all differ from your training data. Read the relevant guide in `node_modules/next/dist/docs/` before writing any code. Heed deprecation notices.
<!-- END:nextjs-agent-rules -->

## CI & Workflow Verification

- Run `npm run check:workflow-pins` locally whenever adding or editing files in `.github/workflows/` to verify that every third-party GitHub Action `uses:` reference is pinned to a full 40-character commit SHA with a trailing `# vX.Y.Z` version comment.

