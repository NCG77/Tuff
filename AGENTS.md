<!-- BEGIN:nextjs-agent-rules -->
# This is NOT the Next.js you know

This version has breaking changes — APIs, conventions, and file structure may all differ from your training data. Read the relevant guide in `node_modules/next/dist/docs/` before writing any code. Heed deprecation notices.
<!-- END:nextjs-agent-rules -->

## Backend Docker Verification

To match the Render build context (`rootDir: backend`) and CI `backend-docker` job, build and smoke-test the backend image locally:

```bash
docker build -t tuff-backend:local -f backend/Dockerfile backend

docker run -d --rm \
  --name tuff-backend-smoke \
  -p 127.0.0.1:8000:8000 \
  -e ENVIRONMENT=test \
  -e FIREBASE_PROJECT_ID=ci-placeholder \
  tuff-backend:local

curl -fsS http://127.0.0.1:8000/api/health/live
# Expected: {"status":"ok"}

docker rm -f tuff-backend-smoke
```
