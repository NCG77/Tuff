# Tuff 🛡️

> **Cloud Infrastructure Analysis Engine**
> 

Tuff is a production-ready analyzer that connects to your AWS environment to optimize resources, slash costs, and harden security using AI-driven insights.

[<img width="1000" height="500" alt="EDIT-Screenshot 2026-06-05 174329" src="https://github.com/user-attachments/assets/b9cf7831-7ef8-4775-a152-8138d8f6f6fb" />](https://youtu.be/WhWnkBHnzdY)
<p align="center">
  <em>Click the Image to watch the full demonstration.</em>
</p>

## Features

- **Automated Audits:** Scan and analyze cloud resources instantly.
- **Cost Optimization:** Identify unused resources and eliminate waste.
- **Security Hardening:** Detect vulnerabilities and automatically generate IAM policies.
- **AI Insights:** Get intelligent explanations and actionable remediation steps.
- **Real-Time Monitoring:** Active alerting backed by complete audit logs.
- **Responsive Light & Dark UI:** System-aware light/dark theme switching (`ThemeProvider` / `ThemeToggle`) with persistent preferences and mobile-responsive layouts across landing, auth, and dashboard views.
- **MCP Server Support:** Native Model Context Protocol (MCP) server to query audits and cost waste directly from Claude Desktop, Cursor, or AI agents.

## 🚀 Quick Start

### 1. Backend Setup
```bash
cd backend
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env       # Configure DATABASE_URL (Neon Postgres or omit for local SQLite), Firebase, & AI keys
uvicorn app:app --reload
```
*Note: The backend loads `backend/.env.local`, then `backend/.env`, then falls back to the repository root `.env` (for example, `DATABASE_URL` written by `neon init`).*

### 2. Frontend Setup
```bash
cp .env.example .env.local # Configure Firebase credentials & matching NEXT_PUBLIC_ENCRYPTION_KEY
npm install
npm run dev
```
*Frontend runs on `http://localhost:3000` | Backend API runs on `http://localhost:8000`*

### 3. MCP Server (AI Assistants / Cursor / Claude Desktop)
```bash
cd backend
python mcp_server.py                     # Standard stdio mode for Claude Desktop / Cursor
python mcp_server.py --transport sse    # Or HTTP/SSE mode on port 8001
```
*See [MCP_SETUP.md](MCP_SETUP.md) for Claude Desktop, Cursor, and agent configuration instructions.*

## 🛠️ Tech Stack

- **Frontend:** Next.js, React, TypeScript, Tailwind CSS, Firebase Auth
- **Backend:** Python, FastAPI, PostgreSQL (Neon Serverless PostgreSQL with local SQLite fallback), SQLAlchemy
- **Integrations:** AWS SDK (Boto3), Razorpay, AI (OpenRouter / Groq via OpenAI SDK)
- **Tooling & CI:** Neon CLI config (`neon.ts`), GitHub Actions (`.github/workflows/ci.yml`)

## Documentation

For comprehensive instructions on production deployment, environment configurations, and Docker setup, please refer to the detailed [SETUP.md](SETUP.md).

---
*Proprietary License - See [LICENSE](LICENSE) for details.*
