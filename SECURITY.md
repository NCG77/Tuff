# Security Policy

Tuff is a zero-custody cloud infrastructure and FinOps analysis engine. We take
the security of our users' cloud environments, credentials, and data seriously.

For an overview of Tuff's security architecture, read-only defaults, Zero Data
Retention (ZDR) AI routing, and sub-processors, see our public Trust Pack at
[https://tuff-phi.vercel.app/security](https://tuff-phi.vercel.app/security).

## Supported Versions

Security fixes are applied to the latest revision on the `main` branch and
deployed to production.

| Version / Branch | Supported |
| --- | --- |
| `main` (latest) | Yes |
| Older commits / forks | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues,
discussions, or pull requests.**

Instead, please report them privately using GitHub Private Vulnerability
Reporting:

- **[Open a private security advisory](https://github.com/NCG77/Tuff/security/advisories/new)**

Please include as much of the following as you can:

- A clear description of the vulnerability and potential impact
- Affected component, endpoint, file path, or MCP tool
- Step-by-step reproduction instructions or a minimal proof of concept
- Any suggested remediation, if known

Never include real AWS access keys, session tokens, customer ARNs, or personal
data in your report.

## What to Expect

- **Acknowledgment:** Within 3 business days of receiving the report.
- **Triage & Assessment:** We aim to validate severity and scope within 7
  business days.
- **Fix & Disclosure:** Once a fix is verified and deployed, we will coordinate
  responsible disclosure and credit you if you wish.

## Scope Notes

Areas in scope include:

- Cross-account AWS IAM / STS `AssumeRole` and `ExternalId` isolation
- Tenant isolation and PostgreSQL Row-Level Security (RLS)
- Remediation confirmation tokens, destructive action gates, and MCP server
  authorization (`backend/mcp_server.py`)
- Encryption at rest (`backend/crypto.py`), webhook signature verification
  (`backend/sns_verify.py`, billing webhooks), and SSRF protections
  (`backend/egress.py`)
- Authentication, Firebase token verification, CORS/CSP, and secret leakage
- PII/infrastructure redaction before LLM inference (`backend/redaction.py`)

Out of scope:

- Findings requiring physical access or compromised user devices
- Denial-of-service / volumetric load testing against hosted endpoints
- Missing best-practice headers without a demonstrable security impact
- Automated scanner output without a reproducible vulnerability
