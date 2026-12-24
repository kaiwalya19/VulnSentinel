# VulnSentinel

**Enterprise Vulnerability Exposure & Remediation Intelligence Platform**

VulnSentinel ingests vulnerability findings, enriches them with threat intelligence, calculates explainable remediation priority, and supports controlled remediation workflows.

> **Status:** Initial foundation. This is a portfolio/lab implementation, not a certified production security product. Do not connect it to production environments until the security, resilience, and operational controls in the roadmap are implemented and validated.

## Architecture

- FastAPI REST API with typed request/response models.
- SQLAlchemy persistence; SQLite for local development, PostgreSQL for Compose.
- Deterministic, explainable prioritization (not a breach-probability prediction).
- Adapter boundaries for scanner, threat-intelligence, and ITSM integrations.
- Future AI features are limited to evidence-grounded summarization; risk decisions and remediation execution remain controlled and human-approved.
- Docker Compose, health/readiness endpoints, structured logs, automated tests and CI.

## Quick start

Requirements: Docker Engine/Desktop and Compose v2.

```bash
cp .env.example .env
docker compose up --build
```

API docs: http://localhost:8000/docs  
Liveness: http://localhost:8000/health/live  
Readiness: http://localhost:8000/health/ready

Compose binds the API to localhost by default.

## Optional domain access

The optional `public` Compose profile serves the app at `vulnsentinel.kaiwalyaai.com` through Caddy. Caddy obtains and renews HTTPS certificates after the hostname points to an internet reachable host. The profile enables HTTP Basic Authentication in front of the complete app and API.

1. Copy `.env.example` to `.env` and set `APP_DOMAIN`, `APP_AUTH_USER`, and `APP_AUTH_HASH`. Generate the hash with `docker run --rm caddy:2-alpine caddy hash-password --plaintext "your-long-unique-password"`.
2. In your DNS provider, add an A record for `vulnsentinel` pointing to the public IPv4 address of an always-on server. Add an AAAA record only if that server has working public IPv6.
3. Allow inbound TCP ports 80 and 443 on the server and its firewall. For a home server, configure router port forwarding to that host.
4. Start the stack with `docker compose --profile public up --build -d`.

Docker Desktop on a personal PC is suitable for local use, but the hostname will be unavailable when that PC or Docker Desktop is off. This profile adds a shared password gate, not application accounts, role-based access, or MFA. Avoid putting sensitive production asset data behind it until the application has full access controls and has been hardened.

## Local Python development

Python 3.12+ recommended.

```bash
python -m venv .venv
# Windows PowerShell: .venv\\Scripts\\Activate.ps1
# Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"
alembic upgrade head
uvicorn vulnsentinel.main:app --reload
pytest
```

Local development defaults to SQLite at `./vulnsentinel.db`. Set `DATABASE_URL` to use PostgreSQL.

## Initial API

- `GET /health/live` â€” process liveness.
- `GET /health/ready` â€” database readiness.
- `GET /api/v1/assets` â€” list registered assets.
- `POST /api/v1/assets` â€” register an asset.
- `GET /api/v1/findings` â€” list findings.
- `POST /api/v1/findings` â€” ingest a finding.
- `GET /api/v1/findings/{finding_id}/priority` â€” explain priority.

Authentication/RBAC, tenant isolation, schema migrations, scanner integrations, threat-intelligence synchronization, approval workflows, and deployment hardening are later milestones. Do not expose this initial API to untrusted networks.

## Risk prioritization

The initial risk engine uses CVSS, known-exploited status, asset criticality, and internet exposure. It returns a priority band and factor explanation. It is a workflow prioritization aid, not a probability of compromise or a substitute for security judgment.

## Safety and data handling

- Use synthetic records unless explicitly authorized to process real data.
- Never commit credentials, API tokens, customer data, or production scanner exports.
- Isolate intentionally vulnerable lab targets from your LAN and the public internet.
- Integrations must use least-privilege credentials, allowlisted endpoints, timeouts, retries, idempotency, and auditable approval.
- AI-generated remediation advice must be reviewed; automated patching is out of scope for this foundation.

## Quality checks

```bash
ruff check .
ruff format --check .
mypy src
pytest
```

## Roadmap

1. Authentication/RBAC, audit events, schema migrations, tenant isolation.
2. Import pipeline with provenance, idempotency, retries, and scanner adapters.
3. NVD/EPSS/KEV enrichment with source timestamps and failure handling.
4. ServiceNow sandbox workflow with human approval and reconciliation.
5. RAG assistant with curated sources, evaluation, prompt-injection defenses, and strict tool boundaries.
6. Observability, backup/restore drills, load tests, threat modelling, and deployment runbooks.

See [SECURITY.md](SECURITY.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Bulk imports and lifecycle dates

Assets and findings can be entered manually in the dashboard or uploaded in CSV/JSON batches. Imports accept up to 100,000 records per file (50 MB max) and process rows in batches of 1,000. Use `POST /api/v1/imports/assets` or `POST /api/v1/imports/findings`; optional multipart field `mapping` is a JSON object mapping canonical field names to source headers, for example `{"external_id":"Asset Ref","hostname":"Host Name"}`. Finding imports accept either `asset_id` or `asset_external_id`.

Findings track `opened_at`, `detected_at`, `remediated_at`, and `fixed_at` as ISO-8601 timestamps. Asset and finding list pages use cursor-based pagination so the dashboard does not load the full inventory into the browser.
