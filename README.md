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

## Local Python development

Python 3.12+ recommended.

```bash
python -m venv .venv
# Windows PowerShell: .venv\\Scripts\\Activate.ps1
# Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"
uvicorn vulnsentinel.main:app --reload
pytest
```

Local development defaults to SQLite at `./vulnsentinel.db`. Set `DATABASE_URL` to use PostgreSQL.

## Initial API

- `GET /health/live` — process liveness.
- `GET /health/ready` — database readiness.
- `GET /api/v1/assets` — list registered assets.
- `POST /api/v1/assets` — register an asset.
- `GET /api/v1/findings` — list findings.
- `POST /api/v1/findings` — ingest a finding.
- `GET /api/v1/findings/{finding_id}/priority` — explain priority.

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
