# Security Policy

## Scope

VulnSentinel is an evolving educational and portfolio project. This initial release is not production-hardened and must not be used for unattended remediation decisions or exposed to untrusted networks.

## Reporting

Use a private GitHub security advisory when enabled for this repository. Do not include credentials, customer information, or sensitive production evidence in an issue.

## Production requirements

Before production use, implement and validate:

- Authentication, authorization, role separation, and tenant isolation.
- TLS, secure secret management, encryption at rest, and key rotation.
- Audit trails for data access, risk changes, approvals, and external actions.
- Input validation, rate limiting, request size limits, and API abuse controls.
- Dependency/container scanning, SBOM generation, signed artifacts, and patch management.
- Database migrations, backups, restore testing, retention, and disaster recovery.
- Integration allowlists, least-privilege credentials, bounded retries/timeouts, idempotency, and approval gates.
- Threat model, penetration test, load test, and incident response runbook.

## Safe lab use

Only scan systems you own or are explicitly authorized to assess. Keep deliberately vulnerable targets isolated from public networks. Do not store real secrets or customer vulnerability exports in this repository.
