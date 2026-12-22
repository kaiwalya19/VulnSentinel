# Architecture Notes

## Initial logical flow

1. An authorized source adapter submits an asset or vulnerability finding.
2. The API validates the payload and persists a normalized record.
3. The prioritization module combines CVSS, known-exploited status, asset criticality, and internet exposure.
4. The API returns the score band and a human-readable list of factors.
5. A future remediation workflow will create a proposed action, require an authorized approval, execute through a narrowly scoped ITSM adapter, and reconcile the result with a later scan.

## Trust boundaries

- External scanner and threat-intelligence feeds are untrusted input.
- The REST API is not authenticated in this bootstrap; keep it local-only.
- Database credentials are development-only placeholders and must be replaced before deployment.
- AI components are not present in the initial runtime. Future model output must never override authorization or approval policy.

## Data contracts and provenance

Every integration should preserve source identity, source reference, observed timestamp, ingestion timestamp, and transformation version. Connector operations should be idempotent and record partial failures rather than silently dropping findings.

## Production evolution

Use Alembic migrations rather than runtime `create_all`; add authentication/RBAC and tenant scoping before exposing APIs; add audit events; externalize secrets; instrument metrics/traces; configure backups and restore drills; and establish tested SLOs and incident procedures.
