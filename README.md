# Utility Reference Sandbox (`utility-reference-sandbox`)

Golden cookiecutter template & CI release-certification repository for a Single-Tenant Integrena Utility Cell (`utility-<customer>`).

## Directory Structure
* `src/utility_sandbox/flows/` — Plain Python Temporal workflows (Multi-HES extract, AMI ingest, transactional ERP/CIS sync)
* `src/utility_sandbox/mappers/` — Utility-specific business mappings & custom OBIS extensions
* `src/utility_sandbox/workers/` — Physically isolated bulkhead entrypoints (`storm_outage_worker`, `ami_bulk_worker`, `command_erp_worker`)
* `config/` — Non-secret declarative environment configuration (`base.yaml`, `dev.yaml`, `qa.yaml`, `prod.yaml`)
* `deploy/helm/` — Helm values overriding `integrena-infra/charts/integrena-cell`
* `tests/` — Unit tests, sanitized fixtures, and archived Temporal JSON `replay_histories/`
