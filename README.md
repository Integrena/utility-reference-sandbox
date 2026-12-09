# Utility Reference Sandbox (`utility-reference-sandbox`)

**GOLD Standard Managed BYOC Customer Configuration & Release-Certification Template** for a Single-Tenant Integrena Utility Cell (`utility-<customer>`).

Every utility customer receives a private repository instantiated from this template. It contains **zero custom application builds** and **zero secrets** — it declaratively configures the immutable, Cosign-signed universal OCI images (`integrena-api`, `integrena-web`, `integrena-runtime`) deployed via the universal OCI Helm chart (`ghcr.io/integrena/charts/integrena-cell:0.2.0`) and Per-Customer Pull-Only Argo CD GitOps.

## Repository Structure

* `config/` — Pure, non-secret declarative cell configuration validated 1:1 against `integrena-core` runtime parsers:
  * `cell.yaml` — Utility identity, timezone, SLO thresholds, HES concurrency limits, and logical ESO secret keys
  * `authz-manifest.json` — 4-Layer Local PDP org-unit hierarchy (`ltree`), roles, principals, and NERC-CIP ABAC MFA/CIDR rules
  * `connectors-manifest.json` — Private HTTPS HES (`landis_gyr`, `itron`, `zonos`, `siemens`, `sensus`), MDM (`oracle_mdm`, `itron_ee`), and ERP (`sap_isu`) endpoints
  * `web-runtime-config.json` — Operations Cockpit runtime `/config.json` (OIDC + org-unit routing)
  * `pipelines.yaml` — Canonical Energy Operations Cockpit pipeline graphs & SLOs
* `deploy/helm/` — Environment-layered Helm value overlays (`values-base.yaml`, `values-dev.yaml`, `values-qa.yaml`, `values-prod.yaml`, `values-onprem-airgap.yaml`)
* `deploy/gitops/` — Per-Customer Pull-Only Argo CD `AppProject`, multi-environment `ApplicationSet`, and air-gapped `Application`
* `deploy/infra/` — Cloud-agnostic OpenTofu root composition modules (`aws`, `azure`, `gcp`, `onprem`) invoking pinned `integrena-infra//providers/*`
* `deploy/airgap/` — Pinned OCI image mirror manifest (`images.txt`) for disconnected / sovereign on-premises clusters
* `schemas/` — Pinned `integrena-cell` v0.2.0 Draft-07 Helm `values.schema.json`
* `src/utility_sandbox/` — Strict-typed 10-point Release Certification Engine (`python -m utility_sandbox.certify`) and new-customer repository bootstrapper (`python -m utility_sandbox.bootstrap`)
* `docs/ONBOARDING_RUNBOOK.md` — Day-0 / Day-1 / Day-2 Managed BYOC onboarding and promotion runbook

## Cross-Repo Runtime Mounting Contract Matrix

| Customer Config SSOT | Validated Against (`integrena-core`) | Runtime Delivery Mechanism (`integrena-cell`) |
| :--- | :--- | :--- |
| `config/authz-manifest.json` | `load_cell_authz_directory()` | Synced into `values-base.yaml` (`certify --sync-authz`) → mounted natively at `/etc/integrena/authz/manifest.json` by `integrena-cell` v0.2.0 |
| `config/cell.yaml` | `CellSettings` + SLO thresholds | Cross-checked against `values-*.yaml` (`global.*`, `observability.prometheusRules`, `workers.hesVendors`) |
| `config/connectors-manifest.json` | `validate_connector_manifest_file()` | Mounted at `/etc/integrena/connectors/manifest.json` (`INTEGRENA_CONNECTORS_MANIFEST_PATH` via `integrena-cell` v0.3.0 or Kustomize ConfigMap patch) |
| `config/web-runtime-config.json` | `apps/web/src/app/runtime-config.ts` | Mounted at `/usr/share/nginx/html/config.json` (served with `Cache-Control: no-store` via `integrena-cell` v0.3.0 or Kustomize ConfigMap patch) |
| `config/pipelines.yaml` | `DeclarativePipelineCatalogAdapter` | Validated strict acyclic DAG (Kahn's algorithm) matching the 3 canonical Energy Operations Cockpit topologies |

## Quick Start

```bash
# Install frozen dev dependencies
uv sync --frozen --dev

# Sync SSOT config/authz-manifest.json into values-base.yaml and run 11-point certification
uv run python -m utility_sandbox.certify --repo-root . --sync-authz

# Run lint, strict typing, and unit/contract tests
uv run ruff check .
uv run mypy src tests
uv run pytest --cov=src --cov-fail-under=85
```
