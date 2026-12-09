"""Release-certification orchestrator for a Single-Tenant Utility Cell repository."""

from __future__ import annotations

from pathlib import Path

from utility_sandbox.config_validators import (
    validate_authz_manifest,
    validate_cell_config,
    validate_connectors_manifest,
    validate_pipelines,
    validate_web_runtime_config,
)
from utility_sandbox.cross_file_validators import validate_cross_file_consistency
from utility_sandbox.gitops_validators import (
    validate_airgap_manifest,
    validate_gitops_manifests,
)
from utility_sandbox.helm_validators import validate_helm_environments
from utility_sandbox.infra_validators import validate_infra_iac
from utility_sandbox.models import CertificationFinding, CertificationReport
from utility_sandbox.secret_scanner import scan_repository_for_secrets


def certify_customer_repository(repo_root: Path) -> CertificationReport:
    """Run all 11 customer release-certification gates and return an immutable report."""
    root = repo_root.resolve()
    checks_executed: list[str] = []
    findings: list[CertificationFinding] = []

    checks_executed.append("secret_hygiene_scan")
    findings.extend(scan_repository_for_secrets(root))

    checks_executed.append("cell_config_validation")
    cell_config, cell_findings = validate_cell_config(root)
    findings.extend(cell_findings)

    checks_executed.append("authz_manifest_validation")
    authz_manifest, authz_findings = validate_authz_manifest(root)
    findings.extend(authz_findings)

    checks_executed.append("connectors_manifest_validation")
    connectors_manifest, conn_findings = validate_connectors_manifest(root)
    findings.extend(conn_findings)

    checks_executed.append("web_runtime_config_validation")
    web_runtime_config, web_findings = validate_web_runtime_config(root)
    findings.extend(web_findings)

    checks_executed.append("pipelines_topology_validation")
    findings.extend(validate_pipelines(root))

    checks_executed.append("helm_schema_and_production_gates")
    utility_id = cell_config.utility_id if cell_config is not None else "unknown"
    merged_helm, helm_findings = validate_helm_environments(
        root,
        authz_manifest=authz_manifest,
        utility_id=utility_id,
    )
    findings.extend(helm_findings)

    checks_executed.append("gitops_argocd_safety_gates")
    findings.extend(validate_gitops_manifests(root))

    checks_executed.append("airgap_image_manifest_gate")
    findings.extend(validate_airgap_manifest(root, onprem_values=merged_helm.get("onprem-airgap")))

    checks_executed.append("infra_opentofu_composition_gate")
    findings.extend(validate_infra_iac(root, cell_config=cell_config))

    checks_executed.append("cross_file_consistency_gate")
    findings.extend(
        validate_cross_file_consistency(
            cell_config=cell_config,
            authz_manifest=authz_manifest,
            connectors_manifest=connectors_manifest,
            web_runtime_config=web_runtime_config,
            merged_helm=merged_helm,
        )
    )

    return CertificationReport(
        utility_id=utility_id,
        repo_root=str(root),
        findings=tuple(findings),
        checks_executed=tuple(checks_executed),
    )
