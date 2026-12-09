"""Cross-artifact identity, org-unit, OIDC, SLO, and HES vendor consistency validators."""

from __future__ import annotations

from collections.abc import Mapping

from utility_sandbox.constants import CLOUD_HELM_ENVIRONMENTS
from utility_sandbox.helm_validators import as_dict
from utility_sandbox.models import (
    CellConfigSpec,
    CertificationDomain,
    CertificationFinding,
    CertificationSeverity,
)


def _blocker(code: str, path: str, message: str) -> CertificationFinding:
    return CertificationFinding(
        domain=CertificationDomain.CROSS_FILE,
        severity=CertificationSeverity.BLOCKER,
        code=code,
        path=path,
        message=message,
    )


def validate_cross_file_consistency(
    *,
    cell_config: CellConfigSpec | None,
    authz_manifest: dict[str, object] | None,
    connectors_manifest: dict[str, object] | None,
    web_runtime_config: dict[str, object] | None,
    merged_helm: Mapping[str, dict[str, object]],
) -> list[CertificationFinding]:
    """Enforce cross-artifact identity, org-unit, OIDC, HES vendor, and SLO parity across ALL envs."""
    findings: list[CertificationFinding] = []
    if cell_config is None:
        return findings

    hes_connectors = as_dict(connectors_manifest.get("hes")) if connectors_manifest else {}
    web_oidc = as_dict(web_runtime_config.get("oidc")) if web_runtime_config else {}

    for env_name, env_values in sorted(merged_helm.items()):
        env_rel = f"deploy/helm/values-{env_name}.yaml"
        g_cfg = as_dict(env_values.get("global"))
        helm_uid = g_cfg.get("utilityId")
        if helm_uid != cell_config.utility_id:
            findings.append(
                _blocker(
                    "CROSS_UTILITY_ID_DRIFT",
                    env_rel,
                    f"[{env_name}] Helm global.utilityId '{helm_uid}' != config/cell.yaml utility_id '{cell_config.utility_id}'.",
                )
            )
        helm_ou = g_cfg.get("cellOrgUnitId")
        if helm_ou != cell_config.cell_org_unit_id:
            findings.append(
                _blocker(
                    "CROSS_ORG_UNIT_DRIFT",
                    env_rel,
                    f"[{env_name}] Helm global.cellOrgUnitId '{helm_ou}' != config/cell.yaml cell_org_unit_id '{cell_config.cell_org_unit_id}'.",
                )
            )

        prom_rules = as_dict(as_dict(env_values.get("observability")).get("prometheusRules"))
        if prom_rules.get("stormLatencySlaSeconds") != cell_config.storm_latency_sla_seconds:
            findings.append(
                _blocker(
                    "CROSS_STORM_SLA_DRIFT",
                    env_rel,
                    f"[{env_name}] observability.prometheusRules.stormLatencySlaSeconds drifted from config/cell.yaml.",
                )
            )
        if prom_rules.get("quarantineRatioThreshold") != cell_config.quarantine_ratio_threshold:
            findings.append(
                _blocker(
                    "CROSS_QUARANTINE_THRESHOLD_DRIFT",
                    env_rel,
                    f"[{env_name}] observability.prometheusRules.quarantineRatioThreshold drifted from config/cell.yaml.",
                )
            )

        hes_workers = as_dict(env_values.get("workers")).get("hesVendors")
        if isinstance(hes_workers, list):
            for entry in hes_workers:
                e_map = as_dict(entry)
                vendor = str(e_map.get("vendor", "")).strip().lower()
                if vendor not in hes_connectors:
                    findings.append(
                        _blocker(
                            "CROSS_HES_WORKER_MISSING_CONNECTOR",
                            env_rel,
                            f"[{env_name}] HES worker pool '{vendor}' is not declared in config/connectors-manifest.json.",
                        )
                    )
                expected_rps = cell_config.hes_concurrency_limits.get(vendor)
                actual_rps = e_map.get("maxRequestsPerSecond")
                if expected_rps is not None and actual_rps != expected_rps:
                    findings.append(
                        _blocker(
                            "CROSS_HES_RPS_DRIFT",
                            env_rel,
                            f"[{env_name}] HES worker pool '{vendor}' maxRequestsPerSecond={actual_rps} != cell.yaml limit {expected_rps}.",
                        )
                    )

        if env_name in CLOUD_HELM_ENVIRONMENTS and web_oidc:
            endpoints = as_dict(env_values.get("endpoints"))
            if web_oidc.get("authority") != endpoints.get("oidcIssuerUrl"):
                findings.append(
                    _blocker(
                        "CROSS_OIDC_AUTHORITY_DRIFT",
                        env_rel,
                        (
                            f"[{env_name}] config/web-runtime-config.json oidc.authority "
                            f"'{web_oidc.get('authority')}' != Helm endpoints.oidcIssuerUrl '{endpoints.get('oidcIssuerUrl')}'."
                        ),
                    )
                )
            if web_oidc.get("audience") != endpoints.get("oidcAudience"):
                findings.append(
                    _blocker(
                        "CROSS_OIDC_AUDIENCE_DRIFT",
                        env_rel,
                        (
                            f"[{env_name}] config/web-runtime-config.json oidc.audience "
                            f"'{web_oidc.get('audience')}' != Helm endpoints.oidcAudience '{endpoints.get('oidcAudience')}'."
                        ),
                    )
                )

    if authz_manifest is not None:
        org_units = authz_manifest.get("org_units")
        org_ids: set[str] = set()
        if isinstance(org_units, list):
            for ou in org_units:
                ou_map = as_dict(ou)
                oid = ou_map.get("org_unit_id")
                if isinstance(oid, str):
                    org_ids.add(oid)
        if cell_config.cell_org_unit_id not in org_ids:
            findings.append(
                _blocker(
                    "CROSS_CELL_ROOT_MISSING_IN_AUTHZ",
                    "config/authz-manifest.json",
                    f"cell_org_unit_id '{cell_config.cell_org_unit_id}' not found in authz-manifest.json.",
                )
            )
        if web_runtime_config is not None:
            web_ous = web_runtime_config.get("orgUnits")
            if isinstance(web_ous, list):
                for web_ou in web_ous:
                    if isinstance(web_ou, str) and web_ou not in org_ids:
                        findings.append(
                            _blocker(
                                "CROSS_WEB_ORG_UNIT_MISSING_IN_AUTHZ",
                                "config/web-runtime-config.json",
                                f"Web orgUnit '{web_ou}' is not declared in config/authz-manifest.json.",
                            )
                        )

    if web_runtime_config is not None:
        if web_runtime_config.get("utilityId") != cell_config.utility_id:
            findings.append(
                _blocker(
                    "CROSS_WEB_UTILITY_ID_DRIFT",
                    "config/web-runtime-config.json",
                    f"Web utilityId '{web_runtime_config.get('utilityId')}' != cell.yaml '{cell_config.utility_id}'.",
                )
            )
        if web_runtime_config.get("defaultOrgUnitId") != cell_config.cell_org_unit_id:
            findings.append(
                _blocker(
                    "CROSS_WEB_DEFAULT_OU_DRIFT",
                    "config/web-runtime-config.json",
                    "Web defaultOrgUnitId drifted from config/cell.yaml cell_org_unit_id.",
                )
            )

    return findings
