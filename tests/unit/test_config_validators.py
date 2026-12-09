"""Unit tests for config/* contract validators."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from utility_sandbox.config_validators import (
    validate_authz_manifest,
    validate_cell_config,
    validate_connectors_manifest,
    validate_pipelines,
    validate_web_runtime_config,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _copy_config_tree(tmp_path: Path) -> Path:
    shutil.copytree(REPO_ROOT / "config", tmp_path / "config")
    return tmp_path


def test_cell_config_validator_rejects_unknown_timezone(tmp_path: Path) -> None:
    root = _copy_config_tree(tmp_path)
    cell_file = root / "config" / "cell.yaml"
    cell_file.write_text(
        cell_file.read_text(encoding="utf-8").replace("timezone: UTC", "timezone: Mars/Olympus"),
        encoding="utf-8",
    )
    spec, findings = validate_cell_config(root)
    assert spec is None
    assert any(f.code == "CELL_INVALID_TIMEZONE" for f in findings)


def test_cell_config_validator_rejects_unsupported_hes_vendor(tmp_path: Path) -> None:
    root = _copy_config_tree(tmp_path)
    cell_file = root / "config" / "cell.yaml"
    cell_file.write_text(
        cell_file.read_text(encoding="utf-8").replace("sensus: 20", "unknown_hes: 10"),
        encoding="utf-8",
    )
    spec, findings = validate_cell_config(root)
    assert spec is None
    assert any(f.code == "CELL_UNSUPPORTED_HES_VENDOR" for f in findings)


def test_cell_config_validator_rejects_missing_secret_refs(tmp_path: Path) -> None:
    root = _copy_config_tree(tmp_path)
    cell_file = root / "config" / "cell.yaml"
    cell_file.write_text(
        cell_file.read_text(encoding="utf-8").replace(
            "hes_ca_bundle: integrena/hes/ca_bundle_pem", ""
        ),
        encoding="utf-8",
    )
    spec, findings = validate_cell_config(root)
    assert spec is None
    assert any(f.code == "CELL_INCOMPLETE_SECRET_REFS" for f in findings)


def test_authz_validator_rejects_orphan_org_unit(tmp_path: Path) -> None:
    root = _copy_config_tree(tmp_path)
    path = root / "config" / "authz-manifest.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["org_units"].append(
        {
            "org_unit_id": "div_orphan",
            "name": "Orphan",
            "level": "DIVISION",
            "hierarchy_path": "opco_root.missing_region.div_orphan",
        }
    )
    path.write_text(json.dumps(data), encoding="utf-8")
    _, findings = validate_authz_manifest(root)
    assert any(f.code == "AUTHZ_ORPHAN_ORG_UNIT" for f in findings)


def test_authz_validator_rejects_unknown_capability(tmp_path: Path) -> None:
    root = _copy_config_tree(tmp_path)
    path = root / "config" / "authz-manifest.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["roles"][0]["capabilities"].append("ops:super_god_mode")
    path.write_text(json.dumps(data), encoding="utf-8")
    _, findings = validate_authz_manifest(root)
    assert any(f.code == "AUTHZ_UNKNOWN_CAPABILITY" for f in findings)


def test_authz_validator_requires_replay_mfa_step_up(tmp_path: Path) -> None:
    root = _copy_config_tree(tmp_path)
    path = root / "config" / "authz-manifest.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["policy_rules"] = []
    path.write_text(json.dumps(data), encoding="utf-8")
    _, findings = validate_authz_manifest(root)
    assert any(f.code == "AUTHZ_MISSING_REPLAY_MFA_STEP_UP" for f in findings)


def test_authz_validator_rejects_invalid_cidr(tmp_path: Path) -> None:
    root = _copy_config_tree(tmp_path)
    path = root / "config" / "authz-manifest.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["policy_rules"][0]["excluded_cidrs"] = ["999.999.0.0/99"]
    path.write_text(json.dumps(data), encoding="utf-8")
    _, findings = validate_authz_manifest(root)
    assert any(f.code == "AUTHZ_INVALID_CIDR" for f in findings)


def test_connectors_validator_rejects_plaintext_http_url(tmp_path: Path) -> None:
    root = _copy_config_tree(tmp_path)
    path = root / "config" / "connectors-manifest.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["hes"]["landis_gyr"]["base_url"] = "http://hes-landis.utility.internal/api/v2"
    path.write_text(json.dumps(data), encoding="utf-8")
    _, findings = validate_connectors_manifest(root)
    assert any(f.code == "CONNECTORS_INVALID_ENDPOINT_URL" for f in findings)


def test_connectors_validator_rejects_unsupported_erp_system(tmp_path: Path) -> None:
    root = _copy_config_tree(tmp_path)
    path = root / "config" / "connectors-manifest.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["erp"]["custom_erp"] = {"base_url": "https://erp.utility.internal"}
    path.write_text(json.dumps(data), encoding="utf-8")
    _, findings = validate_connectors_manifest(root)
    assert any(f.code == "CONNECTORS_UNSUPPORTED_SYSTEM" for f in findings)


def test_web_runtime_validator_rejects_missing_default_org_unit(tmp_path: Path) -> None:
    root = _copy_config_tree(tmp_path)
    path = root / "config" / "web-runtime-config.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["orgUnits"] = ["region_north"]
    path.write_text(json.dumps(data), encoding="utf-8")
    _, findings = validate_web_runtime_config(root)
    assert any(f.code == "WEB_CONFIG_DEFAULT_OU_NOT_IN_LIST" for f in findings)


def test_web_runtime_validator_rejects_http_oidc_authority(tmp_path: Path) -> None:
    root = _copy_config_tree(tmp_path)
    path = root / "config" / "web-runtime-config.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["oidc"]["authority"] = "http://idp.utility.internal/realms/integrena"
    path.write_text(json.dumps(data), encoding="utf-8")
    _, findings = validate_web_runtime_config(root)
    assert any(f.code == "WEB_CONFIG_INVALID_OIDC_URL" for f in findings)


def test_pipelines_validator_rejects_missing_canonical_pipeline(tmp_path: Path) -> None:
    root = _copy_config_tree(tmp_path)
    (root / "config" / "pipelines.yaml").write_text(
        """
pipelines:
  - pipeline_id: custom_only
    name: Custom Only
    slo_seconds: 60
    stages:
      - stage_id: a
        label: A
        kind: INGEST
      - stage_id: b
        label: B
        kind: EGRESS
    edges:
      - source_stage_id: a
        target_stage_id: b
""",
        encoding="utf-8",
    )
    findings = validate_pipelines(root)
    assert any(f.code == "PIPELINES_MISSING_CANONICAL" for f in findings)


def test_cell_config_validator_reports_missing_file(tmp_path: Path) -> None:
    spec, findings = validate_cell_config(tmp_path)
    assert spec is None
    assert findings[0].code == "CELL_CONFIG_MISSING"


def test_cell_config_validator_rejects_malformed_yaml(tmp_path: Path) -> None:
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "cell.yaml").write_text(":\n  - [\n", encoding="utf-8")
    spec, findings = validate_cell_config(tmp_path)
    assert spec is None
    assert findings[0].code == "CELL_CONFIG_YAML_ERROR"


def test_cell_config_validator_rejects_invalid_field_constraints(tmp_path: Path) -> None:
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "cell.yaml").write_text(
        """
utility_id: INVALID_ID!
cell_org_unit_id: 123Bad
timezone: ""
delivery_mode: TELEPATHY
sla_timeout_hours: 0
storm_latency_sla_seconds: -1
quarantine_ratio_threshold: 2.5
hes_concurrency_limits:
  itron: 0
secret_refs:
  database_url: ""
""",
        encoding="utf-8",
    )
    spec, findings = validate_cell_config(tmp_path)
    assert spec is None
    codes = {f.code for f in findings}
    assert {
        "CELL_INVALID_UTILITY_ID",
        "CELL_INVALID_ORG_UNIT_ID",
        "CELL_INVALID_TIMEZONE",
        "CELL_INVALID_DELIVERY_MODE",
        "CELL_INVALID_SLA_HOURS",
        "CELL_INVALID_STORM_SLA",
        "CELL_INVALID_QUARANTINE_THRESHOLD",
        "CELL_INVALID_HES_LIMIT",
        "CELL_EMPTY_SECRET_REF",
        "CELL_INCOMPLETE_SECRET_REFS",
    }.issubset(codes)


def test_authz_validator_rejects_malformed_json(tmp_path: Path) -> None:
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "authz-manifest.json").write_text("{not-json", encoding="utf-8")
    data, findings = validate_authz_manifest(tmp_path)
    assert data is None
    assert findings[0].code == "AUTHZ_INVALID_JSON"


def test_authz_validator_rejects_invalid_manifest_references(tmp_path: Path) -> None:
    cfg = tmp_path / "config"
    cfg.mkdir()
    manifest = {
        "org_units": [
            {
                "org_unit_id": "opco_root",
                "name": "",
                "level": "BOGUS",
                "hierarchy_path": "wrong_suffix",
            },
            {
                "org_unit_id": "opco_root",
                "name": "Dup",
                "level": "OPERATING_COMPANY",
                "hierarchy_path": "opco_root",
            },
        ],
        "roles": [{"role_id": "r1", "name": "R1", "capabilities": "not-a-list"}],
        "principals": [
            {
                "user_id": "",
                "status": "GHOST",
                "memberships": [{"org_unit_id": "missing_ou", "scope": "BAD_SCOPE"}],
                "role_assignments": [{"org_unit_id": "missing_ou", "role_id": "missing_role"}],
            }
        ],
        "policy_rules": [
            {
                "rule_id": "",
                "org_unit_id": "missing_ou",
                "engine": "OPA",
                "effect": "MAYBE",
                "priority": True,
                "match_cidrs": "10.0.0.0/8",
            }
        ],
    }
    (cfg / "authz-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    _, findings = validate_authz_manifest(tmp_path)
    codes = {f.code for f in findings}
    assert {
        "AUTHZ_DUPLICATE_ORG_UNIT",
        "AUTHZ_MISSING_ORG_NAME",
        "AUTHZ_INVALID_ORG_LEVEL",
        "AUTHZ_HIERARCHY_SUFFIX_MISMATCH",
        "AUTHZ_INVALID_CAPABILITIES",
        "AUTHZ_MISSING_USER_ID",
        "AUTHZ_INVALID_USER_STATUS",
        "AUTHZ_UNKNOWN_MEMBERSHIP_ORG",
        "AUTHZ_INVALID_MEMBERSHIP_SCOPE",
        "AUTHZ_UNKNOWN_ASSIGNMENT_ORG",
        "AUTHZ_UNKNOWN_ASSIGNMENT_ROLE",
        "AUTHZ_MISSING_RULE_ID",
        "AUTHZ_UNKNOWN_RULE_ORG",
        "AUTHZ_INVALID_ENGINE",
        "AUTHZ_INVALID_EFFECT",
        "AUTHZ_INVALID_PRIORITY",
        "AUTHZ_INVALID_CIDR_LIST",
        "AUTHZ_MISSING_REPLAY_MFA_STEP_UP",
    }.issubset(codes)


def test_connectors_validator_rejects_malformed_json(tmp_path: Path) -> None:
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "connectors-manifest.json").write_text("{bad", encoding="utf-8")
    data, findings = validate_connectors_manifest(tmp_path)
    assert data is None
    assert findings[0].code == "CONNECTORS_INVALID_JSON"


def test_connectors_validator_rejects_empty_sections(tmp_path: Path) -> None:
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "connectors-manifest.json").write_text(
        json.dumps({"hes": {}, "mdm": "bad", "erp": {"sap_isu": "not-dict"}}),
        encoding="utf-8",
    )
    _, findings = validate_connectors_manifest(tmp_path)
    codes = {f.code for f in findings}
    assert {"CONNECTORS_EMPTY_SECTION", "CONNECTORS_INVALID_ENTRY"}.issubset(codes)


def test_web_runtime_validator_rejects_missing_fields(tmp_path: Path) -> None:
    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "web-runtime-config.json").write_text(
        json.dumps(
            {
                "apiBaseUrl": "",
                "utilityId": "BAD!",
                "defaultOrgUnitId": "",
                "orgUnits": "not-list",
                "oidc": {
                    "authority": "https://idp.internal",
                    "redirectUri": "https://ops.internal",
                    "clientId": "",
                },
            }
        ),
        encoding="utf-8",
    )
    _, findings = validate_web_runtime_config(tmp_path)
    codes = {f.code for f in findings}
    assert {
        "WEB_CONFIG_MISSING_API_BASE",
        "WEB_CONFIG_INVALID_UTILITY_ID",
        "WEB_CONFIG_MISSING_DEFAULT_OU",
        "WEB_CONFIG_INVALID_ORG_UNITS",
        "WEB_CONFIG_MISSING_OIDC_FIELD",
    }.issubset(codes)


def test_authz_validator_rejects_non_matching_replay_resource_pattern(tmp_path: Path) -> None:
    root = _copy_config_tree(tmp_path)
    path = root / "config" / "authz-manifest.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    for rule in data["policy_rules"]:
        rule["resource_type_pattern"] = "replay:*"
    path.write_text(json.dumps(data), encoding="utf-8")

    _, findings = validate_authz_manifest(root)
    codes = {f.code for f in findings}
    assert {"AUTHZ_MISSING_REPLAY_MFA_STEP_UP", "AUTHZ_MISSING_REPLAY_CIDR_DENY"}.issubset(codes)


def test_authz_validator_rejects_non_null_replay_classification(tmp_path: Path) -> None:
    root = _copy_config_tree(tmp_path)
    path = root / "config" / "authz-manifest.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    for rule in data["policy_rules"]:
        rule["classification"] = "NERC_CIP_BES"
    path.write_text(json.dumps(data), encoding="utf-8")

    _, findings = validate_authz_manifest(root)
    codes = {f.code for f in findings}
    assert {"AUTHZ_MISSING_REPLAY_MFA_STEP_UP", "AUTHZ_MISSING_REPLAY_CIDR_DENY"}.issubset(codes)
