"""Configuration contract validators matching integrena-core runtime parsers 1:1."""

from __future__ import annotations

import fnmatch
import ipaddress
import json
from pathlib import Path
from urllib.parse import urlparse
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml

from utility_sandbox.constants import (
    LTREE_LABEL_RE,
    REPLAY_RESOURCE_TYPE,
    RFC1123_UTILITY_ID_RE,
)
from utility_sandbox.models import (
    AuthzEffect,
    CellConfigSpec,
    CertificationDomain,
    CertificationFinding,
    CertificationSeverity,
    DeliveryMode,
    MembershipScope,
    OrgUnitLevel,
    PolicyEngineType,
    UserStatus,
    UtilityCapability,
)
from utility_sandbox.pipeline_manifest import load_pipeline_specs

SUPPORTED_HES_URL_KEYS: dict[str, str] = {
    "landis_gyr": "base_url",
    "itron": "endpoint_url",
    "zonos": "base_url",
    "siemens": "base_url",
    "sensus": "base_url",
}
SUPPORTED_MDM_URL_KEYS: dict[str, str] = {
    "oracle_mdm": "endpoint_url",
    "itron_ee": "endpoint_url",
}
SUPPORTED_ERP_URL_KEYS: dict[str, str] = {
    "sap_isu": "base_url",
}

REQUIRED_SECRET_REF_KEYS: frozenset[str] = frozenset(
    {
        "database_url",
        "oidc_client_secret",
        "object_store_access_key",
        "object_store_secret_key",
        "hes_mtls_cert",
        "hes_mtls_key",
        "hes_ca_bundle",
    }
)


def _blocker(
    domain: CertificationDomain, code: str, path: str, message: str
) -> CertificationFinding:
    return CertificationFinding(
        domain=domain,
        severity=CertificationSeverity.BLOCKER,
        code=code,
        path=path,
        message=message,
    )


def _validate_https_url(raw: object, *, require_https: bool = True) -> str | None:
    if not isinstance(raw, str) or not raw.strip():
        return "must be a non-empty URL string"
    parsed = urlparse(raw.strip())
    allowed_schemes = ("https",) if require_https else ("https", "http")
    if parsed.scheme not in allowed_schemes:
        return f"scheme must be one of {allowed_schemes}"
    if not parsed.hostname:
        return "must include a valid hostname"
    if parsed.username is not None or parsed.password is not None:
        return "must not embed username/password credentials"
    return None


def validate_cell_config(
    repo_root: Path,
) -> tuple[CellConfigSpec | None, list[CertificationFinding]]:
    """Validate `config/cell.yaml` against single-tenant utility invariants."""
    rel = "config/cell.yaml"
    file_path = repo_root / rel
    findings: list[CertificationFinding] = []
    if not file_path.is_file():
        return None, [
            _blocker(
                CertificationDomain.CELL_CONFIG,
                "CELL_CONFIG_MISSING",
                rel,
                "Missing config/cell.yaml.",
            )
        ]

    try:
        raw: object = yaml.safe_load(file_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        return None, [
            _blocker(
                CertificationDomain.CELL_CONFIG,
                "CELL_CONFIG_YAML_ERROR",
                rel,
                f"Invalid YAML: {exc}",
            )
        ]

    if not isinstance(raw, dict):
        return None, [
            _blocker(
                CertificationDomain.CELL_CONFIG,
                "CELL_CONFIG_NOT_MAPPING",
                rel,
                "Root must be a YAML mapping.",
            )
        ]

    utility_id = raw.get("utility_id")
    if not isinstance(utility_id, str) or not RFC1123_UTILITY_ID_RE.match(utility_id):
        findings.append(
            _blocker(
                CertificationDomain.CELL_CONFIG,
                "CELL_INVALID_UTILITY_ID",
                rel,
                "utility_id must match RFC-1123 lowercase alphanumeric/hyphens (<= 26 chars for Azure parity).",
            )
        )

    cell_org_unit_id = raw.get("cell_org_unit_id")
    if not isinstance(cell_org_unit_id, str) or not LTREE_LABEL_RE.match(cell_org_unit_id):
        findings.append(
            _blocker(
                CertificationDomain.CELL_CONFIG,
                "CELL_INVALID_ORG_UNIT_ID",
                rel,
                "cell_org_unit_id must be a valid lowercase ltree label (e.g., opco_root).",
            )
        )

    timezone = raw.get("timezone")
    if not isinstance(timezone, str) or not timezone.strip():
        findings.append(
            _blocker(
                CertificationDomain.CELL_CONFIG,
                "CELL_INVALID_TIMEZONE",
                rel,
                "timezone must be a valid IANA name.",
            )
        )
    else:
        try:
            ZoneInfo(timezone)
        except ZoneInfoNotFoundError:
            findings.append(
                _blocker(
                    CertificationDomain.CELL_CONFIG,
                    "CELL_INVALID_TIMEZONE",
                    rel,
                    f"Unknown IANA timezone '{timezone}'.",
                )
            )

    raw_mode = raw.get("delivery_mode")
    delivery_mode: DeliveryMode | None = None
    if isinstance(raw_mode, str):
        try:
            delivery_mode = DeliveryMode(raw_mode)
        except ValueError:
            delivery_mode = None
    if delivery_mode is None:
        findings.append(
            _blocker(
                CertificationDomain.CELL_CONFIG,
                "CELL_INVALID_DELIVERY_MODE",
                rel,
                "delivery_mode must be STREAMING or BATCH.",
            )
        )

    sla_hours = raw.get("sla_timeout_hours")
    if isinstance(sla_hours, bool) or not isinstance(sla_hours, int) or sla_hours <= 0:
        findings.append(
            _blocker(
                CertificationDomain.CELL_CONFIG,
                "CELL_INVALID_SLA_HOURS",
                rel,
                "sla_timeout_hours must be > 0.",
            )
        )

    storm_sla = raw.get("storm_latency_sla_seconds")
    if isinstance(storm_sla, bool) or not isinstance(storm_sla, (int, float)) or storm_sla <= 0:
        findings.append(
            _blocker(
                CertificationDomain.CELL_CONFIG,
                "CELL_INVALID_STORM_SLA",
                rel,
                "storm_latency_sla_seconds must be > 0.",
            )
        )

    q_ratio = raw.get("quarantine_ratio_threshold")
    if (
        isinstance(q_ratio, bool)
        or not isinstance(q_ratio, (int, float))
        or not (0.0 < float(q_ratio) <= 1.0)
    ):
        findings.append(
            _blocker(
                CertificationDomain.CELL_CONFIG,
                "CELL_INVALID_QUARANTINE_THRESHOLD",
                rel,
                "quarantine_ratio_threshold must be in (0, 1].",
            )
        )

    hes_limits: dict[str, int] = {}
    raw_hes = raw.get("hes_concurrency_limits")
    if not isinstance(raw_hes, dict) or not raw_hes:
        findings.append(
            _blocker(
                CertificationDomain.CELL_CONFIG,
                "CELL_MISSING_HES_LIMITS",
                rel,
                "hes_concurrency_limits must define at least one supported HES vendor.",
            )
        )
    else:
        for k, v in raw_hes.items():
            vendor = str(k).strip().lower()
            if vendor not in SUPPORTED_HES_URL_KEYS:
                findings.append(
                    _blocker(
                        CertificationDomain.CELL_CONFIG,
                        "CELL_UNSUPPORTED_HES_VENDOR",
                        rel,
                        f"Unsupported HES vendor '{vendor}' in hes_concurrency_limits.",
                    )
                )
            elif isinstance(v, bool) or not isinstance(v, int) or v <= 0:
                findings.append(
                    _blocker(
                        CertificationDomain.CELL_CONFIG,
                        "CELL_INVALID_HES_LIMIT",
                        rel,
                        f"hes_concurrency_limits.{vendor} must be a positive integer.",
                    )
                )
            else:
                hes_limits[vendor] = v

    secret_refs: dict[str, str] = {}
    raw_refs = raw.get("secret_refs")
    if not isinstance(raw_refs, dict):
        findings.append(
            _blocker(
                CertificationDomain.CELL_CONFIG,
                "CELL_MISSING_SECRET_REFS",
                rel,
                "secret_refs mapping is required.",
            )
        )
    else:
        for k, v in raw_refs.items():
            if not isinstance(v, str) or not v.strip():
                findings.append(
                    _blocker(
                        CertificationDomain.CELL_CONFIG,
                        "CELL_EMPTY_SECRET_REF",
                        rel,
                        f"secret_refs.{k} must be a non-empty logical ESO key.",
                    )
                )
            else:
                secret_refs[str(k)] = v.strip()
        missing_refs = sorted(REQUIRED_SECRET_REF_KEYS - set(secret_refs.keys()))
        if missing_refs:
            findings.append(
                _blocker(
                    CertificationDomain.CELL_CONFIG,
                    "CELL_INCOMPLETE_SECRET_REFS",
                    rel,
                    f"Missing required secret_refs keys: {', '.join(missing_refs)}.",
                )
            )

    if findings:
        return None, findings

    spec = CellConfigSpec(
        utility_id=str(utility_id),
        cell_org_unit_id=str(cell_org_unit_id),
        timezone=str(timezone),
        delivery_mode=delivery_mode if delivery_mode is not None else DeliveryMode.STREAMING,
        sla_timeout_hours=int(sla_hours) if isinstance(sla_hours, int) else 6,
        storm_latency_sla_seconds=float(storm_sla) if isinstance(storm_sla, (int, float)) else 5.0,
        quarantine_ratio_threshold=float(q_ratio) if isinstance(q_ratio, (int, float)) else 0.05,
        hes_concurrency_limits=hes_limits,
        secret_refs=secret_refs,
    )
    return spec, findings


def _validate_cidr_list(
    raw: object, *, field: str, rel: str, findings: list[CertificationFinding]
) -> None:
    if raw is None:
        return
    if not isinstance(raw, list):
        findings.append(
            _blocker(
                CertificationDomain.AUTHZ_MANIFEST,
                "AUTHZ_INVALID_CIDR_LIST",
                rel,
                f"{field} must be a JSON array.",
            )
        )
        return
    for item in raw:
        if not isinstance(item, str):
            findings.append(
                _blocker(
                    CertificationDomain.AUTHZ_MANIFEST,
                    "AUTHZ_INVALID_CIDR",
                    rel,
                    f"{field} contains non-string CIDR.",
                )
            )
            continue
        try:
            ipaddress.ip_network(item, strict=False)
        except ValueError:
            findings.append(
                _blocker(
                    CertificationDomain.AUTHZ_MANIFEST,
                    "AUTHZ_INVALID_CIDR",
                    rel,
                    f"Invalid CIDR '{item}' in {field}.",
                )
            )


def validate_authz_manifest(
    repo_root: Path,
) -> tuple[dict[str, object] | None, list[CertificationFinding]]:
    """Validate `config/authz-manifest.json` matching integrena-core load_cell_authz_directory()."""
    rel = "config/authz-manifest.json"
    file_path = repo_root / rel
    findings: list[CertificationFinding] = []
    if not file_path.is_file():
        return None, [
            _blocker(
                CertificationDomain.AUTHZ_MANIFEST,
                "AUTHZ_MISSING",
                rel,
                "Missing config/authz-manifest.json.",
            )
        ]

    try:
        parsed: object = json.loads(file_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return None, [
            _blocker(
                CertificationDomain.AUTHZ_MANIFEST,
                "AUTHZ_INVALID_JSON",
                rel,
                f"Malformed JSON: {exc}",
            )
        ]

    if not isinstance(parsed, dict):
        return None, [
            _blocker(
                CertificationDomain.AUTHZ_MANIFEST,
                "AUTHZ_ROOT_NOT_OBJECT",
                rel,
                "Root must be a JSON object.",
            )
        ]

    org_units_raw = parsed.get("org_units")
    org_ids: set[str] = set()
    org_paths: set[str] = set()
    opco_roots: list[str] = []
    if not isinstance(org_units_raw, list) or not org_units_raw:
        findings.append(
            _blocker(
                CertificationDomain.AUTHZ_MANIFEST,
                "AUTHZ_MISSING_ORG_UNITS",
                rel,
                "org_units must be a non-empty array.",
            )
        )
    else:
        for idx, item in enumerate(org_units_raw):
            if not isinstance(item, dict):
                findings.append(
                    _blocker(
                        CertificationDomain.AUTHZ_MANIFEST,
                        "AUTHZ_INVALID_ORG_UNIT",
                        rel,
                        f"org_units[{idx}] must be an object.",
                    )
                )
                continue
            oid = item.get("org_unit_id")
            name = item.get("name")
            level_raw = item.get("level")
            hpath = item.get("hierarchy_path")
            if not isinstance(oid, str) or not LTREE_LABEL_RE.match(oid):
                findings.append(
                    _blocker(
                        CertificationDomain.AUTHZ_MANIFEST,
                        "AUTHZ_INVALID_ORG_UNIT_ID",
                        rel,
                        f"org_units[{idx}].org_unit_id invalid.",
                    )
                )
                continue
            if oid in org_ids:
                findings.append(
                    _blocker(
                        CertificationDomain.AUTHZ_MANIFEST,
                        "AUTHZ_DUPLICATE_ORG_UNIT",
                        rel,
                        f"Duplicate org_unit_id '{oid}'.",
                    )
                )
            org_ids.add(oid)
            if not isinstance(name, str) or not name.strip():
                findings.append(
                    _blocker(
                        CertificationDomain.AUTHZ_MANIFEST,
                        "AUTHZ_MISSING_ORG_NAME",
                        rel,
                        f"org_units[{idx}].name required.",
                    )
                )
            try:
                level = OrgUnitLevel(str(level_raw))
            except ValueError:
                findings.append(
                    _blocker(
                        CertificationDomain.AUTHZ_MANIFEST,
                        "AUTHZ_INVALID_ORG_LEVEL",
                        rel,
                        f"Invalid level '{level_raw}' on '{oid}'.",
                    )
                )
                level = None
            if not isinstance(hpath, str) or not all(
                LTREE_LABEL_RE.match(seg) for seg in hpath.split(".")
            ):
                findings.append(
                    _blocker(
                        CertificationDomain.AUTHZ_MANIFEST,
                        "AUTHZ_INVALID_HIERARCHY_PATH",
                        rel,
                        f"Invalid hierarchy_path '{hpath}' on '{oid}'.",
                    )
                )
            else:
                if hpath.split(".")[-1] != oid:
                    findings.append(
                        _blocker(
                            CertificationDomain.AUTHZ_MANIFEST,
                            "AUTHZ_HIERARCHY_SUFFIX_MISMATCH",
                            rel,
                            f"hierarchy_path '{hpath}' must end with org_unit_id '{oid}'.",
                        )
                    )
                org_paths.add(hpath)
            if level is OrgUnitLevel.OPERATING_COMPANY:
                opco_roots.append(oid)

        for path_str in org_paths:
            segments = path_str.split(".")
            if len(segments) > 1:
                parent_path = ".".join(segments[:-1])
                if parent_path not in org_paths:
                    findings.append(
                        _blocker(
                            CertificationDomain.AUTHZ_MANIFEST,
                            "AUTHZ_ORPHAN_ORG_UNIT",
                            rel,
                            f"Org unit hierarchy_path '{path_str}' references missing parent '{parent_path}'.",
                        )
                    )

        if len(opco_roots) != 1:
            findings.append(
                _blocker(
                    CertificationDomain.AUTHZ_MANIFEST,
                    "AUTHZ_ROOT_OPCO_COUNT",
                    rel,
                    f"Exactly one OPERATING_COMPANY root org_unit is required; found {len(opco_roots)}.",
                )
            )

    valid_caps = {cap.value for cap in UtilityCapability}
    role_ids: set[str] = set()
    roles_raw = parsed.get("roles")
    if not isinstance(roles_raw, list) or not roles_raw:
        findings.append(
            _blocker(
                CertificationDomain.AUTHZ_MANIFEST,
                "AUTHZ_MISSING_ROLES",
                rel,
                "roles must be a non-empty array.",
            )
        )
    else:
        for idx, item in enumerate(roles_raw):
            if not isinstance(item, dict):
                findings.append(
                    _blocker(
                        CertificationDomain.AUTHZ_MANIFEST,
                        "AUTHZ_INVALID_ROLE",
                        rel,
                        f"roles[{idx}] must be an object.",
                    )
                )
                continue
            rid = item.get("role_id")
            if not isinstance(rid, str) or not rid.strip():
                findings.append(
                    _blocker(
                        CertificationDomain.AUTHZ_MANIFEST,
                        "AUTHZ_INVALID_ROLE_ID",
                        rel,
                        f"roles[{idx}].role_id required.",
                    )
                )
                continue
            role_ids.add(rid.strip())
            for cap_field in ("capabilities", "deny_capabilities"):
                caps = item.get(cap_field, [])
                if not isinstance(caps, list):
                    findings.append(
                        _blocker(
                            CertificationDomain.AUTHZ_MANIFEST,
                            "AUTHZ_INVALID_CAPABILITIES",
                            rel,
                            f"roles[{idx}].{cap_field} must be a list.",
                        )
                    )
                    continue
                for cap in caps:
                    if not isinstance(cap, str) or cap not in valid_caps:
                        findings.append(
                            _blocker(
                                CertificationDomain.AUTHZ_MANIFEST,
                                "AUTHZ_UNKNOWN_CAPABILITY",
                                rel,
                                f"Role '{rid}' references unknown capability '{cap}'.",
                            )
                        )

    principals_raw = parsed.get("principals")
    if not isinstance(principals_raw, list):
        findings.append(
            _blocker(
                CertificationDomain.AUTHZ_MANIFEST,
                "AUTHZ_INVALID_PRINCIPALS",
                rel,
                "principals must be a JSON array.",
            )
        )
    else:
        for idx, item in enumerate(principals_raw):
            if not isinstance(item, dict):
                findings.append(
                    _blocker(
                        CertificationDomain.AUTHZ_MANIFEST,
                        "AUTHZ_INVALID_PRINCIPAL",
                        rel,
                        f"principals[{idx}] must be an object.",
                    )
                )
                continue
            uid = item.get("user_id")
            if not isinstance(uid, str) or not uid.strip():
                findings.append(
                    _blocker(
                        CertificationDomain.AUTHZ_MANIFEST,
                        "AUTHZ_MISSING_USER_ID",
                        rel,
                        f"principals[{idx}].user_id required.",
                    )
                )
            status_raw = item.get("status", UserStatus.ACTIVE.value)
            try:
                UserStatus(str(status_raw))
            except ValueError:
                findings.append(
                    _blocker(
                        CertificationDomain.AUTHZ_MANIFEST,
                        "AUTHZ_INVALID_USER_STATUS",
                        rel,
                        f"Invalid user status '{status_raw}'.",
                    )
                )
            memberships = item.get("memberships", [])
            if isinstance(memberships, list):
                for m_item in memberships:
                    if not isinstance(m_item, dict):
                        findings.append(
                            _blocker(
                                CertificationDomain.AUTHZ_MANIFEST,
                                "AUTHZ_INVALID_MEMBERSHIP",
                                rel,
                                f"Principal '{uid}' has non-object membership.",
                            )
                        )
                        continue
                    m_org = m_item.get("org_unit_id")
                    if not isinstance(m_org, str) or m_org not in org_ids:
                        findings.append(
                            _blocker(
                                CertificationDomain.AUTHZ_MANIFEST,
                                "AUTHZ_UNKNOWN_MEMBERSHIP_ORG",
                                rel,
                                f"Principal '{uid}' membership references unknown org_unit '{m_org}'.",
                            )
                        )
                    scope_raw = m_item.get("scope", MembershipScope.DIRECT.value)
                    try:
                        MembershipScope(str(scope_raw))
                    except ValueError:
                        findings.append(
                            _blocker(
                                CertificationDomain.AUTHZ_MANIFEST,
                                "AUTHZ_INVALID_MEMBERSHIP_SCOPE",
                                rel,
                                f"Invalid scope '{scope_raw}' on '{uid}'.",
                            )
                        )
            assignments = item.get("role_assignments", [])
            if isinstance(assignments, list):
                for r_item in assignments:
                    if not isinstance(r_item, dict):
                        findings.append(
                            _blocker(
                                CertificationDomain.AUTHZ_MANIFEST,
                                "AUTHZ_INVALID_ASSIGNMENT",
                                rel,
                                f"Principal '{uid}' has non-object role_assignment.",
                            )
                        )
                        continue
                    r_org = r_item.get("org_unit_id")
                    r_id = r_item.get("role_id")
                    if not isinstance(r_org, str) or r_org not in org_ids:
                        findings.append(
                            _blocker(
                                CertificationDomain.AUTHZ_MANIFEST,
                                "AUTHZ_UNKNOWN_ASSIGNMENT_ORG",
                                rel,
                                f"Principal '{uid}' assignment references unknown org_unit '{r_org}'.",
                            )
                        )
                    if not isinstance(r_id, str) or r_id not in role_ids:
                        findings.append(
                            _blocker(
                                CertificationDomain.AUTHZ_MANIFEST,
                                "AUTHZ_UNKNOWN_ASSIGNMENT_ROLE",
                                rel,
                                f"Principal '{uid}' assignment references unknown role '{r_id}'.",
                            )
                        )

    rules_raw = parsed.get("policy_rules")
    has_replay_mfa_rule = False
    has_replay_cidr_deny_rule = False
    if not isinstance(rules_raw, list):
        findings.append(
            _blocker(
                CertificationDomain.AUTHZ_MANIFEST,
                "AUTHZ_INVALID_POLICY_RULES",
                rel,
                "policy_rules must be a JSON array.",
            )
        )
    else:
        for idx, item in enumerate(rules_raw):
            if not isinstance(item, dict):
                findings.append(
                    _blocker(
                        CertificationDomain.AUTHZ_MANIFEST,
                        "AUTHZ_INVALID_POLICY_RULE",
                        rel,
                        f"policy_rules[{idx}] must be an object.",
                    )
                )
                continue
            rule_id = item.get("rule_id")
            if not isinstance(rule_id, str) or not rule_id.strip():
                findings.append(
                    _blocker(
                        CertificationDomain.AUTHZ_MANIFEST,
                        "AUTHZ_MISSING_RULE_ID",
                        rel,
                        f"policy_rules[{idx}].rule_id required.",
                    )
                )
            r_org = item.get("org_unit_id")
            if not isinstance(r_org, str) or r_org not in org_ids:
                findings.append(
                    _blocker(
                        CertificationDomain.AUTHZ_MANIFEST,
                        "AUTHZ_UNKNOWN_RULE_ORG",
                        rel,
                        f"Rule '{rule_id}' references unknown org_unit '{r_org}'.",
                    )
                )
            try:
                PolicyEngineType(str(item.get("engine", PolicyEngineType.ABAC.value)))
            except ValueError:
                findings.append(
                    _blocker(
                        CertificationDomain.AUTHZ_MANIFEST,
                        "AUTHZ_INVALID_ENGINE",
                        rel,
                        f"Rule '{rule_id}' has unsupported engine.",
                    )
                )
            try:
                effect = AuthzEffect(str(item.get("effect")))
            except ValueError:
                findings.append(
                    _blocker(
                        CertificationDomain.AUTHZ_MANIFEST,
                        "AUTHZ_INVALID_EFFECT",
                        rel,
                        f"Rule '{rule_id}' has invalid effect.",
                    )
                )
                effect = None
            priority = item.get("priority", 100)
            if isinstance(priority, bool) or not isinstance(priority, int):
                findings.append(
                    _blocker(
                        CertificationDomain.AUTHZ_MANIFEST,
                        "AUTHZ_INVALID_PRIORITY",
                        rel,
                        f"Rule '{rule_id}' priority must be int.",
                    )
                )
            _validate_cidr_list(
                item.get("match_cidrs"),
                field=f"policy_rules[{idx}].match_cidrs",
                rel=rel,
                findings=findings,
            )
            _validate_cidr_list(
                item.get("excluded_cidrs"),
                field=f"policy_rules[{idx}].excluded_cidrs",
                rel=rel,
                findings=findings,
            )
            resource_pattern = str(item.get("resource_type_pattern") or "*")
            action_pattern = str(item.get("action_pattern") or "*")
            classification = item.get("classification")
            matches_live_replay = (
                fnmatch.fnmatchcase(REPLAY_RESOURCE_TYPE, resource_pattern)
                and fnmatch.fnmatchcase(UtilityCapability.OPS_REPLAY_ADMIN.value, action_pattern)
                and classification is None
            )
            if (
                matches_live_replay
                and effect is AuthzEffect.ALLOW
                and item.get("require_mfa") is True
            ):
                has_replay_mfa_rule = True
            excluded_cidrs = item.get("excluded_cidrs")
            if (
                matches_live_replay
                and effect is AuthzEffect.DENY
                and isinstance(excluded_cidrs, list)
                and len(excluded_cidrs) > 0
            ):
                has_replay_cidr_deny_rule = True

    if not has_replay_mfa_rule:
        findings.append(
            _blocker(
                CertificationDomain.AUTHZ_MANIFEST,
                "AUTHZ_MISSING_REPLAY_MFA_STEP_UP",
                rel,
                (
                    "NERC-CIP policy requires an ABAC ALLOW rule matching live replay requests "
                    "(resource_type='replay', classification=null) with require_mfa=true on 'ops:replay_admin'."
                ),
            )
        )
    if not has_replay_cidr_deny_rule:
        findings.append(
            _blocker(
                CertificationDomain.AUTHZ_MANIFEST,
                "AUTHZ_MISSING_REPLAY_CIDR_DENY",
                rel,
                (
                    "NERC-CIP policy requires an ABAC DENY rule matching live replay requests "
                    "(resource_type='replay', classification=null) with non-empty excluded_cidrs."
                ),
            )
        )

    return {str(k): v for k, v in parsed.items()}, findings


def validate_connectors_manifest(
    repo_root: Path,
) -> tuple[dict[str, object] | None, list[CertificationFinding]]:
    """Validate `config/connectors-manifest.json` matching integrena-core validate_connector_manifest_file()."""
    rel = "config/connectors-manifest.json"
    file_path = repo_root / rel
    findings: list[CertificationFinding] = []
    if not file_path.is_file():
        return None, [
            _blocker(
                CertificationDomain.CONNECTORS_MANIFEST,
                "CONNECTORS_MISSING",
                rel,
                "Missing config/connectors-manifest.json.",
            )
        ]

    try:
        parsed: object = json.loads(file_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return None, [
            _blocker(
                CertificationDomain.CONNECTORS_MANIFEST,
                "CONNECTORS_INVALID_JSON",
                rel,
                f"Malformed JSON: {exc}",
            )
        ]

    if not isinstance(parsed, dict):
        return None, [
            _blocker(
                CertificationDomain.CONNECTORS_MANIFEST,
                "CONNECTORS_ROOT_NOT_OBJECT",
                rel,
                "Root must be a JSON object.",
            )
        ]

    for section_name, expected_keys, label in (
        ("hes", SUPPORTED_HES_URL_KEYS, "HES vendor"),
        ("mdm", SUPPORTED_MDM_URL_KEYS, "MDM system"),
        ("erp", SUPPORTED_ERP_URL_KEYS, "ERP system"),
    ):
        section = parsed.get(section_name)
        if not isinstance(section, dict) or not section:
            findings.append(
                _blocker(
                    CertificationDomain.CONNECTORS_MANIFEST,
                    "CONNECTORS_EMPTY_SECTION",
                    rel,
                    f"Section '{section_name}' must be a non-empty JSON object.",
                )
            )
            continue
        for raw_key, raw_cfg in section.items():
            norm = str(raw_key).strip().lower()
            url_key = expected_keys.get(norm)
            if url_key is None:
                findings.append(
                    _blocker(
                        CertificationDomain.CONNECTORS_MANIFEST,
                        "CONNECTORS_UNSUPPORTED_SYSTEM",
                        rel,
                        f"Unsupported {label} '{norm}' in section '{section_name}'.",
                    )
                )
                continue
            if not isinstance(raw_cfg, dict):
                findings.append(
                    _blocker(
                        CertificationDomain.CONNECTORS_MANIFEST,
                        "CONNECTORS_INVALID_ENTRY",
                        rel,
                        f"'{section_name}.{norm}' must be a JSON object.",
                    )
                )
                continue
            err = _validate_https_url(raw_cfg.get(url_key), require_https=True)
            if err is not None:
                findings.append(
                    _blocker(
                        CertificationDomain.CONNECTORS_MANIFEST,
                        "CONNECTORS_INVALID_ENDPOINT_URL",
                        rel,
                        f"'{section_name}.{norm}.{url_key}' {err}.",
                    )
                )

    return {str(k): v for k, v in parsed.items()}, findings


def validate_web_runtime_config(
    repo_root: Path,
) -> tuple[dict[str, object] | None, list[CertificationFinding]]:
    """Validate `config/web-runtime-config.json` matching apps/web runtime-config.ts."""
    rel = "config/web-runtime-config.json"
    file_path = repo_root / rel
    findings: list[CertificationFinding] = []
    if not file_path.is_file():
        return None, [
            _blocker(
                CertificationDomain.WEB_RUNTIME,
                "WEB_CONFIG_MISSING",
                rel,
                "Missing config/web-runtime-config.json.",
            )
        ]

    try:
        parsed: object = json.loads(file_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return None, [
            _blocker(
                CertificationDomain.WEB_RUNTIME,
                "WEB_CONFIG_INVALID_JSON",
                rel,
                f"Malformed JSON: {exc}",
            )
        ]

    if not isinstance(parsed, dict):
        return None, [
            _blocker(
                CertificationDomain.WEB_RUNTIME,
                "WEB_CONFIG_NOT_OBJECT",
                rel,
                "Root must be a JSON object.",
            )
        ]

    api_base = parsed.get("apiBaseUrl")
    if not isinstance(api_base, str) or not api_base.strip():
        findings.append(
            _blocker(
                CertificationDomain.WEB_RUNTIME,
                "WEB_CONFIG_MISSING_API_BASE",
                rel,
                "apiBaseUrl must be non-empty.",
            )
        )

    utility_id = parsed.get("utilityId")
    if not isinstance(utility_id, str) or not RFC1123_UTILITY_ID_RE.match(utility_id):
        findings.append(
            _blocker(
                CertificationDomain.WEB_RUNTIME,
                "WEB_CONFIG_INVALID_UTILITY_ID",
                rel,
                "utilityId must match RFC-1123.",
            )
        )

    default_ou = parsed.get("defaultOrgUnitId")
    org_units = parsed.get("orgUnits")
    if not isinstance(default_ou, str) or not default_ou.strip():
        findings.append(
            _blocker(
                CertificationDomain.WEB_RUNTIME,
                "WEB_CONFIG_MISSING_DEFAULT_OU",
                rel,
                "defaultOrgUnitId required.",
            )
        )
    if not isinstance(org_units, list) or not all(
        isinstance(x, str) and x.strip() for x in org_units
    ):
        findings.append(
            _blocker(
                CertificationDomain.WEB_RUNTIME,
                "WEB_CONFIG_INVALID_ORG_UNITS",
                rel,
                "orgUnits must be a list of strings.",
            )
        )
    elif isinstance(default_ou, str) and default_ou not in org_units:
        findings.append(
            _blocker(
                CertificationDomain.WEB_RUNTIME,
                "WEB_CONFIG_DEFAULT_OU_NOT_IN_LIST",
                rel,
                f"defaultOrgUnitId '{default_ou}' must appear in orgUnits.",
            )
        )

    oidc = parsed.get("oidc")
    if not isinstance(oidc, dict):
        findings.append(
            _blocker(
                CertificationDomain.WEB_RUNTIME,
                "WEB_CONFIG_MISSING_OIDC",
                rel,
                "oidc object is required.",
            )
        )
    else:
        for url_field in ("authority", "redirectUri"):
            err = _validate_https_url(oidc.get(url_field), require_https=True)
            if err is not None:
                findings.append(
                    _blocker(
                        CertificationDomain.WEB_RUNTIME,
                        "WEB_CONFIG_INVALID_OIDC_URL",
                        rel,
                        f"oidc.{url_field} {err}.",
                    )
                )
        for str_field in ("clientId", "scope", "audience"):
            val = oidc.get(str_field)
            if not isinstance(val, str) or not val.strip():
                findings.append(
                    _blocker(
                        CertificationDomain.WEB_RUNTIME,
                        "WEB_CONFIG_MISSING_OIDC_FIELD",
                        rel,
                        f"oidc.{str_field} must be a non-empty string.",
                    )
                )

    return {str(k): v for k, v in parsed.items()}, findings


def validate_pipelines(repo_root: Path) -> list[CertificationFinding]:
    """Validate `config/pipelines.yaml` topology integrity."""
    rel = "config/pipelines.yaml"
    file_path = repo_root / rel
    if not file_path.is_file():
        return [
            _blocker(
                CertificationDomain.PIPELINES,
                "PIPELINES_MISSING",
                rel,
                "Missing config/pipelines.yaml.",
            )
        ]
    try:
        specs = load_pipeline_specs(file_path)
    except (ValueError, yaml.YAMLError) as exc:
        return [_blocker(CertificationDomain.PIPELINES, "PIPELINES_INVALID", rel, str(exc))]

    required_ids = {"ami_interval_ingest", "mdm_scheduled_extraction", "storm_outage_escalation"}
    actual_ids = {spec.pipeline_id for spec in specs}
    missing = sorted(required_ids - actual_ids)
    if missing:
        return [
            _blocker(
                CertificationDomain.PIPELINES,
                "PIPELINES_MISSING_CANONICAL",
                rel,
                f"Missing canonical utility pipelines: {', '.join(missing)}.",
            )
        ]
    return []
