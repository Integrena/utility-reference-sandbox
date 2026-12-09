"""Helm values schema, production readiness, CIDR, and AuthZ sync validators."""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Mapping
from pathlib import Path
from urllib.parse import urlparse

import jsonschema
import yaml

from utility_sandbox.constants import (
    EXPECTED_WORKER_ARGS,
    HELM_ENVIRONMENTS,
    SHA256_DIGEST_RE,
    SYNTHETIC_DIGEST_MARKERS,
    TEMPLATE_UTILITY_ID,
)
from utility_sandbox.models import (
    CertificationDomain,
    CertificationFinding,
    CertificationSeverity,
)

_AUTHZ_CONTENT_BLOCK_RE = re.compile(
    r"(^  content: \|\n)(?:    .*\n|\n(?=    ))*",
    re.MULTILINE,
)


def _blocker(code: str, path: str, message: str) -> CertificationFinding:
    return CertificationFinding(
        domain=CertificationDomain.HELM_VALUES,
        severity=CertificationSeverity.BLOCKER,
        code=code,
        path=path,
        message=message,
    )


def _warning(code: str, path: str, message: str) -> CertificationFinding:
    return CertificationFinding(
        domain=CertificationDomain.HELM_VALUES,
        severity=CertificationSeverity.WARNING,
        code=code,
        path=path,
        message=message,
    )


def as_dict(value: object) -> dict[str, object]:
    """Safely narrow a YAML/JSON object to a string-keyed dictionary."""
    if not isinstance(value, dict):
        return {}
    return {str(k): v for k, v in value.items()}


def load_yaml_dict(file_path: Path) -> tuple[dict[str, object] | None, str | None]:
    """Load a YAML file whose root document must be a mapping."""
    if not file_path.is_file():
        return None, f"Missing file '{file_path.name}'."
    try:
        parsed: object = yaml.safe_load(file_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        return None, f"Invalid YAML: {exc}"
    if not isinstance(parsed, dict):
        return None, "YAML root must be a mapping."
    return {str(k): v for k, v in parsed.items()}, None


def is_placeholder_digest(digest: str) -> bool:
    """Return True if a sha256 digest is an obvious synthetic/template placeholder."""
    if not SHA256_DIGEST_RE.match(digest):
        return False
    hex_body = digest.removeprefix("sha256:")
    if len(set(hex_body)) <= 2:
        return True
    return any(marker in hex_body for marker in SYNTHETIC_DIGEST_MARKERS)


def deep_merge_mappings(
    base: Mapping[str, object], overlay: Mapping[str, object]
) -> dict[str, object]:
    """Recursively merge Helm value overlays with standard Helm map-merge / list-replace semantics."""
    merged: dict[str, object] = {str(k): v for k, v in base.items()}
    for key, overlay_val in overlay.items():
        base_val = merged.get(key)
        if isinstance(base_val, dict) and isinstance(overlay_val, dict):
            merged[key] = deep_merge_mappings(
                {str(k): v for k, v in base_val.items()},
                {str(k): v for k, v in overlay_val.items()},
            )
        else:
            merged[key] = overlay_val
    return merged


def sync_authz_manifest_to_helm(repo_root: Path) -> bool:
    """Synchronize SSOT `config/authz-manifest.json` into `deploy/helm/values-base.yaml`.

    Preserves YAML structure and comments. Returns True if `values-base.yaml` was modified.
    """
    authz_path = repo_root / "config" / "authz-manifest.json"
    values_path = repo_root / "deploy" / "helm" / "values-base.yaml"
    if not authz_path.is_file() or not values_path.is_file():
        raise FileNotFoundError(
            "Both config/authz-manifest.json and deploy/helm/values-base.yaml must exist to sync."
        )

    parsed: object = json.loads(authz_path.read_text(encoding="utf-8"))
    formatted_json = json.dumps(parsed, indent=2)
    indented_block = "\n".join(f"    {line}" for line in formatted_json.splitlines()) + "\n"

    original = values_path.read_text(encoding="utf-8")
    match = _AUTHZ_CONTENT_BLOCK_RE.search(original)
    if match is None:
        raise ValueError(
            "Could not locate `authzManifest.content: |` block in deploy/helm/values-base.yaml."
        )

    updated = original[: match.start()] + match.group(1) + indented_block + original[match.end() :]
    if updated == original:
        return False
    values_path.write_text(updated, encoding="utf-8")
    return True


def _check_workload_ha_and_pdb(
    *,
    workload_name: str,
    workload_cfg: dict[str, object],
    is_prod: bool,
    rel: str,
    findings: list[CertificationFinding],
) -> None:
    if workload_cfg.get("enabled") is False:
        return
    replicas = workload_cfg.get("replicaCount")
    min_avail = workload_cfg.get("minAvailable")
    if isinstance(replicas, bool) or not isinstance(replicas, int):
        return
    if isinstance(min_avail, bool) or not isinstance(min_avail, int):
        return

    if replicas == 1 and min_avail > 0:
        findings.append(
            _blocker(
                "HELM_PDB_DRAIN_DEADLOCK",
                rel,
                f"{workload_name}: replicaCount=1 with minAvailable={min_avail} causes K8s node drain deadlock.",
            )
        )
    if is_prod:
        if replicas < 2:
            findings.append(
                _blocker(
                    "HELM_PROD_HA_REPLICAS",
                    rel,
                    f"{workload_name}: production requires replicaCount >= 2 (got {replicas}).",
                )
            )
        if min_avail <= 0 or min_avail >= replicas:
            findings.append(
                _blocker(
                    "HELM_PROD_INVALID_PDB",
                    rel,
                    f"{workload_name}: production requires 0 < minAvailable < replicaCount (got {min_avail}/{replicas}).",
                )
            )


def _check_image_policy(
    *,
    label: str,
    image_cfg: dict[str, object],
    require_digest: bool,
    utility_id: str,
    rel: str,
    findings: list[CertificationFinding],
) -> None:
    tag = image_cfg.get("tag")
    digest = image_cfg.get("digest", "")
    if tag == "latest":
        findings.append(
            _blocker("HELM_FORBIDDEN_LATEST_TAG", rel, f"{label}.image.tag must never be 'latest'.")
        )
    if require_digest:
        if not isinstance(digest, str) or not SHA256_DIGEST_RE.match(digest):
            findings.append(
                _blocker(
                    "HELM_PROD_MISSING_DIGEST",
                    rel,
                    f"{label}.image.digest must be pinned to an immutable sha256:<64-hex> digest in production.",
                )
            )
        elif is_placeholder_digest(digest):
            if utility_id == TEMPLATE_UTILITY_ID:
                findings.append(
                    _warning(
                        "HELM_TEMPLATE_PLACEHOLDER_DIGEST",
                        rel,
                        f"{label}.image.digest uses a synthetic template digest (replace with Cosign-verified digest on customer onboarding).",
                    )
                )
            else:
                findings.append(
                    _blocker(
                        "HELM_PROD_PLACEHOLDER_DIGEST",
                        rel,
                        f"{label}.image.digest still uses a synthetic placeholder digest; pin a real Cosign-verified digest before deploying '{utility_id}'.",
                    )
                )


def _check_network_egress_and_proxy_cidrs(
    *,
    security: dict[str, object],
    endpoints: dict[str, object],
    rel: str,
    findings: list[CertificationFinding],
) -> None:
    raw_proxy_cidrs = endpoints.get("trustedProxyCidrs")
    if isinstance(raw_proxy_cidrs, str) and raw_proxy_cidrs.strip():
        for raw_cidr in raw_proxy_cidrs.split(","):
            candidate = raw_cidr.strip()
            if not candidate:
                continue
            try:
                ipaddress.ip_network(candidate, strict=False)
            except ValueError:
                findings.append(
                    _blocker(
                        "HELM_INVALID_TRUSTED_PROXY_CIDR",
                        rel,
                        f"endpoints.trustedProxyCidrs contains invalid CIDR '{candidate}'.",
                    )
                )

    raw_obj_endpoint = endpoints.get("objectStoreEndpoint")
    raw_egress_cidrs = security.get("objectStoreEgressCidrs")
    if (
        isinstance(raw_obj_endpoint, str)
        and isinstance(raw_egress_cidrs, list)
        and raw_egress_cidrs
    ):
        hostname = (urlparse(raw_obj_endpoint).hostname or "").lower()
        is_public_cloud_obj_host = (
            hostname.endswith(".amazonaws.com") and ".vpce." not in hostname
        ) or hostname == "storage.googleapis.com"
        if is_public_cloud_obj_host:
            parsed_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
            for item in raw_egress_cidrs:
                if isinstance(item, str):
                    try:
                        parsed_nets.append(ipaddress.ip_network(item, strict=False))
                    except ValueError:
                        continue
            if parsed_nets and all(net.is_private for net in parsed_nets):
                findings.append(
                    _warning(
                        "HELM_OBJECT_STORE_PUBLIC_ENDPOINT_RFC1918_CIDR",
                        rel,
                        (
                            f"endpoints.objectStoreEndpoint '{hostname}' resolves to cloud public IP prefixes "
                            "(e.g., AWS S3 Gateway Endpoint prefix list), while security.objectStoreEgressCidrs "
                            "only permits RFC1918 CIDRs. Add the regional cloud prefix list or use a PrivateLink Interface Endpoint."
                        ),
                    )
                )


def validate_helm_environments(
    repo_root: Path,
    *,
    authz_manifest: dict[str, object] | None,
    utility_id: str = TEMPLATE_UTILITY_ID,
) -> tuple[dict[str, dict[str, object]], list[CertificationFinding]]:
    """Validate values-base.yaml + all environment overlays against schema & production gates."""
    findings: list[CertificationFinding] = []
    merged_by_env: dict[str, dict[str, object]] = {}

    schema_rel = "schemas/integrena-cell.values.schema.json"
    schema_path = repo_root / schema_rel
    if not schema_path.is_file():
        return merged_by_env, [
            _blocker(
                "HELM_SCHEMA_MISSING",
                schema_rel,
                "Pinned integrena-cell values.schema.json is missing.",
            )
        ]

    try:
        schema_obj: object = json.loads(schema_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return merged_by_env, [
            _blocker("HELM_SCHEMA_INVALID_JSON", schema_rel, f"Malformed values.schema.json: {exc}")
        ]
    if not isinstance(schema_obj, dict):
        return merged_by_env, [
            _blocker(
                "HELM_SCHEMA_NOT_OBJECT",
                schema_rel,
                "values.schema.json root must be a JSON object.",
            )
        ]
    validator = jsonschema.Draft7Validator(schema_obj)

    base_rel = "deploy/helm/values-base.yaml"
    base_values, base_err = load_yaml_dict(repo_root / base_rel)
    if base_values is None:
        return merged_by_env, [
            _blocker("HELM_BASE_INVALID", base_rel, base_err or "Failed to load values-base.yaml.")
        ]

    if authz_manifest is not None:
        base_authz = as_dict(base_values.get("authzManifest"))
        raw_content = base_authz.get("content")
        if not isinstance(raw_content, str) or not raw_content.strip():
            findings.append(
                _blocker(
                    "HELM_AUTHZ_CONTENT_EMPTY",
                    base_rel,
                    "values-base.yaml authzManifest.content must mirror config/authz-manifest.json.",
                )
            )
        else:
            try:
                embedded_authz: object = json.loads(raw_content)
            except json.JSONDecodeError as exc:
                findings.append(
                    _blocker(
                        "HELM_AUTHZ_CONTENT_INVALID_JSON",
                        base_rel,
                        f"values-base.yaml authzManifest.content is not valid JSON: {exc}",
                    )
                )
            else:
                if embedded_authz != authz_manifest:
                    findings.append(
                        _blocker(
                            "HELM_AUTHZ_MANIFEST_DRIFT",
                            base_rel,
                            "values-base.yaml authzManifest.content drifted from config/authz-manifest.json (run `python -m utility_sandbox.certify --sync-authz`).",
                        )
                    )

    for env_name, overlay_rel, is_prod in HELM_ENVIRONMENTS:
        overlay_values, overlay_err = load_yaml_dict(repo_root / overlay_rel)
        if overlay_values is None:
            findings.append(
                _blocker(
                    "HELM_OVERLAY_INVALID",
                    overlay_rel,
                    overlay_err or f"Failed to load {overlay_rel}.",
                )
            )
            continue

        merged = deep_merge_mappings(base_values, overlay_values)
        merged_by_env[env_name] = merged

        for err in sorted(validator.iter_errors(merged), key=lambda e: list(e.absolute_path)):
            path_str = ".".join(str(p) for p in err.absolute_path) or "<root>"
            findings.append(
                _blocker(
                    "HELM_SCHEMA_VIOLATION",
                    overlay_rel,
                    f"Schema violation at '{path_str}': {err.message}",
                )
            )

        security = as_dict(merged.get("security"))
        if security.get("enableNetworkPolicies") is not True:
            findings.append(
                _blocker(
                    "HELM_NETWORK_POLICIES_DISABLED",
                    overlay_rel,
                    "security.enableNetworkPolicies must remain true for bulkhead isolation.",
                )
            )

        endpoints = as_dict(merged.get("endpoints"))
        if endpoints.get("objectStoreAllowHttp") is not False:
            findings.append(
                _blocker(
                    "HELM_OBJECT_STORE_PLAINTEXT_HTTP",
                    overlay_rel,
                    "endpoints.objectStoreAllowHttp must be false (TLS required).",
                )
            )
        _check_network_egress_and_proxy_cidrs(
            security=security,
            endpoints=endpoints,
            rel=overlay_rel,
            findings=findings,
        )

        api_cfg = as_dict(merged.get("api"))
        web_cfg = as_dict(merged.get("web"))
        migrations_cfg = as_dict(merged.get("migrations"))
        workers_cfg = as_dict(merged.get("workers"))
        storm_cfg = as_dict(workers_cfg.get("stormOutage"))
        ami_cfg = as_dict(workers_cfg.get("amiBulk"))
        cmd_cfg = as_dict(workers_cfg.get("commandErp"))

        for w_name, w_cfg in (
            ("api", api_cfg),
            ("web", web_cfg),
            ("workers.stormOutage", storm_cfg),
            ("workers.amiBulk", ami_cfg),
            ("workers.commandErp", cmd_cfg),
        ):
            _check_workload_ha_and_pdb(
                workload_name=w_name,
                workload_cfg=w_cfg,
                is_prod=is_prod,
                rel=overlay_rel,
                findings=findings,
            )

        for label, img_parent in (
            ("api", api_cfg),
            ("web", web_cfg),
            ("migrations", migrations_cfg),
            ("workers", workers_cfg),
        ):
            _check_image_policy(
                label=label,
                image_cfg=as_dict(img_parent.get("image")),
                require_digest=is_prod,
                utility_id=utility_id,
                rel=overlay_rel,
                findings=findings,
            )

        opt_cfg = as_dict(merged.get("optionalComponents"))
        for opt_name in ("sftpgo", "polarisIcebergCatalog"):
            comp = as_dict(opt_cfg.get(opt_name))
            if comp.get("enabled") is True:
                _check_image_policy(
                    label=f"optionalComponents.{opt_name}",
                    image_cfg=as_dict(comp.get("image")),
                    require_digest=is_prod,
                    utility_id=utility_id,
                    rel=overlay_rel,
                    findings=findings,
                )

        for worker_key, expected_args in EXPECTED_WORKER_ARGS.items():
            w_obj = as_dict(workers_cfg.get(worker_key))
            if w_obj.get("args") != expected_args:
                findings.append(
                    _blocker(
                        "HELM_WORKER_ARGS_MISMATCH",
                        overlay_rel,
                        f"workers.{worker_key}.args must be {expected_args}.",
                    )
                )

        hes_vendors = workers_cfg.get("hesVendors")
        if isinstance(hes_vendors, list):
            for entry in hes_vendors:
                e_map = as_dict(entry)
                vendor = e_map.get("vendor")
                args = e_map.get("args")
                expected_hes_args = ["energy.workers.hes_vendor", "--vendor", str(vendor)]
                if args != expected_hes_args:
                    findings.append(
                        _blocker(
                            "HELM_HES_WORKER_ARGS_MISMATCH",
                            overlay_rel,
                            f"workers.hesVendors[{vendor}].args must be {expected_hes_args}.",
                        )
                    )

        if is_prod:
            if as_dict(merged.get("authzManifest")).get("enabled") is not True:
                findings.append(
                    _blocker(
                        "HELM_PROD_AUTHZ_DISABLED",
                        overlay_rel,
                        "Production requires authzManifest.enabled=true.",
                    )
                )
            if as_dict(storm_cfg.get("keda")).get("enabled") is not True:
                findings.append(
                    _blocker(
                        "HELM_PROD_KEDA_DISABLED",
                        overlay_rel,
                        "Production requires workers.stormOutage.keda.enabled=true for Kafka lag storm surge.",
                    )
                )
            obs_cfg = as_dict(merged.get("observability"))
            if as_dict(obs_cfg.get("serviceMonitor")).get("enabled") is not True:
                findings.append(
                    _blocker(
                        "HELM_PROD_SERVICEMONITOR_DISABLED",
                        overlay_rel,
                        "Production requires observability.serviceMonitor.enabled=true.",
                    )
                )
            if as_dict(obs_cfg.get("prometheusRules")).get("enabled") is not True:
                findings.append(
                    _blocker(
                        "HELM_PROD_PROMETHEUS_RULES_DISABLED",
                        overlay_rel,
                        "Production requires observability.prometheusRules.enabled=true.",
                    )
                )

        if env_name == "onprem-airgap":
            g_cfg = as_dict(merged.get("global"))
            mirror = g_cfg.get("airgapMirrorRegistry")
            if not isinstance(mirror, str) or not mirror.strip():
                findings.append(
                    _blocker(
                        "HELM_AIRGAP_MIRROR_MISSING",
                        overlay_rel,
                        "values-onprem-airgap.yaml must set global.airgapMirrorRegistry.",
                    )
                )
            pull_secrets = g_cfg.get("imagePullSecrets")
            if not isinstance(pull_secrets, list) or not pull_secrets:
                findings.append(
                    _blocker(
                        "HELM_AIRGAP_PULL_SECRETS_MISSING",
                        overlay_rel,
                        "values-onprem-airgap.yaml must configure global.imagePullSecrets.",
                    )
                )

    return merged_by_env, findings
