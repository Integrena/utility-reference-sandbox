"""OpenTofu customer infrastructure composition validators (`deploy/infra/*`)."""

from __future__ import annotations

import re
from pathlib import Path

from utility_sandbox.models import (
    CellConfigSpec,
    CertificationDomain,
    CertificationFinding,
    CertificationSeverity,
)

_MODULE_SOURCE_RE = re.compile(
    r'module\s+"[^"]+"\s*\{[^{}]*?\bsource\s*=\s*"([^"]+)"',
    re.DOTALL,
)
_IMMUTABLE_TAG_REF_RE = re.compile(r"\?ref=v\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$")
_TFVARS_STR_RE = re.compile(r'^\s*([a-z0-9_]+)\s*=\s*"([^"]*)"\s*$', re.MULTILINE)
_TFVARS_NUM_RE = re.compile(r"^\s*([a-z0-9_]+)\s*=\s*(\d+)\s*$", re.MULTILINE)
_TFVARS_BOOL_RE = re.compile(r"^\s*([a-z0-9_]+)\s*=\s*(true|false)\s*$", re.MULTILINE)

_PROVIDER_SPECS: tuple[tuple[str, str, bool], ...] = (
    ("aws", "aws", False),
    ("azure", "azurerm", False),
    ("gcp", "google", False),
    ("onprem", "kubernetes", True),
)

_MIN_PROD_WORM_DAYS = 365
_MIN_PROD_WORM_SECONDS = 31_536_000


def _blocker(code: str, path: str, message: str) -> CertificationFinding:
    return CertificationFinding(
        domain=CertificationDomain.INFRA_IAC,
        severity=CertificationSeverity.BLOCKER,
        code=code,
        path=path,
        message=message,
    )


def validate_infra_iac(
    repo_root: Path,
    *,
    cell_config: CellConfigSpec | None,
) -> list[CertificationFinding]:
    """Validate OpenTofu root modules and tfvars across aws, azure, gcp, and onprem."""
    findings: list[CertificationFinding] = []
    infra_dir = repo_root / "deploy" / "infra"
    if not infra_dir.is_dir():
        return [_blocker("INFRA_DIR_MISSING", "deploy/infra", "Missing deploy/infra directory.")]

    for cloud_dir_name, primary_provider, allow_day0_argocd in _PROVIDER_SPECS:
        main_rel = f"deploy/infra/{cloud_dir_name}/main.tf"
        main_path = repo_root / main_rel
        if not main_path.is_file():
            findings.append(_blocker("INFRA_MAIN_TF_MISSING", main_rel, f"Missing {main_rel}."))
            continue

        main_text = main_path.read_text(encoding="utf-8")

        if "required_providers" not in main_text:
            findings.append(
                _blocker(
                    "INFRA_MISSING_REQUIRED_PROVIDERS",
                    main_rel,
                    f"{main_rel} must declare pinned terraform.required_providers.",
                )
            )
        if f'provider "{primary_provider}"' not in main_text:
            findings.append(
                _blocker(
                    "INFRA_MISSING_PROVIDER_BLOCK",
                    main_rel,
                    f'{main_rel} must declare root provider "{primary_provider}".',
                )
            )
        if 'provider "helm"' not in main_text:
            findings.append(
                _blocker(
                    "INFRA_MISSING_HELM_PROVIDER",
                    main_rel,
                    f'{main_rel} must declare root provider "helm".',
                )
            )
        if primary_provider == "azurerm" and "features {" not in main_text:
            findings.append(
                _blocker(
                    "INFRA_AZURERM_MISSING_FEATURES",
                    main_rel,
                    'Azure root provider "azurerm" must declare a features {} block.',
                )
            )

        sources = _MODULE_SOURCE_RE.findall(main_text)
        if not sources:
            findings.append(
                _blocker(
                    "INFRA_MISSING_MODULE_SOURCE",
                    main_rel,
                    f"{main_rel} must invoke an integrena-infra provider module.",
                )
            )
        for src in sources:
            if not _IMMUTABLE_TAG_REF_RE.search(src):
                findings.append(
                    _blocker(
                        "INFRA_MUTABLE_MODULE_REF",
                        main_rel,
                        f"Module source '{src}' must pin an immutable SemVer tag (?ref=vX.Y.Z).",
                    )
                )

        prod_tfvars_rel = f"deploy/infra/{cloud_dir_name}/prod.tfvars"
        prod_tfvars_path = repo_root / prod_tfvars_rel
        if not prod_tfvars_path.is_file():
            findings.append(
                _blocker(
                    "INFRA_PROD_TFVARS_MISSING", prod_tfvars_rel, f"Missing {prod_tfvars_rel}."
                )
            )
            continue

        tfvars_text = prod_tfvars_path.read_text(encoding="utf-8")
        str_vars = dict(_TFVARS_STR_RE.findall(tfvars_text))
        num_vars = {k: int(v) for k, v in _TFVARS_NUM_RE.findall(tfvars_text)}
        bool_vars = {k: v == "true" for k, v in _TFVARS_BOOL_RE.findall(tfvars_text)}

        if cell_config is not None and str_vars.get("utility_id") != cell_config.utility_id:
            findings.append(
                _blocker(
                    "INFRA_UTILITY_ID_DRIFT",
                    prod_tfvars_rel,
                    (
                        f"utility_id '{str_vars.get('utility_id')}' != "
                        f"config/cell.yaml '{cell_config.utility_id}'."
                    ),
                )
            )

        if cloud_dir_name in {"aws", "azure"}:
            retention_days = num_vars.get("worm_retention_days", 0)
            if retention_days < _MIN_PROD_WORM_DAYS:
                findings.append(
                    _blocker(
                        "INFRA_PROD_WORM_RETENTION_TOO_SHORT",
                        prod_tfvars_rel,
                        f"Production worm_retention_days must be >= {_MIN_PROD_WORM_DAYS} (got {retention_days}).",
                    )
                )
        elif cloud_dir_name == "gcp":
            retention_secs = num_vars.get("worm_retention_seconds", 0)
            if retention_secs < _MIN_PROD_WORM_SECONDS:
                findings.append(
                    _blocker(
                        "INFRA_PROD_WORM_RETENTION_TOO_SHORT",
                        prod_tfvars_rel,
                        f"Production worm_retention_seconds must be >= {_MIN_PROD_WORM_SECONDS} (got {retention_secs}).",
                    )
                )

        if not allow_day0_argocd and bool_vars.get("bootstrap_argocd") is True:
            findings.append(
                _blocker(
                    "INFRA_DAY0_ARGOCD_BOOTSTRAP_UNSAFE",
                    prod_tfvars_rel,
                    (
                        f"{prod_tfvars_rel} must set bootstrap_argocd = false for safe two-stage "
                        "Day-0 cluster creation (pass -var='bootstrap_argocd=true' in Stage 2)."
                    ),
                )
            )

    return findings
