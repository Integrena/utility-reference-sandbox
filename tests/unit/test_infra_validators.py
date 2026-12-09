"""Unit tests for OpenTofu customer infrastructure composition validators."""

from __future__ import annotations

import shutil
from pathlib import Path

from utility_sandbox.certifier import certify_customer_repository

REPO_ROOT = Path(__file__).resolve().parents[2]


def _clone_repo_subset(tmp_path: Path) -> Path:
    for folder in ("config", "deploy", "schemas"):
        shutil.copytree(REPO_ROOT / folder, tmp_path / folder)
    return tmp_path


def test_infra_gate_blocks_mutable_branch_module_ref(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    aws_tf = root / "deploy" / "infra" / "aws" / "main.tf"
    aws_tf.write_text(
        aws_tf.read_text(encoding="utf-8").replace("?ref=v0.2.0", "?ref=main"),
        encoding="utf-8",
    )

    report = certify_customer_repository(root)
    assert not report.certified
    assert any(f.code == "INFRA_MUTABLE_MODULE_REF" for f in report.findings)


def test_infra_gate_blocks_missing_azure_features_block(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    az_tf = root / "deploy" / "infra" / "azure" / "main.tf"
    az_tf.write_text(
        az_tf.read_text(encoding="utf-8").replace("features {", "empty_cfg {"),
        encoding="utf-8",
    )

    report = certify_customer_repository(root)
    assert not report.certified
    assert any(f.code == "INFRA_AZURERM_MISSING_FEATURES" for f in report.findings)


def test_infra_gate_blocks_day0_cloud_argocd_bootstrap(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    aws_tfvars = root / "deploy" / "infra" / "aws" / "prod.tfvars"
    aws_tfvars.write_text(
        aws_tfvars.read_text(encoding="utf-8").replace(
            "bootstrap_argocd = false", "bootstrap_argocd = true"
        ),
        encoding="utf-8",
    )

    report = certify_customer_repository(root)
    assert not report.certified
    assert any(f.code == "INFRA_DAY0_ARGOCD_BOOTSTRAP_UNSAFE" for f in report.findings)


def test_infra_gate_blocks_short_prod_worm_retention(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    gcp_tfvars = root / "deploy" / "infra" / "gcp" / "prod.tfvars"
    gcp_tfvars.write_text(
        gcp_tfvars.read_text(encoding="utf-8").replace("220752000", "86400"),
        encoding="utf-8",
    )

    report = certify_customer_repository(root)
    assert not report.certified
    assert any(f.code == "INFRA_PROD_WORM_RETENTION_TOO_SHORT" for f in report.findings)


def test_infra_gate_blocks_tfvars_utility_id_drift(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    onprem_tfvars = root / "deploy" / "infra" / "onprem" / "prod.tfvars"
    onprem_tfvars.write_text(
        onprem_tfvars.read_text(encoding="utf-8").replace("reference-sandbox", "wrong-utility"),
        encoding="utf-8",
    )

    report = certify_customer_repository(root)
    assert not report.certified
    assert any(f.code == "INFRA_UTILITY_ID_DRIFT" for f in report.findings)


def test_infra_gate_blocks_missing_provider_declarations(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    aws_tf = root / "deploy" / "infra" / "aws" / "main.tf"
    aws_tf.write_text(
        'module "x" {\n  source = "git::https://example.com/m.git?ref=v0.2.0"\n}\n',
        encoding="utf-8",
    )

    report = certify_customer_repository(root)
    codes = {f.code for f in report.findings}
    assert {
        "INFRA_MISSING_REQUIRED_PROVIDERS",
        "INFRA_MISSING_PROVIDER_BLOCK",
        "INFRA_MISSING_HELM_PROVIDER",
    }.issubset(codes)
