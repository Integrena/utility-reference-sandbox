"""End-to-end tests for customer release certification CLI and template bootstrapper."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from utility_sandbox.bootstrap import (
    bootstrap_customer_repository,
    validate_bootstrap_request,
)
from utility_sandbox.bootstrap import main as bootstrap_main
from utility_sandbox.certifier import certify_customer_repository
from utility_sandbox.certify import main as certify_main
from utility_sandbox.models import BootstrapRequest

REPO_ROOT = Path(__file__).resolve().parents[2]

_REALISTIC_API_DIGEST = "sha256:7f4e9c21b8a34d65e10982ab34cd56ef7890ab12cd34ef567890123456789abc"
_REALISTIC_WEB_DIGEST = "sha256:9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d"
_REALISTIC_RUNTIME_DIGEST = (
    "sha256:4b3c2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c"
)
_REALISTIC_SFTPGO_DIGEST = "sha256:2f1e0d9c8b7a6f5e4d3c2b1a0f9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e"
_REALISTIC_POLARIS_DIGEST = (
    "sha256:5e4d3c2b1a0f9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d"
)


def _copy_template_repo(tmp_path: Path) -> Path:
    for folder in ("config", "deploy", "schemas"):
        shutil.copytree(REPO_ROOT / folder, tmp_path / folder)
    return tmp_path


def test_live_reference_sandbox_passes_all_certification_gates() -> None:
    report = certify_customer_repository(REPO_ROOT)
    assert report.certified is True, f"Findings: {report.findings}"
    assert report.blocker_count == 0
    assert report.utility_id == "reference-sandbox"
    assert len(report.checks_executed) == 11


def test_certify_cli_writes_json_report_for_valid_repo(tmp_path: Path) -> None:
    out_file = tmp_path / "out" / "report.json"
    exit_code = certify_main(["--repo-root", str(REPO_ROOT), "--output-json", str(out_file)])
    assert exit_code == 0
    payload = json.loads(out_file.read_text(encoding="utf-8"))
    assert payload["certified"] is True
    assert payload["blocker_count"] == 0


def test_certify_cli_returns_nonzero_on_invalid_repo(tmp_path: Path) -> None:
    exit_code = certify_main(["--repo-root", str(tmp_path)])
    assert exit_code == 1


def test_bootstrap_blocks_unreplaced_placeholder_digests_on_customer_repo(tmp_path: Path) -> None:
    root = _copy_template_repo(tmp_path)
    req = BootstrapRequest(
        utility_id="acme-power",
        cell_org_unit_id="opco_acme",
        org_name="Acme Electric Grid Corp",
        internal_domain="acme.internal",
        git_repo_url="https://github.com/Integrena/utility-acme-power.git",
    )
    result = bootstrap_customer_repository(root, req)
    assert result.report.certified is False
    assert any(f.code == "HELM_PROD_PLACEHOLDER_DIGEST" for f in result.report.findings)


def test_bootstrap_hydrates_new_customer_passing_certification(tmp_path: Path) -> None:
    root = _copy_template_repo(tmp_path)
    req = BootstrapRequest(
        utility_id="acme-power",
        cell_org_unit_id="opco_acme",
        org_name="Acme Electric Grid Corp",
        internal_domain="acme.internal",
        git_repo_url="https://github.com/Integrena/utility-acme-power.git",
        local_domain="acme.local",
        api_digest=_REALISTIC_API_DIGEST,
        web_digest=_REALISTIC_WEB_DIGEST,
        runtime_digest=_REALISTIC_RUNTIME_DIGEST,
        sftpgo_digest=_REALISTIC_SFTPGO_DIGEST,
        polaris_digest=_REALISTIC_POLARIS_DIGEST,
    )
    result = bootstrap_customer_repository(root, req)
    assert len(result.files_updated) >= 12
    assert result.report.certified is True, f"Findings: {result.report.findings}"
    assert result.report.warning_count == 0
    assert result.report.utility_id == "acme-power"

    web_cfg = json.loads((root / "config" / "web-runtime-config.json").read_text(encoding="utf-8"))
    assert web_cfg["utilityId"] == "acme-power"
    assert web_cfg["defaultOrgUnitId"] == "opco_acme"
    assert web_cfg["oidc"]["authority"] == "https://idp.acme.internal/realms/integrena"


def test_bootstrap_cli_returns_zero_on_valid_customer_hydration(tmp_path: Path) -> None:
    root = _copy_template_repo(tmp_path)
    exit_code = bootstrap_main(
        [
            "--repo-root",
            str(root),
            "--utility-id",
            "nordic-grid",
            "--org-unit-id",
            "opco_nordic",
            "--org-name",
            "Nordic Grid Utility",
            "--domain",
            "nordic.internal",
            "--git-repo-url",
            "https://github.com/Integrena/utility-nordic-grid.git",
            "--api-digest",
            _REALISTIC_API_DIGEST,
            "--web-digest",
            _REALISTIC_WEB_DIGEST,
            "--runtime-digest",
            _REALISTIC_RUNTIME_DIGEST,
            "--sftpgo-digest",
            _REALISTIC_SFTPGO_DIGEST,
            "--polaris-digest",
            _REALISTIC_POLARIS_DIGEST,
        ]
    )
    assert exit_code == 0


def test_bootstrap_rejects_oversized_utility_id() -> None:
    req = BootstrapRequest(
        utility_id="a" * 30,
        cell_org_unit_id="opco_a",
        org_name="Too Long Utility",
        internal_domain="example.internal",
        git_repo_url="https://github.com/Integrena/utility-a.git",
    )
    with pytest.raises(ValueError, match="utility_id"):
        validate_bootstrap_request(req)


def test_bootstrap_rejects_synthetic_placeholder_digest() -> None:
    req = BootstrapRequest(
        utility_id="acme-power",
        cell_org_unit_id="opco_acme",
        org_name="Acme Power",
        internal_domain="acme.internal",
        git_repo_url="https://github.com/Integrena/utility-acme-power.git",
        api_digest="sha256:0000000000000000000000000000000000000000000000000000000000000000",
    )
    with pytest.raises(ValueError, match="placeholder"):
        validate_bootstrap_request(req)


def test_bootstrap_cli_returns_exit_two_on_invalid_git_url(tmp_path: Path) -> None:
    root = _copy_template_repo(tmp_path)
    exit_code = bootstrap_main(
        [
            "--repo-root",
            str(root),
            "--utility-id",
            "acme-power",
            "--org-unit-id",
            "opco_acme",
            "--org-name",
            "Acme Power",
            "--domain",
            "acme.internal",
            "--git-repo-url",
            "http://insecure.example/repo",
        ]
    )
    assert exit_code == 2


def test_bootstrap_rejects_reserved_template_utility_id() -> None:
    req = BootstrapRequest(
        utility_id="reference-sandbox",
        cell_org_unit_id="opco_root",
        org_name="Reserved Name",
        internal_domain="example.internal",
        git_repo_url="https://github.com/Integrena/utility-reference-sandbox.git",
    )
    with pytest.raises(ValueError, match="reserved"):
        validate_bootstrap_request(req)


def test_bootstrap_substitution_is_atomic_without_cascading(tmp_path: Path) -> None:
    root = _copy_template_repo(tmp_path)
    req = BootstrapRequest(
        utility_id="acme-power",
        cell_org_unit_id="opco_acme",
        org_name="Acme Power",
        internal_domain="acme.internal",
        git_repo_url="https://git.utility.internal/integrena/acme-cell.git",
        api_digest=_REALISTIC_API_DIGEST,
        web_digest=_REALISTIC_WEB_DIGEST,
        runtime_digest=_REALISTIC_RUNTIME_DIGEST,
        sftpgo_digest=_REALISTIC_SFTPGO_DIGEST,
        polaris_digest=_REALISTIC_POLARIS_DIGEST,
    )
    result = bootstrap_customer_repository(root, req)
    assert result.report.certified is True
    appset_text = (root / "deploy" / "gitops" / "applicationset-environments.yaml").read_text(
        encoding="utf-8"
    )
    assert "https://git.utility.internal/integrena/acme-cell.git" in appset_text


def test_certify_cli_sync_authz_repairs_drift(tmp_path: Path) -> None:
    root = _copy_template_repo(tmp_path)
    authz_path = root / "config" / "authz-manifest.json"
    data = json.loads(authz_path.read_text(encoding="utf-8"))
    data["org_units"][0]["name"] = "Synced OpCo Name"
    authz_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    assert certify_main(["--repo-root", str(root)]) == 1
    assert certify_main(["--repo-root", str(root), "--sync-authz"]) == 0


def test_bootstrap_rejects_org_name_with_quotes() -> None:
    req = BootstrapRequest(
        utility_id="acme-power",
        cell_org_unit_id="opco_acme",
        org_name='Acme "Grid" Power',
        internal_domain="acme.internal",
        git_repo_url="https://github.com/Integrena/utility-acme-power.git",
    )
    with pytest.raises(ValueError, match="org_name"):
        validate_bootstrap_request(req)


def test_certify_cli_sync_authz_returns_exit_two_on_missing_files(tmp_path: Path) -> None:
    exit_code = certify_main(["--repo-root", str(tmp_path), "--sync-authz"])
    assert exit_code == 2
