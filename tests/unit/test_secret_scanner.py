"""Unit tests for the Zero-Secret GitOps hygiene scanner."""

from __future__ import annotations

from pathlib import Path

from utility_sandbox.secret_scanner import scan_repository_for_secrets


def test_scanner_allows_logical_external_secret_references(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    (cfg_dir / "cell.yaml").write_text(
        """
# postgres_admin_password = ignored comment
secret_refs:
  oidc_client_secret: integrena/oidc/client_secret
  object_store_access_key: integrena/object_store/access_key
  object_store_secret_key: integrena/object_store/secret_key
""",
        encoding="utf-8",
    )
    assert scan_repository_for_secrets(tmp_path) == []


def test_scanner_blocks_pem_private_key(tmp_path: Path) -> None:
    deploy_dir = tmp_path / "deploy"
    deploy_dir.mkdir()
    (deploy_dir / "bad.yaml").write_text(
        "cert: |\n  -----BEGIN RSA PRIVATE KEY-----\n  MIIE...\n",
        encoding="utf-8",
    )
    findings = scan_repository_for_secrets(tmp_path)
    assert any(f.code == "SECRET_PEM_PRIVATE_KEY" for f in findings)


def test_scanner_blocks_aws_access_key(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    (cfg_dir / "leak.yaml").write_text("key: AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")
    findings = scan_repository_for_secrets(tmp_path)
    assert any(f.code == "SECRET_AWS_ACCESS_KEY" for f in findings)


def test_scanner_blocks_embedded_uri_credentials(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    (cfg_dir / "db.yaml").write_text(
        "url: postgresql://admin:supersecret@db.internal:5432/cell\n",
        encoding="utf-8",
    )
    findings = scan_repository_for_secrets(tmp_path)
    assert any(f.code == "SECRET_EMBEDDED_URL_CREDENTIALS" for f in findings)


def test_scanner_blocks_inline_password_assignment(tmp_path: Path) -> None:
    deploy_dir = tmp_path / "deploy" / "infra"
    deploy_dir.mkdir(parents=True)
    (deploy_dir / "prod.tfvars").write_text(
        'postgres_admin_password = "HardcodedPassword123!"\n',
        encoding="utf-8",
    )
    findings = scan_repository_for_secrets(tmp_path)
    assert any(f.code == "SECRET_INLINE_CREDENTIAL" for f in findings)


def test_scanner_blocks_hardcoded_bearer_token(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    (cfg_dir / "hdr.json").write_text(
        '{"Authorization": "Bearer abcdefghijklmnopqrstuvwxyz123456"}\n',
        encoding="utf-8",
    )
    findings = scan_repository_for_secrets(tmp_path)
    assert any(f.code == "SECRET_BEARER_TOKEN" for f in findings)


def test_scanner_blocks_non_eso_key_using_integrena_prefix(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    (cfg_dir / "leak.yaml").write_text('sap_password: "integrena/Secret123!"\n', encoding="utf-8")
    findings = scan_repository_for_secrets(tmp_path)
    assert any(f.code == "SECRET_INLINE_CREDENTIAL" for f in findings)


def test_scanner_blocks_hcl_var_prefix_inside_yaml(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    (cfg_dir / "leak.yaml").write_text('db_password: "var.not_hcl"\n', encoding="utf-8")
    findings = scan_repository_for_secrets(tmp_path)
    assert any(f.code == "SECRET_INLINE_CREDENTIAL" for f in findings)
