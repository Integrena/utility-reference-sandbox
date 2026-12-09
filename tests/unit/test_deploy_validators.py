"""Unit tests for Helm, GitOps, Air-Gap, and Cross-File certification validators."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import yaml

from utility_sandbox.certifier import certify_customer_repository
from utility_sandbox.helm_validators import sync_authz_manifest_to_helm

REPO_ROOT = Path(__file__).resolve().parents[2]


def _clone_repo_subset(tmp_path: Path) -> Path:
    for folder in ("config", "deploy", "schemas"):
        shutil.copytree(REPO_ROOT / folder, tmp_path / folder)
    return tmp_path


def test_helm_gate_blocks_missing_prod_image_digest(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    prod_path = root / "deploy" / "helm" / "values-prod.yaml"
    data = yaml.safe_load(prod_path.read_text(encoding="utf-8"))
    data["api"]["image"]["digest"] = ""
    prod_path.write_text(yaml.safe_dump(data), encoding="utf-8")

    report = certify_customer_repository(root)
    assert not report.certified
    assert any(f.code == "HELM_PROD_MISSING_DIGEST" for f in report.findings)


def test_helm_gate_blocks_dev_pdb_drain_deadlock(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    dev_path = root / "deploy" / "helm" / "values-dev.yaml"
    data = yaml.safe_load(dev_path.read_text(encoding="utf-8"))
    data["api"]["minAvailable"] = 1
    dev_path.write_text(yaml.safe_dump(data), encoding="utf-8")

    report = certify_customer_repository(root)
    assert not report.certified
    assert any(f.code == "HELM_PDB_DRAIN_DEADLOCK" for f in report.findings)


def test_helm_gate_blocks_authz_manifest_drift(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    authz_path = root / "config" / "authz-manifest.json"
    data = json.loads(authz_path.read_text(encoding="utf-8"))
    data["org_units"][0]["name"] = "Drifted Name"
    authz_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    report = certify_customer_repository(root)
    assert not report.certified
    assert any(f.code == "HELM_AUTHZ_MANIFEST_DRIFT" for f in report.findings)


def test_helm_gate_blocks_disabled_prod_keda(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    prod_path = root / "deploy" / "helm" / "values-prod.yaml"
    data = yaml.safe_load(prod_path.read_text(encoding="utf-8"))
    data["workers"]["stormOutage"]["keda"]["enabled"] = False
    prod_path.write_text(yaml.safe_dump(data), encoding="utf-8")

    report = certify_customer_repository(root)
    assert not report.certified
    assert any(f.code == "HELM_PROD_KEDA_DISABLED" for f in report.findings)


def test_helm_gate_blocks_disabled_network_policies(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    base_path = root / "deploy" / "helm" / "values-base.yaml"
    data = yaml.safe_load(base_path.read_text(encoding="utf-8"))
    data["security"]["enableNetworkPolicies"] = False
    base_path.write_text(yaml.safe_dump(data), encoding="utf-8")

    report = certify_customer_repository(root)
    assert not report.certified
    assert any(f.code == "HELM_NETWORK_POLICIES_DISABLED" for f in report.findings)


def test_gitops_gate_blocks_prod_auto_sync(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    appset_path = root / "deploy" / "gitops" / "applicationset-environments.yaml"
    text = appset_path.read_text(encoding="utf-8").replace(
        '          - env: prod\n            namespace: integrena-prod\n            chartVersion: "0.2.0"\n            gitRevision: main\n            autoSync: "false"',
        '          - env: prod\n            namespace: integrena-prod\n            chartVersion: "0.2.0"\n            gitRevision: main\n            autoSync: "true"',
    )
    appset_path.write_text(text, encoding="utf-8")

    report = certify_customer_repository(root)
    assert not report.certified
    assert any(f.code == "GITOPS_PROD_AUTOSYNC_FORBIDDEN" for f in report.findings)


def test_gitops_gate_blocks_wildcard_appproject_cluster_rbac(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    proj_path = root / "deploy" / "gitops" / "appproject-cell.yaml"
    data = yaml.safe_load(proj_path.read_text(encoding="utf-8"))
    data["spec"]["clusterResourceWhitelist"].append({"group": "*", "kind": "*"})
    proj_path.write_text(yaml.safe_dump(data), encoding="utf-8")

    report = certify_customer_repository(root)
    assert not report.certified
    assert any(f.code == "GITOPS_WILDCARD_CLUSTER_RBAC" for f in report.findings)


def test_gitops_gate_blocks_missing_helm_values_reference(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    (root / "deploy" / "helm" / "values-qa.yaml").unlink()

    report = certify_customer_repository(root)
    assert not report.certified
    assert any(f.code == "GITOPS_MISSING_VALUES_FILE" for f in report.findings)


def test_airgap_gate_blocks_missing_polaris_image(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    img_path = root / "deploy" / "airgap" / "images.txt"
    lines = [
        line for line in img_path.read_text(encoding="utf-8").splitlines() if "polaris" not in line
    ]
    img_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    report = certify_customer_repository(root)
    assert not report.certified
    assert any(f.code == "AIRGAP_IMAGE_MISSING" for f in report.findings)


def test_cross_file_gate_blocks_hes_rps_drift(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    cell_path = root / "config" / "cell.yaml"
    cell_path.write_text(
        cell_path.read_text(encoding="utf-8").replace("itron: 10", "itron: 99"),
        encoding="utf-8",
    )

    report = certify_customer_repository(root)
    assert not report.certified
    assert any(f.code == "CROSS_HES_RPS_DRIFT" for f in report.findings)


def test_cross_file_gate_blocks_utility_id_drift(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    web_path = root / "config" / "web-runtime-config.json"
    data = json.loads(web_path.read_text(encoding="utf-8"))
    data["utilityId"] = "other-utility"
    web_path.write_text(json.dumps(data), encoding="utf-8")

    report = certify_customer_repository(root)
    assert not report.certified
    assert any(f.code == "CROSS_WEB_UTILITY_ID_DRIFT" for f in report.findings)


def test_helm_gate_blocks_latest_image_tag(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    dev_path = root / "deploy" / "helm" / "values-dev.yaml"
    data = yaml.safe_load(dev_path.read_text(encoding="utf-8"))
    data["api"]["image"] = {"repository": "integrena-api", "tag": "latest", "digest": ""}
    dev_path.write_text(yaml.safe_dump(data), encoding="utf-8")

    report = certify_customer_repository(root)
    assert not report.certified
    assert any(f.code == "HELM_FORBIDDEN_LATEST_TAG" for f in report.findings)


def test_helm_gate_blocks_plaintext_object_store_http(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    base_path = root / "deploy" / "helm" / "values-base.yaml"
    data = yaml.safe_load(base_path.read_text(encoding="utf-8"))
    data["endpoints"]["objectStoreAllowHttp"] = True
    base_path.write_text(yaml.safe_dump(data), encoding="utf-8")

    report = certify_customer_repository(root)
    assert not report.certified
    assert any(f.code == "HELM_OBJECT_STORE_PLAINTEXT_HTTP" for f in report.findings)


def test_helm_gate_blocks_prod_readiness_violations(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    prod_path = root / "deploy" / "helm" / "values-prod.yaml"
    data = yaml.safe_load(prod_path.read_text(encoding="utf-8"))
    data["api"]["replicaCount"] = 1
    data["api"]["minAvailable"] = 0
    data["authzManifest"]["enabled"] = False
    data["observability"]["serviceMonitor"]["enabled"] = False
    data["observability"]["prometheusRules"]["enabled"] = False
    prod_path.write_text(yaml.safe_dump(data), encoding="utf-8")

    report = certify_customer_repository(root)
    codes = {f.code for f in report.findings}
    assert {
        "HELM_PROD_HA_REPLICAS",
        "HELM_PROD_INVALID_PDB",
        "HELM_PROD_AUTHZ_DISABLED",
        "HELM_PROD_SERVICEMONITOR_DISABLED",
        "HELM_PROD_PROMETHEUS_RULES_DISABLED",
    }.issubset(codes)


def test_helm_gate_blocks_wrong_worker_args(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    base_path = root / "deploy" / "helm" / "values-base.yaml"
    data = yaml.safe_load(base_path.read_text(encoding="utf-8"))
    data["workers"]["amiBulk"]["args"] = ["wrong.module"]
    data["workers"]["hesVendors"][0]["args"] = ["wrong.hes"]
    base_path.write_text(yaml.safe_dump(data), encoding="utf-8")

    report = certify_customer_repository(root)
    codes = {f.code for f in report.findings}
    assert {"HELM_WORKER_ARGS_MISMATCH", "HELM_HES_WORKER_ARGS_MISMATCH"}.issubset(codes)


def test_helm_gate_blocks_unconfigured_airgap_registry(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    airgap_path = root / "deploy" / "helm" / "values-onprem-airgap.yaml"
    data = yaml.safe_load(airgap_path.read_text(encoding="utf-8"))
    data["global"]["airgapMirrorRegistry"] = ""
    data["global"]["imagePullSecrets"] = []
    airgap_path.write_text(yaml.safe_dump(data), encoding="utf-8")

    report = certify_customer_repository(root)
    codes = {f.code for f in report.findings}
    assert {"HELM_AIRGAP_MIRROR_MISSING", "HELM_AIRGAP_PULL_SECRETS_MISSING"}.issubset(codes)


def test_gitops_gate_blocks_non_local_cluster_destination(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    proj_path = root / "deploy" / "gitops" / "appproject-cell.yaml"
    data = yaml.safe_load(proj_path.read_text(encoding="utf-8"))
    data["spec"]["destinations"][0]["server"] = "https://remote-k8s.example.com"
    proj_path.write_text(yaml.safe_dump(data), encoding="utf-8")

    report = certify_customer_repository(root)
    assert any(f.code == "GITOPS_NON_LOCAL_CLUSTER" for f in report.findings)


def test_gitops_gate_blocks_airgap_prod_application_autosync(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    app_path = root / "deploy" / "gitops" / "application-onprem-airgap.yaml"
    data = yaml.safe_load(app_path.read_text(encoding="utf-8"))
    data["spec"]["syncPolicy"]["automated"] = {"prune": True, "selfHeal": True}
    app_path.write_text(yaml.safe_dump(data), encoding="utf-8")

    report = certify_customer_repository(root)
    assert any(f.code == "GITOPS_PROD_AUTOSYNC_FORBIDDEN" for f in report.findings)


def test_airgap_gate_blocks_invalid_image_entries(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    img_path = root / "deploy" / "airgap" / "images.txt"
    img_path.write_text(
        img_path.read_text(encoding="utf-8") + "only-one-token\nghcr.io/a/b:latest b:latest\n",
        encoding="utf-8",
    )

    report = certify_customer_repository(root)
    codes = {f.code for f in report.findings}
    assert {"AIRGAP_INVALID_LINE", "AIRGAP_FORBIDDEN_LATEST"}.issubset(codes)


def test_cross_file_gate_blocks_configuration_drift(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    base_path = root / "deploy" / "helm" / "values-base.yaml"
    data = yaml.safe_load(base_path.read_text(encoding="utf-8"))
    data["global"]["utilityId"] = "other-id"
    data["global"]["cellOrgUnitId"] = "other_root"
    data["observability"]["prometheusRules"]["stormLatencySlaSeconds"] = 99
    data["observability"]["prometheusRules"]["quarantineRatioThreshold"] = 0.5
    base_path.write_text(yaml.safe_dump(data), encoding="utf-8")

    web_path = root / "config" / "web-runtime-config.json"
    web_data = json.loads(web_path.read_text(encoding="utf-8"))
    web_data["orgUnits"].append("ghost_region")
    web_path.write_text(json.dumps(web_data), encoding="utf-8")

    report = certify_customer_repository(root)
    codes = {f.code for f in report.findings}
    assert {
        "CROSS_UTILITY_ID_DRIFT",
        "CROSS_ORG_UNIT_DRIFT",
        "CROSS_STORM_SLA_DRIFT",
        "CROSS_QUARANTINE_THRESHOLD_DRIFT",
        "CROSS_WEB_ORG_UNIT_MISSING_IN_AUTHZ",
    }.issubset(codes)


def test_gitops_gate_blocks_repo_not_whitelisted_in_appproject(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    app_path = root / "deploy" / "gitops" / "application-onprem-airgap.yaml"
    app_path.write_text(
        app_path.read_text(encoding="utf-8").replace(
            "project: integrena-cell-airgap", "project: integrena-cell"
        ),
        encoding="utf-8",
    )

    report = certify_customer_repository(root)
    assert not report.certified
    assert any(f.code == "GITOPS_REPO_NOT_IN_APPPROJECT" for f in report.findings)


def test_gitops_gate_blocks_missing_preserve_resources_on_deletion(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    appset_path = root / "deploy" / "gitops" / "applicationset-environments.yaml"
    appset_path.write_text(
        appset_path.read_text(encoding="utf-8").replace(
            "preserveResourcesOnDeletion: true", "preserveResourcesOnDeletion: false"
        ),
        encoding="utf-8",
    )

    report = certify_customer_repository(root)
    assert not report.certified
    assert any(f.code == "GITOPS_APPSET_MISSING_PRESERVE_ON_DELETE" for f in report.findings)


def test_helm_gate_warns_public_s3_endpoint_with_rfc1918_egress_cidrs(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    base_path = root / "deploy" / "helm" / "values-base.yaml"
    data = yaml.safe_load(base_path.read_text(encoding="utf-8"))
    data["endpoints"]["objectStoreEndpoint"] = "https://s3.us-east-1.amazonaws.com"
    base_path.write_text(yaml.safe_dump(data), encoding="utf-8")

    report = certify_customer_repository(root)
    assert report.certified is True
    assert any(f.code == "HELM_OBJECT_STORE_PUBLIC_ENDPOINT_RFC1918_CIDR" for f in report.findings)


def test_helm_gate_blocks_invalid_trusted_proxy_cidr(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    base_path = root / "deploy" / "helm" / "values-base.yaml"
    data = yaml.safe_load(base_path.read_text(encoding="utf-8"))
    data["endpoints"]["trustedProxyCidrs"] = "not-a-cidr"
    base_path.write_text(yaml.safe_dump(data), encoding="utf-8")

    report = certify_customer_repository(root)
    assert not report.certified
    assert any(f.code == "HELM_INVALID_TRUSTED_PROXY_CIDR" for f in report.findings)


def test_sync_authz_manifest_reconciles_helm_drift(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    authz_path = root / "config" / "authz-manifest.json"
    data = json.loads(authz_path.read_text(encoding="utf-8"))
    data["org_units"][0]["name"] = "Updated Utility OpCo"
    authz_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    assert not certify_customer_repository(root).certified
    assert sync_authz_manifest_to_helm(root) is True
    assert sync_authz_manifest_to_helm(root) is False
    assert certify_customer_repository(root).certified is True


def test_cross_file_gate_detects_qa_overlay_drift(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    qa_path = root / "deploy" / "helm" / "values-qa.yaml"
    data = yaml.safe_load(qa_path.read_text(encoding="utf-8"))
    data["global"]["utilityId"] = "rogue-qa-utility"
    qa_path.write_text(yaml.safe_dump(data), encoding="utf-8")

    report = certify_customer_repository(root)
    assert not report.certified
    assert any(f.code == "CROSS_UTILITY_ID_DRIFT" and "qa" in f.message for f in report.findings)


def test_cross_file_gate_blocks_oidc_authority_drift(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    web_path = root / "config" / "web-runtime-config.json"
    data = json.loads(web_path.read_text(encoding="utf-8"))
    data["oidc"]["authority"] = "https://other-idp.utility.internal/realms/wrong"
    web_path.write_text(json.dumps(data), encoding="utf-8")

    report = certify_customer_repository(root)
    assert not report.certified
    assert any(f.code == "CROSS_OIDC_AUTHORITY_DRIFT" for f in report.findings)


def test_cross_file_gate_blocks_oidc_audience_drift(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    web_path = root / "config" / "web-runtime-config.json"
    data = json.loads(web_path.read_text(encoding="utf-8"))
    data["oidc"]["audience"] = "wrong-audience"
    web_path.write_text(json.dumps(data), encoding="utf-8")

    report = certify_customer_repository(root)
    assert not report.certified
    assert any(f.code == "CROSS_OIDC_AUDIENCE_DRIFT" for f in report.findings)


def test_sync_authz_manifest_preserves_following_yaml_comments(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    values_path = root / "deploy" / "helm" / "values-base.yaml"
    values_path.write_text(
        values_path.read_text(encoding="utf-8").replace(
            "\napi:\n", "\n# Custom API deployment overrides\napi:\n", 1
        ),
        encoding="utf-8",
    )
    authz_path = root / "config" / "authz-manifest.json"
    data = json.loads(authz_path.read_text(encoding="utf-8"))
    data["org_units"][0]["name"] = "Comment Safe OpCo"
    authz_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    assert sync_authz_manifest_to_helm(root) is True
    updated_text = values_path.read_text(encoding="utf-8")
    assert "# Custom API deployment overrides\napi:\n" in updated_text
    assert certify_customer_repository(root).certified is True


def test_gitops_gate_blocks_duplicate_appset_env(tmp_path: Path) -> None:
    root = _clone_repo_subset(tmp_path)
    appset_path = root / "deploy" / "gitops" / "applicationset-environments.yaml"
    data = yaml.safe_load(appset_path.read_text(encoding="utf-8"))
    elements = data["spec"]["generators"][0]["list"]["elements"]
    elements.append(dict(elements[-1]))
    appset_path.write_text(yaml.safe_dump(data), encoding="utf-8")

    report = certify_customer_repository(root)
    assert not report.certified
    assert any(f.code == "GITOPS_DUPLICATE_APPSET_ENV" for f in report.findings)
