"""Per-Customer Pull-Only Argo CD GitOps and Air-Gap image manifest validators."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from utility_sandbox.helm_validators import as_dict, load_yaml_dict
from utility_sandbox.models import (
    CertificationDomain,
    CertificationFinding,
    CertificationSeverity,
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


def _check_referenced_value_files(
    *,
    sources: object,
    env_substitutions: list[str],
    repo_root: Path,
    rel: str,
    findings: list[CertificationFinding],
) -> None:
    if not isinstance(sources, list):
        return
    for src in sources:
        src_map = as_dict(src)
        helm_map = as_dict(src_map.get("helm"))
        vfiles = helm_map.get("valueFiles")
        if not isinstance(vfiles, list):
            continue
        for raw_vf in vfiles:
            if not isinstance(raw_vf, str) or not raw_vf.startswith("$values/"):
                continue
            rel_template = raw_vf.removeprefix("$values/")
            if "{{.env}}" in rel_template:
                for env_slug in env_substitutions:
                    concrete = rel_template.replace("{{.env}}", env_slug)
                    if not (repo_root / concrete).is_file():
                        findings.append(
                            _blocker(
                                CertificationDomain.GITOPS,
                                "GITOPS_MISSING_VALUES_FILE",
                                rel,
                                f"Argo CD references missing Helm values file '{concrete}'.",
                            )
                        )
            elif not (repo_root / rel_template).is_file():
                findings.append(
                    _blocker(
                        CertificationDomain.GITOPS,
                        "GITOPS_MISSING_VALUES_FILE",
                        rel,
                        f"Argo CD references missing Helm values file '{rel_template}'.",
                    )
                )


def _check_app_project_binding(
    *,
    project_name: str,
    sources: object,
    namespaces: list[str],
    projects: Mapping[str, tuple[set[str], set[str]]],
    rel: str,
    findings: list[CertificationFinding],
) -> None:
    if project_name not in projects:
        findings.append(
            _blocker(
                CertificationDomain.GITOPS,
                "GITOPS_UNKNOWN_APPPROJECT",
                rel,
                f"References undeclared Argo CD AppProject '{project_name}'.",
            )
        )
        return
    allowed_repos, allowed_namespaces = projects[project_name]
    if isinstance(sources, list):
        for src in sources:
            repo_url = as_dict(src).get("repoURL")
            if isinstance(repo_url, str) and repo_url not in allowed_repos:
                findings.append(
                    _blocker(
                        CertificationDomain.GITOPS,
                        "GITOPS_REPO_NOT_IN_APPPROJECT",
                        rel,
                        f"Source repoURL '{repo_url}' is not whitelisted in AppProject '{project_name}'.",
                    )
                )
    for ns in namespaces:
        if ns and ns not in allowed_namespaces:
            findings.append(
                _blocker(
                    CertificationDomain.GITOPS,
                    "GITOPS_NAMESPACE_NOT_IN_APPPROJECT",
                    rel,
                    f"Destination namespace '{ns}' is not permitted in AppProject '{project_name}'.",
                )
            )


def validate_gitops_manifests(repo_root: Path) -> list[CertificationFinding]:
    """Validate Per-Customer Pull-Only Argo CD manifests (`deploy/gitops/*.yaml`)."""
    findings: list[CertificationFinding] = []
    gitops_dir = repo_root / "deploy" / "gitops"
    required_files = (
        "deploy/gitops/appproject-cell.yaml",
        "deploy/gitops/appproject-onprem-airgap.yaml",
        "deploy/gitops/applicationset-environments.yaml",
        "deploy/gitops/application-onprem-airgap.yaml",
    )
    for req_rel in required_files:
        if not (repo_root / req_rel).is_file():
            findings.append(
                _blocker(
                    CertificationDomain.GITOPS,
                    "GITOPS_FILE_MISSING",
                    req_rel,
                    f"Missing required GitOps manifest '{req_rel}'.",
                )
            )
    if not gitops_dir.is_dir():
        return findings

    loaded_docs: list[tuple[str, dict[str, object]]] = []
    projects: dict[str, tuple[set[str], set[str]]] = {}

    for yaml_path in sorted(gitops_dir.glob("*.yaml")):
        rel = yaml_path.relative_to(repo_root).as_posix()
        doc, err = load_yaml_dict(yaml_path)
        if doc is None:
            findings.append(
                _blocker(
                    CertificationDomain.GITOPS, "GITOPS_INVALID_YAML", rel, err or "Invalid YAML."
                )
            )
            continue
        loaded_docs.append((rel, doc))
        if doc.get("kind") == "AppProject":
            name = str(as_dict(doc.get("metadata")).get("name", ""))
            spec = as_dict(doc.get("spec"))
            raw_repos = spec.get("sourceRepos")
            allowed_repos = {str(r) for r in raw_repos} if isinstance(raw_repos, list) else set()
            allowed_ns: set[str] = set()
            destinations = spec.get("destinations")
            if isinstance(destinations, list):
                for dest in destinations:
                    dest_ns = as_dict(dest).get("namespace")
                    if isinstance(dest_ns, str):
                        allowed_ns.add(dest_ns)
            if name:
                projects[name] = (allowed_repos, allowed_ns)

    for rel, doc in loaded_docs:
        kind = doc.get("kind")
        spec = as_dict(doc.get("spec"))

        if kind == "AppProject":
            whitelist = spec.get("clusterResourceWhitelist")
            if isinstance(whitelist, list):
                for item in whitelist:
                    item_map = as_dict(item)
                    if item_map.get("kind") == "*" or item_map.get("group") == "*":
                        findings.append(
                            _blocker(
                                CertificationDomain.GITOPS,
                                "GITOPS_WILDCARD_CLUSTER_RBAC",
                                rel,
                                "AppProject clusterResourceWhitelist must never grant '*' wildcards.",
                            )
                        )
            destinations = spec.get("destinations")
            if isinstance(destinations, list):
                for dest in destinations:
                    dest_map = as_dict(dest)
                    if dest_map.get("server") != "https://kubernetes.default.svc":
                        findings.append(
                            _blocker(
                                CertificationDomain.GITOPS,
                                "GITOPS_NON_LOCAL_CLUSTER",
                                rel,
                                "Pull-only Argo CD AppProject must restrict destinations to https://kubernetes.default.svc.",
                            )
                        )

        elif kind == "ApplicationSet":
            appset_sync = as_dict(spec.get("syncPolicy"))
            if appset_sync.get("preserveResourcesOnDeletion") is not True:
                findings.append(
                    _blocker(
                        CertificationDomain.GITOPS,
                        "GITOPS_APPSET_MISSING_PRESERVE_ON_DELETE",
                        rel,
                        "ApplicationSet must set spec.syncPolicy.preserveResourcesOnDeletion=true to protect live utility cells.",
                    )
                )
            generators = spec.get("generators")
            envs_found: list[str] = []
            seen_envs: set[str] = set()
            namespaces_found: list[str] = []
            if isinstance(generators, list):
                for gen in generators:
                    list_gen = as_dict(as_dict(gen).get("list"))
                    elements = list_gen.get("elements")
                    if isinstance(elements, list):
                        for elem in elements:
                            e_map = as_dict(elem)
                            env_val = str(e_map.get("env", ""))
                            if env_val in seen_envs:
                                findings.append(
                                    _blocker(
                                        CertificationDomain.GITOPS,
                                        "GITOPS_DUPLICATE_APPSET_ENV",
                                        rel,
                                        f"Duplicate environment '{env_val}' in ApplicationSet generator.",
                                    )
                                )
                            seen_envs.add(env_val)
                            envs_found.append(env_val)
                            namespaces_found.append(str(e_map.get("namespace", "")))
                            auto_sync = str(e_map.get("autoSync", "false")).lower()
                            if env_val in {"qa", "prod"} and auto_sync == "true":
                                findings.append(
                                    _blocker(
                                        CertificationDomain.GITOPS,
                                        "GITOPS_PROD_AUTOSYNC_FORBIDDEN",
                                        rel,
                                        f"Environment '{env_val}' must require manual Argo CD UI Sync (autoSync='false').",
                                    )
                                )
            template_spec = as_dict(as_dict(spec.get("template")).get("spec"))
            _check_referenced_value_files(
                sources=template_spec.get("sources"),
                env_substitutions=envs_found,
                repo_root=repo_root,
                rel=rel,
                findings=findings,
            )
            _check_app_project_binding(
                project_name=str(template_spec.get("project", "")),
                sources=template_spec.get("sources"),
                namespaces=namespaces_found,
                projects=projects,
                rel=rel,
                findings=findings,
            )

        elif kind == "Application":
            sync_policy = as_dict(spec.get("syncPolicy"))
            labels = as_dict(as_dict(doc.get("metadata")).get("labels"))
            if labels.get("integrena.io/env") in {"qa", "prod"} and "automated" in sync_policy:
                findings.append(
                    _blocker(
                        CertificationDomain.GITOPS,
                        "GITOPS_PROD_AUTOSYNC_FORBIDDEN",
                        rel,
                        "Production/QA Argo CD Application must not enable automated syncPolicy.",
                    )
                )
            _check_referenced_value_files(
                sources=spec.get("sources"),
                env_substitutions=[],
                repo_root=repo_root,
                rel=rel,
                findings=findings,
            )
            dest_ns = str(as_dict(spec.get("destination")).get("namespace", ""))
            _check_app_project_binding(
                project_name=str(spec.get("project", "")),
                sources=spec.get("sources"),
                namespaces=[dest_ns],
                projects=projects,
                rel=rel,
                findings=findings,
            )

    return findings


def validate_airgap_manifest(
    repo_root: Path,
    *,
    onprem_values: dict[str, object] | None,
) -> list[CertificationFinding]:
    """Validate `deploy/airgap/images.txt` covers every image enabled in values-onprem-airgap.yaml."""
    rel = "deploy/airgap/images.txt"
    file_path = repo_root / rel
    findings: list[CertificationFinding] = []
    if not file_path.is_file():
        return [
            _blocker(
                CertificationDomain.AIRGAP,
                "AIRGAP_MANIFEST_MISSING",
                rel,
                "Missing deploy/airgap/images.txt.",
            )
        ]

    declared_targets: set[str] = set()
    for line_no, raw_line in enumerate(file_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2:
            findings.append(
                _blocker(
                    CertificationDomain.AIRGAP,
                    "AIRGAP_INVALID_LINE",
                    f"{rel}:{line_no}",
                    "Each non-comment line must have exact format '<source-image> <target-relative-ref>'.",
                )
            )
            continue
        source_ref, target_ref = parts
        if source_ref.endswith(":latest") or target_ref.endswith(":latest"):
            findings.append(
                _blocker(
                    CertificationDomain.AIRGAP,
                    "AIRGAP_FORBIDDEN_LATEST",
                    f"{rel}:{line_no}",
                    "Air-gap image manifest must never reference ':latest'.",
                )
            )
        declared_targets.add(target_ref)

    if onprem_values is None:
        return findings

    required_targets: list[str] = []
    for section_key in ("api", "web", "migrations", "workers"):
        img = as_dict(as_dict(onprem_values.get(section_key)).get("image"))
        repo = img.get("repository")
        tag = img.get("tag")
        if isinstance(repo, str) and isinstance(tag, str):
            required_targets.append(f"{repo}:{tag}")

    opt = as_dict(onprem_values.get("optionalComponents"))
    for comp_key in ("sftpgo", "polarisIcebergCatalog"):
        comp = as_dict(opt.get(comp_key))
        if comp.get("enabled") is True:
            img = as_dict(comp.get("image"))
            repo = img.get("repository")
            tag = img.get("tag")
            if isinstance(repo, str) and isinstance(tag, str):
                required_targets.append(f"{repo}:{tag}")

    for target in sorted(set(required_targets)):
        if target not in declared_targets:
            findings.append(
                _blocker(
                    CertificationDomain.AIRGAP,
                    "AIRGAP_IMAGE_MISSING",
                    rel,
                    f"Image '{target}' required by values-onprem-airgap.yaml is missing from deploy/airgap/images.txt.",
                )
            )

    return findings
