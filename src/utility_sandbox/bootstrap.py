"""Customer onboarding bootstrapper that hydrates this template for a new utility cell."""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Sequence
from pathlib import Path

from utility_sandbox.certifier import certify_customer_repository
from utility_sandbox.constants import (
    DNS_DOMAIN_RE,
    LTREE_LABEL_RE,
    ORG_DISPLAY_NAME_RE,
    RFC1123_UTILITY_ID_RE,
    SHA256_DIGEST_RE,
    TEMPLATE_UTILITY_ID,
)
from utility_sandbox.helm_validators import is_placeholder_digest, sync_authz_manifest_to_helm
from utility_sandbox.models import BootstrapRequest, BootstrapResult

_TEMPLATE_ROOT_DIRS: tuple[str, ...] = ("config", "deploy")
_TEMPLATE_EXTENSIONS: frozenset[str] = frozenset(
    {".yaml", ".yml", ".json", ".tf", ".tfvars", ".txt"}
)

_TEMPLATE_API_DIGEST = "sha256:a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f60001"
_TEMPLATE_WEB_DIGEST = "sha256:a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f60002"
_TEMPLATE_RUNTIME_DIGEST = "sha256:a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f60003"
_TEMPLATE_SFTPGO_DIGEST = "sha256:a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f60004"
_TEMPLATE_POLARIS_DIGEST = "sha256:a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f60005"


def _validate_optional_digest(name: str, value: str | None) -> None:
    if value is None:
        return
    if not SHA256_DIGEST_RE.match(value):
        raise ValueError(f"{name} must match sha256:<64-lowercase-hex>.")
    if is_placeholder_digest(value):
        raise ValueError(f"{name} cannot use a synthetic placeholder digest.")


def validate_bootstrap_request(request: BootstrapRequest) -> None:
    """Validate customer onboarding identifiers before mutating template files."""
    if not RFC1123_UTILITY_ID_RE.match(request.utility_id):
        raise ValueError(
            "utility_id must be lowercase alphanumeric/hyphens (<= 26 chars for Azure/K8s parity)."
        )
    if request.utility_id == TEMPLATE_UTILITY_ID:
        raise ValueError(
            f"utility_id '{TEMPLATE_UTILITY_ID}' is reserved for the golden template repository."
        )
    if not LTREE_LABEL_RE.match(request.cell_org_unit_id):
        raise ValueError(
            "cell_org_unit_id must be a valid lowercase ltree label (e.g., opco_acme)."
        )
    cleaned_org_name = request.org_name.strip()
    if not ORG_DISPLAY_NAME_RE.match(cleaned_org_name):
        raise ValueError(
            "org_name must be 2-80 printable characters (letters, digits, spaces, and &.,'()-; no quotes/backslashes)."
        )
    if not DNS_DOMAIN_RE.match(request.internal_domain):
        raise ValueError(f"internal_domain '{request.internal_domain}' is not a valid DNS domain.")
    if not DNS_DOMAIN_RE.match(request.local_domain):
        raise ValueError(f"local_domain '{request.local_domain}' is not a valid DNS domain.")
    if not request.git_repo_url.startswith("https://") or not request.git_repo_url.endswith(".git"):
        raise ValueError("git_repo_url must be an HTTPS Git repository URL ending with '.git'.")
    _validate_optional_digest("api_digest", request.api_digest)
    _validate_optional_digest("web_digest", request.web_digest)
    _validate_optional_digest("runtime_digest", request.runtime_digest)
    _validate_optional_digest("sftpgo_digest", request.sftpgo_digest)
    _validate_optional_digest("polaris_digest", request.polaris_digest)


def _single_pass_substitute(text: str, mapping: dict[str, str]) -> str:
    """Perform atomic single-pass longest-match substitution (zero cascading mutations)."""
    ordered_keys = sorted(mapping.keys(), key=len, reverse=True)
    pattern = re.compile("|".join(re.escape(k) for k in ordered_keys))
    return pattern.sub(lambda match: mapping[match.group(0)], text)


def bootstrap_customer_repository(
    repo_root: Path,
    request: BootstrapRequest,
) -> BootstrapResult:
    """Instantiate template placeholders for a new utility customer and run certification."""
    validate_bootstrap_request(request)
    root = repo_root.resolve()

    replacement_map: dict[str, str] = {
        "https://github.com/Integrena/utility-reference-sandbox.git": request.git_repo_url,
        "Reference Utility Operating Company": request.org_name.strip(),
        "utility-reference-sandbox": f"utility-{request.utility_id}",
        "reference-sandbox": request.utility_id,
        "opco_root": request.cell_org_unit_id,
        "utility.internal": request.internal_domain,
        "utility.local": request.local_domain,
    }
    for template_digest, replacement_digest in (
        (_TEMPLATE_API_DIGEST, request.api_digest),
        (_TEMPLATE_WEB_DIGEST, request.web_digest),
        (_TEMPLATE_RUNTIME_DIGEST, request.runtime_digest),
        (_TEMPLATE_SFTPGO_DIGEST, request.sftpgo_digest),
        (_TEMPLATE_POLARIS_DIGEST, request.polaris_digest),
    ):
        if replacement_digest is not None:
            replacement_map[template_digest] = replacement_digest

    updated: list[str] = []
    for subdir in _TEMPLATE_ROOT_DIRS:
        base_dir = root / subdir
        if not base_dir.is_dir():
            continue
        for file_path in sorted(base_dir.rglob("*")):
            if not file_path.is_file() or file_path.suffix.lower() not in _TEMPLATE_EXTENSIONS:
                continue
            original = file_path.read_text(encoding="utf-8")
            rewritten = _single_pass_substitute(original, replacement_map)
            if rewritten != original:
                file_path.write_text(rewritten, encoding="utf-8")
                updated.append(file_path.relative_to(root).as_posix())

    if (root / "config" / "authz-manifest.json").is_file() and (
        root / "deploy" / "helm" / "values-base.yaml"
    ).is_file():
        synced = sync_authz_manifest_to_helm(root)
        values_rel = "deploy/helm/values-base.yaml"
        if synced and values_rel not in updated:
            updated.append(values_rel)

    report = certify_customer_repository(root)
    return BootstrapResult(files_updated=tuple(updated), report=report)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for `python -m utility_sandbox.bootstrap`."""
    parser = argparse.ArgumentParser(
        description="Instantiate utility-reference-sandbox for a new Managed BYOC Utility Customer."
    )
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    parser.add_argument("--utility-id", required=True)
    parser.add_argument("--org-unit-id", required=True)
    parser.add_argument("--org-name", required=True)
    parser.add_argument("--domain", required=True)
    parser.add_argument("--git-repo-url", required=True)
    parser.add_argument("--local-domain", default="utility.local")
    parser.add_argument("--api-digest", default=None)
    parser.add_argument("--web-digest", default=None)
    parser.add_argument("--runtime-digest", default=None)
    parser.add_argument("--sftpgo-digest", default=None)
    parser.add_argument("--polaris-digest", default=None)
    args = parser.parse_args(list(argv) if argv is not None else None)

    request = BootstrapRequest(
        utility_id=str(args.utility_id),
        cell_org_unit_id=str(args.org_unit_id),
        org_name=str(args.org_name),
        internal_domain=str(args.domain),
        git_repo_url=str(args.git_repo_url),
        local_domain=str(args.local_domain),
        api_digest=args.api_digest,
        web_digest=args.web_digest,
        runtime_digest=args.runtime_digest,
        sftpgo_digest=args.sftpgo_digest,
        polaris_digest=args.polaris_digest,
    )
    try:
        result = bootstrap_customer_repository(args.repo_root, request)
    except ValueError as exc:
        sys.stderr.write(f"Bootstrap error: {exc}\n")
        return 2

    sys.stdout.write(
        f"Bootstrapped customer '{request.utility_id}': "
        f"{len(result.files_updated)} files updated, "
        f"certified={result.report.certified} "
        f"(blockers={result.report.blocker_count}, warnings={result.report.warning_count}).\n"
    )
    return 0 if result.report.certified else 1


if __name__ == "__main__":
    raise SystemExit(main())
