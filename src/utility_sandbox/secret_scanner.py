"""Zero-Secret GitOps scanner preventing inline credentials in customer config repositories."""

from __future__ import annotations

import re
from pathlib import Path

from utility_sandbox.models import (
    CertificationDomain,
    CertificationFinding,
    CertificationSeverity,
)

_SCANNABLE_EXTENSIONS: frozenset[str] = frozenset(
    {".yaml", ".yml", ".json", ".tf", ".tfvars", ".txt", ".env"}
)

_HIGH_CONFIDENCE_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "SECRET_PEM_PRIVATE_KEY",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
        "Private key PEM block detected; store exclusively in customer KMS/Vault via External Secrets.",
    ),
    (
        "SECRET_AWS_ACCESS_KEY",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "AWS access key ID detected; use IRSA or External Secrets Operator instead.",
    ),
    (
        "SECRET_EMBEDDED_URL_CREDENTIALS",
        re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@\"']+:[^/\s@\"']+@"),
        "Credentials embedded inside connection URI; inject via K8s Secret/ESO.",
    ),
    (
        "SECRET_BEARER_TOKEN",
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._-]{20,}"),
        "Hardcoded Bearer token detected in declarative configuration.",
    ),
    (
        "SECRET_JWT_LITERAL",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "Hardcoded JWT literal detected in declarative configuration.",
    ),
)

# Inline secret assignment pattern (YAML/JSON/tfvars) excluding safe K8s Secret reference keys.
_INLINE_CREDENTIAL_KEY_RE = re.compile(
    r"""(?ix)
    ^\s*["']?
    ([a-z0-9_.-]*(?:password|passwd|client_secret|secret_key|access_key|api_key|private_key|auth_token)[a-z0-9_.-]*)
    ["']?\s*[:=]\s*["']?([^#\s,"'{}]+)["']?
    """
)

# Logical External Secrets / Kubernetes key-reference paths and variable references that are NOT secrets.
_SAFE_KEY_NAMES: frozenset[str] = frozenset(
    {
        "oidc_client_secret",
        "object_store_access_key",
        "object_store_secret_key",
        "oidcclientsecret",
        "objectstoreaccesskey",
        "objectstoresecretkey",
        "postgres_admin_password",
    }
)

_HCL_EXTENSIONS: frozenset[str] = frozenset({".tf", ".tfvars"})
_HCL_VALUE_PREFIXES: tuple[str, ...] = ("var.", "module.", "local.")
_TEMPLATE_VALUE_PREFIXES: tuple[str, ...] = ("${", "{{")


def _is_safe_logical_secret_ref(key_name: str, raw_value: str, *, suffix: str) -> bool:
    normalized_key = key_name.strip().lower()
    stripped_val = raw_value.strip().strip("\"'")
    if stripped_val in {"", "null", "none", "true", "false"}:
        return True
    if any(stripped_val.startswith(prefix) for prefix in _TEMPLATE_VALUE_PREFIXES):
        return True
    if suffix in _HCL_EXTENSIONS and any(
        stripped_val.startswith(prefix) for prefix in _HCL_VALUE_PREFIXES
    ):
        return True
    return normalized_key in _SAFE_KEY_NAMES and stripped_val.startswith("integrena/")


def scan_repository_for_secrets(repo_root: Path) -> list[CertificationFinding]:
    """Scan `config/` and `deploy/` for forbidden inline credentials or private keys."""
    findings: list[CertificationFinding] = []
    scan_roots = (repo_root / "config", repo_root / "deploy")

    for root in scan_roots:
        if not root.exists():
            continue
        for file_path in sorted(root.rglob("*")):
            if not file_path.is_file() or file_path.suffix.lower() not in _SCANNABLE_EXTENSIONS:
                continue
            rel_path = file_path.relative_to(repo_root).as_posix()
            text = file_path.read_text(encoding="utf-8")

            for code, pattern, message in _HIGH_CONFIDENCE_PATTERNS:
                if pattern.search(text):
                    findings.append(
                        CertificationFinding(
                            domain=CertificationDomain.CREDENTIAL_HYGIENE,
                            severity=CertificationSeverity.BLOCKER,
                            code=code,
                            path=rel_path,
                            message=message,
                        )
                    )

            for line_no, line in enumerate(text.splitlines(), start=1):
                stripped = line.lstrip()
                if stripped.startswith("#") or stripped.startswith("//"):
                    continue
                match = _INLINE_CREDENTIAL_KEY_RE.match(line)
                if match is None:
                    continue
                key_name, value_token = match.group(1), match.group(2)
                if _is_safe_logical_secret_ref(
                    key_name, value_token, suffix=file_path.suffix.lower()
                ):
                    continue
                findings.append(
                    CertificationFinding(
                        domain=CertificationDomain.CREDENTIAL_HYGIENE,
                        severity=CertificationSeverity.BLOCKER,
                        code="SECRET_INLINE_CREDENTIAL",
                        path=f"{rel_path}:{line_no}",
                        message=(
                            f"Possible inline secret value for key '{key_name}'; "
                            "reference a logical External Secrets key instead."
                        ),
                    )
                )

    return findings
