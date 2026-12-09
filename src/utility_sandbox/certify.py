"""CLI entrypoint for Release Certification Gate (`python -m utility_sandbox.certify`)."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from utility_sandbox.certifier import certify_customer_repository
from utility_sandbox.helm_validators import sync_authz_manifest_to_helm


def main(argv: Sequence[str] | None = None) -> int:
    """Run customer cell certification gates and emit human + optional JSON report."""
    parser = argparse.ArgumentParser(
        description="Certify a Single-Tenant Integrena Utility Cell configuration repository."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path("."),
        help="Path to the customer repository root (default: current working directory).",
    )
    parser.add_argument(
        "--output-json",
        type=Path,
        default=None,
        help="Optional path to write the structured JSON certification report.",
    )
    parser.add_argument(
        "--sync-authz",
        action="store_true",
        help="Sync SSOT config/authz-manifest.json into deploy/helm/values-base.yaml before certifying.",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.sync_authz:
        try:
            changed = sync_authz_manifest_to_helm(args.repo_root.resolve())
        except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
            sys.stderr.write(f"AuthZ sync error: {exc}\n")
            return 2
        sync_msg = "updated deploy/helm/values-base.yaml" if changed else "already in sync"
        sys.stdout.write(f"[AUTHZ-SYNC] {sync_msg}\n")

    report = certify_customer_repository(args.repo_root)
    payload = report.to_json_dict()

    if args.output_json is not None:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    status = "CERTIFIED" if report.certified else "FAILED"
    sys.stdout.write(
        f"[{status}] utility_id={report.utility_id} "
        f"checks={len(report.checks_executed)} "
        f"blockers={report.blocker_count} warnings={report.warning_count}\n"
    )
    for finding in report.findings:
        sys.stdout.write(
            f"  - [{finding.severity.value}] {finding.domain.value}/{finding.code} "
            f"({finding.path}): {finding.message}\n"
        )
    return 0 if report.certified else 1


if __name__ == "__main__":
    raise SystemExit(main())
