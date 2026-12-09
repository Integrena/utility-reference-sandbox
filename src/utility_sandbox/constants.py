"""Centralized validation constants and regex patterns for utility-reference-sandbox."""

from __future__ import annotations

import re

TEMPLATE_UTILITY_ID = "reference-sandbox"

RFC1123_UTILITY_ID_RE = re.compile(r"^[a-z0-9]([-a-z0-9]{0,24}[a-z0-9])?$")
LTREE_LABEL_RE = re.compile(r"^[a-z][a-z0-9_]*$")
DNS_DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")
SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
ORG_DISPLAY_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 &.,'()\-]{1,79}$")

SYNTHETIC_DIGEST_MARKERS: tuple[str, ...] = (
    "a1b2c3d4e5f6a1b2c3d4",
    "deadbeef",
    "cafebabe",
    "1234567890abcdef",
)

HELM_ENVIRONMENTS: tuple[tuple[str, str, bool], ...] = (
    ("dev", "deploy/helm/values-dev.yaml", False),
    ("qa", "deploy/helm/values-qa.yaml", False),
    ("prod", "deploy/helm/values-prod.yaml", True),
    ("onprem-airgap", "deploy/helm/values-onprem-airgap.yaml", True),
)

CLOUD_HELM_ENVIRONMENTS: frozenset[str] = frozenset({"dev", "qa", "prod"})

EXPECTED_WORKER_ARGS: dict[str, list[str]] = {
    "stormOutage": ["energy.storm_worker"],
    "amiBulk": ["energy.workers.ami_bulk"],
    "commandErp": ["energy.workers.command_erp"],
}

REPLAY_RESOURCE_TYPE = "replay"
