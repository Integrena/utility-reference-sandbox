"""Pure domain models & enums for Single-Tenant Utility Cell release certification."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum


class CertificationSeverity(StrEnum):
    """Severity level of a release-certification finding."""

    BLOCKER = "BLOCKER"
    WARNING = "WARNING"


class CertificationDomain(StrEnum):
    """Logical certification gate domain."""

    CREDENTIAL_HYGIENE = "CREDENTIAL_HYGIENE"
    CELL_CONFIG = "CELL_CONFIG"
    AUTHZ_MANIFEST = "AUTHZ_MANIFEST"
    CONNECTORS_MANIFEST = "CONNECTORS_MANIFEST"
    WEB_RUNTIME = "WEB_RUNTIME"
    PIPELINES = "PIPELINES"
    HELM_VALUES = "HELM_VALUES"
    GITOPS = "GITOPS"
    AIRGAP = "AIRGAP"
    INFRA_IAC = "INFRA_IAC"
    CROSS_FILE = "CROSS_FILE"


class DeliveryMode(StrEnum):
    """Supported utility AMI/MDM integration delivery modes."""

    STREAMING = "STREAMING"
    BATCH = "BATCH"


class OrgUnitLevel(StrEnum):
    """Exact mirror of integrena-core authz.domain.enums.OrgUnitLevel."""

    OPERATING_COMPANY = "OPERATING_COMPANY"
    REGION = "REGION"
    DIVISION = "DIVISION"
    SUB_DIVISION = "SUB_DIVISION"


class MembershipScope(StrEnum):
    """Exact mirror of integrena-core authz.domain.enums.MembershipScope."""

    DIRECT = "DIRECT"
    SUBTREE = "SUBTREE"


class UserStatus(StrEnum):
    """Exact mirror of integrena-core authz.domain.enums.UserStatus."""

    ACTIVE = "ACTIVE"
    SUSPENDED = "SUSPENDED"
    DISABLED = "DISABLED"


class AuthzEffect(StrEnum):
    """Exact mirror of integrena-core authz.domain.enums.AuthzEffect."""

    ALLOW = "ALLOW"
    DENY = "DENY"


class PolicyEngineType(StrEnum):
    """Exact mirror of integrena-core authz.domain.enums.PolicyEngineType."""

    ABAC = "ABAC"


class UtilityCapability(StrEnum):
    """Exact mirror of integrena-core authz.domain.enums.UtilityCapability."""

    OPS_VIEWER = "ops:viewer"
    OPS_OPERATOR = "ops:operator"
    OPS_REPLAY_ADMIN = "ops:replay_admin"
    SECURITY_AUDITOR = "security:auditor"


class PipelineStageKind(StrEnum):
    """Canonical Energy Operations Cockpit pipeline stage categories."""

    INGEST = "INGEST"
    TRIGGER = "TRIGGER"
    TRANSFORM = "TRANSFORM"
    WORKFLOW = "WORKFLOW"
    SINK = "SINK"
    EGRESS = "EGRESS"


class ObjectStoreScheme(StrEnum):
    """Exact mirror of integrena-core config.ObjectStoreScheme."""

    S3 = "s3"
    AZBLOB = "azblob"
    GCS = "gcs"


@dataclass(frozen=True)
class CertificationFinding:
    """Immutable structured finding emitted by a certification gate."""

    domain: CertificationDomain
    severity: CertificationSeverity
    code: str
    path: str
    message: str

    def to_json_dict(self) -> dict[str, str]:
        return {
            "domain": self.domain.value,
            "severity": self.severity.value,
            "code": self.code,
            "path": self.path,
            "message": self.message,
        }


@dataclass(frozen=True)
class CertificationReport:
    """Aggregated release-certification verdict for a customer utility repository."""

    utility_id: str
    repo_root: str
    findings: tuple[CertificationFinding, ...]
    checks_executed: tuple[str, ...]

    @property
    def blocker_count(self) -> int:
        return sum(1 for item in self.findings if item.severity is CertificationSeverity.BLOCKER)

    @property
    def warning_count(self) -> int:
        return sum(1 for item in self.findings if item.severity is CertificationSeverity.WARNING)

    @property
    def certified(self) -> bool:
        return self.blocker_count == 0

    def to_json_dict(self) -> dict[str, object]:
        return {
            "utility_id": self.utility_id,
            "repo_root": self.repo_root,
            "certified": self.certified,
            "blocker_count": self.blocker_count,
            "warning_count": self.warning_count,
            "checks_executed": list(self.checks_executed),
            "findings": [item.to_json_dict() for item in self.findings],
        }


@dataclass(frozen=True)
class CellConfigSpec:
    """Validated non-secret customer cell configuration (`config/cell.yaml`)."""

    utility_id: str
    cell_org_unit_id: str
    timezone: str
    delivery_mode: DeliveryMode
    sla_timeout_hours: int
    storm_latency_sla_seconds: float
    quarantine_ratio_threshold: float
    hes_concurrency_limits: Mapping[str, int]
    secret_refs: Mapping[str, str]


@dataclass(frozen=True)
class PipelineStageNode:
    """Declarative stage node rendered in Integrena Energy Operations Cockpit."""

    stage_id: str
    label: str
    kind: PipelineStageKind


@dataclass(frozen=True)
class PipelineEdge:
    """Directed dependency edge between two stages inside a pipeline."""

    source_stage_id: str
    target_stage_id: str


@dataclass(frozen=True)
class PipelineGraphSpec:
    """Declarative Utility Cell integration pipeline topology."""

    pipeline_id: str
    name: str
    slo_seconds: int
    stages: tuple[PipelineStageNode, ...]
    edges: tuple[PipelineEdge, ...]


@dataclass(frozen=True)
class BootstrapRequest:
    """Parameters for instantiating a new customer repository from this template."""

    utility_id: str
    cell_org_unit_id: str
    org_name: str
    internal_domain: str
    git_repo_url: str
    local_domain: str = "utility.local"
    api_digest: str | None = None
    web_digest: str | None = None
    runtime_digest: str | None = None
    sftpgo_digest: str | None = None
    polaris_digest: str | None = None


@dataclass(frozen=True)
class BootstrapResult:
    """Result summary after templating a customer utility cell repository."""

    files_updated: tuple[str, ...]
    report: CertificationReport
