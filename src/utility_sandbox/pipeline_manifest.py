"""Static pipeline graph manifest surfaced in Integrena Energy Operations Cockpit."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PipelineStageNode:
    stage_id: str
    label: str
    kind: str


@dataclass(frozen=True)
class PipelineGraphSpec:
    pipeline_id: str
    name: str
    stages: tuple[PipelineStageNode, ...]


SANDBOX_PIPELINES: tuple[PipelineGraphSpec, ...] = (
    PipelineGraphSpec(
        pipeline_id="mdm_multi_hes_extract",
        name="MDM Multi-HES Historical Interval Extract",
        stages=(
            PipelineStageNode("hes_sftp", "HES SFTP / REST Ingress", "INGRESS"),
            PipelineStageNode("bronze_worm", "Bronze WORM Raw", "BRONZE"),
            PipelineStageNode("polars_vee", "Polars DST / OBIS Pre-VEE", "COMPUTE"),
            PipelineStageNode("silver_iceberg", "Silver Canonical + Quarantine", "SILVER"),
            PipelineStageNode("mdm_egress", "MDM Kafka / Claim-Check", "EGRESS"),
        ),
    ),
)
