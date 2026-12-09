"""Unit tests for declarative Utility Cell pipeline manifest loader."""

from __future__ import annotations

from pathlib import Path

import pytest

from utility_sandbox.models import PipelineStageKind
from utility_sandbox.pipeline_manifest import load_pipeline_specs


def test_default_pipelines_load_three_canonical_graphs() -> None:
    specs = load_pipeline_specs()
    ids = {spec.pipeline_id for spec in specs}
    assert ids == {
        "ami_interval_ingest",
        "mdm_scheduled_extraction",
        "storm_outage_escalation",
    }
    ami_spec = next(spec for spec in specs if spec.pipeline_id == "ami_interval_ingest")
    assert [stage.kind for stage in ami_spec.stages] == [
        PipelineStageKind.INGEST,
        PipelineStageKind.TRANSFORM,
        PipelineStageKind.SINK,
        PipelineStageKind.EGRESS,
    ]


def test_pipeline_loader_rejects_duplicate_stage_ids(tmp_path: Path) -> None:
    path = tmp_path / "pipelines.yaml"
    path.write_text(
        """
pipelines:
  - pipeline_id: p1
    name: Pipeline One
    slo_seconds: 60
    stages:
      - stage_id: s1
        label: Stage 1
        kind: INGEST
      - stage_id: s1
        label: Stage 1 Duplicate
        kind: EGRESS
    edges:
      - source_stage_id: s1
        target_stage_id: s1
""",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="duplicate stage_id"):
        load_pipeline_specs(path)


def test_pipeline_loader_rejects_self_loop_edge(tmp_path: Path) -> None:
    path = tmp_path / "pipelines.yaml"
    path.write_text(
        """
pipelines:
  - pipeline_id: p1
    name: Pipeline One
    slo_seconds: 60
    stages:
      - stage_id: s1
        label: Stage 1
        kind: INGEST
    edges:
      - source_stage_id: s1
        target_stage_id: s1
""",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="self-loop"):
        load_pipeline_specs(path)


def test_pipeline_loader_rejects_unknown_edge_stage(tmp_path: Path) -> None:
    path = tmp_path / "pipelines.yaml"
    path.write_text(
        """
pipelines:
  - pipeline_id: p1
    name: Pipeline One
    slo_seconds: 60
    stages:
      - stage_id: s1
        label: Stage 1
        kind: INGEST
    edges:
      - source_stage_id: s1
        target_stage_id: missing_stage
""",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="does not match any stage"):
        load_pipeline_specs(path)


def test_pipeline_loader_rejects_invalid_stage_kind(tmp_path: Path) -> None:
    path = tmp_path / "pipelines.yaml"
    path.write_text(
        """
pipelines:
  - pipeline_id: p1
    name: Pipeline One
    slo_seconds: 60
    stages:
      - stage_id: s1
        label: Stage 1
        kind: UNKNOWN_KIND
    edges:
      - source_stage_id: s1
        target_stage_id: s1
""",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="PipelineStageKind"):
        load_pipeline_specs(path)


def test_pipeline_loader_rejects_non_positive_slo(tmp_path: Path) -> None:
    path = tmp_path / "pipelines.yaml"
    path.write_text(
        """
pipelines:
  - pipeline_id: p1
    name: Pipeline One
    slo_seconds: 0
    stages:
      - stage_id: s1
        label: Stage 1
        kind: INGEST
    edges:
      - source_stage_id: s1
        target_stage_id: s1
""",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="slo_seconds"):
        load_pipeline_specs(path)


def test_pipeline_loader_rejects_duplicate_pipeline_ids(tmp_path: Path) -> None:
    path = tmp_path / "pipelines.yaml"
    path.write_text(
        """
pipelines:
  - pipeline_id: dup
    name: One
    slo_seconds: 10
    stages:
      - stage_id: a
        label: A
        kind: INGEST
      - stage_id: b
        label: B
        kind: EGRESS
    edges:
      - source_stage_id: a
        target_stage_id: b
  - pipeline_id: dup
    name: Two
    slo_seconds: 10
    stages:
      - stage_id: a
        label: A
        kind: INGEST
      - stage_id: b
        label: B
        kind: EGRESS
    edges:
      - source_stage_id: a
        target_stage_id: b
""",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Duplicate pipeline_id"):
        load_pipeline_specs(path)


def test_pipeline_loader_rejects_multi_node_cycle(tmp_path: Path) -> None:
    path = tmp_path / "pipelines.yaml"
    path.write_text(
        """
pipelines:
  - pipeline_id: cyclic_pipe
    name: Cyclic Pipeline
    slo_seconds: 60
    stages:
      - stage_id: a
        label: Stage A
        kind: INGEST
      - stage_id: b
        label: Stage B
        kind: TRANSFORM
      - stage_id: c
        label: Stage C
        kind: EGRESS
    edges:
      - source_stage_id: a
        target_stage_id: b
      - source_stage_id: b
        target_stage_id: c
      - source_stage_id: c
        target_stage_id: a
""",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="cyclic stage dependency"):
        load_pipeline_specs(path)
