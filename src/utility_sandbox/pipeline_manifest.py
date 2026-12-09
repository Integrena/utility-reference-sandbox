"""Declarative pipeline graph manifest loader for Energy Operations Cockpit."""

from __future__ import annotations

from collections import deque
from pathlib import Path

import yaml

from utility_sandbox.models import (
    PipelineEdge,
    PipelineGraphSpec,
    PipelineStageKind,
    PipelineStageNode,
)

DEFAULT_PIPELINES_PATH = Path(__file__).resolve().parents[2] / "config" / "pipelines.yaml"


def _req_non_empty_str(mapping: dict[object, object], key: str, *, context: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{context}.{key} must be a non-empty string.")
    return value.strip()


def _assert_acyclic_dag(
    stage_ids: set[str],
    edges: list[PipelineEdge],
    *,
    context: str,
) -> None:
    """Verify via Kahn's algorithm that pipeline stages and edges form a strict DAG."""
    in_degree: dict[str, int] = dict.fromkeys(stage_ids, 0)
    adjacency: dict[str, list[str]] = {stage_id: [] for stage_id in stage_ids}
    for edge in edges:
        adjacency[edge.source_stage_id].append(edge.target_stage_id)
        in_degree[edge.target_stage_id] += 1

    queue: deque[str] = deque(sorted(sid for sid, deg in in_degree.items() if deg == 0))
    visited = 0
    while queue:
        current = queue.popleft()
        visited += 1
        for neighbor in adjacency[current]:
            in_degree[neighbor] -= 1
            if in_degree[neighbor] == 0:
                queue.append(neighbor)

    if visited != len(stage_ids):
        raise ValueError(f"{context} contains a cyclic stage dependency; pipelines must be a DAG.")


def _parse_pipeline_spec(raw_item: object, *, idx: int) -> PipelineGraphSpec:
    if not isinstance(raw_item, dict):
        raise ValueError(f"pipelines[{idx}] must be a YAML mapping.")
    ctx = f"pipelines[{idx}]"
    pipeline_id = _req_non_empty_str(raw_item, "pipeline_id", context=ctx)
    name = _req_non_empty_str(raw_item, "name", context=ctx)

    raw_slo = raw_item.get("slo_seconds")
    if isinstance(raw_slo, bool) or not isinstance(raw_slo, int) or raw_slo <= 0:
        raise ValueError(f"{ctx}.slo_seconds must be a positive integer.")

    raw_stages = raw_item.get("stages")
    if not isinstance(raw_stages, list) or not raw_stages:
        raise ValueError(f"{ctx}.stages must be a non-empty list.")

    stages: list[PipelineStageNode] = []
    seen_stage_ids: set[str] = set()
    for s_idx, raw_stage in enumerate(raw_stages):
        if not isinstance(raw_stage, dict):
            raise ValueError(f"{ctx}.stages[{s_idx}] must be a YAML mapping.")
        s_ctx = f"{ctx}.stages[{s_idx}]"
        stage_id = _req_non_empty_str(raw_stage, "stage_id", context=s_ctx)
        if stage_id in seen_stage_ids:
            raise ValueError(f"{ctx} contains duplicate stage_id '{stage_id}'.")
        seen_stage_ids.add(stage_id)
        label = _req_non_empty_str(raw_stage, "label", context=s_ctx)
        raw_kind = _req_non_empty_str(raw_stage, "kind", context=s_ctx)
        try:
            kind = PipelineStageKind(raw_kind)
        except ValueError as exc:
            raise ValueError(
                f"{s_ctx}.kind '{raw_kind}' is not a valid PipelineStageKind."
            ) from exc
        stages.append(PipelineStageNode(stage_id=stage_id, label=label, kind=kind))

    raw_edges = raw_item.get("edges")
    if not isinstance(raw_edges, list) or not raw_edges:
        raise ValueError(f"{ctx}.edges must be a non-empty list.")

    edges: list[PipelineEdge] = []
    for e_idx, raw_edge in enumerate(raw_edges):
        if not isinstance(raw_edge, dict):
            raise ValueError(f"{ctx}.edges[{e_idx}] must be a YAML mapping.")
        e_ctx = f"{ctx}.edges[{e_idx}]"
        source = _req_non_empty_str(raw_edge, "source_stage_id", context=e_ctx)
        target = _req_non_empty_str(raw_edge, "target_stage_id", context=e_ctx)
        if source not in seen_stage_ids:
            raise ValueError(f"{e_ctx}.source_stage_id '{source}' does not match any stage.")
        if target not in seen_stage_ids:
            raise ValueError(f"{e_ctx}.target_stage_id '{target}' does not match any stage.")
        if source == target:
            raise ValueError(f"{e_ctx} cannot form a self-loop on stage '{source}'.")
        edges.append(PipelineEdge(source_stage_id=source, target_stage_id=target))

    _assert_acyclic_dag(seen_stage_ids, edges, context=ctx)

    return PipelineGraphSpec(
        pipeline_id=pipeline_id,
        name=name,
        slo_seconds=raw_slo,
        stages=tuple(stages),
        edges=tuple(edges),
    )


def load_pipeline_specs(path: Path | None = None) -> tuple[PipelineGraphSpec, ...]:
    """Load and validate canonical Utility Cell pipeline graphs from YAML."""
    target = DEFAULT_PIPELINES_PATH if path is None else path
    parsed: object = yaml.safe_load(target.read_text(encoding="utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("pipelines.yaml root must be a YAML mapping.")
    raw_pipelines = parsed.get("pipelines")
    if not isinstance(raw_pipelines, list) or not raw_pipelines:
        raise ValueError("pipelines.yaml must define a non-empty 'pipelines' list.")

    specs: list[PipelineGraphSpec] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(raw_pipelines):
        spec = _parse_pipeline_spec(item, idx=idx)
        if spec.pipeline_id in seen_ids:
            raise ValueError(f"Duplicate pipeline_id '{spec.pipeline_id}' in {target.name}.")
        seen_ids.add(spec.pipeline_id)
        specs.append(spec)
    return tuple(specs)
