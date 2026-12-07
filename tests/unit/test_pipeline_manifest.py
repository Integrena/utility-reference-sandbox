"""Unit tests for utility-reference-sandbox pipeline manifest."""

from __future__ import annotations

from utility_sandbox.pipeline_manifest import SANDBOX_PIPELINES


def test_sandbox_pipelines_define_bronze_to_egress_stages() -> None:
    assert len(SANDBOX_PIPELINES) == 1
    kinds = [stage.kind for stage in SANDBOX_PIPELINES[0].stages]
    assert kinds == ["INGRESS", "BRONZE", "COMPUTE", "SILVER", "EGRESS"]
