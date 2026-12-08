import json
from pathlib import Path

import pytest

from miniforge.audit import AuditLogger, verify_chain
from miniforge.catalog import AgentCatalogue, tools_without_allow_rule
from miniforge.config_loader import load_policy_config
from miniforge.correlation import new_batch_id
from miniforge.errors import AgentNotApprovedError


def _events(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_denial_triage_loads_with_catalogue_limits(datapack_dir: Path, audit_path: Path) -> None:
    audit = AuditLogger(audit_path)
    catalogue = AgentCatalogue.from_file(datapack_dir / "config" / "agents.yaml", audit)
    batch = new_batch_id()
    spec = catalogue.require("denial_triage", correlation_id=batch, batch_id=batch)

    assert spec.allowed_tools == (
        "search_sop",
        "route_to_work_queue",
        "draft_appeal",
        "flag_for_human_review",
    )
    assert spec.max_steps == 8
    assert spec.max_tokens_per_run == 20000
    assert spec.max_cost_usd_per_run == pytest.approx(0.05)
    assert "submit_to_payer" not in spec.allowed_tools
    assert "write_off" not in spec.allowed_tools

    (event,) = _events(audit_path)
    assert event["event"] == "agent_loaded"
    assert event["correlation_id"] == batch
    assert event["data"]["allowed_tools"] == list(spec.allowed_tools)


@pytest.mark.parametrize("name", ["rogue_agent", "Denial_Triage", "../denial_triage", "", "x" * 300])
def test_unlisted_agent_refused_and_audited(datapack_dir: Path, audit_path: Path, name: str) -> None:
    audit = AuditLogger(audit_path)
    catalogue = AgentCatalogue.from_file(datapack_dir / "config" / "agents.yaml", audit)
    batch = new_batch_id()

    with pytest.raises(AgentNotApprovedError):
        catalogue.require(name, correlation_id=batch, batch_id=batch)

    (event,) = _events(audit_path)
    assert event["event"] == "agent_refused"
    assert event["data"]["reason"] == "not_in_catalogue"
    expected = name if name == "rogue_agent" else "<invalid>"
    assert event["data"]["requested_agent"] == expected
    assert verify_chain(audit_path).ok


def test_every_catalogue_tool_has_an_allow_rule(datapack_dir: Path) -> None:
    catalogue = AgentCatalogue.from_file(datapack_dir / "config" / "agents.yaml")
    policies = load_policy_config(datapack_dir / "config" / "policies.yaml")
    spec = catalogue.require("denial_triage", correlation_id=new_batch_id())
    assert tools_without_allow_rule(spec, policies) == []


def test_tools_without_allow_rule_detects_gaps(datapack_dir: Path, write_yaml) -> None:
    catalogue = AgentCatalogue.from_file(datapack_dir / "config" / "agents.yaml")
    spec = catalogue.require("denial_triage", correlation_id=new_batch_id())
    policies = load_policy_config(
        write_yaml(
            "p.yaml",
            "default: deny\nrules:\n  - tool: search_sop\n    effect: allow\n"
            "  - tool: draft_appeal\n    effect: deny\nwork_queues:\n  human_review: Human Review\n",
        )
    )
    assert tools_without_allow_rule(spec, policies) == [
        "route_to_work_queue",
        "draft_appeal",
        "flag_for_human_review",
    ]
