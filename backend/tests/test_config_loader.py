from pathlib import Path

import pytest

from miniforge.config_loader import MAX_CONFIG_BYTES, load_agent_catalogue_config, load_policy_config
from miniforge.errors import ConfigError

VALID_AGENTS = """
agents:
  triage:
    description: test agent
    allowed_tools: [search_sop, flag_for_human_review]
    max_steps: 4
    max_tokens_per_run: 1000
    max_cost_usd_per_run: 0.01
"""

VALID_POLICIES = """
default: deny
rules:
  - tool: search_sop
    effect: allow
    detokenize: []
  - tool: write_off
    effect: deny
work_queues:
  human_review: Human Review
"""


# --- supplied files ---------------------------------------------------------------


def test_supplied_agents_yaml_loads(datapack_dir: Path) -> None:
    cfg = load_agent_catalogue_config(datapack_dir / "config" / "agents.yaml")
    assert list(cfg.agents) == ["denial_triage"]


def test_supplied_policies_yaml_loads(datapack_dir: Path) -> None:
    cfg = load_policy_config(datapack_dir / "config" / "policies.yaml")
    assert cfg.default == "deny"
    assert {r.tool for r in cfg.rules} == {
        "search_sop",
        "flag_for_human_review",
        "route_to_work_queue",
        "draft_appeal",
        "submit_to_payer",
        "write_off",
    }
    assert cfg.rule_for("search_sop").detokenize == ()
    assert cfg.rule_for("flag_for_human_review").detokenize == ("claim_number",)
    assert cfg.rule_for("route_to_work_queue").detokenize == ("claim_number", "date_of_service")
    appeal = cfg.rule_for("draft_appeal")
    assert appeal.when == {"category": "medical_necessity", "billed_amount_max": 5000}
    assert "date_of_birth" not in appeal.detokenize
    assert cfg.rule_for("submit_to_payer").effect == "deny"
    assert cfg.rule_for("write_off").effect == "deny"
    assert cfg.rule_for("delete_claim") is None
    assert cfg.work_queues["human_review"] == "Human Review"


def test_no_supplied_rule_ever_releases_date_of_birth(datapack_dir: Path) -> None:
    cfg = load_policy_config(datapack_dir / "config" / "policies.yaml")
    assert all("date_of_birth" not in r.detokenize for r in cfg.rules)


# --- fail-closed behaviour --------------------------------------------------------


def test_valid_synthetic_configs_load(write_yaml) -> None:
    assert load_agent_catalogue_config(write_yaml("a.yaml", VALID_AGENTS)).agents["triage"].max_steps == 4
    assert load_policy_config(write_yaml("p.yaml", VALID_POLICIES)).default == "deny"


def test_invented_agent_field_rejected(write_yaml) -> None:
    text = VALID_AGENTS.replace("max_steps: 4", "max_steps: 4\n    auto_approve: true")
    with pytest.raises(ConfigError, match="auto_approve"):
        load_agent_catalogue_config(write_yaml("a.yaml", text))


def test_invented_top_level_policy_field_rejected(write_yaml) -> None:
    with pytest.raises(ConfigError, match="override"):
        load_policy_config(write_yaml("p.yaml", VALID_POLICIES + "override: allow_all\n"))


def test_invented_rule_field_rejected(write_yaml) -> None:
    text = VALID_POLICIES.replace("    detokenize: []", "    detokenize: []\n    priority: 1")
    with pytest.raises(ConfigError, match="priority"):
        load_policy_config(write_yaml("p.yaml", text))


def test_default_allow_rejected(write_yaml) -> None:
    with pytest.raises(ConfigError, match="default"):
        load_policy_config(write_yaml("p.yaml", VALID_POLICIES.replace("default: deny", "default: allow")))


def test_unknown_detokenize_field_rejected(write_yaml) -> None:
    text = VALID_POLICIES.replace("detokenize: []", "detokenize: [ssn]")
    with pytest.raises(ConfigError, match="detokenize"):
        load_policy_config(write_yaml("p.yaml", text))


def test_deny_rule_cannot_release_fields(write_yaml) -> None:
    text = VALID_POLICIES.replace("    effect: deny", "    effect: deny\n    detokenize: [claim_number]")
    with pytest.raises(ConfigError):
        load_policy_config(write_yaml("p.yaml", text))


def test_duplicate_rule_for_same_tool_rejected(write_yaml) -> None:
    text = VALID_POLICIES.replace(
        "  - tool: write_off", "  - tool: search_sop\n    effect: deny\n  - tool: write_off"
    )
    with pytest.raises(ConfigError, match="multiple rules"):
        load_policy_config(write_yaml("p.yaml", text))


def test_duplicate_yaml_key_rejected(write_yaml) -> None:
    text = VALID_POLICIES.replace("default: deny", "default: deny\ndefault: deny")
    with pytest.raises(ConfigError, match="duplicate key"):
        load_policy_config(write_yaml("p.yaml", text))


def test_unsafe_yaml_tag_rejected(write_yaml) -> None:
    with pytest.raises(ConfigError):
        load_policy_config(write_yaml("p.yaml", "default: !!python/object/apply:os.system ['true']\n"))


@pytest.mark.parametrize("text", ["", "- just\n- a list\n", "plain string\n"])
def test_non_mapping_rejected(write_yaml, text: str) -> None:
    with pytest.raises(ConfigError):
        load_policy_config(write_yaml("p.yaml", text))


def test_missing_and_oversized_files_rejected(tmp_path: Path, write_yaml) -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_policy_config(tmp_path / "absent.yaml")
    with pytest.raises(ConfigError, match="exceeds"):
        load_policy_config(write_yaml("big.yaml", "#" * (MAX_CONFIG_BYTES + 1)))


def test_invalid_agent_and_tool_names_rejected(write_yaml) -> None:
    with pytest.raises(ConfigError):
        load_agent_catalogue_config(write_yaml("a.yaml", VALID_AGENTS.replace("triage:", "Bad-Name:")))
    with pytest.raises(ConfigError):
        load_agent_catalogue_config(
            write_yaml("a.yaml", VALID_AGENTS.replace("search_sop,", "search_sop, search_sop,"))
        )


def test_errors_do_not_repeat_input_values(write_yaml) -> None:
    marker = "SECRET-MARKER-VALUE-998877"
    text = VALID_AGENTS.replace("max_steps: 4", f"max_steps: {marker}")
    with pytest.raises(ConfigError) as exc:
        load_agent_catalogue_config(write_yaml("a.yaml", text))
    assert marker not in str(exc.value)
    assert "max_steps" in str(exc.value)
