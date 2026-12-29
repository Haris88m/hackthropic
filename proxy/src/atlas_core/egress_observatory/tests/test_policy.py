from __future__ import annotations

import json

import pytest

from atlas_core.egress_observatory.policy import DestinationPolicy, PolicyError


def test_denied_destination_wins_over_matching_allow() -> None:
    policy = DestinationPolicy(
        default_action="allow",
        allow=("*.anthropic.com",),
        deny=("telemetry.anthropic.com",),
    )

    assert policy.decide("TELEMETRY.ANTHROPIC.COM.", 443).allowed is False
    assert policy.decide("api.anthropic.com", 443).allowed is True


def test_wildcard_does_not_match_suffix_lookalike_or_bare_domain() -> None:
    policy = DestinationPolicy(default_action="deny", allow=("*.googleapis.com",))

    assert policy.decide("generativelanguage.googleapis.com", 443).allowed is True
    assert policy.decide("evilgoogleapis.com", 443).allowed is False
    assert policy.decide("googleapis.com", 443).allowed is False


def test_rule_can_be_scoped_to_port() -> None:
    policy = DestinationPolicy(
        default_action="deny",
        allow=("api.openai.com:443",),
    )

    assert policy.decide("api.openai.com", 443).allowed is True
    decision = policy.decide("api.openai.com", 80)
    assert decision.allowed is False
    assert decision.reason == "default_deny"


def test_default_deny_fails_closed() -> None:
    policy = DestinationPolicy(default_action="deny")

    decision = policy.decide("unknown.example", 443)

    assert decision.allowed is False
    assert decision.reason == "default_deny"


def test_invalid_rule_and_action_are_rejected() -> None:
    with pytest.raises(PolicyError):
        DestinationPolicy(default_action="permit")
    with pytest.raises(PolicyError):
        DestinationPolicy(default_action="allow", allow=("bad host",))


def test_json_round_trip_preserves_rules(tmp_path) -> None:
    path = tmp_path / "policy.json"
    path.write_text(
        json.dumps(
            {
                "schema": "atlas.egress.policy.v1",
                "default_action": "deny",
                "allow": ["api.anthropic.com:443", "*.googleapis.com:443"],
                "deny": ["metrics.anthropic.com:443"],
            }
        )
    )

    policy = DestinationPolicy.load(path)

    assert policy.decide("api.anthropic.com", 443).allowed is True
    assert policy.decide("metrics.anthropic.com", 443).allowed is False
    assert policy.decide("example.com", 443).allowed is False
