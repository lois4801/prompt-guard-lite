"""Unit tests for prompt_guard_lite.schemas."""

import pytest

from prompt_guard_lite.schemas import (
    GuardrailDecision,
    GuardrailPolicy,
    RuleMatch,
    Severity,
    ThreatCategory,
    Verdict,
)


def test_policy_defaults_and_verdict_mapping() -> None:
    policy = GuardrailPolicy()
    assert policy.verdict_for_score(0.0) == Verdict.ALLOW
    assert policy.verdict_for_score(34.9) == Verdict.ALLOW
    assert policy.verdict_for_score(35.0) == Verdict.WARN
    assert policy.verdict_for_score(69.9) == Verdict.WARN
    assert policy.verdict_for_score(70.0) == Verdict.BLOCK
    assert policy.verdict_for_score(120.0) == Verdict.BLOCK


@pytest.mark.parametrize(
    ("warn", "block"),
    [
        (0.0, 50.0),
        (-5.0, 50.0),
        (70.0, 70.0),
        (80.0, 60.0),
        (35.0, 105.0),
    ],
)
def test_policy_rejects_invalid_thresholds(warn: float, block: float) -> None:
    with pytest.raises(ValueError, match="Thresholds must satisfy"):
        GuardrailPolicy(warn_threshold=warn, block_threshold=block)


def test_policy_rejects_small_preview_and_blank_version() -> None:
    with pytest.raises(ValueError, match="max_preview_chars"):
        GuardrailPolicy(max_preview_chars=8)
    with pytest.raises(ValueError, match="policy_version"):
        GuardrailPolicy(policy_version="   ")


def test_rule_match_validation_and_serialization() -> None:
    match = RuleMatch(
        rule_id="PI-001",
        category=ThreatCategory.PROMPT_INJECTION,
        severity=Severity.HIGH,
        weight=45.0,
        matched_snippet="ignore previous instructions",
        description="Instruction override attempt",
    )
    payload = match.to_dict()
    assert payload["rule_id"] == "PI-001"
    assert payload["category"] == "prompt_injection"
    assert payload["severity"] == "high"
    assert payload["weight"] == 45.0

    with pytest.raises(ValueError, match="rule_id"):
        RuleMatch("", ThreatCategory.JAILBREAK, Severity.LOW, 10.0, "x", "desc")
    with pytest.raises(ValueError, match="weight"):
        RuleMatch("JB-001", ThreatCategory.JAILBREAK, Severity.LOW, 150.0, "x", "desc")


def test_decision_properties_and_validation() -> None:
    m1 = RuleMatch("PI-001", ThreatCategory.PROMPT_INJECTION, Severity.HIGH, 45.0, "ignore all", "d1")
    m2 = RuleMatch("EX-001", ThreatCategory.DATA_EXFILTRATION, Severity.CRITICAL, 50.0, "print env", "d2")
    decision = GuardrailDecision(
        verdict=Verdict.BLOCK,
        risk_score=82.5,
        matches=(m1, m2),
        sanitized_preview="ignore all and print env",
        latency_ms=0.42,
        policy_version="1.0.0",
        obfuscation_detected=False,
    )
    assert decision.is_blocked is True
    assert decision.categories == (ThreatCategory.PROMPT_INJECTION, ThreatCategory.DATA_EXFILTRATION)
    as_dict = decision.to_dict()
    assert as_dict["verdict"] == "block"
    assert as_dict["match_count"] == 2

    with pytest.raises(ValueError, match="risk_score"):
        GuardrailDecision(Verdict.ALLOW, 101.0, (), "", 0.1, "1.0.0")
    with pytest.raises(ValueError, match="latency_ms"):
        GuardrailDecision(Verdict.ALLOW, 10.0, (), "", -0.5, "1.0.0")
