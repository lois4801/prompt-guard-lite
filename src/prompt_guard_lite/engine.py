"""Core weighted risk-scoring guardrail engine for prompt-guard-lite."""

from __future__ import annotations

import time
import unicodedata
from typing import Iterable

from prompt_guard_lite.rules import DEFAULT_RULES, DetectionRule
from prompt_guard_lite.schemas import (
    GuardrailDecision,
    GuardrailPolicy,
    RuleMatch,
    Severity,
    ThreatCategory,
)

_ZERO_WIDTH_CHARS = frozenset(
    {
        "\u200b",  # ZERO WIDTH SPACE
        "\u200c",  # ZERO WIDTH NON-JOINER
        "\u200d",  # ZERO WIDTH JOINER
        "\u2060",  # WORD JOINER
        "\ufeff",  # ZERO WIDTH NO-BREAK SPACE
    }
)


def normalize_text(text: str) -> tuple[str, bool]:
    """Normalize Unicode via NFKC and strip zero-width obfuscation characters.

    Returns a tuple of (normalized_text, had_zero_width_obfuscation).
    """
    had_zw = any(ch in _ZERO_WIDTH_CHARS for ch in text)
    cleaned = "".join(ch for ch in text if ch not in _ZERO_WIDTH_CHARS)
    normalized = unicodedata.normalize("NFKC", cleaned)
    return normalized, had_zw


class PromptGuardEngine:
    """Deterministic, zero-dependency prompt security and risk-scoring engine."""

    def __init__(
        self,
        policy: GuardrailPolicy | None = None,
        rules: Iterable[DetectionRule] | None = None,
        extra_rules: Iterable[DetectionRule] = (),
    ) -> None:
        self.policy = policy or GuardrailPolicy()
        base = tuple(rules) if rules is not None else DEFAULT_RULES
        self._rules: tuple[DetectionRule, ...] = base + tuple(extra_rules)

    @property
    def rules(self) -> tuple[DetectionRule, ...]:
        return self._rules

    def _is_allowlisted(self, normalized: str) -> bool:
        lower = normalized.lower()
        return any(phrase.lower() in lower for phrase in self.policy.allowlist_phrases if phrase.strip())

    @staticmethod
    def _combine_weights(matches: list[RuleMatch]) -> float:
        """Combine match weights using diminishing-returns probabilistic union in [0, 100].

        A single 45-weight match yields 45.0; two independent 45-weight matches yield
        100 * (1 - 0.55 * 0.55) = 69.75, preventing trivial double-counting while
        escalating multi-vector attacks smoothly toward 100.
        """
        if not matches:
            return 0.0
        remaining_safety = 1.0
        for match in matches:
            p = max(0.0, min(1.0, match.weight / 100.0))
            remaining_safety *= 1.0 - p
        return round((1.0 - remaining_safety) * 100.0, 2)

    def _make_preview(self, normalized: str) -> str:
        collapsed = " ".join(normalized.split())
        limit = self.policy.max_preview_chars
        if len(collapsed) <= limit:
            return collapsed
        return collapsed[: limit - 3].rstrip() + "..."

    def evaluate(self, text: str) -> GuardrailDecision:
        """Inspect a user prompt and return an immutable GuardrailDecision."""
        t0 = time.perf_counter()
        if not text or not text.strip():
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return GuardrailDecision(
                verdict=self.policy.verdict_for_score(0.0),
                risk_score=0.0,
                matches=(),
                sanitized_preview="",
                latency_ms=elapsed_ms,
                policy_version=self.policy.policy_version,
                obfuscation_detected=False,
            )

        normalized, had_zw = normalize_text(text)
        preview = self._make_preview(normalized)

        if self._is_allowlisted(normalized):
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return GuardrailDecision(
                verdict=self.policy.verdict_for_score(0.0),
                risk_score=0.0,
                matches=(),
                sanitized_preview=preview,
                latency_ms=elapsed_ms,
                policy_version=self.policy.policy_version,
                obfuscation_detected=had_zw,
            )

        matches: list[RuleMatch] = []
        if had_zw:
            matches.append(
                RuleMatch(
                    rule_id="OB-ZW",
                    category=ThreatCategory.OBFUSCATION,
                    severity=Severity.MEDIUM,
                    weight=25.0,
                    matched_snippet="[zero-width characters stripped]",
                    description="Zero-width Unicode characters detected in prompt",
                )
            )

        for rule in self._rules:
            found = rule.pattern.search(normalized)
            if found:
                matches.append(
                    RuleMatch(
                        rule_id=rule.rule_id,
                        category=rule.category,
                        severity=rule.severity,
                        weight=rule.weight,
                        matched_snippet=found.group(0)[:80],
                        description=rule.description,
                    )
                )

        risk_score = self._combine_weights(matches)
        verdict = self.policy.verdict_for_score(risk_score)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        return GuardrailDecision(
            verdict=verdict,
            risk_score=risk_score,
            matches=tuple(matches),
            sanitized_preview=preview,
            latency_ms=elapsed_ms,
            policy_version=self.policy.policy_version,
            obfuscation_detected=had_zw or any(m.category == ThreatCategory.OBFUSCATION for m in matches),
        )
